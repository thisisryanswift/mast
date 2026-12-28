//! In-memory handoff that lets a signed-in browser give `mast login --browser` a session.
//!
//! The CLI keeps a PKCE verifier and publishes only its SHA-256. A User approves the login in
//! the browser, and the resulting session token waits here until the holder of the verifier
//! collects it, once. Nothing is persisted: a restart cancels every pending login.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use mast_core::SecretString;
use rand::Rng;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::state::is_valid_challenge_id_shape;

/// How long a CLI login may wait for approval and pickup.
pub const DEFAULT_CLI_LOGIN_TTL: Duration = Duration::from_secs(300);
/// Global cap on outstanding CLI logins.
pub const MAX_PENDING_CLI_LOGINS: usize = 256;
/// How often the CLI is told to poll.
pub const CLI_LOGIN_POLL_SECS: u64 = 2;

/// 32 characters, without the easily confused `0`/`O` and `1`/`I`.
const USER_CODE_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CliLoginError {
    /// Unknown, already collected, or the user code belongs to another login.
    NotFound,
    Expired,
    /// Already approved, denied, or being approved.
    AlreadyDecided,
    Denied,
    WrongVerifier,
    InvalidChallenge,
    /// [`MAX_PENDING_CLI_LOGINS`] logins are outstanding.
    Full,
}

pub struct StartedCliLogin {
    pub login_id: String,
    pub user_code: String,
}

#[derive(Debug)]
pub enum CliLoginPoll {
    Pending,
    /// The session token. The login no longer exists.
    Approved(SecretString),
}

enum Status {
    Pending,
    Approving,
    Approved(SecretString),
    Denied,
}

struct Entry {
    challenge: [u8; 32],
    user_code: String,
    label: Option<String>,
    expires_at: Instant,
    status: Status,
}

impl Entry {
    fn check_live(&self) -> Result<(), CliLoginError> {
        if self.expires_at > Instant::now() {
            Ok(())
        } else {
            Err(CliLoginError::Expired)
        }
    }
}

/// The `S256` PKCE challenge for `verifier`.
pub fn code_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn generate_user_code() -> String {
    let mut code = String::with_capacity(9);
    for position in 0..8 {
        if position == 4 {
            code.push('-');
        }
        let index = OsRng.gen_range(0..USER_CODE_ALPHABET.len());
        code.push(char::from(USER_CODE_ALPHABET[index]));
    }
    code
}

pub struct CliLogins {
    ttl: Duration,
    entries: Mutex<HashMap<String, Entry>>,
}

impl CliLogins {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: Mutex::default(),
        }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.entries.lock().unwrap_or_else(|poisoned| {
            let mut guard = poisoned.into_inner();
            guard.clear();
            guard
        })
    }

    pub fn start(
        &self,
        code_challenge: &str,
        label: Option<String>,
    ) -> Result<StartedCliLogin, CliLoginError> {
        let challenge = URL_SAFE_NO_PAD
            .decode(code_challenge)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .ok_or(CliLoginError::InvalidChallenge)?;
        let (login_id, _) = mast_crypto::generate_session_token();
        let login_id = login_id.expose_secret().to_owned();
        let user_code = generate_user_code();
        let mut entries = self.lock();
        if entries.len() >= MAX_PENDING_CLI_LOGINS {
            return Err(CliLoginError::Full);
        }
        entries.insert(
            login_id.clone(),
            Entry {
                challenge,
                user_code: user_code.clone(),
                label,
                expires_at: Instant::now() + self.ttl,
                status: Status::Pending,
            },
        );
        Ok(StartedCliLogin {
            login_id,
            user_code,
        })
    }

    /// Claims a pending login so that only one caller can approve it.
    pub fn begin_approval(
        &self,
        login_id: &str,
        user_code: &str,
    ) -> Result<CliLoginApproval<'_>, CliLoginError> {
        let mut entries = self.lock();
        let entry = undecided(&mut entries, login_id, user_code)?;
        entry.status = Status::Approving;
        Ok(CliLoginApproval {
            logins: self,
            login_id: login_id.to_owned(),
            label: entry.label.clone(),
        })
    }

    /// Denies a pending login and returns its label.
    pub fn deny(&self, login_id: &str, user_code: &str) -> Result<Option<String>, CliLoginError> {
        let mut entries = self.lock();
        let entry = undecided(&mut entries, login_id, user_code)?;
        entry.status = Status::Denied;
        Ok(entry.label.clone())
    }

    /// Hands the session token of an approved login to the holder of its verifier, once.
    pub fn poll(&self, login_id: &str, verifier: &str) -> Result<CliLoginPoll, CliLoginError> {
        if !is_valid_challenge_id_shape(login_id) {
            return Err(CliLoginError::NotFound);
        }
        let digest = Sha256::digest(verifier.as_bytes());
        let mut entries = self.lock();
        let entry = entries.get(login_id).ok_or(CliLoginError::NotFound)?;
        if !bool::from(digest.as_slice().ct_eq(&entry.challenge)) {
            return Err(CliLoginError::WrongVerifier);
        }
        entry.check_live()?;
        match &entry.status {
            Status::Pending | Status::Approving => Ok(CliLoginPoll::Pending),
            Status::Denied => Err(CliLoginError::Denied),
            Status::Approved(token) => {
                let token = token.clone();
                entries.remove(login_id);
                Ok(CliLoginPoll::Approved(token))
            }
        }
    }

    /// Forgets expired logins. Returns session tokens that were approved but never collected.
    pub fn purge_expired(&self) -> Vec<SecretString> {
        let now = Instant::now();
        let mut uncollected = Vec::new();
        self.lock().retain(|_, entry| {
            let keep = entry.expires_at > now;
            if !keep && let Status::Approved(token) = &entry.status {
                uncollected.push(token.clone());
            }
            keep
        });
        uncollected
    }
}

/// The live, still undecided login that `user_code` was issued for.
fn undecided<'a>(
    entries: &'a mut HashMap<String, Entry>,
    login_id: &str,
    user_code: &str,
) -> Result<&'a mut Entry, CliLoginError> {
    let entry = entries
        .get_mut(login_id)
        .filter(|entry| bool::from(user_code.as_bytes().ct_eq(entry.user_code.as_bytes())))
        .ok_or(CliLoginError::NotFound)?;
    entry.check_live()?;
    match entry.status {
        Status::Pending => Ok(entry),
        _ => Err(CliLoginError::AlreadyDecided),
    }
}

/// Exclusive claim on a login being approved. Dropping it returns the login to pending.
pub struct CliLoginApproval<'a> {
    logins: &'a CliLogins,
    login_id: String,
    label: Option<String>,
}

impl CliLoginApproval<'_> {
    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    /// Makes `token` available to the CLI, unless the login expired meanwhile.
    pub fn complete(self, token: SecretString) -> Result<(), CliLoginError> {
        let mut entries = self.logins.lock();
        let entry = entries
            .get_mut(&self.login_id)
            .ok_or(CliLoginError::Expired)?;
        entry.check_live()?;
        entry.status = Status::Approved(token);
        Ok(())
    }
}

impl Drop for CliLoginApproval<'_> {
    fn drop(&mut self) {
        if let Some(entry) = self.logins.lock().get_mut(&self.login_id)
            && matches!(entry.status, Status::Approving)
        {
            entry.status = Status::Pending;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    fn logins(ttl: Duration) -> (CliLogins, StartedCliLogin) {
        let logins = CliLogins::new(ttl);
        let started = logins.start(&code_challenge(VERIFIER), None).unwrap();
        (logins, started)
    }

    #[test]
    fn pkce_challenge_matches_the_rfc_7636_example() {
        assert_eq!(
            code_challenge(VERIFIER),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn an_abandoned_approval_can_be_retried_but_a_concurrent_one_is_refused() {
        let (logins, s) = logins(DEFAULT_CLI_LOGIN_TTL);
        let claim = logins.begin_approval(&s.login_id, &s.user_code).unwrap();
        assert_eq!(
            logins.begin_approval(&s.login_id, &s.user_code).err(),
            Some(CliLoginError::AlreadyDecided)
        );
        assert!(matches!(
            logins.poll(&s.login_id, VERIFIER),
            Ok(CliLoginPoll::Pending)
        ));
        drop(claim);
        let claim = logins.begin_approval(&s.login_id, &s.user_code).unwrap();
        claim.complete("token".into()).unwrap();
        assert!(matches!(
            logins.poll(&s.login_id, VERIFIER),
            Ok(CliLoginPoll::Approved(token)) if token.expose_secret() == "token"
        ));
        assert_eq!(
            logins.poll(&s.login_id, VERIFIER).err(),
            Some(CliLoginError::NotFound)
        );
    }

    #[test]
    fn pending_logins_are_capped_and_expired_ones_make_room() {
        let logins = CliLogins::new(Duration::ZERO);
        let challenge = code_challenge(VERIFIER);
        for _ in 0..MAX_PENDING_CLI_LOGINS {
            logins.start(&challenge, None).unwrap();
        }
        assert_eq!(
            logins.start(&challenge, None).err(),
            Some(CliLoginError::Full)
        );
        assert!(logins.purge_expired().is_empty());
        assert!(logins.start(&challenge, None).is_ok());
    }

    #[test]
    fn a_session_nobody_collected_is_returned_for_revocation() {
        let (logins, s) = logins(Duration::from_millis(200));
        let claim = logins.begin_approval(&s.login_id, &s.user_code).unwrap();
        claim.complete("token".into()).unwrap();
        std::thread::sleep(Duration::from_millis(220));
        assert_eq!(
            logins.poll(&s.login_id, VERIFIER).err(),
            Some(CliLoginError::Expired)
        );
        let uncollected = logins.purge_expired();
        assert_eq!(uncollected.len(), 1);
        assert_eq!(uncollected[0].expose_secret(), "token");
    }
}
