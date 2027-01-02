//! In-memory handoff that lets a signed-in browser give `mast login --browser` a session.
//!
//! The CLI keeps a PKCE verifier and publishes only its SHA-256. A User approves the login in
//! the browser, and the resulting session token waits here until the holder of the verifier
//! collects it, once. Nothing here is persisted: a restart cancels every pending login.
//!
//! Decisions and pickups involve the database, which can fail, and a client can disconnect at
//! any moment. Each therefore holds a [`Claim`], and a claim that is dropped early puts the
//! login into a state from which the same step can be repeated.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use mast_core::{NewAuditEvent, SecretString, SessionId, UserId, now_ms};
use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::auth::hash_token;
use crate::state::is_valid_challenge_id_shape;

/// How long a CLI login may take from start to pickup. Nothing extends it.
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
    /// Already approved or denied, or being decided.
    AlreadyDecided,
    /// The decision was shown to another User or browser session than the one making it.
    ConsentChanged,
    Denied,
    MalformedVerifier,
    WrongVerifier,
    InvalidChallenge,
    /// [`MAX_PENDING_CLI_LOGINS`] logins are outstanding.
    Full,
}

pub struct StartedCliLogin {
    pub login_id: String,
    pub user_code: String,
}

/// What the approval page shows about a login that awaits a decision.
#[derive(Debug, PartialEq, Eq)]
pub struct PendingCliLogin {
    pub label: Option<String>,
    pub expires_in: Duration,
}

pub enum CliLoginPoll<'a> {
    Pending,
    /// The session token.
    Approved(SecretString, Claim<'a>),
}

enum Status {
    Pending,
    /// Claimed. Reverts to `Pending`.
    Approving,
    Approved(SecretString),
    /// Claimed. Reverts to `Approved`.
    Collecting(SecretString),
    /// Expired before anyone collected it. The session with this token hash is to be revoked.
    Uncollected(Vec<u8>),
    /// Claimed. Reverts to `DenialUnrecorded`.
    Denying(Box<NewAuditEvent>),
    /// Denied for good, but this Audit Event is still missing. Denying again records it,
    /// whoever does so: it names the User who made the decision.
    DenialUnrecorded(Box<NewAuditEvent>),
    Denied,
}

struct Entry {
    challenge: [u8; 32],
    user_code: String,
    label: Option<String>,
    /// The same moment for the memory of this process and for the database.
    expires_at: Instant,
    deadline: i64,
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

    fn is_claimed(&self) -> bool {
        matches!(
            self.status,
            Status::Approving | Status::Collecting(_) | Status::Denying(_)
        )
    }
}

/// The `S256` PKCE challenge for `verifier`.
pub fn code_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Decodes the canonical unpadded base64url form of 32 bytes, and nothing else.
pub(crate) fn decode_32(text: &str) -> Option<Zeroizing<[u8; 32]>> {
    let mut bytes = Zeroizing::new([0; 32]);
    let length = (text.len() == 43)
        .then(|| URL_SAFE_NO_PAD.decode_slice(text, &mut *bytes).ok())
        .flatten()?;
    (length == 32).then_some(bytes)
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
    consent_key: Zeroizing<[u8; 32]>,
    entries: Mutex<HashMap<String, Entry>>,
}

impl CliLogins {
    pub fn new(ttl: Duration) -> Self {
        let mut consent_key = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(&mut *consent_key);
        Self {
            ttl,
            consent_key,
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

    fn consent_mac(&self, login_id: &str, session: &SessionId, user: &UserId) -> Hmac<Sha512> {
        let mut mac = Hmac::<Sha512>::new_from_slice(&*self.consent_key)
            .expect("HMAC accepts keys of any length");
        for part in [login_id, session.as_str(), user.as_str()] {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part.as_bytes());
        }
        mac
    }

    /// Ties a decision on `login_id` to the User and browser session it is shown to.
    pub fn consent_token(&self, login_id: &str, session: &SessionId, user: &UserId) -> String {
        let mac = self.consent_mac(login_id, session, user);
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }

    pub fn check_consent(
        &self,
        token: &str,
        login_id: &str,
        session: &SessionId,
        user: &UserId,
    ) -> Result<(), CliLoginError> {
        let token = URL_SAFE_NO_PAD.decode(token).unwrap_or_default();
        self.consent_mac(login_id, session, user)
            .verify_slice(&token)
            .map_err(|_| CliLoginError::ConsentChanged)
    }

    pub fn start(
        &self,
        code_challenge: &str,
        label: Option<String>,
    ) -> Result<StartedCliLogin, CliLoginError> {
        let challenge = decode_32(code_challenge).ok_or(CliLoginError::InvalidChallenge)?;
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
                challenge: *challenge,
                user_code: user_code.clone(),
                label,
                expires_at: Instant::now() + self.ttl,
                deadline: now_ms().saturating_add(self.ttl.as_millis() as i64),
                status: Status::Pending,
            },
        );
        Ok(StartedCliLogin {
            login_id,
            user_code,
        })
    }

    pub fn inspect(
        &self,
        login_id: &str,
        user_code: &str,
    ) -> Result<PendingCliLogin, CliLoginError> {
        let mut entries = self.lock();
        let entry = find_live(&mut entries, login_id, user_code)?;
        match entry.status {
            Status::Pending => Ok(PendingCliLogin {
                label: entry.label.clone(),
                expires_in: entry.expires_at.saturating_duration_since(Instant::now()),
            }),
            _ => Err(CliLoginError::AlreadyDecided),
        }
    }

    /// Claims a pending login. Follow up with [`Claim::approve`].
    pub fn begin_approval(
        &self,
        login_id: &str,
        user_code: &str,
    ) -> Result<Claim<'_>, CliLoginError> {
        let mut entries = self.lock();
        let entry = find_live(&mut entries, login_id, user_code)?;
        match entry.status {
            Status::Pending => entry.status = Status::Approving,
            _ => return Err(CliLoginError::AlreadyDecided),
        }
        Ok(self.claim(login_id, entry))
    }

    /// Denies a pending login at once. Follow up by saving the returned Audit Event and calling
    /// [`Claim::record_denial`]. The event is made by `event` from the login's label, or if an
    /// earlier denial could not be saved, it is that one's.
    pub fn begin_denial(
        &self,
        login_id: &str,
        user_code: &str,
        event: impl FnOnce(Option<&str>) -> NewAuditEvent,
    ) -> Result<(NewAuditEvent, Claim<'_>), CliLoginError> {
        let mut entries = self.lock();
        let entry = find_live(&mut entries, login_id, user_code)?;
        let event = match &entry.status {
            Status::Pending => Box::new(event(entry.label.as_deref())),
            Status::DenialUnrecorded(event) => event.clone(),
            _ => return Err(CliLoginError::AlreadyDecided),
        };
        entry.status = Status::Denying(event.clone());
        Ok((*event, self.claim(login_id, entry)))
    }

    fn claim(&self, login_id: &str, entry: &Entry) -> Claim<'_> {
        Claim {
            logins: self,
            login_id: login_id.to_owned(),
            label: entry.label.clone(),
            deadline: entry.deadline,
        }
    }

    /// Reserves the session of an approved login for the holder of its verifier. Follow up with
    /// [`Claim::collected`], after which it is never handed out again.
    pub fn poll(&self, login_id: &str, verifier: &str) -> Result<CliLoginPoll<'_>, CliLoginError> {
        if decode_32(verifier).is_none() {
            return Err(CliLoginError::MalformedVerifier);
        }
        if !is_valid_challenge_id_shape(login_id) {
            return Err(CliLoginError::NotFound);
        }
        let digest = Sha256::digest(verifier.as_bytes());
        let mut entries = self.lock();
        let entry = entries.get_mut(login_id).ok_or(CliLoginError::NotFound)?;
        if !bool::from(digest.as_slice().ct_eq(&entry.challenge)) {
            return Err(CliLoginError::WrongVerifier);
        }
        entry.check_live()?;
        match &entry.status {
            // `Collecting`: another poll is about to answer, or to give the session back.
            Status::Pending | Status::Approving | Status::Collecting(_) => {
                Ok(CliLoginPoll::Pending)
            }
            Status::Denying(_) | Status::DenialUnrecorded(_) | Status::Denied => {
                Err(CliLoginError::Denied)
            }
            Status::Approved(token) => {
                let token = token.clone();
                entry.status = Status::Collecting(token.clone());
                Ok(CliLoginPoll::Approved(token, self.claim(login_id, entry)))
            }
            Status::Uncollected(_) => Err(CliLoginError::Expired),
        }
    }

    /// Forgets expired logins, except those whose session was approved but never collected.
    /// Of those it keeps and returns only the token's hash; call [`Self::forget_uncollected`]
    /// once the session is revoked.
    pub fn purge_expired(&self) -> Vec<(String, Vec<u8>)> {
        let now = Instant::now();
        let mut uncollected = Vec::new();
        self.lock().retain(|login_id, entry| {
            if entry.expires_at > now || entry.is_claimed() {
                return true;
            }
            if let Status::Approved(token) = &entry.status {
                entry.status = Status::Uncollected(hash_token(token.expose_secret()));
            }
            let Status::Uncollected(hash) = &entry.status else {
                return false;
            };
            uncollected.push((login_id.clone(), hash.clone()));
            true
        });
        uncollected
    }

    pub fn forget_uncollected(&self, login_id: &str) {
        let mut entries = self.lock();
        let entry = entries.get(login_id);
        if entry.is_some_and(|entry| matches!(entry.status, Status::Uncollected(_))) {
            entries.remove(login_id);
        }
    }
}

/// The unexpired login that `user_code` was issued for.
fn find_live<'a>(
    entries: &'a mut HashMap<String, Entry>,
    login_id: &str,
    user_code: &str,
) -> Result<&'a mut Entry, CliLoginError> {
    let entry = entries
        .get_mut(login_id)
        .filter(|entry| bool::from(user_code.as_bytes().ct_eq(entry.user_code.as_bytes())))
        .ok_or(CliLoginError::NotFound)?;
    entry.check_live()?;
    Ok(entry)
}

/// Exclusive hold on a login during one step. Its deadline stays the same, and the step has to
/// respect it. Dropping the claim without finishing lets the step be repeated.
pub struct Claim<'a> {
    logins: &'a CliLogins,
    login_id: String,
    label: Option<String>,
    deadline: i64,
}

impl Claim<'_> {
    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    /// When the login ends (Unix milliseconds).
    pub fn deadline(&self) -> i64 {
        self.deadline
    }

    /// Lets the CLI collect the session with this token, for as long as the login lasts.
    pub fn approve(self, token: SecretString) {
        if let Some(entry) = self.logins.lock().get_mut(&self.login_id) {
            entry.status = Status::Approved(token);
        }
    }

    pub fn record_denial(self) {
        if let Some(entry) = self.logins.lock().get_mut(&self.login_id) {
            entry.status = Status::Denied;
        }
    }

    pub fn collected(self) {
        self.logins.lock().remove(&self.login_id);
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if let Some(entry) = self.logins.lock().get_mut(&self.login_id) {
            let reverted = match &entry.status {
                Status::Approving => Status::Pending,
                Status::Denying(event) => Status::DenialUnrecorded(event.clone()),
                Status::Collecting(token) => Status::Approved(token.clone()),
                _ => return,
            };
            entry.status = reverted;
        }
    }
}

#[cfg(test)]
mod tests {
    use mast_core::{ActorKind, AuditDecision, AuditEventId};

    use super::*;

    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    fn logins(ttl: Duration) -> (CliLogins, StartedCliLogin) {
        let logins = CliLogins::new(ttl);
        let started = logins.start(&code_challenge(VERIFIER), None).unwrap();
        (logins, started)
    }

    fn denial(actor: &str) -> impl FnOnce(Option<&str>) -> NewAuditEvent {
        move |label| NewAuditEvent {
            id: AuditEventId::new(),
            occurred_at: now_ms(),
            event_type: "cli_login_denied".into(),
            actor_kind: ActorKind::User,
            actor_id: Some(actor.into()),
            owner_user_id: None,
            vault_id: None,
            service_id: None,
            credential_id: None,
            capability: None,
            decision: AuditDecision::Deny,
            reason: label.unwrap_or_default().into(),
            sanitized_meta_json: "{}".into(),
            agent_token_id: None,
            agent_token_prefix: None,
            agent_token_label: None,
        }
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
        for refused in [
            logins.begin_approval(&s.login_id, &s.user_code).err(),
            logins
                .begin_denial(&s.login_id, &s.user_code, denial("a"))
                .err(),
            logins.inspect(&s.login_id, &s.user_code).err(),
        ] {
            assert_eq!(refused, Some(CliLoginError::AlreadyDecided));
        }
        assert!(matches!(
            logins.poll(&s.login_id, VERIFIER),
            Ok(CliLoginPoll::Pending)
        ));
        drop(claim);
        let claim = logins.begin_approval(&s.login_id, &s.user_code).unwrap();
        claim.approve("token".into());
        assert!(logins.poll(&s.login_id, VERIFIER).is_ok());
    }

    #[test]
    fn a_failed_pickup_can_be_repeated_and_a_finished_one_cannot() {
        let (logins, s) = logins(DEFAULT_CLI_LOGIN_TTL);
        let claim = logins.begin_approval(&s.login_id, &s.user_code).unwrap();
        claim.approve("token".into());
        for finish in [false, true] {
            let Ok(CliLoginPoll::Approved(picked, claim)) = logins.poll(&s.login_id, VERIFIER)
            else {
                panic!("not approved");
            };
            assert_eq!(picked.expose_secret(), "token");
            // A second poll meanwhile learns nothing.
            assert!(matches!(
                logins.poll(&s.login_id, VERIFIER),
                Ok(CliLoginPoll::Pending)
            ));
            if finish {
                claim.collected();
            }
        }
        assert_eq!(
            logins.poll(&s.login_id, VERIFIER).err(),
            Some(CliLoginError::NotFound)
        );
    }

    #[test]
    fn an_unrecorded_denial_still_denies_and_keeps_its_event_for_any_retry() {
        let (logins, s) = logins(DEFAULT_CLI_LOGIN_TTL);
        let deny = |actor| logins.begin_denial(&s.login_id, &s.user_code, denial(actor));
        let (first, claim) = deny("alice").unwrap();
        drop(claim);
        assert_eq!(
            logins.poll(&s.login_id, VERIFIER).err(),
            Some(CliLoginError::Denied)
        );
        assert_eq!(
            logins.begin_approval(&s.login_id, &s.user_code).err(),
            Some(CliLoginError::AlreadyDecided)
        );
        let (retried, claim) = deny("bob").unwrap();
        assert_eq!(retried.actor_id.as_deref(), Some("alice"));
        assert_eq!(retried.id, first.id);
        assert_eq!(retried.occurred_at, first.occurred_at);
        claim.record_denial();
        assert_eq!(deny("bob").err(), Some(CliLoginError::AlreadyDecided));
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
    fn approving_does_not_move_the_deadline() {
        let ttl = Duration::from_millis(100);
        let (logins, s) = logins(ttl);
        let claim = logins.begin_approval(&s.login_id, &s.user_code).unwrap();
        assert!(claim.deadline() <= now_ms() + 100);
        std::thread::sleep(ttl);
        // Still claimed, so not forgotten, but too late to collect.
        assert!(logins.purge_expired().is_empty());
        claim.approve("token".into());
        assert_eq!(
            logins.poll(&s.login_id, VERIFIER).err(),
            Some(CliLoginError::Expired)
        );
    }

    #[test]
    fn an_uncollected_session_is_remembered_by_its_hash_until_revoked() {
        let ttl = Duration::from_millis(100);
        let (logins, s) = logins(ttl);
        let claim = logins.begin_approval(&s.login_id, &s.user_code).unwrap();
        claim.approve("token".into());
        logins.forget_uncollected(&s.login_id);
        std::thread::sleep(ttl);
        for _ in 0..2 {
            let expected = vec![(s.login_id.clone(), hash_token("token"))];
            assert_eq!(logins.purge_expired(), expected);
            let entries = logins.lock();
            let status = &entries[&s.login_id].status;
            assert!(matches!(status, Status::Uncollected(_)));
        }
        assert_eq!(
            logins.poll(&s.login_id, VERIFIER).err(),
            Some(CliLoginError::Expired)
        );
        logins.forget_uncollected(&s.login_id);
        assert!(logins.purge_expired().is_empty());
        assert!(logins.lock().is_empty());
    }

    #[test]
    fn only_canonical_32_byte_verifiers_are_accepted() {
        let (logins, s) = logins(DEFAULT_CLI_LOGIN_TTL);
        for bad in [
            String::new(),
            VERIFIER[..42].to_owned(),
            format!("{VERIFIER}A"),
            format!("{VERIFIER}="),
            VERIFIER.replace('-', "+"),
            // The same 32 bytes with stray trailing bits.
            format!("{}l", &VERIFIER[..42]),
            "A".repeat(100_000),
        ] {
            let paired = logins.start(&code_challenge(&bad), None).unwrap();
            assert_eq!(
                logins.poll(&paired.login_id, &bad).err(),
                Some(CliLoginError::MalformedVerifier)
            );
        }
        assert!(matches!(
            logins.poll(&s.login_id, VERIFIER),
            Ok(CliLoginPoll::Pending)
        ));
    }

    #[test]
    fn consent_is_bound_to_the_login_the_session_and_the_user() {
        let (logins, _) = logins(DEFAULT_CLI_LOGIN_TTL);
        let (session, user) = (SessionId::new(), UserId::new());
        let token = logins.consent_token("login", &session, &user);
        let check = |token: &str, login: &str, session: &SessionId, user: &UserId| {
            logins.check_consent(token, login, session, user)
        };
        assert_eq!(check(&token, "login", &session, &user), Ok(()));
        for refused in [
            check(&token, "other", &session, &user),
            check(&token, "login", &SessionId::new(), &user),
            check(&token, "login", &session, &UserId::new()),
            check("", "login", &session, &user),
            check(&token[..40], "login", &session, &user),
        ] {
            assert_eq!(refused, Err(CliLoginError::ConsentChanged));
        }
    }
}
