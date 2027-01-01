//! The second step of a password login for a User with a second factor.
//!
//! The password step leaves an MFA challenge behind. Whatever the factor, redeeming it obeys
//! the same rules, which all live here: one request at a time, a rate limit, a fixed number
//! of wrong answers, no more than one login, and none once the account changed.

use mast_core::*;
use mast_store::{LoginProof, MfaRepo, PasskeyUse, UserRepo, VerifiedCode};

use crate::auth::{SignedIn, log_in_with_audit};
use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, MfaChallengeBeginError, MfaChallengeLease};

const EXPIRED: &str = "MFA challenge expired or invalid; please sign in again";
const CREDENTIALS_CHANGED: &str = "Credentials changed; please sign in again";

/// The factor that was verified.
pub enum SecondFactor<'a> {
    /// A code, as in [`LoginProof::Code`].
    Code {
        totp_secret_enc: &'a [u8],
        code: &'a VerifiedCode,
    },
    Passkey(&'a PasskeyUse),
}

/// One attempt to redeem an MFA challenge. No other can start until it ends. Dropping it, as
/// when the server fails, costs the User nothing.
pub struct LoginAttempt {
    state: AppState,
    lease: MfaChallengeLease,
    user: User,
}

impl LoginAttempt {
    /// Refuses unknown, expired, used and busy challenges, and ends the challenge if the User
    /// was disabled or changed the password since.
    pub async fn begin(state: &AppState, challenge_id: &str, now: i64) -> ApiResult<Self> {
        // Before allocating a limiter key, so that made-up IDs cannot grow the limiter, and
        // an expired challenge is a 401 rather than a 429.
        let lease = state
            .begin_mfa_challenge(challenge_id)
            .map_err(|error| match error {
                MfaChallengeBeginError::Busy => {
                    ApiError::conflict("MFA verification already in progress; try again")
                }
                MfaChallengeBeginError::NotFound => ApiError::mfa_challenge_expired(EXPIRED),
            })?;
        let user_id = lease.user_id().clone();
        limit(state, "mfa_challenge", challenge_id, now)?;
        limit(state, "mfa_user", user_id.as_str(), now)?;
        let missing = "Invalid username or password";
        match unchanged_user(state, &user_id, lease.expected_password_hash(), missing).await? {
            Ok(user) => Ok(Self {
                state: state.clone(),
                lease,
                user,
            }),
            Err(gone) => {
                let _ = lease.consume();
                Err(gone)
            }
        }
    }

    pub fn user(&self) -> &User {
        &self.user
    }

    /// Records a wrong answer and returns what to answer: `refusal`, or that the challenge is
    /// over if this was the last attempt. `factor` is what was tried.
    pub async fn refuse(
        self,
        reason: &'static str,
        factor: LoginFactor,
        refusal: ApiError,
    ) -> ApiError {
        self.refuse_guess(reason, factor, refusal, None).await
    }

    /// [`Self::refuse`], also counting a wrong code against the TOTP enrollment with the secret
    /// `guessed`, if there is one, in the transaction that records the refusal.
    pub async fn refuse_guess(
        self,
        reason: &'static str,
        factor: LoginFactor,
        refusal: ApiError,
        guessed: Option<&[u8]>,
    ) -> ApiError {
        let remaining = self.lease.fail();
        let user_id = &self.user.id;
        let refused = AuditRecord::MfaFailed {
            user: user_id,
            failure: MfaFailure::LoginRefused {
                reason,
                attempts_remaining: remaining,
                factor,
            },
        };
        let audited = match guessed {
            None => self.state.audit(refused).await.map(|_| ()),
            Some(secret_enc) => {
                let now = now_ms();
                let failed =
                    self.state
                        .store
                        .record_mfa_failure(user_id, secret_enc, refused.at(now), now);
                failed.await.map(|_| ())
            }
        };
        match audited {
            Err(error) => error.into(),
            Ok(()) if remaining == 0 => ApiError::mfa_challenge_expired(
                "Too many failed verification attempts; please sign in again",
            ),
            Ok(()) => refusal,
        }
    }

    /// Uses the challenge up and signs the User in, storing `audit_events` with the session.
    pub async fn complete(
        self,
        factor: SecondFactor<'_>,
        audit_events: Vec<NewAuditEvent>,
    ) -> ApiResult<(User, SignedIn)> {
        let Self { state, lease, user } = self;
        let password_hash = lease.expected_password_hash().to_owned();
        // Before the session exists, so that an expired challenge can neither issue one nor
        // change a Passkey.
        let Some((claimed_user, claimed_hash)) = lease.consume() else {
            return Err(ApiError::mfa_challenge_expired(
                "MFA challenge expired or already used; please sign in again",
            ));
        };
        if claimed_user != user.id || claimed_hash != password_hash {
            return Err(ApiError::mfa_challenge_expired("Invalid MFA challenge"));
        }
        let (proof, changed) = match factor {
            SecondFactor::Code {
                totp_secret_enc,
                code,
            } => (
                LoginProof::Code {
                    password_hash: &password_hash,
                    totp_secret_enc,
                    code,
                },
                CREDENTIALS_CHANGED,
            ),
            SecondFactor::Passkey(used) => (
                LoginProof::Passkey {
                    used,
                    password_hash: Some(&password_hash),
                },
                "Credentials or Passkey changed; please sign in again",
            ),
        };
        let signed_in = log_in_with_audit(&state, &user, proof, audit_events)
            .await?
            .ok_or_else(|| ApiError::mfa_challenge_expired(changed))?;
        Ok((user, signed_in))
    }
}

/// The User a challenge is for, without starting an attempt: preparing a Passkey prompt that
/// the User then cancels must not cost one.
pub async fn challenged_user(state: &AppState, challenge_id: &str, now: i64) -> ApiResult<User> {
    let Some((user_id, password_hash)) = state.peek_mfa_challenge(challenge_id) else {
        return Err(ApiError::mfa_challenge_expired(EXPIRED));
    };
    limit(state, "mfa_pk_start_ch", challenge_id, now)?;
    limit(state, "mfa_pk_start_user", user_id.as_str(), now)?;
    unchanged_user(state, &user_id, &password_hash, EXPIRED)
        .await?
        .inspect_err(|_| {
            if let Ok(lease) = state.begin_mfa_challenge(challenge_id) {
                let _ = lease.consume();
            }
        })
}

fn limit(state: &AppState, kind: &str, id: &str, now: i64) -> ApiResult<()> {
    let key = format!("{kind}:{id}");
    Ok(state.auth_limiter.check_and_record(&key, now)?)
}

/// The User if still enabled and with the password the challenge was issued for. The inner
/// error is for a challenge that can never succeed again; `missing` is its message without
/// such a User.
async fn unchanged_user(
    state: &AppState,
    user_id: &UserId,
    password_hash: &str,
    missing: &str,
) -> ApiResult<Result<User, ApiError>> {
    let user = state
        .store
        .get_user_by_id(user_id)
        .await?
        .filter(|user| user.disabled_at.is_none());
    Ok(match user {
        None => Err(ApiError::mfa_challenge_expired(missing)),
        Some(user) if user.password_hash.as_deref() != Some(password_hash) => {
            Err(ApiError::mfa_challenge_expired(CREDENTIALS_CHANGED))
        }
        Some(user) => Ok(user),
    })
}
