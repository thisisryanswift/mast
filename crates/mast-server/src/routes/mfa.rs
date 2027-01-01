//! 2FA / MFA routes: RFC 6238 TOTP enrollment, verification, recovery codes,
//! TOTP step-up, and strong-authentication login policy.

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::HeaderValue;
use http::header::CACHE_CONTROL;
use mast_core::*;
use mast_crypto::{
    TOTP_DIGITS, TOTP_PERIOD_SECS, TotpSecret, decrypt_blob, encrypt_blob, generate_recovery_codes,
    hash_recovery_code, totp_otpauth_uri, verify_totp_code,
};
use mast_store::{MfaFactor, MfaRepo, UserRepo, verified_factor};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::ApiJson;
use crate::auth::{AuthUser, needs_strong_factor, require_step_up, require_strong_local_step_up};
use crate::error::{ApiError, ApiResult};
use crate::mfa_login::{LoginAttempt, SecondFactor};
use crate::state::AppState;

const TOTP_ISSUER: &str = "MAST";
const TOTP_SKEW_STEPS: i64 = 1;
/// Pending (unconfirmed) TOTP setups expire after 15 minutes.
const PENDING_TOTP_TTL_MS: i64 = 15 * 60 * 1000;

fn totp_aad(user_id: &UserId) -> Vec<u8> {
    format!("mast:user_totp:v1:{user_id}").into_bytes()
}

fn no_store_json(body: Value) -> Response {
    (
        [(CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(body),
    )
        .into_response()
}

enum VerifyFactorError {
    /// Whether it is a `401` or a `403` depends on who asked. Nothing is recorded yet.
    BadCode {
        message: &'static str,
        /// The `UserTotp::secret_enc` that a wrong code counts against as a failed attempt.
        guessed: Option<Vec<u8>>,
    },
    LockedOut(ApiError),
    Internal(ApiError),
}

/// A code that was verified. A recovery code is used up by then, but a TOTP code only by the
/// write that it authorizes.
struct VerifiedFactor {
    secret_enc: Vec<u8>,
    totp_step: Option<i64>,
}

const REPLAYED_CODE: &str =
    "This authentication code has already been used; wait for the next code";

fn build_recovery_rows(
    user_id: &UserId,
    now: i64,
) -> ApiResult<(Vec<SecretString>, Vec<UserMfaRecoveryCode>)> {
    let generated = generate_recovery_codes();
    let mut rows = Vec::with_capacity(generated.len());
    for code in &generated {
        let hash =
            hash_recovery_code(user_id, code.expose_secret()).ok_or_else(ApiError::internal)?;
        rows.push(UserMfaRecoveryCode {
            id: MfaRecoveryCodeId::new(),
            user_id: user_id.clone(),
            code_hash: hash,
            used_at: None,
            created_at: now,
        });
    }
    Ok((generated, rows))
}

/// `recovery` says what a recovery code would be spent on, given how many are left then. `None`
/// accepts no recovery codes.
async fn verify_enabled_factor(
    state: &AppState,
    user_id: &UserId,
    code: &str,
    recovery: Option<fn(i64) -> RecoveryCodeUse>,
    now: i64,
) -> Result<VerifiedFactor, VerifyFactorError> {
    let Some(totp) = state
        .store
        .get_user_totp(user_id)
        .await
        .map_err(|e| VerifyFactorError::Internal(e.into()))?
        .filter(|totp| totp.enabled)
    else {
        return Err(VerifyFactorError::BadCode {
            message: "Invalid authentication code",
            guessed: None,
        });
    };
    if let Some(until) = totp.locked_until
        && until > now
    {
        let wait_secs = ((until - now) + 999) / 1000;
        return Err(VerifyFactorError::LockedOut(
            MastError::RateLimited(format!(
                "Too many failed 2FA attempts; try again in {wait_secs}s or sign in with a Passkey"
            ))
            .into(),
        ));
    }
    if totp.suite_id != CryptoSuiteId::XChaCha20Poly1305V1 {
        return Err(VerifyFactorError::Internal(ApiError::internal()));
    }
    let secret = decrypt_blob(&state.host_key, &totp_aad(user_id), &totp.secret_enc)
        .map_err(|_| VerifyFactorError::Internal(ApiError::internal()))?;
    if let Some(step) = verify_totp_code(secret.expose_secret(), code, now, TOTP_SKEW_STEPS) {
        // Checked again by the write that uses the step up.
        if totp.last_used_step.is_some_and(|used| used >= step) {
            return Err(VerifyFactorError::BadCode {
                message: REPLAYED_CODE,
                guessed: None,
            });
        }
        return Ok(VerifiedFactor {
            secret_enc: totp.secret_enc,
            totp_step: Some(step),
        });
    }
    if let Some(spent_on) = recovery
        && let Some(hash) = hash_recovery_code(user_id, code)
        && state
            .store
            .consume_recovery_code(user_id, &totp.secret_enc, &hash, spent_on, now)
            .await
            .map_err(|e| VerifyFactorError::Internal(e.into()))?
    {
        return Ok(VerifiedFactor {
            secret_enc: totp.secret_enc,
            totp_step: None,
        });
    }
    Err(VerifyFactorError::BadCode {
        message: "Invalid authentication code",
        guessed: Some(totp.secret_enc),
    })
}

/// [`verify_enabled_factor`] for a signed-in User. A wrong code is a `403`, so that clients do
/// not take it for an expired session, and is audited as `refused`.
async fn require_factor(
    state: &AppState,
    auth: &AuthUser,
    code: &str,
    recovery: Option<fn(i64) -> RecoveryCodeUse>,
    now: i64,
    refused: AuditRecord<'_>,
) -> ApiResult<VerifiedFactor> {
    let user_id = &auth.user.id;
    match verify_enabled_factor(state, user_id, code, recovery, now).await {
        Ok(verified) => Ok(verified),
        Err(VerifyFactorError::Internal(error) | VerifyFactorError::LockedOut(error)) => Err(error),
        Err(VerifyFactorError::BadCode { message, guessed }) => {
            match guessed {
                None => drop(state.audit(refused).await?),
                Some(secret_enc) => {
                    state
                        .store
                        .record_mfa_failure(user_id, &secret_enc, refused.at(now), now)
                        .await?;
                }
            }
            Err(ApiError::forbidden(message))
        }
    }
}

/// The step-up for enrolling an authenticator app, which the User does not have yet.
fn require_enrollment_step_up(state: &AppState, auth: &AuthUser) -> ApiResult<()> {
    if auth.user.require_strong_auth {
        require_strong_local_step_up(auth, state.step_up_window_ms)
    } else {
        require_step_up(auth, state.step_up_window_ms)
    }
}

#[derive(Deserialize)]
pub struct MfaVerifyBody {
    challenge_id: String,
    code: String,
}

/// `POST /api/v1/auth/mfa/verify`: completes a password login that required 2FA.
pub async fn verify_login(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<MfaVerifyBody>,
) -> ApiResult<Response> {
    let challenge_id = body.challenge_id.trim();
    let code = Zeroizing::new(body.code);
    if challenge_id.is_empty() || code.trim().is_empty() {
        return Err(ApiError::validation("challenge_id and code are required"));
    }
    let now = now_ms();
    let attempt = LoginAttempt::begin(&state, challenge_id, now).await?;
    let user_id = attempt.user().id.clone();
    let recovery: fn(i64) -> RecoveryCodeUse = |remaining| RecoveryCodeUse::Login {
        recovery_codes_remaining: remaining,
    };
    let verified = match verify_enabled_factor(&state, &user_id, &code, Some(recovery), now).await {
        Ok(v) => v,
        Err(VerifyFactorError::Internal(err)) => return Err(err),
        Err(VerifyFactorError::LockedOut(err)) => {
            state
                .audit(AuditRecord::MfaFailed {
                    user: &user_id,
                    failure: MfaFailure::LoginLockedOut,
                })
                .await?;
            return Err(err);
        }
        Err(VerifyFactorError::BadCode { message, guessed }) => {
            let refusal = ApiError::unauthorized(message);
            let reason = "invalid MFA verification code";
            return Err(attempt
                .refuse_guess(reason, LoginFactor::Code, refusal, guessed.as_deref())
                .await);
        }
    };
    let factor = SecondFactor::Code {
        totp_secret_enc: &verified.secret_enc,
        totp_step: verified.totp_step,
    };
    let code_kind = verified_factor(verified.totp_step);
    let remaining = state.store.count_unused_recovery_codes(&user_id).await?;
    let mut events = Vec::new();
    // Spending a recovery code was audited when it was marked as used.
    if code_kind == MfaFactor::Totp {
        let verified_by_totp = AuditRecord::MfaVerified {
            user: &user_id,
            by: MfaVerification::Totp {
                recovery_codes_remaining: remaining,
            },
        };
        events.push(verified_by_totp.at(now_ms()));
    }
    let logged_in = AuditRecord::LoggedIn {
        user: &user_id,
        method: LoginMethod::PasswordAndCode(code_kind),
    };
    events.push(logged_in.at(now_ms()));
    let (user, signed_in) = attempt.complete(factor, events).await?;

    Ok(signed_in.respond(&user, Some(remaining)))
}

/// `POST /api/v1/auth/mfa/totp/setup`: creates a pending encrypted TOTP secret for enrollment.
pub async fn totp_setup(State(state): State<AppState>, auth: AuthUser) -> ApiResult<Response> {
    require_enrollment_step_up(&state, &auth)?;
    let secret = TotpSecret::generate();
    let suite_id = CryptoSuiteId::XChaCha20Poly1305V1;
    let secret_enc = encrypt_blob(
        &state.host_key,
        &totp_aad(&auth.user.id),
        1,
        secret.as_bytes(),
    )?;
    let totp = UserTotp {
        user_id: auth.user.id.clone(),
        suite_id,
        secret_enc,
        enabled: false,
        last_used_step: None,
        setup_session_id: Some(auth.session.id.clone()),
        failed_attempts: 0,
        locked_until: None,
        created_at: now_ms(),
        enabled_at: None,
    };
    state.store.upsert_pending_totp(&totp).await?;
    let secret_base32 = secret.to_base32();
    let otpauth_uri = totp_otpauth_uri(TOTP_ISSUER, &auth.user.username, &secret);
    Ok(no_store_json(json!({
        "secret_base32": secret_base32.expose_secret(),
        "otpauth_uri": otpauth_uri.expose_secret(),
        "issuer": TOTP_ISSUER,
        "account": auth.user.username,
        "digits": TOTP_DIGITS,
        "period": TOTP_PERIOD_SECS,
    })))
}

#[derive(Deserialize)]
pub struct CodeBody {
    code: String,
}

/// `POST /api/v1/auth/mfa/totp/confirm`: verifies the first TOTP code, enables 2FA, revokes
/// other sessions, and returns 10 single-use recovery codes (shown once).
pub async fn totp_confirm(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<CodeBody>,
) -> ApiResult<Response> {
    require_enrollment_step_up(&state, &auth)?;
    let code = Zeroizing::new(body.code);
    let now = now_ms();
    state
        .auth_limiter
        .check_and_record(&format!("mfa_confirm:{}", auth.user.id), now)?;
    let Some(totp) = state.store.get_user_totp(&auth.user.id).await? else {
        return Err(ApiError::not_found("No pending authenticator setup found"));
    };
    if totp.enabled {
        return Err(ApiError::conflict("Authenticator 2FA is already enabled"));
    }
    let min_created_at = now - PENDING_TOTP_TTL_MS;
    if totp.created_at < min_created_at {
        return Err(ApiError::conflict(
            "Pending authenticator setup expired; start setup again",
        ));
    }
    if totp.setup_session_id.as_ref() != Some(&auth.session.id) {
        return Err(ApiError::conflict(
            "Pending authenticator setup was started in another session; start setup again",
        ));
    }
    if totp.suite_id != CryptoSuiteId::XChaCha20Poly1305V1 {
        return Err(ApiError::internal());
    }
    let secret = decrypt_blob(&state.host_key, &totp_aad(&auth.user.id), &totp.secret_enc)
        .map_err(|_| ApiError::internal())?;
    let Some(step) = verify_totp_code(secret.expose_secret(), &code, now, TOTP_SKEW_STEPS) else {
        state
            .audit(AuditRecord::MfaFailed {
                user: &auth.user.id,
                failure: MfaFailure::Enroll,
            })
            .await?;
        return Err(ApiError::validation(
            "Invalid 6-digit code; check your authenticator clock and try again",
        ));
    };
    let (plaintext_codes, rows) = build_recovery_rows(&auth.user.id, now)?;
    let enabled = state
        .store
        .enable_user_totp_and_replace_recovery_codes(
            &auth.user.id,
            &totp.secret_enc,
            step,
            &rows,
            &auth.session.id,
            min_created_at,
            now,
        )
        .await?;
    if !enabled {
        return Err(ApiError::conflict(
            "Authenticator setup changed or expired concurrently; start setup again",
        ));
    }
    let exposed: Vec<&str> = plaintext_codes
        .iter()
        .map(SecretString::expose_secret)
        .collect();
    Ok(no_store_json(json!({
        "totp_enabled": true,
        "recovery_codes": exposed,
    })))
}

/// `POST /api/v1/auth/mfa/totp/disable`: disables 2FA and removes all recovery codes.
/// Requires a valid current TOTP or recovery code (proving possession of the enrolled factor
/// directly, preventing password-only or OIDC-only sessions from removing 2FA).
pub async fn totp_disable(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<CodeBody>,
) -> ApiResult<Json<Value>> {
    let code = Zeroizing::new(body.code);
    if code.trim().is_empty() {
        return Err(ApiError::validation("code is required"));
    }
    let now = now_ms();
    state
        .auth_limiter
        .check_and_record(&format!("mfa_disable:{}", auth.user.id), now)?;
    if auth.user.require_strong_auth
        && state
            .store
            .list_passkeys_for_user(&auth.user.id)
            .await?
            .is_empty()
    {
        return Err(ApiError::conflict(
            "Disable 'Require 2FA or Passkey' or register a Passkey before disabling 2FA",
        ));
    }
    let verified = require_factor(
        &state,
        &auth,
        &code,
        Some(|_| RecoveryCodeUse::DisableMfa),
        now,
        AuditRecord::MfaFailed {
            user: &auth.user.id,
            failure: MfaFailure::Disable,
        },
    )
    .await?;
    let removed = state
        .store
        .disable_user_mfa(&auth.user.id, &verified.secret_enc, verified.totp_step, now)
        .await?;
    if !removed {
        return Err(ApiError::conflict(
            "Authenticator configuration changed concurrently; retry",
        ));
    }
    Ok(Json(json!({ "totp_enabled": false })))
}

/// `POST /api/v1/auth/mfa/recovery-codes/regenerate`: replaces all recovery codes (shown once).
/// Requires a valid current TOTP or recovery code to prevent password-only or OIDC-only
/// sessions from minting fresh codes to disable 2FA.
pub async fn regenerate_recovery_codes(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<CodeBody>,
) -> ApiResult<Response> {
    let code = Zeroizing::new(body.code);
    if code.trim().is_empty() {
        return Err(ApiError::validation("code is required"));
    }
    let now = now_ms();
    state
        .auth_limiter
        .check_and_record(&format!("mfa_regen:{}", auth.user.id), now)?;
    let verified = require_factor(
        &state,
        &auth,
        &code,
        Some(|_| RecoveryCodeUse::RegenerateCodes),
        now,
        AuditRecord::MfaFailed {
            user: &auth.user.id,
            failure: MfaFailure::RegenerateCodes,
        },
    )
    .await?;
    let (plaintext_codes, rows) = build_recovery_rows(&auth.user.id, now)?;
    let replaced = state
        .store
        .replace_recovery_codes(
            &auth.user.id,
            &verified.secret_enc,
            &rows,
            verified.totp_step,
            now,
        )
        .await?;
    if !replaced {
        return Err(ApiError::conflict(
            "Authenticator configuration changed concurrently; retry",
        ));
    }
    let exposed: Vec<&str> = plaintext_codes
        .iter()
        .map(SecretString::expose_secret)
        .collect();
    Ok(no_store_json(json!({ "recovery_codes": exposed })))
}

#[derive(Deserialize)]
pub struct MfaPolicyBody {
    require_strong_auth: bool,
}

/// `POST /api/v1/auth/mfa/policy`: toggles whether password-only login and password-only
/// step-up are disabled for the signed-in User.
pub async fn update_mfa_policy(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<MfaPolicyBody>,
) -> ApiResult<Json<Value>> {
    // Read even when the answer cannot matter: nothing changes while the User's factors are
    // unreadable.
    let already_protected = needs_strong_factor(&state, &auth.user).await?;
    if !body.require_strong_auth || already_protected {
        require_strong_local_step_up(&auth, state.step_up_window_ms)?;
    } else {
        require_step_up(&auth, state.step_up_window_ms)?;
    }
    let now = now_ms();
    state
        .store
        .set_user_require_strong_auth(
            &auth.user.id,
            body.require_strong_auth,
            body.require_strong_auth.then_some(&auth.session.id),
            now,
        )
        .await?;
    Ok(Json(json!({
        "require_strong_auth": body.require_strong_auth,
    })))
}

/// `POST /api/v1/auth/step-up/totp`: satisfies management-plane step-up with a 6-digit TOTP code.
pub async fn step_up_totp(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<CodeBody>,
) -> ApiResult<Json<Value>> {
    let code = Zeroizing::new(body.code);
    let now = now_ms();
    state
        .auth_limiter
        .check_and_record(&format!("stepup:{}", auth.user.id), now)?;
    let refused = AuditRecord::StepUpFailed {
        user: &auth.user.id,
        method: StepUpChallenge::Totp,
    };
    let verified = require_factor(&state, &auth, &code, None, now, refused).await?;
    // Without recovery codes, only a TOTP code was accepted.
    let step = verified.totp_step.ok_or_else(ApiError::internal)?;
    let stepped_up = state
        .store
        .step_up_with_totp(&auth.session, &verified.secret_enc, step, now)
        .await?;
    if !stepped_up {
        state.audit(refused).await?;
        return Err(ApiError::forbidden(REPLAYED_CODE));
    }
    Ok(Json(
        json!({ "step_up_valid_until": now + state.step_up_window_ms }),
    ))
}
