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
use mast_store::{MfaRepo, UserRepo};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::ApiJson;
use crate::auth::{
    AuthUser, create_session_after_mfa, require_step_up, require_strong_local_step_up,
    set_cookie_headers,
};
use crate::dto::user_dto;
use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, MfaChallengeBeginError};
use crate::vault_keys::audit_user;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MfaFactor {
    Totp,
    RecoveryCode,
}

impl MfaFactor {
    fn as_str(self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::RecoveryCode => "recovery_code",
        }
    }
}

#[derive(Clone, Copy)]
enum BadCodeStatus {
    /// Unauthenticated login challenge completion (`/auth/mfa/verify`).
    Unauthorized,
    /// Authenticated mutation/step-up (`/auth/mfa/totp/disable`, `/auth/step-up/totp`, etc.)
    /// so clients do not treat a mistyped code as an expired session cookie.
    Forbidden,
}

impl BadCodeStatus {
    fn err(self, message: impl Into<String>) -> ApiError {
        match self {
            Self::Unauthorized => ApiError::unauthorized(message),
            Self::Forbidden => ApiError::forbidden(message),
        }
    }
}

enum VerifyFactorError {
    BadCode(ApiError),
    LockedOut(ApiError),
    Internal(ApiError),
}

struct VerifiedFactor {
    factor: MfaFactor,
    secret_enc: Vec<u8>,
}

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

async fn verify_enabled_factor(
    state: &AppState,
    user_id: &UserId,
    code: &str,
    allow_recovery: bool,
    status: BadCodeStatus,
    now: i64,
) -> Result<VerifiedFactor, VerifyFactorError> {
    let Some(totp) = state
        .store
        .get_user_totp(user_id)
        .await
        .map_err(|e| VerifyFactorError::Internal(e.into()))?
    else {
        return Err(VerifyFactorError::BadCode(
            status.err("Invalid authentication code"),
        ));
    };
    if !totp.enabled {
        return Err(VerifyFactorError::BadCode(
            status.err("Invalid authentication code"),
        ));
    }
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
        if state
            .store
            .claim_totp_step(user_id, &totp.secret_enc, step)
            .await
            .map_err(|e| VerifyFactorError::Internal(e.into()))?
        {
            return Ok(VerifiedFactor {
                factor: MfaFactor::Totp,
                secret_enc: totp.secret_enc,
            });
        }
        return Err(VerifyFactorError::BadCode(status.err(
            "This authentication code has already been used; wait for the next code",
        )));
    }
    if allow_recovery
        && let Some(hash) = hash_recovery_code(user_id, code)
        && state
            .store
            .consume_recovery_code(user_id, &totp.secret_enc, &hash, now)
            .await
            .map_err(|e| VerifyFactorError::Internal(e.into()))?
    {
        return Ok(VerifiedFactor {
            factor: MfaFactor::RecoveryCode,
            secret_enc: totp.secret_enc,
        });
    }
    if let Some((failed_attempts, Some(locked_until))) = state
        .store
        .record_mfa_failure(user_id, &totp.secret_enc, now)
        .await
        .map_err(|e| VerifyFactorError::Internal(e.into()))?
    {
        let _ = audit_user(
            &*state.store,
            user_id,
            "mfa.lockout",
            AuditDecision::Deny,
            "TOTP/recovery verification temporarily locked after repeated failures",
            None,
            None,
            json!({
                "failed_attempts": failed_attempts,
                "locked_until": locked_until,
            }),
        )
        .await;
    }
    Err(VerifyFactorError::BadCode(
        status.err("Invalid authentication code"),
    ))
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
    // Validate and acquire the challenge BEFORE allocating a per-challenge limiter key so
    // unauthenticated callers with bogus IDs cannot grow the limiter map.
    let lease = match state.begin_mfa_challenge(challenge_id) {
        Ok(lease) => lease,
        Err(MfaChallengeBeginError::Busy) => {
            return Err(ApiError::conflict(
                "MFA verification already in progress; try again",
            ));
        }
        Err(MfaChallengeBeginError::NotFound) => {
            // Return 401 with challenge_expired without allocating per-ID state or letting
            // a global unknown-challenge bucket turn legitimate expired challenges into 429.
            return Err(ApiError::mfa_challenge_expired(
                "MFA challenge expired or invalid; please sign in again",
            ));
        }
    };
    state
        .auth_limiter
        .check_and_record(&format!("mfa_challenge:{challenge_id}"), now)?;
    state
        .auth_limiter
        .check_and_record(&format!("mfa_user:{}", lease.user_id()), now)?;

    let user_id = lease.user_id().clone();
    let expected_password_hash = lease.expected_password_hash().to_owned();
    let Some(user) = state
        .store
        .get_user_by_id(&user_id)
        .await?
        .filter(|u| u.disabled_at.is_none())
    else {
        let _ = lease.consume();
        return Err(ApiError::mfa_challenge_expired(
            "Invalid username or password",
        ));
    };
    if user.password_hash.as_deref() != Some(expected_password_hash.as_str()) {
        let _ = lease.consume();
        return Err(ApiError::mfa_challenge_expired(
            "Credentials changed; please sign in again",
        ));
    }

    let verified = match verify_enabled_factor(
        &state,
        &user.id,
        &code,
        true,
        BadCodeStatus::Unauthorized,
        now,
    )
    .await
    {
        Ok(v) => v,
        Err(VerifyFactorError::Internal(err)) => return Err(err),
        Err(VerifyFactorError::LockedOut(err)) => {
            audit_user(
                &*state.store,
                &user.id,
                "mfa.failed",
                AuditDecision::Deny,
                "MFA login blocked by temporary lockout",
                None,
                None,
                json!({ "flow": "login", "locked_out": true }),
            )
            .await?;
            return Err(err);
        }
        Err(VerifyFactorError::BadCode(err)) => {
            let remaining = lease.fail();
            audit_user(
                &*state.store,
                &user.id,
                "mfa.failed",
                AuditDecision::Deny,
                "invalid MFA verification code",
                None,
                None,
                json!({ "flow": "login", "challenge_attempts_remaining": remaining }),
            )
            .await?;
            if remaining == 0 {
                return Err(ApiError::mfa_challenge_expired(
                    "Too many failed verification attempts; please sign in again",
                ));
            }
            return Err(err);
        }
    };

    // Single-use claim: reject expired challenges before issuing a session.
    let Some((claimed_user, claimed_hash)) = lease.consume() else {
        return Err(ApiError::mfa_challenge_expired(
            "MFA challenge expired or already used; please sign in again",
        ));
    };
    if claimed_user != user.id || claimed_hash != expected_password_hash {
        return Err(ApiError::mfa_challenge_expired("Invalid MFA challenge"));
    }

    let Some((session, cookie)) = create_session_after_mfa(
        &state,
        &user,
        &expected_password_hash,
        verified.factor.as_str(),
    )
    .await?
    else {
        return Err(ApiError::mfa_challenge_expired(
            "Credentials changed; please sign in again",
        ));
    };

    let remaining = state.store.count_unused_recovery_codes(&user.id).await?;
    let event_type = match verified.factor {
        MfaFactor::Totp => "mfa.verified",
        MfaFactor::RecoveryCode => "mfa.recovery_code_used",
    };
    audit_user(
        &*state.store,
        &user.id,
        event_type,
        AuditDecision::Info,
        match verified.factor {
            MfaFactor::Totp => "TOTP code verified at login",
            MfaFactor::RecoveryCode => "single-use MFA recovery code consumed at login",
        },
        None,
        None,
        json!({
            "factor": verified.factor.as_str(),
            "recovery_codes_remaining": remaining,
        }),
    )
    .await?;
    audit_user(
        &*state.store,
        &user.id,
        "auth.login",
        AuditDecision::Info,
        "password + MFA login",
        None,
        None,
        json!({ "method": format!("password+{}", verified.factor.as_str()) }),
    )
    .await?;

    Ok((
        set_cookie_headers(cookie),
        Json(json!({
            "user": user_dto(&user),
            "step_up_valid_until": session.step_up_at.unwrap_or(session.created_at) + state.step_up_window_ms,
            "recovery_codes_remaining": remaining,
        })),
    )
        .into_response())
}

/// `POST /api/v1/auth/mfa/totp/setup`: creates a pending encrypted TOTP secret for enrollment.
pub async fn totp_setup(State(state): State<AppState>, auth: AuthUser) -> ApiResult<Response> {
    if auth.user.require_strong_auth {
        require_strong_local_step_up(&auth, state.step_up_window_ms)?;
    } else {
        require_step_up(&auth, state.step_up_window_ms)?;
    }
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
    if auth.user.require_strong_auth {
        require_strong_local_step_up(&auth, state.step_up_window_ms)?;
    } else {
        require_step_up(&auth, state.step_up_window_ms)?;
    }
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
        audit_user(
            &*state.store,
            &auth.user.id,
            "mfa.failed",
            AuditDecision::Deny,
            "invalid TOTP code during enrollment confirmation",
            None,
            None,
            json!({ "flow": "enroll" }),
        )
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
    audit_user(
        &*state.store,
        &auth.user.id,
        "mfa.enrolled",
        AuditDecision::Info,
        "TOTP 2FA enabled, recovery codes issued, and other sessions revoked",
        None,
        None,
        json!({ "recovery_codes_issued": plaintext_codes.len() }),
    )
    .await?;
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
    let verified = match verify_enabled_factor(
        &state,
        &auth.user.id,
        &code,
        true,
        BadCodeStatus::Forbidden,
        now,
    )
    .await
    {
        Ok(v) => v,
        Err(VerifyFactorError::Internal(err)) => return Err(err),
        Err(VerifyFactorError::LockedOut(err)) => return Err(err),
        Err(VerifyFactorError::BadCode(err)) => {
            audit_user(
                &*state.store,
                &auth.user.id,
                "mfa.failed",
                AuditDecision::Deny,
                "invalid MFA code while disabling 2FA",
                None,
                None,
                json!({ "flow": "disable" }),
            )
            .await?;
            return Err(err);
        }
    };
    let removed = state
        .store
        .disable_user_mfa(&auth.user.id, Some(&verified.secret_enc), true)
        .await?;
    if !removed {
        return Err(ApiError::conflict(
            "Authenticator configuration changed concurrently; retry",
        ));
    }
    if verified.factor == MfaFactor::RecoveryCode {
        audit_user(
            &*state.store,
            &auth.user.id,
            "mfa.recovery_code_used",
            AuditDecision::Info,
            "single-use MFA recovery code consumed to disable 2FA",
            None,
            None,
            json!({ "flow": "disable" }),
        )
        .await?;
    }
    audit_user(
        &*state.store,
        &auth.user.id,
        "mfa.disabled",
        AuditDecision::Info,
        "TOTP 2FA disabled and recovery codes revoked",
        None,
        None,
        json!({ "verified_by": verified.factor.as_str() }),
    )
    .await?;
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
    let verified = match verify_enabled_factor(
        &state,
        &auth.user.id,
        &code,
        true,
        BadCodeStatus::Forbidden,
        now,
    )
    .await
    {
        Ok(v) => v,
        Err(VerifyFactorError::Internal(err)) => return Err(err),
        Err(VerifyFactorError::LockedOut(err)) => return Err(err),
        Err(VerifyFactorError::BadCode(err)) => {
            audit_user(
                &*state.store,
                &auth.user.id,
                "mfa.failed",
                AuditDecision::Deny,
                "invalid MFA code while regenerating recovery codes",
                None,
                None,
                json!({ "flow": "regenerate_recovery_codes" }),
            )
            .await?;
            return Err(err);
        }
    };
    let (plaintext_codes, rows) = build_recovery_rows(&auth.user.id, now)?;
    let replaced = state
        .store
        .replace_recovery_codes(&auth.user.id, &verified.secret_enc, &rows)
        .await?;
    if !replaced {
        return Err(ApiError::conflict(
            "Authenticator configuration changed concurrently; retry",
        ));
    }
    if verified.factor == MfaFactor::RecoveryCode {
        audit_user(
            &*state.store,
            &auth.user.id,
            "mfa.recovery_code_used",
            AuditDecision::Info,
            "single-use MFA recovery code consumed to regenerate recovery codes",
            None,
            None,
            json!({ "flow": "regenerate_recovery_codes" }),
        )
        .await?;
    }
    audit_user(
        &*state.store,
        &auth.user.id,
        "mfa.recovery_codes_regenerated",
        AuditDecision::Info,
        "MFA recovery codes regenerated",
        None,
        None,
        json!({
            "recovery_codes_issued": plaintext_codes.len(),
            "verified_by": verified.factor.as_str(),
        }),
    )
    .await?;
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
    let totp_enabled = state
        .store
        .get_user_totp(&auth.user.id)
        .await?
        .is_some_and(|t| t.enabled);
    if !body.require_strong_auth || totp_enabled || auth.user.require_strong_auth {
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
    audit_user(
        &*state.store,
        &auth.user.id,
        "mfa.policy_updated",
        AuditDecision::Info,
        if body.require_strong_auth {
            "password-only login disabled; strong auth required"
        } else {
            "password-only login policy disabled"
        },
        None,
        None,
        json!({ "require_strong_auth": body.require_strong_auth }),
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
    match verify_enabled_factor(
        &state,
        &auth.user.id,
        &code,
        false,
        BadCodeStatus::Forbidden,
        now,
    )
    .await
    {
        Ok(_) => {}
        Err(VerifyFactorError::Internal(err)) => return Err(err),
        Err(VerifyFactorError::LockedOut(err)) => return Err(err),
        Err(VerifyFactorError::BadCode(err)) => {
            audit_user(
                &*state.store,
                &auth.user.id,
                "auth.step_up_failed",
                AuditDecision::Deny,
                "TOTP step-up failed",
                None,
                None,
                json!({ "method": "totp" }),
            )
            .await?;
            return Err(err);
        }
    }
    state
        .store
        .update_session_step_up(&auth.session.id, now, "totp")
        .await?;
    audit_user(
        &*state.store,
        &auth.user.id,
        "auth.step_up",
        AuditDecision::Info,
        "TOTP step-up verified",
        None,
        None,
        json!({ "method": "totp" }),
    )
    .await?;
    Ok(Json(
        json!({ "step_up_valid_until": now + state.step_up_window_ms }),
    ))
}
