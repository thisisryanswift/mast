//! 2FA / MFA routes: RFC 6238 TOTP enrollment, verification, recovery codes, and TOTP step-up.

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use mast_core::*;
use mast_crypto::{
    TOTP_DIGITS, TOTP_PERIOD_SECS, TotpSecret, decrypt_blob, encrypt_blob, generate_recovery_codes,
    hash_recovery_code, totp_otpauth_uri, verify_totp_code,
};
use mast_store::{MfaRepo, UserRepo};
use serde::Deserialize;
use serde_json::{Value, json};

use super::ApiJson;
use crate::auth::{AuthUser, create_session_for_password, require_step_up, set_cookie_headers};
use crate::dto::user_dto;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::vault_keys::audit_user;

const TOTP_ISSUER: &str = "MAST";
const TOTP_SKEW_STEPS: i64 = 1;

fn totp_aad(user_id: &UserId) -> Vec<u8> {
    format!("mast:user_totp:v1:{user_id}").into_bytes()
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

fn build_recovery_rows(
    user_id: &UserId,
    now: i64,
) -> ApiResult<(Vec<String>, Vec<UserMfaRecoveryCode>)> {
    let generated = generate_recovery_codes();
    let mut plaintext = Vec::with_capacity(generated.len());
    let mut rows = Vec::with_capacity(generated.len());
    for code in generated {
        let raw = code.expose_secret().to_owned();
        let hash = hash_recovery_code(user_id, &raw).ok_or_else(ApiError::internal)?;
        rows.push(UserMfaRecoveryCode {
            id: MfaRecoveryCodeId::new(),
            user_id: user_id.clone(),
            code_hash: hash,
            used_at: None,
            created_at: now,
        });
        plaintext.push(raw);
    }
    Ok((plaintext, rows))
}

async fn verify_enabled_factor(
    state: &AppState,
    user_id: &UserId,
    code: &str,
    allow_recovery: bool,
    now: i64,
) -> ApiResult<MfaFactor> {
    let Some(totp) = state.store.get_user_totp(user_id).await? else {
        return Err(ApiError::unauthorized("Invalid authentication code"));
    };
    if !totp.enabled {
        return Err(ApiError::unauthorized("Invalid authentication code"));
    }
    let secret = decrypt_blob(&state.host_key, &totp_aad(user_id), &totp.secret_enc)
        .map_err(|_| ApiError::internal())?;
    if let Some(step) = verify_totp_code(secret.expose_secret(), code, now, TOTP_SKEW_STEPS) {
        if state.store.claim_totp_step(user_id, step).await? {
            return Ok(MfaFactor::Totp);
        }
        return Err(ApiError::unauthorized(
            "This authentication code has already been used; wait for the next code",
        ));
    }
    if allow_recovery
        && let Some(hash) = hash_recovery_code(user_id, code)
        && state
            .store
            .consume_recovery_code(user_id, &hash, now)
            .await?
    {
        return Ok(MfaFactor::RecoveryCode);
    }
    Err(ApiError::unauthorized("Invalid authentication code"))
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
    if challenge_id.is_empty() || body.code.trim().is_empty() {
        return Err(ApiError::validation("challenge_id and code are required"));
    }
    let now = now_ms();
    state
        .auth_limiter
        .check_and_record(&format!("mfa_challenge:{challenge_id}"), now)?;
    let Some((user_id, expected_password_hash)) = state.peek_mfa_challenge(challenge_id) else {
        return Err(ApiError::unauthorized(
            "MFA challenge expired or invalid; please sign in again",
        ));
    };
    state
        .auth_limiter
        .check_and_record(&format!("mfa_user:{user_id}"), now)?;
    let Some(user) = state
        .store
        .get_user_by_id(&user_id)
        .await?
        .filter(|u| u.disabled_at.is_none())
    else {
        let _ = state.consume_mfa_challenge(challenge_id);
        return Err(ApiError::unauthorized("Invalid username or password"));
    };
    if user.password_hash.as_deref() != Some(expected_password_hash.as_str()) {
        let _ = state.consume_mfa_challenge(challenge_id);
        return Err(ApiError::unauthorized(
            "Credentials changed; please sign in again",
        ));
    }

    let factor = match verify_enabled_factor(&state, &user.id, &body.code, true, now).await {
        Ok(factor) => factor,
        Err(err) => {
            state.record_mfa_challenge_failure(challenge_id);
            audit_user(
                &*state.store,
                &user.id,
                "mfa.failed",
                AuditDecision::Deny,
                "invalid MFA verification code",
                None,
                None,
                json!({ "flow": "login" }),
            )
            .await?;
            return Err(err);
        }
    };

    // Single-use claim: reject concurrent replay of the same challenge ID.
    let Some((claimed_user, claimed_hash)) = state.consume_mfa_challenge(challenge_id) else {
        return Err(ApiError::unauthorized(
            "MFA challenge expired or already used; please sign in again",
        ));
    };
    if claimed_user != user.id || claimed_hash != expected_password_hash {
        return Err(ApiError::unauthorized("Invalid MFA challenge"));
    }

    let Some((session, cookie)) =
        create_session_for_password(&state, &user, &expected_password_hash).await?
    else {
        return Err(ApiError::unauthorized(
            "Credentials changed; please sign in again",
        ));
    };

    let remaining = state.store.count_unused_recovery_codes(&user.id).await?;
    let event_type = match factor {
        MfaFactor::Totp => "mfa.verified",
        MfaFactor::RecoveryCode => "mfa.recovery_code_used",
    };
    audit_user(
        &*state.store,
        &user.id,
        event_type,
        AuditDecision::Info,
        match factor {
            MfaFactor::Totp => "TOTP code verified at login",
            MfaFactor::RecoveryCode => "single-use MFA recovery code consumed at login",
        },
        None,
        None,
        json!({
            "factor": factor.as_str(),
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
        json!({ "method": format!("password+{}", factor.as_str()) }),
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
pub async fn totp_setup(State(state): State<AppState>, auth: AuthUser) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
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
        created_at: now_ms(),
        enabled_at: None,
    };
    state.store.upsert_pending_totp(&totp).await?;
    let secret_base32 = secret.to_base32();
    let otpauth_uri = totp_otpauth_uri(TOTP_ISSUER, &auth.user.username, &secret);
    Ok(Json(json!({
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

/// `POST /api/v1/auth/mfa/totp/confirm`: verifies the first TOTP code, enables 2FA, and returns
/// 10 single-use recovery codes (shown once).
pub async fn totp_confirm(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<CodeBody>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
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
    let secret = decrypt_blob(&state.host_key, &totp_aad(&auth.user.id), &totp.secret_enc)
        .map_err(|_| ApiError::internal())?;
    let Some(step) = verify_totp_code(secret.expose_secret(), &body.code, now, TOTP_SKEW_STEPS)
    else {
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
        .enable_user_totp_and_replace_recovery_codes(&auth.user.id, step, &rows, now)
        .await?;
    if !enabled {
        return Err(ApiError::conflict("Authenticator 2FA is already enabled"));
    }
    audit_user(
        &*state.store,
        &auth.user.id,
        "mfa.enrolled",
        AuditDecision::Info,
        "TOTP 2FA enabled and recovery codes issued",
        None,
        None,
        json!({ "recovery_codes_issued": plaintext_codes.len() }),
    )
    .await?;
    Ok(Json(json!({
        "totp_enabled": true,
        "recovery_codes": plaintext_codes,
    })))
}

/// `POST /api/v1/auth/mfa/totp/disable`: disables 2FA and removes all recovery codes.
/// Requires fresh step-up plus a valid current TOTP or recovery code.
pub async fn totp_disable(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<CodeBody>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let now = now_ms();
    state
        .auth_limiter
        .check_and_record(&format!("mfa_disable:{}", auth.user.id), now)?;
    let factor = match verify_enabled_factor(&state, &auth.user.id, &body.code, true, now).await {
        Ok(factor) => factor,
        Err(err) => {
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
    state.store.disable_user_mfa(&auth.user.id).await?;
    audit_user(
        &*state.store,
        &auth.user.id,
        "mfa.disabled",
        AuditDecision::Info,
        "TOTP 2FA disabled and recovery codes revoked",
        None,
        None,
        json!({ "verified_by": factor.as_str() }),
    )
    .await?;
    Ok(Json(json!({ "totp_enabled": false })))
}

/// `POST /api/v1/auth/mfa/recovery-codes/regenerate`: replaces all recovery codes (shown once).
pub async fn regenerate_recovery_codes(
    State(state): State<AppState>,
    auth: AuthUser,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let now = now_ms();
    let (plaintext_codes, rows) = build_recovery_rows(&auth.user.id, now)?;
    state
        .store
        .replace_recovery_codes(&auth.user.id, &rows)
        .await?;
    audit_user(
        &*state.store,
        &auth.user.id,
        "mfa.recovery_codes_regenerated",
        AuditDecision::Info,
        "MFA recovery codes regenerated",
        None,
        None,
        json!({ "recovery_codes_issued": plaintext_codes.len() }),
    )
    .await?;
    Ok(Json(json!({ "recovery_codes": plaintext_codes })))
}

/// `POST /api/v1/auth/step-up/totp`: satisfies management-plane step-up with a 6-digit TOTP code.
pub async fn step_up_totp(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<CodeBody>,
) -> ApiResult<Json<Value>> {
    let now = now_ms();
    state
        .auth_limiter
        .check_and_record(&format!("stepup:{}", auth.user.id), now)?;
    if let Err(err) = verify_enabled_factor(&state, &auth.user.id, &body.code, false, now).await {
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
    state
        .store
        .update_session_step_up(&auth.session.id, now)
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
