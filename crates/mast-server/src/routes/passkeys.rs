//! WebAuthn / Passkey registration, login, deletion, and step-up (`webauthn-rs`).

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use mast_core::*;
use mast_store::{MfaRepo, UserRepo};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha512};
use webauthn_rs::prelude::{
    AuthenticationResult, CredentialID, Passkey, PublicKeyCredential, RegisterPublicKeyCredential,
    Uuid,
};

use super::ApiJson;
use crate::auth::{
    AuthUser, create_session_for_passkey_login, require_step_up, require_strong_local_step_up,
    set_cookie_headers,
};
use crate::dto::{passkey_dto, user_dto};
use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, ChallengeKind, MfaChallengeBeginError};
use crate::vault_keys::audit_user;

/// Stable, non-reversible WebAuthn user handle derived from the User ID.
fn user_handle(user: &User) -> Uuid {
    let digest = Sha512::digest(user.id.as_str().as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Uuid::from_bytes(bytes)
}

fn webauthn_error(error: impl std::fmt::Display) -> ApiError {
    tracing::debug!("webauthn rejected: {error}");
    ApiError::unauthorized("Passkey verification failed")
}

async fn load_passkeys(
    state: &AppState,
    user_id: &UserId,
) -> ApiResult<Vec<(UserPasskey, Passkey)>> {
    Ok(state
        .store
        .list_passkeys_for_user(user_id)
        .await?
        .into_iter()
        .filter_map(
            |row| match serde_json::from_str::<Passkey>(&row.passkey_json) {
                Ok(passkey) => Some((row, passkey)),
                Err(error) => {
                    tracing::warn!(passkey_id = %row.id, %error, "ignoring unreadable passkey row");
                    None
                }
            },
        )
        .collect())
}

/// Returns whether `user_id` has at least one parseable Passkey row.
pub(crate) async fn has_usable_passkey(state: &AppState, user_id: &UserId) -> ApiResult<bool> {
    Ok(!load_passkeys(state, user_id).await?.is_empty())
}

#[derive(Deserialize)]
pub struct RegisterStartBody {
    label: String,
    /// `"any"` (default) | `"security_key"` | `"platform"`.
    #[serde(default)]
    authenticator_type: Option<String>,
}

/// WebAuthn `(authenticatorAttachment, hints)` for the key-type picker.
fn authenticator_preference(raw: Option<&str>) -> ApiResult<Option<(&'static str, &'static str)>> {
    match raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("any")
    {
        "any" => Ok(None),
        "security_key" => Ok(Some(("cross-platform", "security-key"))),
        "platform" => Ok(Some(("platform", "client-device"))),
        _ => Err(ApiError::validation(
            "authenticator_type must be any, security_key, or platform",
        )),
    }
}

async fn require_passkey_mgmt_step_up(state: &AppState, auth: &AuthUser) -> ApiResult<()> {
    let totp_enabled = state
        .store
        .get_user_totp(&auth.user.id)
        .await?
        .is_some_and(|totp| totp.enabled);
    if totp_enabled || auth.user.require_strong_auth {
        require_strong_local_step_up(auth, state.step_up_window_ms)
    } else {
        require_step_up(auth, state.step_up_window_ms)
    }
}

pub async fn register_start(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<RegisterStartBody>,
) -> ApiResult<Json<Value>> {
    require_passkey_mgmt_step_up(&state, &auth).await?;
    let label = body.label.trim().to_owned();
    if label.is_empty() || label.len() > 64 {
        return Err(ApiError::validation("label must be 1-64 characters"));
    }
    let preference = authenticator_preference(body.authenticator_type.as_deref())?;
    let exclude: Vec<CredentialID> = load_passkeys(&state, &auth.user.id)
        .await?
        .iter()
        .map(|(_, passkey)| passkey.cred_id().clone())
        .collect();
    let (options, registration) = state
        .webauthn
        .start_passkey_registration(
            user_handle(&auth.user),
            &auth.user.username,
            &auth.user.display_name,
            Some(exclude),
        )
        .map_err(|e| {
            tracing::warn!("passkey registration start failed: {e}");
            ApiError::internal()
        })?;
    let mut public_key =
        serde_json::to_value(&options.public_key).map_err(|_| ApiError::internal())?;
    if let Some((attachment, hint)) = preference {
        if !public_key["authenticatorSelection"].is_object() {
            public_key["authenticatorSelection"] = json!({});
        }
        public_key["authenticatorSelection"]["authenticatorAttachment"] = json!(attachment);
        public_key["hints"] = json!([hint]);
    }
    let challenge_id = state.insert_challenge(ChallengeKind::Registration {
        user_id: auth.user.id.clone(),
        label,
        state: registration,
    })?;
    Ok(Json(
        json!({ "challenge_id": challenge_id, "publicKey": public_key }),
    ))
}

#[derive(Deserialize)]
pub struct RegisterFinishBody {
    challenge_id: String,
    label: Option<String>,
    credential: RegisterPublicKeyCredential,
}

pub async fn register_finish(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<RegisterFinishBody>,
) -> ApiResult<Response> {
    require_passkey_mgmt_step_up(&state, &auth).await?;
    let Some(ChallengeKind::Registration {
        user_id,
        label,
        state: registration,
    }) = state.take_challenge(&body.challenge_id)
    else {
        return Err(ApiError::unauthorized(
            "Unknown or expired passkey challenge",
        ));
    };
    if user_id != auth.user.id {
        return Err(ApiError::unauthorized(
            "Unknown or expired passkey challenge",
        ));
    }
    let passkey = state
        .webauthn
        .finish_passkey_registration(&body.credential, &registration)
        .map_err(webauthn_error)?;
    let now = now_ms();
    let label = body
        .label
        .map(|l| l.trim().to_owned())
        .filter(|l| !l.is_empty() && l.len() <= 64)
        .unwrap_or(label);
    let row = UserPasskey {
        id: PasskeyId::new(),
        user_id: auth.user.id.clone(),
        label,
        credential_id: passkey.cred_id().as_ref().to_vec(),
        cose_alg: i64::from(*passkey.cred_algorithm() as i32),
        passkey_json: serde_json::to_string(&passkey).map_err(|_| ApiError::internal())?,
        last_used_at: None,
        created_at: now,
    };
    state.store.create_passkey(&row).await?;
    audit_user(
        &*state.store,
        &auth.user.id,
        "auth.passkey_registered",
        AuditDecision::Info,
        "passkey registered",
        None,
        None,
        json!({ "passkey_id": row.id, "label": row.label, "cose_alg": row.cose_alg }),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "passkey": passkey_dto(&row) })),
    )
        .into_response())
}

pub async fn delete_passkey(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    require_passkey_mgmt_step_up(&state, &auth).await?;
    if !state
        .store
        .delete_passkey(&auth.user.id, &PasskeyId::from(id.as_str()))
        .await?
    {
        return Err(ApiError::not_found("Passkey not found"));
    }
    audit_user(
        &*state.store,
        &auth.user.id,
        "auth.passkey_deleted",
        AuditDecision::Info,
        "passkey deleted",
        None,
        None,
        json!({ "passkey_id": id }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct LoginStartBody {
    username: String,
}

pub async fn login_start(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<LoginStartBody>,
) -> ApiResult<Json<Value>> {
    let unavailable = || ApiError::unauthorized("Passkey login is unavailable for this account");
    let username = body.username.trim().to_ascii_lowercase();
    if username.is_empty() || username.len() > 128 {
        state
            .auth_limiter
            .check_and_record("passkey_login:invalid", now_ms())?;
        return Err(unavailable());
    }
    state
        .auth_limiter
        .check_and_record(&format!("passkey_login:{username}"), now_ms())?;
    let user = state
        .store
        .get_user_by_username(&username)
        .await?
        .filter(|u| u.disabled_at.is_none())
        .ok_or_else(unavailable)?;
    let passkeys: Vec<Passkey> = load_passkeys(&state, &user.id)
        .await?
        .into_iter()
        .map(|(_, p)| p)
        .collect();
    if passkeys.is_empty() {
        return Err(unavailable());
    }
    let (options, authentication) = state
        .webauthn
        .start_passkey_authentication(&passkeys)
        .map_err(webauthn_error)?;
    let challenge_id = state.insert_challenge(ChallengeKind::Login {
        user_id: user.id,
        state: authentication,
    })?;
    Ok(Json(
        json!({ "challenge_id": challenge_id, "publicKey": options.public_key }),
    ))
}

#[derive(Deserialize)]
pub struct AssertionBody {
    challenge_id: String,
    credential: PublicKeyCredential,
}

/// Computes the updated Passkey JSON for an assertion without committing yet, returning
/// `Ok(None)` if the Passkey row no longer exists or no longer belongs to `user_id`.
async fn prepare_assertion_update(
    state: &AppState,
    user_id: &UserId,
    result: &AuthenticationResult,
) -> ApiResult<Option<(PasskeyId, String, String)>> {
    let Some(row) = state
        .store
        .get_passkey_by_credential_id(result.cred_id().as_ref())
        .await?
        .filter(|row| &row.user_id == user_id)
    else {
        return Ok(None);
    };
    let mut passkey: Passkey =
        serde_json::from_str(&row.passkey_json).map_err(|_| ApiError::internal())?;
    passkey.update_credential(result);
    let next_json = serde_json::to_string(&passkey).map_err(|_| ApiError::internal())?;
    Ok(Some((row.id, row.passkey_json, next_json)))
}

/// Records the assertion (sign counter / backup state) on the matching passkey row.
async fn record_assertion(
    state: &AppState,
    user_id: &UserId,
    result: &AuthenticationResult,
) -> ApiResult<()> {
    let Some((id, _, next_json)) = prepare_assertion_update(state, user_id, result).await? else {
        return Err(ApiError::unauthorized("Passkey verification failed"));
    };
    state
        .store
        .update_passkey_usage(&id, &next_json, now_ms())
        .await?;
    Ok(())
}

pub async fn login_finish(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<AssertionBody>,
) -> ApiResult<Response> {
    let Some(ChallengeKind::Login {
        user_id,
        state: authentication,
    }) = state.take_challenge(&body.challenge_id)
    else {
        return Err(ApiError::unauthorized(
            "Unknown or expired passkey challenge",
        ));
    };
    let result = state
        .webauthn
        .finish_passkey_authentication(&body.credential, &authentication)
        .map_err(webauthn_error)?;
    let Some((passkey_id, prev_json, next_json)) =
        prepare_assertion_update(&state, &user_id, &result).await?
    else {
        return Err(ApiError::unauthorized("Passkey verification failed"));
    };
    let user = state
        .store
        .get_user_by_id(&user_id)
        .await?
        .filter(|u| u.disabled_at.is_none())
        .ok_or_else(|| ApiError::unauthorized("Passkey verification failed"))?;
    let Some((session, cookie)) =
        create_session_for_passkey_login(&state, &user, &passkey_id, &prev_json, &next_json, None)
            .await?
    else {
        return Err(ApiError::unauthorized("Passkey verification failed"));
    };
    audit_user(
        &*state.store,
        &user.id,
        "auth.login",
        AuditDecision::Info,
        "passkey login",
        None,
        None,
        json!({ "method": "passkey" }),
    )
    .await?;
    Ok((
        set_cookie_headers(cookie),
        Json(json!({
            "user": user_dto(&user),
            "step_up_valid_until": session.step_up_at.unwrap_or(session.created_at) + state.step_up_window_ms,
        })),
    )
        .into_response())
}

pub async fn step_up_start(
    State(state): State<AppState>,
    auth: AuthUser,
) -> ApiResult<Json<Value>> {
    let passkeys: Vec<Passkey> = load_passkeys(&state, &auth.user.id)
        .await?
        .into_iter()
        .map(|(_, p)| p)
        .collect();
    if passkeys.is_empty() {
        return Err(ApiError::validation(
            "No passkeys are registered for this account",
        ));
    }
    let (options, authentication) = state
        .webauthn
        .start_passkey_authentication(&passkeys)
        .map_err(webauthn_error)?;
    let challenge_id = state.insert_challenge(ChallengeKind::StepUp {
        user_id: auth.user.id.clone(),
        session_id: auth.session.id.clone(),
        state: authentication,
    })?;
    Ok(Json(
        json!({ "challenge_id": challenge_id, "publicKey": options.public_key }),
    ))
}

pub async fn step_up_finish(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<AssertionBody>,
) -> ApiResult<Json<Value>> {
    let Some(ChallengeKind::StepUp {
        user_id,
        session_id,
        state: authentication,
    }) = state.take_challenge(&body.challenge_id)
    else {
        return Err(ApiError::unauthorized(
            "Unknown or expired passkey challenge",
        ));
    };
    if user_id != auth.user.id || session_id != auth.session.id {
        return Err(ApiError::unauthorized(
            "Unknown or expired passkey challenge",
        ));
    }
    let result = state
        .webauthn
        .finish_passkey_authentication(&body.credential, &authentication)
        .map_err(webauthn_error)?;
    record_assertion(&state, &auth.user.id, &result).await?;
    let now = now_ms();
    state
        .store
        .update_session_step_up(&auth.session.id, now, "passkey")
        .await?;
    Ok(Json(
        json!({ "step_up_valid_until": now + state.step_up_window_ms }),
    ))
}

#[derive(Deserialize)]
pub struct MfaPasskeyStartBody {
    challenge_id: String,
}

/// `POST /api/v1/auth/mfa/passkey/start`: begins a WebAuthn Passkey assertion bound to an
/// active password-login MFA challenge (`mfa_challenge_id`).
pub async fn mfa_passkey_start(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<MfaPasskeyStartBody>,
) -> ApiResult<Json<Value>> {
    let challenge_id = body.challenge_id.trim();
    if challenge_id.is_empty() {
        return Err(ApiError::validation("challenge_id is required"));
    }
    let now = now_ms();
    let Some((user_id, expected_password_hash)) = state.peek_mfa_challenge(challenge_id) else {
        return Err(ApiError::mfa_challenge_expired(
            "MFA challenge expired or invalid; please sign in again",
        ));
    };
    state
        .auth_limiter
        .check_and_record(&format!("mfa_pk_start_ch:{challenge_id}"), now)?;
    state
        .auth_limiter
        .check_and_record(&format!("mfa_pk_start_user:{user_id}"), now)?;

    let Some(user) = state
        .store
        .get_user_by_id(&user_id)
        .await?
        .filter(|u| u.disabled_at.is_none())
    else {
        if let Ok(lease) = state.begin_mfa_challenge(challenge_id) {
            let _ = lease.consume();
        }
        return Err(ApiError::mfa_challenge_expired(
            "MFA challenge expired or invalid; please sign in again",
        ));
    };
    if user.password_hash.as_deref() != Some(expected_password_hash.as_str()) {
        if let Ok(lease) = state.begin_mfa_challenge(challenge_id) {
            let _ = lease.consume();
        }
        return Err(ApiError::mfa_challenge_expired(
            "Credentials changed; please sign in again",
        ));
    }
    let passkeys: Vec<Passkey> = load_passkeys(&state, &user.id)
        .await?
        .into_iter()
        .map(|(_, p)| p)
        .collect();
    if passkeys.is_empty() {
        return Err(ApiError::mfa_challenge_expired(
            "Passkey verification is unavailable for this account",
        ));
    }
    let (options, authentication) = state
        .webauthn
        .start_passkey_authentication(&passkeys)
        .map_err(webauthn_error)?;
    let webauthn_challenge_id = state.insert_challenge(ChallengeKind::MfaPasskey {
        mfa_challenge_id: challenge_id.to_owned(),
        user_id: user.id,
        state: authentication,
    })?;
    Ok(Json(json!({
        "webauthn_challenge_id": webauthn_challenge_id,
        "publicKey": options.public_key,
    })))
}

#[derive(Deserialize)]
pub struct MfaPasskeyFinishBody {
    challenge_id: String,
    webauthn_challenge_id: String,
    credential: PublicKeyCredential,
}

/// `POST /api/v1/auth/mfa/passkey/finish`: completes a two-step password + Passkey login,
/// atomically updating Passkey usage and creating the session in one DB transaction.
pub async fn mfa_passkey_finish(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<MfaPasskeyFinishBody>,
) -> ApiResult<Response> {
    let challenge_id = body.challenge_id.trim();
    let webauthn_challenge_id = body.webauthn_challenge_id.trim();
    if challenge_id.is_empty() || webauthn_challenge_id.is_empty() {
        return Err(ApiError::validation(
            "challenge_id and webauthn_challenge_id are required",
        ));
    }
    let now = now_ms();
    let lease = match state.begin_mfa_challenge(challenge_id) {
        Ok(lease) => lease,
        Err(MfaChallengeBeginError::Busy) => {
            return Err(ApiError::conflict(
                "MFA verification already in progress; try again",
            ));
        }
        Err(MfaChallengeBeginError::NotFound) => {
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

    let Some(ChallengeKind::MfaPasskey {
        mfa_challenge_id,
        user_id: webauthn_user_id,
        state: authentication,
    }) = state.take_challenge(webauthn_challenge_id)
    else {
        let remaining = lease.fail();
        audit_user(
            &*state.store,
            &user.id,
            "mfa.failed",
            AuditDecision::Deny,
            "unknown or expired passkey MFA challenge",
            None,
            None,
            json!({
                "flow": "login",
                "method": "passkey",
                "challenge_attempts_remaining": remaining,
            }),
        )
        .await?;
        if remaining == 0 {
            return Err(ApiError::mfa_challenge_expired(
                "Too many failed verification attempts; please sign in again",
            ));
        }
        return Err(ApiError::unauthorized(
            "Unknown or expired passkey challenge",
        ));
    };
    if mfa_challenge_id != challenge_id || webauthn_user_id != user.id {
        let remaining = lease.fail();
        audit_user(
            &*state.store,
            &user.id,
            "mfa.failed",
            AuditDecision::Deny,
            "passkey MFA challenge mismatch",
            None,
            None,
            json!({
                "flow": "login",
                "method": "passkey",
                "challenge_attempts_remaining": remaining,
            }),
        )
        .await?;
        if remaining == 0 {
            return Err(ApiError::mfa_challenge_expired(
                "Too many failed verification attempts; please sign in again",
            ));
        }
        return Err(ApiError::unauthorized("Passkey verification failed"));
    }

    let result = match state
        .webauthn
        .finish_passkey_authentication(&body.credential, &authentication)
    {
        Ok(result) => result,
        Err(err) => {
            let remaining = lease.fail();
            audit_user(
                &*state.store,
                &user.id,
                "mfa.failed",
                AuditDecision::Deny,
                "invalid passkey assertion during MFA login",
                None,
                None,
                json!({
                    "flow": "login",
                    "method": "passkey",
                    "challenge_attempts_remaining": remaining,
                }),
            )
            .await?;
            if remaining == 0 {
                return Err(ApiError::mfa_challenge_expired(
                    "Too many failed verification attempts; please sign in again",
                ));
            }
            return Err(webauthn_error(err));
        }
    };

    // Transient storage errors propagate without consuming an MFA attempt; a missing or
    // deleted Passkey fails closed, audits mfa.failed, and decrements remaining attempts.
    let Some((passkey_id, prev_json, next_json)) =
        prepare_assertion_update(&state, &user.id, &result).await?
    else {
        let remaining = lease.fail();
        audit_user(
            &*state.store,
            &user.id,
            "mfa.failed",
            AuditDecision::Deny,
            "passkey no longer registered during MFA login",
            None,
            None,
            json!({
                "flow": "login",
                "method": "passkey",
                "challenge_attempts_remaining": remaining,
            }),
        )
        .await?;
        if remaining == 0 {
            return Err(ApiError::mfa_challenge_expired(
                "Too many failed verification attempts; please sign in again",
            ));
        }
        return Err(ApiError::unauthorized("Passkey verification failed"));
    };

    // Consume MFA challenge single-use BEFORE committing the passkey update + session so
    // an expired challenge cannot mutate passkey state or issue a session.
    let Some((claimed_user, claimed_hash)) = lease.consume() else {
        return Err(ApiError::mfa_challenge_expired(
            "MFA challenge expired or already used; please sign in again",
        ));
    };
    if claimed_user != user.id || claimed_hash != expected_password_hash {
        return Err(ApiError::mfa_challenge_expired("Invalid MFA challenge"));
    }

    let Some((session, cookie)) = create_session_for_passkey_login(
        &state,
        &user,
        &passkey_id,
        &prev_json,
        &next_json,
        Some(&expected_password_hash),
    )
    .await?
    else {
        return Err(ApiError::mfa_challenge_expired(
            "Credentials or Passkey changed; please sign in again",
        ));
    };

    audit_user(
        &*state.store,
        &user.id,
        "mfa.verified",
        AuditDecision::Info,
        "Passkey verified as second factor at login",
        None,
        None,
        json!({ "factor": "passkey" }),
    )
    .await?;
    audit_user(
        &*state.store,
        &user.id,
        "auth.login",
        AuditDecision::Info,
        "password + Passkey login",
        None,
        None,
        json!({ "method": "password+passkey" }),
    )
    .await?;

    Ok((
        set_cookie_headers(cookie),
        Json(json!({
            "user": user_dto(&user),
            "step_up_valid_until": session.step_up_at.unwrap_or(session.created_at) + state.step_up_window_ms,
        })),
    )
        .into_response())
}
