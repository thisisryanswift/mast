//! WebAuthn / Passkey registration, login, deletion, and step-up (`webauthn-rs`).

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use mast_core::*;
use mast_store::{LoginProof, PasskeyUse, UserRepo};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha512};
use webauthn_rs::prelude::{
    AuthenticationResult, CredentialID, Passkey, PublicKeyCredential, RegisterPublicKeyCredential,
    Uuid,
};

use super::ApiJson;
use crate::auth::{AuthUser, log_in, require_factor_step_up};
use crate::dto::passkey_dto;
use crate::error::{ApiError, ApiResult};
use crate::mfa_login::{LoginAttempt, SecondFactor, challenged_user};
use crate::state::{AppState, ChallengeKind};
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

pub async fn register_start(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<RegisterStartBody>,
) -> ApiResult<Json<Value>> {
    require_factor_step_up(&state, &auth).await?;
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
    require_factor_step_up(&state, &auth).await?;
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
    require_factor_step_up(&state, &auth).await?;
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
    let (rows, passkeys): (Vec<_>, Vec<_>) =
        load_passkeys(&state, &user.id).await?.into_iter().unzip();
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
        passkeys: rows,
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

/// What `result` changes on the Passkey `row`.
fn passkey_use(row: UserPasskey, result: &AuthenticationResult) -> ApiResult<PasskeyUse> {
    let mut passkey: Passkey =
        serde_json::from_str(&row.passkey_json).map_err(|_| ApiError::internal())?;
    passkey.update_credential(result);
    let next_json = serde_json::to_string(&passkey).map_err(|_| ApiError::internal())?;
    Ok(PasskeyUse {
        id: row.id,
        previous_json: row.passkey_json,
        next_json,
    })
}

/// The Passkey row `result` is about, if `user_id` still has it.
async fn registered_passkey(
    state: &AppState,
    user_id: &UserId,
    result: &AuthenticationResult,
) -> ApiResult<Option<UserPasskey>> {
    Ok(state
        .store
        .get_passkey_by_credential_id(result.cred_id().as_ref())
        .await?
        .filter(|row| &row.user_id == user_id))
}

/// The use of a Passkey to log in, or `None` if it was deleted since the challenge started.
///
/// `result` was verified against `passkeys`, the rows as the challenge started, and says
/// nothing about a later sign counter. So the use is of that row and never of the current one:
/// the store then refuses it if the Passkey changed since.
async fn verified_passkey_use(
    state: &AppState,
    user_id: &UserId,
    passkeys: Vec<UserPasskey>,
    result: &AuthenticationResult,
) -> ApiResult<Option<PasskeyUse>> {
    if registered_passkey(state, user_id, result).await?.is_none() {
        return Ok(None);
    }
    passkeys
        .into_iter()
        .find(|row| row.credential_id == result.cred_id().as_ref())
        .map(|row| passkey_use(row, result))
        .transpose()
}

/// Records the assertion of a step-up (sign counter / backup state) on the matching Passkey row.
async fn record_assertion(
    state: &AppState,
    user_id: &UserId,
    result: &AuthenticationResult,
) -> ApiResult<()> {
    let Some(row) = registered_passkey(state, user_id, result).await? else {
        return Err(ApiError::unauthorized("Passkey verification failed"));
    };
    let used = passkey_use(row, result)?;
    state
        .store
        .update_passkey_usage(&used.id, &used.next_json, now_ms())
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
        passkeys,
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
    let Some(used) = verified_passkey_use(&state, &user_id, passkeys, &result).await? else {
        return Err(ApiError::unauthorized("Passkey verification failed"));
    };
    let user = state
        .store
        .get_user_by_id(&user_id)
        .await?
        .filter(|u| u.disabled_at.is_none())
        .ok_or_else(|| ApiError::unauthorized("Passkey verification failed"))?;
    let proof = LoginProof::Passkey {
        used: &used,
        password_hash: None,
    };
    let Some(signed_in) = log_in(&state, &user, proof).await? else {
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
    Ok(signed_in.respond(&user, None))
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
    let user = challenged_user(&state, challenge_id, now_ms()).await?;
    let (rows, passkeys): (Vec<_>, Vec<_>) =
        load_passkeys(&state, &user.id).await?.into_iter().unzip();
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
        passkeys: rows,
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
    let attempt = LoginAttempt::begin(&state, challenge_id, now_ms()).await?;
    let failed = || ApiError::unauthorized("Passkey verification failed");

    let Some(ChallengeKind::MfaPasskey {
        mfa_challenge_id,
        user_id: webauthn_user_id,
        state: authentication,
        passkeys,
    }) = state.take_challenge(webauthn_challenge_id)
    else {
        let refusal = ApiError::unauthorized("Unknown or expired passkey challenge");
        let reason = "unknown or expired passkey MFA challenge";
        return Err(attempt.refuse(reason, Some("passkey"), refusal).await);
    };
    if mfa_challenge_id != challenge_id || webauthn_user_id != attempt.user().id {
        let reason = "passkey MFA challenge mismatch";
        return Err(attempt.refuse(reason, Some("passkey"), failed()).await);
    }

    let result = match state
        .webauthn
        .finish_passkey_authentication(&body.credential, &authentication)
    {
        Ok(result) => result,
        Err(error) => {
            let reason = "invalid passkey assertion during MFA login";
            let refusal = webauthn_error(error);
            return Err(attempt.refuse(reason, Some("passkey"), refusal).await);
        }
    };

    // Transient storage errors propagate without consuming an MFA attempt; a missing or
    // deleted Passkey fails closed, audits mfa.failed, and decrements remaining attempts.
    let Some(used) = verified_passkey_use(&state, &attempt.user().id, passkeys, &result).await?
    else {
        let reason = "passkey no longer registered during MFA login";
        return Err(attempt.refuse(reason, Some("passkey"), failed()).await);
    };

    let (user, signed_in) = attempt.complete(SecondFactor::Passkey(&used)).await?;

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

    Ok(signed_in.respond(&user, None))
}
