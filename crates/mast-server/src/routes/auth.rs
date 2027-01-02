//! Health, setup, password login/logout, session status, and password step-up.

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use mast_core::*;
use mast_crypto::verify_password;
use mast_store::{LoginProof, MfaRepo, PasswordChange, UserPqKeyRepo, UserRepo};
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

use super::ApiJson;
use crate::auth::{
    AuthUser, authenticate, clear_cookie, create_session, hash_token, log_in_with_audit,
    needs_strong_factor, require_factor_step_up, session_token_from_headers, set_cookie_headers,
    totp_enabled,
};
use crate::dto::{passkey_dto, user_dto, vault_dto};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::vault_keys::{self, AdminBootstrap};

/// Ensures the User has a hybrid PQ keypair (ADR-0006), generating and sealing one
/// with Argon2id on a blocking thread under the KDF semaphore if missing. A new one is stored
/// together with its `auth.pq_key_created` Audit Event.
pub async fn ensure_user_pq_key_blocking(
    state: &AppState,
    user_id: &UserId,
    account_password: &SecretString,
) -> ApiResult<bool> {
    if state.store.get_user_pq_key(user_id).await?.is_some() {
        return Ok(false);
    }
    let key = {
        let _permit = state
            .kdf_semaphore
            .acquire()
            .await
            .map_err(|_| ApiError::internal())?;
        let (user_id, password) = (user_id.clone(), account_password.clone());
        tokio::task::spawn_blocking(move || {
            vault_keys::new_user_pq_key(&user_id, &password, now_ms())
        })
        .await
        .map_err(|_| ApiError::internal())??
    };
    // Atomic insert-if-absent so a concurrent password change's keypair is never overwritten.
    Ok(state.store.insert_user_pq_key_if_absent(&key).await?)
}

pub async fn health() -> Json<Value> {
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "pq_tls_enabled": mast_crypto::pq_kex_groups_enabled(),
    }))
}

pub async fn status(
    State(state): State<AppState>,
    headers: http::HeaderMap,
) -> ApiResult<Json<Value>> {
    let initialized = state.store.count_users().await? > 0;
    let auth = authenticate(&headers, &state).await?;
    Ok(Json(json!({
        "initialized": initialized,
        "setup_token_required": !initialized && state.setup_token.is_some(),
        "authenticated": auth.is_some(),
        "user": auth.as_ref().map(|a| user_dto(&a.user)),
        "step_up_valid_until": auth.as_ref().and_then(|a| a.step_up_valid_until(state.step_up_window_ms)),
    })))
}

#[derive(Deserialize)]
pub struct SetupBody {
    username: String,
    display_name: String,
    email: Option<String>,
    password: String,
    setup_token: Option<String>,
}

/// Fails unless `presented` is the token this server was started with, if there is one. All
/// clients share one quota: whoever guesses can change their address.
async fn require_setup_token(state: &AppState, presented: Option<SecretString>) -> ApiResult<()> {
    let Some(expected) = &state.setup_token else {
        return Ok(());
    };
    if state.store.count_users().await? > 0 {
        return Err(ApiError::conflict("MAST is already initialized"));
    }
    state
        .auth_limiter
        .check_and_record("setup_token", now_ms())?;
    // Digests, so that the comparison does not depend on the length of the token either.
    let digest = |token: &SecretString| hash_token(token.expose_secret());
    let matches = presented.is_some_and(|token| digest(&token).ct_eq(&digest(expected)).into());
    if !matches {
        tracing::warn!("initial setup refused: missing or wrong setup token");
        return Err(ApiError::forbidden("A valid setup token is required"));
    }
    Ok(())
}

pub async fn setup(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<SetupBody>,
) -> ApiResult<Response> {
    let password = SecretString::new(body.password);
    require_setup_token(&state, body.setup_token.map(SecretString::new)).await?;
    let username = body.username.trim().to_ascii_lowercase();
    let (user, vault) = vault_keys::bootstrap_admin(
        &*state.store,
        &state.host_key,
        &state.keyring,
        AdminBootstrap {
            username: &username,
            display_name: &body.display_name,
            email: body.email.as_deref(),
            password: &password,
        },
    )
    .await?;
    ensure_user_pq_key_blocking(&state, &user.id, &password).await?;
    let signed_in = create_session(&state, &user, "password").await?;
    let vault = vault_dto(&state, &vault, &user.id).await?;
    Ok((
        StatusCode::CREATED,
        set_cookie_headers(signed_in.cookie),
        Json(json!({ "user": user_dto(&user), "default_vault": vault })),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct LoginBody {
    username: String,
    password: String,
}

pub async fn login(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<LoginBody>,
) -> ApiResult<Response> {
    let password = SecretString::new(body.password);
    let username = body.username.trim().to_ascii_lowercase();
    if username.is_empty() || username.len() > 128 {
        state
            .auth_limiter
            .check_and_record("login:invalid", now_ms())?;
        return Err(ApiError::unauthorized("Invalid username or password"));
    }
    state
        .auth_limiter
        .check_and_record(&format!("login:{username}"), now_ms())?;
    let user = state
        .store
        .get_user_by_username(&username)
        .await?
        .filter(|user| user.disabled_at.is_none());
    let stored_hash = user.as_ref().and_then(|u| u.password_hash.clone());
    let _permit = state
        .kdf_semaphore
        .acquire()
        .await
        .map_err(|_| ApiError::internal())?;
    let candidate = password.clone();
    let verified = tokio::task::spawn_blocking(move || match stored_hash.as_deref() {
        Some(hash) => verify_password(&candidate, hash).unwrap_or(false),
        None => {
            // Equalize timing for unknown users.
            let _ = mast_crypto::hash_password(&candidate);
            false
        }
    })
    .await
    .map_err(|_| ApiError::internal())?;
    drop(_permit);
    let Some(verified_hash) = user
        .as_ref()
        .filter(|_| verified)
        .and_then(|u| u.password_hash.clone())
    else {
        audit_login_failure(&state, &username).await?;
        return Err(ApiError::unauthorized("Invalid username or password"));
    };
    let user = user.expect("checked above");
    // Lazy backfill for Users created before per-User PQ keypairs existed.
    ensure_user_pq_key_blocking(&state, &user.id, &password).await?;
    let totp_enabled = totp_enabled(&state, &user.id).await?;
    let has_passkeys = super::passkeys::has_usable_passkey(&state, &user.id).await?;
    if totp_enabled || (user.require_strong_auth && has_passkeys) {
        let challenge_id = state.insert_mfa_challenge(user.id.clone(), verified_hash)?;
        let mut methods = Vec::new();
        if totp_enabled {
            methods.push("totp");
            methods.push("recovery_code");
        }
        if has_passkeys {
            methods.push("passkey");
        }
        return Ok(Json(json!({
            "mfa_required": true,
            "mfa_challenge_id": challenge_id,
            "methods": methods,
        }))
        .into_response());
    }
    if user.require_strong_auth {
        state
            .audit(AuditRecord::PasswordOnlyLoginDenied { user: &user.id })
            .await?;
        return Err(ApiError::forbidden(
            "Password-only login is disabled for this account, and no 2FA factor or Passkey is configured",
        ));
    }
    let proof = LoginProof::Password {
        hash: &verified_hash,
    };
    let logged_in = AuditRecord::LoggedIn {
        user: &user.id,
        method: LoginMethod::Password,
    }
    .at(now_ms());
    let Some(signed_in) = log_in_with_audit(&state, &user, proof, vec![logged_in]).await? else {
        audit_login_failure(&state, &username).await?;
        return Err(ApiError::unauthorized("Invalid username or password"));
    };
    Ok(signed_in.respond(&user, None))
}

async fn audit_login_failure(state: &AppState, username: &str) -> ApiResult<()> {
    let owner = state
        .store
        .get_user_by_username(username)
        .await?
        .map(|u| u.id);
    state
        .audit(AuditRecord::PasswordLoginDenied {
            user: owner.as_ref(),
        })
        .await?;
    Ok(())
}

pub async fn logout(
    State(state): State<AppState>,
    headers: http::HeaderMap,
) -> ApiResult<Response> {
    if let Some(token) = session_token_from_headers(&headers) {
        state
            .store
            .delete_session_by_hash(&hash_token(&token))
            .await?;
    }
    Ok((
        StatusCode::NO_CONTENT,
        set_cookie_headers(clear_cookie(&state)),
    )
        .into_response())
}

pub async fn me(State(state): State<AppState>, auth: AuthUser) -> ApiResult<Json<Value>> {
    let passkeys = state.store.list_passkeys_for_user(&auth.user.id).await?;
    let totp_enabled = totp_enabled(&state, &auth.user.id).await?;
    let recovery_codes_remaining = if totp_enabled {
        state
            .store
            .count_unused_recovery_codes(&auth.user.id)
            .await?
    } else {
        0
    };
    Ok(Json(json!({
        "user": user_dto(&auth.user),
        "passkeys": passkeys.iter().map(|p| passkey_dto(p, &state.rp_id)).collect::<Vec<_>>(),
        "mfa": {
            "totp_enabled": totp_enabled,
            "recovery_codes_remaining": recovery_codes_remaining,
            "require_strong_auth": auth.user.require_strong_auth,
        },
        "step_up_valid_until": auth.step_up_valid_until(state.step_up_window_ms),
    })))
}

#[derive(Deserialize)]
pub struct StepUpPasswordBody {
    password: String,
}

pub async fn step_up_password(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<StepUpPasswordBody>,
) -> ApiResult<Json<Value>> {
    if needs_strong_factor(&state, &auth.user).await? {
        return Err(ApiError::forbidden(
            "Password-only step-up is disabled when 2FA or strong authentication is enabled; use your authenticator app or Passkey",
        ));
    }
    state
        .auth_limiter
        .check_and_record(&format!("stepup:{}", auth.user.id), now_ms())?;
    let password = SecretString::new(body.password);
    let stored_hash = auth.user.password_hash.clone();
    let _permit = state
        .kdf_semaphore
        .acquire()
        .await
        .map_err(|_| ApiError::internal())?;
    let verified = tokio::task::spawn_blocking(move || {
        stored_hash
            .as_deref()
            .is_some_and(|hash| verify_password(&password, hash).unwrap_or(false))
    })
    .await
    .map_err(|_| ApiError::internal())?;
    if !verified {
        state
            .audit(AuditRecord::StepUpFailed {
                user: &auth.user.id,
                method: StepUpChallenge::Password,
            })
            .await?;
        return Err(ApiError::forbidden("Invalid password"));
    }
    let now = now_ms();
    state
        .store
        .update_session_step_up(&auth.session.id, now, "password")
        .await?;
    Ok(Json(
        json!({ "step_up_valid_until": now + state.step_up_window_ms }),
    ))
}

#[derive(Deserialize)]
pub struct ChangePasswordBody {
    current_password: String,
    new_password: String,
}

/// `POST /api/v1/auth/change-password`: replaces the password, re-seals the User's PQ
/// keypair under it, and signs out every other session.
pub async fn change_password(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<ChangePasswordBody>,
) -> ApiResult<Json<Value>> {
    let current = SecretString::new(body.current_password);
    let new = SecretString::new(body.new_password);
    require_factor_step_up(&state, &auth).await?;
    if current.is_empty() {
        return Err(ApiError::validation("current_password is required"));
    }
    if new.expose_secret().chars().count() < MIN_PASSWORD_CHARS {
        return Err(ApiError::validation(format!(
            "new_password must be at least {MIN_PASSWORD_CHARS} characters"
        )));
    }
    state
        .auth_limiter
        .check_and_record(&format!("change_password:{}", auth.user.username), now_ms())?;
    let user = auth.user;
    let previous_pq_key = state.store.get_user_pq_key(&user.id).await?;

    let permit = state
        .kdf_semaphore
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| ApiError::internal())?;
    let (stored_hash, pq_key, user_id) = (
        user.password_hash.clone(),
        previous_pq_key.clone(),
        user.id.clone(),
    );
    // `None` means the current password is wrong.
    let derived = tokio::task::spawn_blocking(move || {
        // Held by the thread doing the work, even if the caller goes away.
        let _permit = permit;
        let verified = stored_hash
            .as_deref()
            .is_some_and(|hash| verify_password(&current, hash).unwrap_or(false));
        if !verified {
            return MastResult::Ok(None);
        }
        let now = now_ms();
        let new_pq_key = match &pq_key {
            Some(key) => vault_keys::reseal_user_pq_key(key, &current, &new, now)?,
            None => vault_keys::new_user_pq_key(&user_id, &new, now)?,
        };
        Ok(Some((mast_crypto::hash_password(&new)?, new_pq_key)))
    })
    .await
    .map_err(|_| ApiError::internal())??;
    let Some((new_password_hash, new_pq_key)) = derived else {
        state
            .audit(AuditRecord::PasswordChangeFailed { user: &user.id })
            .await?;
        return Err(ApiError::forbidden("Invalid password"));
    };

    let now = now_ms();
    let audit_event = AuditRecord::PasswordChanged {
        user: &user.id,
        pq_key_created: previous_pq_key.is_none(),
    }
    .at(now);
    {
        // Serialize against in-flight PQ unlocks so an old-password unlock cannot publish
        // its Vault Key after the password has changed.
        let _key_guard = state.vault_key_lock.lock().await;
        state
            .store
            .update_user_password_and_pq_key(PasswordChange {
                user,
                new_password_hash,
                previous_pq_key,
                new_pq_key,
                keep_session: auth.session.id,
                audit_event,
                now_ms: now,
            })
            .await?;
    }
    Ok(Json(json!({ "changed": true })))
}
