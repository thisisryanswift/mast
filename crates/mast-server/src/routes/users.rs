//! Slice 4 multi-user management: admin User list and changes, minimal directory for opt-in
//! cross-user Grants, single-use invites, and invite-based registration.

use std::collections::HashSet;

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::StatusCode;
use mast_core::*;
use mast_crypto::{Key256, hash_password, wrap_vault_key_with_host_key};
use mast_store::{AdminUserPatch, AgentRepo, InviteRepo, MfaRepo, UserRepo};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{ApiJson, JsonObject, double_option};
use crate::auth::{AuthUser, create_session, require_step_up, set_cookie_headers};
use crate::dto::{user_dto, vault_dto};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::vault_keys::{validate_password, validate_slug};

const DEFAULT_INVITE_HOURS: i64 = 72;
const MAX_INVITE_HOURS: i64 = 720;

fn require_admin(auth: &AuthUser) -> ApiResult<()> {
    if auth.user.role != UserRole::Admin {
        return Err(ApiError::forbidden("Administrator role required"));
    }
    Ok(())
}

fn parse_role(raw: &str) -> ApiResult<UserRole> {
    UserRole::parse(raw).ok_or_else(|| ApiError::validation("role must be admin or member"))
}

pub fn invite_dto(invite: &UserInvite) -> Value {
    json!({
        "id": invite.id,
        "email": invite.email,
        "role": invite.role.as_str(),
        "created_by_user_id": invite.created_by_user_id,
        "accepted_by_user_id": invite.accepted_by_user_id,
        "expires_at": invite.expires_at,
        "accepted_at": invite.accepted_at,
        "created_at": invite.created_at,
    })
}

fn invite_token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// The `UserDto` as admins see it: with the state of the User's second factors.
fn admin_user_dto(user: &User, totp_enabled: bool) -> Value {
    let mut dto = user_dto(user);
    dto["mfa_enabled"] = json!(totp_enabled || user.require_strong_auth);
    dto["totp_enabled"] = json!(totp_enabled);
    dto["require_strong_auth"] = json!(user.require_strong_auth);
    dto
}

/// `GET /api/v1/users` (admin).
pub async fn list(State(state): State<AppState>, auth: AuthUser) -> ApiResult<Json<Value>> {
    require_admin(&auth)?;
    let users = state.store.list_users().await?;
    let with_totp = state.store.list_mfa_enabled_user_ids().await?;
    let with_totp: HashSet<UserId> = with_totp.into_iter().collect();
    let users = users
        .iter()
        .map(|user| admin_user_dto(user, with_totp.contains(&user.id)));
    Ok(Json(json!({ "users": users.collect::<Vec<_>>() })))
}

/// An explicit `null` is refused for non-nullable fields; `email: null` clears the email.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchBody {
    #[serde(default, deserialize_with = "double_option")]
    display_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    email: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    role: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    disabled: Option<Option<bool>>,
}

fn normalize_display_name(raw: Option<String>) -> ApiResult<String> {
    let name = raw
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::validation("display_name must be 1-128 characters"))?;
    if name.chars().count() > 128 || name.chars().any(char::is_control) {
        return Err(ApiError::validation(
            "display_name must be 1-128 printable characters",
        ));
    }
    Ok(name)
}

/// `PATCH /api/v1/users/{id}` requires step-up. Users can edit their own profile.
/// Administrators can also edit other Users' profiles, roles, and sign-in status.
pub async fn patch(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(JsonObject(body)): ApiJson<JsonObject<PatchBody>>,
) -> ApiResult<Json<Value>> {
    let id = UserId::from(id);
    require_step_up(&auth, state.step_up_window_ms)?;
    if id != auth.user.id {
        require_admin(&auth)?;
    } else if body.role.is_some() || body.disabled.is_some() {
        require_admin(&auth)?;
        return Err(ApiError::conflict(
            "You cannot change the role of or disable your own account",
        ));
    }
    let display_name = body.display_name.map(normalize_display_name).transpose()?;
    let email = body.email.map(normalize_email).transpose()?;
    let role = body
        .role
        .map(|role| parse_role(role.as_deref().unwrap_or_default()))
        .transpose()?;
    let disabled = body
        .disabled
        .map(|disabled| {
            disabled.ok_or_else(|| ApiError::validation("disabled must be true or false"))
        })
        .transpose()?;
    let patch = AdminUserPatch {
        display_name,
        email,
        role,
        disabled,
    };
    if patch.display_name.is_none()
        && patch.email.is_none()
        && patch.role.is_none()
        && patch.disabled.is_none()
    {
        return Err(ApiError::validation("provide at least one field to update"));
    }
    let (user, totp_enabled) = state
        .store
        .admin_update_user(&id, &auth.user.id, patch, now_ms())
        .await?;
    Ok(Json(json!({ "user": admin_user_dto(&user, totp_enabled) })))
}

/// `POST /api/v1/users/{id}/reset-mfa` (admin + step-up), for a User who lost their second factor.
pub async fn reset_mfa(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    require_admin(&auth)?;
    require_step_up(&auth, state.step_up_window_ms)?;
    let id = UserId::from(id);
    if id == auth.user.id {
        return Err(ApiError::conflict(
            "Use your Account page to manage your own 2FA",
        ));
    }
    let (user, changed) = state
        .store
        .admin_reset_user_mfa(&id, &auth.user.id, now_ms())
        .await?;
    Ok(Json(json!({
        "user": admin_user_dto(&user, false),
        "changed": changed,
    })))
}

/// `GET /api/v1/users/directory` (any User): minimal identities for opt-in Grants.
pub async fn directory(State(state): State<AppState>, _auth: AuthUser) -> ApiResult<Json<Value>> {
    let users: Vec<User> = state
        .store
        .list_users()
        .await?
        .into_iter()
        .filter(|u| u.disabled_at.is_none())
        .collect();
    let agents: Vec<Value> = state
        .store
        .list_all_agents()
        .await?
        .into_iter()
        .filter(|a| a.disabled_at.is_none())
        .filter_map(|agent| {
            users
                .iter()
                .find(|u| u.id == agent.owner_user_id)
                .map(|owner| {
                    json!({
                        "id": agent.id,
                        "slug": agent.slug,
                        "display_name": agent.display_name,
                        "owner_username": owner.username,
                    })
                })
        })
        .collect();
    Ok(Json(json!({
        "users": users.iter().map(|u| json!({
            "id": u.id,
            "username": u.username,
            "display_name": u.display_name,
        })).collect::<Vec<_>>(),
        "agents": agents,
    })))
}

/// `GET /api/v1/users/invites` (admin).
pub async fn list_invites(State(state): State<AppState>, auth: AuthUser) -> ApiResult<Json<Value>> {
    require_admin(&auth)?;
    let invites = state.store.list_invites().await?;
    Ok(Json(
        json!({ "invites": invites.iter().map(invite_dto).collect::<Vec<_>>() }),
    ))
}

#[derive(Deserialize)]
pub struct CreateInviteBody {
    email: Option<String>,
    role: Option<String>,
    expires_in_hours: Option<i64>,
}

/// `POST /api/v1/users/invites` (admin + step-up). The token is returned exactly once.
pub async fn create_invite(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<CreateInviteBody>,
) -> ApiResult<Response> {
    require_admin(&auth)?;
    require_step_up(&auth, state.step_up_window_ms)?;
    let role = match body.role.as_deref() {
        None => UserRole::Member,
        Some(raw) => parse_role(raw)?,
    };
    let email = normalize_email(body.email)?;
    let hours = body
        .expires_in_hours
        .unwrap_or(DEFAULT_INVITE_HOURS)
        .clamp(1, MAX_INVITE_HOURS);
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let token = SecretString::new(format!(
        "{INVITE_TOKEN_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(secret)
    ));
    secret.fill(0);
    let now = now_ms();
    let invite = UserInvite {
        id: UserInviteId::new(),
        email,
        role,
        token_hash: invite_token_hash(token.expose_secret()),
        created_by_user_id: auth.user.id.clone(),
        accepted_by_user_id: None,
        expires_at: now + hours * 3_600_000,
        accepted_at: None,
        created_at: now,
    };
    state.store.create_invite(&invite).await?;
    state
        .audit(AuditRecord::InviteCreated { invite: &invite })
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "invite": invite_dto(&invite),
            "invite_token": token.expose_secret(),
        })),
    )
        .into_response())
}

/// `DELETE /api/v1/users/invites/{id}` (admin + step-up).
pub async fn delete_invite(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let id = UserInviteId::from(id);
    require_admin(&auth)?;
    require_step_up(&auth, state.step_up_window_ms)?;
    if !state.store.delete_invite(&id).await? {
        return Err(ApiError::not_found("Invite not found"));
    }
    state
        .audit(AuditRecord::InviteDeleted {
            actor: &auth.user.id,
            invite: &id,
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn normalize_email(email: Option<String>) -> ApiResult<Option<String>> {
    let Some(email) = email.map(|e| e.trim().to_owned()).filter(|e| !e.is_empty()) else {
        return Ok(None);
    };
    if email.len() > 254
        || email.chars().any(|c| c.is_whitespace() || c.is_control())
        || !email
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
    {
        return Err(ApiError::validation("email is not valid"));
    }
    Ok(Some(email))
}

#[derive(Deserialize)]
pub struct RegisterBody {
    invite_token: String,
    username: String,
    display_name: String,
    email: Option<String>,
    password: String,
}

/// `POST /api/v1/auth/register` (public): redeem a single-use invite.
pub async fn register(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<RegisterBody>,
) -> ApiResult<Response> {
    let invite_token = SecretString::new(body.invite_token);
    let password = SecretString::new(body.password);
    let username = body.username.trim().to_ascii_lowercase();
    let now_check = now_ms();
    state
        .auth_limiter
        .check_and_record(&format!("register:{username}"), now_check)?;
    validate_slug("username", &username)?;
    validate_password(&password)?;
    let display_name = body.display_name.trim().to_owned();
    if display_name.is_empty() || display_name.len() > 128 {
        return Err(ApiError::validation(
            "display_name must be 1-128 characters",
        ));
    }
    let email = normalize_email(body.email)?;
    if !invite_token
        .expose_secret()
        .starts_with(INVITE_TOKEN_PREFIX)
    {
        return Err(ApiError::unauthorized(
            "Invalid, used, or expired invite token",
        ));
    }
    let token_hash = invite_token_hash(invite_token.expose_secret());
    state.auth_limiter.check_and_record(
        &format!("register-tok:{}", hex::encode(&token_hash[..8])),
        now_check,
    )?;
    // Cheap pre-KDF invite verification so attackers cannot exhaust Argon2id CPU
    // with arbitrary usernames and bogus or email-mismatched invite tokens.
    let pending_invite = state
        .store
        .get_invite_by_token_hash(&token_hash)
        .await?
        .filter(|inv| inv.accepted_at.is_none() && inv.expires_at > now_check)
        .ok_or_else(|| ApiError::unauthorized("Invalid, used, or expired invite token"))?;
    let email = if let Some(bound_email) = pending_invite.email.as_deref() {
        if let Some(submitted) = email.as_deref()
            && !submitted.eq_ignore_ascii_case(bound_email)
        {
            return Err(ApiError::forbidden(
                "Invite is bound to a different email address",
            ));
        }
        Some(bound_email.to_owned())
    } else {
        email
    };
    let account_password = password.clone();
    let password_hash = {
        let _permit = state
            .kdf_semaphore
            .acquire()
            .await
            .map_err(|_| ApiError::internal())?;
        tokio::task::spawn_blocking(move || hash_password(&password))
            .await
            .map_err(|_| ApiError::internal())??
    };
    let now = now_ms();
    let user = User {
        id: UserId::new(),
        username,
        display_name,
        email,
        password_hash: Some(password_hash),
        // The stored role always comes from the invite.
        role: UserRole::Member,
        require_strong_auth: false,
        disabled_at: None,
        created_at: now,
        updated_at: now,
    };
    let vault = Vault {
        id: VaultId::new(),
        owner_user_id: user.id.clone(),
        slug: "personal".to_owned(),
        display_name: "Personal".to_owned(),
        lock_policy: VaultLockPolicy::AutoUnlock,
        auto_lock_seconds: None,
        kek_version: 1,
        unmatched_host_policy: UnmatchedHostPolicy::Deny,
        created_at: now,
        updated_at: now,
    };
    let vault_key = Key256::generate();
    let wrapper = VaultKeyWrapper {
        id: VaultKeyWrapperId::new(),
        vault_id: vault.id.clone(),
        user_id: None,
        wrapper_kind: WrapperKind::HostSealed,
        suite_id: CryptoSuiteId::HostSealedXChaCha20Poly1305V1,
        kek_version: 1,
        kdf_params_json: None,
        wrapped_vk: wrap_vault_key_with_host_key(&state.host_key, &vault.id, 1, &vault_key)?,
        created_at: now,
    };
    let invite = state
        .store
        .accept_invite_and_create_user(&token_hash, &user, &vault, &wrapper, now)
        .await
        .map_err(|error| match error {
            MastError::Unauthorized(_) => {
                ApiError::unauthorized("Invalid, used, or expired invite token")
            }
            other => other.into(),
        })?;
    let user = UserRepo::get_user_by_id(&*state.store, &user.id)
        .await?
        .ok_or_else(ApiError::internal)?;
    state.keyring.unlock(&vault, vault_key);
    crate::routes::auth::ensure_user_pq_key_blocking(&state, &user.id, &account_password).await?;
    let signed_in = create_session(&state, &user, "password").await?;
    state
        .audit(AuditRecord::UserRegistered {
            user: &user,
            vault: &vault.id,
            invite: &invite.id,
        })
        .await?;
    let vault = vault_dto(&state, &vault, &user.id).await?;
    Ok((
        StatusCode::CREATED,
        set_cookie_headers(signed_in.cookie),
        Json(json!({ "user": user_dto(&user), "default_vault": vault })),
    )
        .into_response())
}
