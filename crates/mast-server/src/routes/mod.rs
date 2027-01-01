//! HTTP route handlers for the management API, OAuth callback, and MCP gateway.

pub mod agent_auth;
pub mod agents;
pub mod approvals;
pub mod audit;
pub mod auth;
pub mod bundles;
pub mod cli_login;
pub mod grants;
pub mod mcp;
pub mod mfa;
pub mod notifications;
pub mod oauth_as;
pub mod oidc;
pub mod passkeys;
pub mod presets;
pub mod proxy;
pub mod services;
pub mod ssh;
pub mod users;
pub mod vaults;

use std::marker::PhantomData;

use axum::extract::{FromRequest, Request};
use mast_core::*;
use mast_store::{AgentRepo, GrantRepo, ServiceRepo, VaultMemberRepo, VaultRepo};
use serde::Deserialize;
use serde::de::value::MapAccessDeserializer;
use serde::de::{DeserializeOwned, Deserializer, MapAccess, Visitor};

use crate::auth::AuthUser;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// JSON body extractor whose rejections use the API error envelope.
pub struct ApiJson<T>(pub T);

impl<T: DeserializeOwned, S: Send + Sync> FromRequest<S> for ApiJson<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> ApiResult<Self> {
        let bytes = axum::body::Bytes::from_request(req, state)
            .await
            .map_err(|rejection| {
                ApiError::validation(
                    if rejection.status() == http::StatusCode::PAYLOAD_TOO_LARGE {
                        "Request body is too large"
                    } else {
                        "Could not read request body"
                    },
                )
            })?;
        let bytes: &[u8] = if bytes.iter().all(u8::is_ascii_whitespace) {
            b"{}"
        } else {
            &bytes
        };
        serde_json::from_slice(bytes)
            .map(ApiJson)
            .map_err(|e| ApiError::validation(format!("Invalid JSON body: {}", sanitize_serde(&e))))
    }
}

/// serde errors can echo input fragments; keep only the category + position.
fn sanitize_serde(error: &serde_json::Error) -> String {
    let message = error.to_string();
    if message.starts_with("missing field")
        || message.starts_with("unknown variant")
        || message.starts_with("unknown field")
    {
        // These name schema fields/variants, not user-supplied values.
        return message
            .split(" at line")
            .next()
            .unwrap_or("invalid")
            .to_owned();
    }
    format!(
        "{:?} error at line {} column {}",
        error.classify(),
        error.line(),
        error.column()
    )
}

/// Distinguishes an absent field (`None`) from an explicit `null` (`Some(None)`).
pub fn double_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Deserializes an optional field where an explicit `null` is invalid instead of omitted.
pub fn non_null<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// A `T` that is written as a JSON object. Derived structs also accept an array of their fields
/// in order, which this refuses.
pub struct JsonObject<T>(pub T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for JsonObject<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectOf<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectOf<T> {
            type Value = T;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map))
            }
        }

        let object = deserializer.deserialize_map(ObjectOf(PhantomData))?;
        Ok(Self(object))
    }
}

/// Resolves a Vault the caller holds a Vault Membership on, with the caller's role.
/// Non-members get a silent `404` (indistinguishable from a missing Vault).
pub async fn vault_with_role(
    state: &AppState,
    auth: &AuthUser,
    id: &str,
) -> ApiResult<(Vault, VaultMemberRole)> {
    let not_found = || ApiError::not_found("Vault not found");
    let vault = state
        .store
        .get_vault_by_id(&VaultId::from(id))
        .await?
        .ok_or_else(not_found)?;
    let member = state
        .store
        .get_vault_member(&vault.id, &auth.user.id)
        .await?
        .ok_or_else(not_found)?;
    Ok((vault, member.role))
}

/// The caller's role on `vault`, if any.
pub async fn role_on_vault(
    state: &AppState,
    user_id: &UserId,
    vault_id: &VaultId,
) -> ApiResult<Option<VaultMemberRole>> {
    Ok(state
        .store
        .get_vault_member(vault_id, user_id)
        .await?
        .map(|m| m.role))
}

fn require_role(
    role: VaultMemberRole,
    allowed: fn(VaultMemberRole) -> bool,
    what: &str,
) -> ApiResult<()> {
    if allowed(role) {
        Ok(())
    } else {
        Err(ApiError::forbidden(format!("Vault {what} role required")))
    }
}

/// Any Vault Membership (`owner`, `editor`, or `member`).
pub async fn require_vault_member(
    state: &AppState,
    auth: &AuthUser,
    id: &str,
) -> ApiResult<(Vault, VaultMemberRole)> {
    vault_with_role(state, auth, id).await
}

/// `owner` or `editor`; other members get `403`.
pub async fn require_vault_editor(state: &AppState, auth: &AuthUser, id: &str) -> ApiResult<Vault> {
    let (vault, role) = vault_with_role(state, auth, id).await?;
    require_role(role, VaultMemberRole::can_edit_services, "owner or editor")?;
    Ok(vault)
}

/// `owner` only; other members get `403`.
pub async fn require_vault_owner(state: &AppState, auth: &AuthUser, id: &str) -> ApiResult<Vault> {
    let (vault, role) = vault_with_role(state, auth, id).await?;
    require_role(role, VaultMemberRole::can_manage_members, "owner")?;
    Ok(vault)
}

/// Resolves a Service in a Vault the caller is a member of, with the caller's role.
pub async fn service_with_role(
    state: &AppState,
    auth: &AuthUser,
    id: &str,
) -> ApiResult<(Vault, Service, VaultMemberRole)> {
    let service = state
        .store
        .get_service_by_id(&ServiceId::from(id))
        .await?
        .ok_or_else(|| ApiError::not_found("Service not found"))?;
    let (vault, role) = vault_with_role(state, auth, service.vault_id.as_str())
        .await
        .map_err(|_| ApiError::not_found("Service not found"))?;
    Ok((vault, service, role))
}

/// A Service visible to any member of its Vault.
pub async fn member_service(
    state: &AppState,
    auth: &AuthUser,
    id: &str,
) -> ApiResult<(Vault, Service)> {
    let (vault, service, _) = service_with_role(state, auth, id).await?;
    Ok((vault, service))
}

/// A Service the caller may modify (`owner` or `editor` of its Vault).
pub async fn editable_service(
    state: &AppState,
    auth: &AuthUser,
    id: &str,
) -> ApiResult<(Vault, Service)> {
    let (vault, service, role) = service_with_role(state, auth, id).await?;
    require_role(role, VaultMemberRole::can_edit_services, "owner or editor")?;
    Ok((vault, service))
}

pub async fn owned_agent(state: &AppState, auth: &AuthUser, id: &str) -> ApiResult<Agent> {
    state
        .store
        .get_agent_by_id(&AgentId::from(id))
        .await?
        .filter(|agent| agent.owner_user_id == auth.user.id)
        .ok_or_else(|| ApiError::not_found("Agent not found"))
}

/// ADR-0006 Grant management rule: `owner`/`editor` of the Service's Vault may manage
/// Grants for any Agent; a plain `member` only for Agents they own themselves.
pub fn can_manage_grant_for(role: VaultMemberRole, agent: &Agent, user: &UserId) -> bool {
    role.can_grant_any_agent() || &agent.owner_user_id == user
}

/// A plain `member` may never override, rewrite rules on, or un-revoke a Grant authored by
/// an `owner` or `editor`.
pub fn can_modify_grant(role: VaultMemberRole, grant: &Grant, user: &UserId) -> bool {
    role.can_grant_any_agent() || &grant.granted_by_user_id == user
}

/// A Grant the caller may manage (see [`can_manage_grant_for`]). Grants the caller
/// cannot see at all yield `404`; visible-but-unmanageable ones yield `403`.
pub async fn manageable_grant(
    state: &AppState,
    auth: &AuthUser,
    id: &str,
) -> ApiResult<(Vault, Grant)> {
    let not_found = || ApiError::not_found("Grant not found");
    let grant = state
        .store
        .get_grant_by_id(&GrantId::from(id))
        .await?
        .ok_or_else(not_found)?;
    let (vault, _, role) = service_with_role(state, auth, grant.service_id.as_str())
        .await
        .map_err(|_| not_found())?;
    let agent = state
        .store
        .get_agent_by_id(&grant.agent_id)
        .await?
        .ok_or_else(not_found)?;
    if !can_manage_grant_for(role, &agent, &auth.user.id) {
        return Err(ApiError::forbidden(
            "Vault members may only manage Grants for their own Agents",
        ));
    }
    if !can_modify_grant(role, &grant, &auth.user.id) {
        return Err(ApiError::forbidden(
            "Vault members may not modify Grants created by a Vault owner or editor",
        ));
    }
    Ok((vault, grant))
}
