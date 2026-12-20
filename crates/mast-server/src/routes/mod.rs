//! HTTP route handlers for the management API, OAuth callback, and MCP gateway.

pub mod agent_auth;
pub mod agents;
pub mod approvals;
pub mod audit;
pub mod auth;
pub mod bundles;
pub mod grants;
pub mod mcp;
pub mod notifications;
pub mod oauth_as;
pub mod oidc;
pub mod passkeys;
pub mod proxy;
pub mod services;
pub mod ssh;
pub mod users;
pub mod vaults;

use axum::extract::{FromRequest, Request};
use mast_core::*;
use mast_store::{AgentRepo, GrantRepo, ServiceRepo, VaultRepo};
use serde::Deserialize;
use serde::de::{DeserializeOwned, Deserializer};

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
            .map_err(|_| ApiError::validation("Could not read request body"))?;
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

pub async fn owned_vault(state: &AppState, auth: &AuthUser, id: &str) -> ApiResult<Vault> {
    state
        .store
        .get_vault_by_id(&VaultId::from(id))
        .await?
        .filter(|vault| vault.owner_user_id == auth.user.id)
        .ok_or_else(|| ApiError::not_found("Vault not found"))
}

pub async fn owned_service(
    state: &AppState,
    auth: &AuthUser,
    id: &str,
) -> ApiResult<(Vault, Service)> {
    let service = state
        .store
        .get_service_by_id(&ServiceId::from(id))
        .await?
        .ok_or_else(|| ApiError::not_found("Service not found"))?;
    let vault = owned_vault(state, auth, service.vault_id.as_str())
        .await
        .map_err(|_| ApiError::not_found("Service not found"))?;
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

/// A Grant the User controls: its Service's Vault is owned by the User.
pub async fn owned_grant(state: &AppState, auth: &AuthUser, id: &str) -> ApiResult<Grant> {
    let grant = state
        .store
        .get_grant_by_id(&GrantId::from(id))
        .await?
        .ok_or_else(|| ApiError::not_found("Grant not found"))?;
    owned_service(state, auth, grant.service_id.as_str())
        .await
        .map_err(|_| ApiError::not_found("Grant not found"))?;
    Ok(grant)
}
