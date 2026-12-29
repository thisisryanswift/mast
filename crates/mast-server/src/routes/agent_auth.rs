//! Agent-plane authentication and target resolution shared by `/mcp`, `/proxy`,
//! and the Agent-facing `/api/v1/services/{id}/...` endpoints.
//!
//! Every Agent request is authenticated fail-closed with an opaque `mast_ag_...`
//! Bearer token; failures return `401` and append an `auth.denied` Audit Event.
//! Cross-user targets are opt-in: they resolve only when the Agent holds an active
//! Grant issued by the Vault owner, and are otherwise indistinguishable from a
//! missing Service (`404`, no notifications, no metadata).

use std::collections::HashMap;

use http::HeaderMap;
use http::header::AUTHORIZATION;
use mast_access::agent::{
    TokenDenial, VerifiedAgent, active_grant, bearer_token, grant_is_effective, verify_token,
};
use mast_core::*;
use mast_store::{AgentRepo, AuditRepo, GrantRepo, ServiceRepo, UserRepo, VaultRepo};
use serde_json::json;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// True when the request carries an `Authorization: Bearer ...` header.
pub fn has_bearer(headers: &HeaderMap) -> bool {
    headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
}

/// Fail-closed opaque token check (architecture §4.2). Brokers re-verify.
pub async fn authenticate_agent(
    state: &AppState,
    headers: &HeaderMap,
    path: &str,
    now: i64,
) -> ApiResult<Agent> {
    let verified = match bearer_token(headers) {
        Some(token) => verify_token(&*state.store, token.expose_secret(), now).await?,
        None => Err(TokenDenial {
            reason: "missing or malformed bearer token",
            agent_id: None,
        }),
    };
    let TokenDenial { reason, agent_id } = match verified {
        Ok(VerifiedAgent { agent, token_id }) => {
            state
                .store
                .touch_agent_token_last_used(&token_id, now)
                .await?;
            return Ok(agent);
        }
        Err(denial) => denial,
    };
    let owner = match &agent_id {
        Some(id) => state
            .store
            .get_agent_by_id(id)
            .await?
            .map(|a| a.owner_user_id),
        None => None,
    };
    state
        .store
        .append_audit_event(NewAuditEvent {
            id: AuditEventId::new(),
            occurred_at: now,
            event_type: "auth.denied".into(),
            actor_kind: ActorKind::Agent,
            actor_id: agent_id.map(|id| id.to_string()),
            owner_user_id: owner,
            vault_id: None,
            service_id: None,
            credential_id: None,
            capability: None,
            decision: AuditDecision::Deny,
            reason: reason.into(),
            sanitized_meta_json: json!({ "path": path }).to_string(),
        })
        .await?;
    Err(ApiError::agent_unauthorized())
}

/// The part of the Agent plane an endpoint belongs to.
#[derive(Clone, Copy)]
pub enum Plane {
    Mcp,
    Proxy,
}

/// The address of a Service for Agents: `/{plane}/{vault}/{service}`, or
/// `/{plane}/u/{username}/{vault}/{service}` for one in the named User's Vault.
pub struct AgentEndpoint {
    plane: Plane,
    username: Option<String>,
    vault: String,
    service: String,
}

impl AgentEndpoint {
    /// From the parameters of a matched route: `vault`, `service` and optionally `username`.
    pub fn from_params(plane: Plane, params: &HashMap<String, String>) -> ApiResult<Self> {
        let (Some(vault), Some(service)) = (params.get("vault"), params.get("service")) else {
            return Err(plane.not_found());
        };
        Ok(Self {
            plane,
            username: params.get("username").cloned(),
            vault: vault.clone(),
            service: service.clone(),
        })
    }

    pub fn names_user(&self) -> bool {
        self.username.is_some()
    }

    /// The address without a transport suffix or upstream path. Audit Events name it, and
    /// MCP clients are told to use it.
    pub fn path(&self) -> String {
        let plane = match self.plane {
            Plane::Mcp => "mcp",
            Plane::Proxy => "proxy",
        };
        let (vault, service) = (&self.vault, &self.service);
        match &self.username {
            Some(user) => format!("/{plane}/u/{user}/{vault}/{service}"),
            None => format!("/{plane}/{vault}/{service}"),
        }
    }

    /// Authenticates the caller, then finds the Service this address means to that Agent.
    /// Nothing is looked up for a caller without a valid token.
    pub async fn admit(
        &self,
        state: &AppState,
        headers: &HeaderMap,
        now: i64,
    ) -> ApiResult<(Agent, Service)> {
        let agent = authenticate_agent(state, headers, &self.path(), now).await?;
        let service = resolve(state, &agent, self, now).await?;
        Ok((agent, service))
    }
}

impl Plane {
    fn not_found(self) -> ApiError {
        ApiError::not_found(match self {
            Self::Mcp => "MCP service not found",
            Self::Proxy => "Proxy service not found",
        })
    }
}

/// Without a username, the Agent owner's own Vault comes first, else a Service the Agent
/// holds a Grant for, if only one matches.
///
/// A Service in another User's Vault resolves only with an active opt-in Grant;
/// otherwise the result is a silent `404` identical to a missing Service.
async fn resolve(
    state: &AppState,
    agent: &Agent,
    target: &AgentEndpoint,
    now: i64,
) -> ApiResult<Service> {
    let not_found = || target.plane.not_found();
    let (vault, service) = match target.username.as_deref() {
        Some(username) => {
            let user = state
                .store
                .get_user_by_username(username)
                .await?
                .filter(|user| user.disabled_at.is_none())
                .ok_or_else(not_found)?;
            let vault = state
                .store
                .get_vault_by_owner_slug(&user.id, &target.vault)
                .await?
                .ok_or_else(not_found)?;
            let service = state
                .store
                .get_service_by_vault_slug(&vault.id, &target.service)
                .await?
                .ok_or_else(not_found)?;
            (vault, service)
        }
        None => {
            // Try the Agent owner's own Vault first.
            let owned_match = match state
                .store
                .get_vault_by_owner_slug(&agent.owner_user_id, &target.vault)
                .await?
            {
                Some(vault) => state
                    .store
                    .get_service_by_vault_slug(&vault.id, &target.service)
                    .await?
                    .map(|service| (vault, service)),
                None => None,
            };
            if let Some(found) = owned_match {
                found
            } else {
                // Fall back ONLY to Services where this Agent already holds an
                // active Grant; never return 409 Conflict (which leaks foreign slugs).
                let grants = state
                    .store
                    .list_grants_for_user(
                        &agent.owner_user_id,
                        &mast_store::GrantListFilter {
                            agent_id: Some(agent.id.clone()),
                            service_id: None,
                            vault_id: None,
                        },
                    )
                    .await?;
                let mut matches = Vec::new();
                for grant in grants {
                    let Some(service) = state.store.get_service_by_id(&grant.service_id).await?
                    else {
                        continue;
                    };
                    if service.slug != target.service {
                        continue;
                    }
                    let Some(vault) = state.store.get_vault_by_id(&service.vault_id).await? else {
                        continue;
                    };
                    if vault.slug == target.vault
                        && grant_is_effective(&*state.store, &grant, agent, &vault, &service, now)
                            .await?
                    {
                        matches.push((vault, service));
                    }
                }
                if matches.len() == 1 {
                    matches.remove(0)
                } else {
                    return Err(not_found());
                }
            }
        }
    };
    if vault.owner_user_id != agent.owner_user_id
        && active_grant(&*state.store, agent, &vault, &service, now)
            .await?
            .is_none()
    {
        return Err(not_found());
    }
    Ok(service)
}

/// Resolves a Service by ID for an Agent that must hold an active Grant on it
/// (silent `404` otherwise, regardless of who owns the Service).
pub async fn granted_service_by_id(
    state: &AppState,
    agent: &Agent,
    service_id: &str,
    now: i64,
) -> ApiResult<(Vault, Service, Grant)> {
    let not_found = || ApiError::not_found("Service not found");
    let service = state
        .store
        .get_service_by_id(&ServiceId::from(service_id))
        .await?
        .ok_or_else(not_found)?;
    let vault = state
        .store
        .get_vault_by_id(&service.vault_id)
        .await?
        .ok_or_else(not_found)?;
    let grant = active_grant(&*state.store, agent, &vault, &service, now)
        .await?
        .ok_or_else(not_found)?;
    Ok((vault, service, grant))
}
