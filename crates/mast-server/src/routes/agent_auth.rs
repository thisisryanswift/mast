//! Agent-plane authentication and target resolution shared by `/mcp`, `/proxy`,
//! and the Agent-facing `/api/v1/services/{id}/...` endpoints.
//!
//! Every Agent request is authenticated fail-closed with an opaque `mast_ag_...`
//! Bearer token; failures return `401` and append an `auth.denied` Audit Event.
//! Cross-user targets are opt-in: they resolve only when the Agent holds an active
//! Grant issued by the Vault owner, and are otherwise indistinguishable from a
//! missing Service (`404`, no notifications, no metadata).

use http::HeaderMap;
use http::header::AUTHORIZATION;
use mast_core::*;
use mast_crypto::{parse_agent_token_prefix, verify_agent_token};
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
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let token = values
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| SecretString::new(token.trim()));
    let duplicate = values.next().is_some();
    let (reason, agent_id) = match token.filter(|_| !duplicate) {
        None => ("missing or malformed bearer token", None),
        Some(token) => match parse_agent_token_prefix(token.expose_secret()) {
            None => ("malformed agent token", None),
            Some(prefix) => match state.store.get_agent_token_by_prefix(&prefix).await? {
                None => ("unknown agent token", None),
                Some(row) if !verify_agent_token(token.expose_secret(), &row.token_hash) => {
                    ("invalid agent token", None)
                }
                Some(row) if row.revoked_at.is_some() => {
                    ("revoked agent token", Some(row.agent_id))
                }
                Some(row) if row.expires_at.is_some_and(|e| e <= now) => {
                    ("expired agent token", Some(row.agent_id))
                }
                Some(row) => match state.store.get_agent_by_id(&row.agent_id).await? {
                    Some(agent) if agent.disabled_at.is_none() => {
                        state
                            .store
                            .touch_agent_token_last_used(&row.id, now)
                            .await?;
                        return Ok(agent);
                    }
                    _ => ("agent disabled or missing", Some(row.agent_id)),
                },
            },
        },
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
    Err(ApiError::unauthorized("Valid Agent token required"))
}

/// The Agent's active Grant on `service`, issued by the owner of `vault`.
pub async fn active_grant(
    state: &AppState,
    agent: &Agent,
    vault: &Vault,
    service: &Service,
    now: i64,
) -> ApiResult<Option<Grant>> {
    let Some(grant) = state
        .store
        .get_grant_by_agent_and_service(&agent.id, &service.id)
        .await?
        .filter(|grant| {
            grant.revoked_at.is_none()
                && grant.expires_at.is_none_or(|e| e > now)
                && service.vault_id == vault.id
        })
    else {
        return Ok(None);
    };
    Ok(granter_authorized(state, &grant, vault, agent)
        .await?
        .then_some(grant))
}

/// A Grant only counts while its granter is entitled to it (ADR-0006): the Vault's
/// owning User, a current `owner`/`editor`, or a current `member` granting their own
/// Agent. Removing or demoting a member silently disables the Grants they made.
pub async fn granter_authorized(
    state: &AppState,
    grant: &Grant,
    vault: &Vault,
    agent: &Agent,
) -> ApiResult<bool> {
    use mast_store::VaultMemberRepo;
    if grant.agent_id != agent.id {
        return Ok(false);
    }
    if grant.granted_by_user_id == vault.owner_user_id {
        return Ok(true);
    }
    Ok(state
        .store
        .get_vault_member(&vault.id, &grant.granted_by_user_id)
        .await?
        .is_some_and(|member| {
            member.role.can_grant_any_agent() || agent.owner_user_id == grant.granted_by_user_id
        }))
}

/// A `/mcp/...` or `/proxy/...` target: optional owner username, Vault slug, Service slug.
pub struct AgentTarget<'a> {
    pub username: Option<&'a str>,
    pub vault: &'a str,
    pub service: &'a str,
}

/// Resolves a Vault + Service for an authenticated Agent.
///
/// - `/u/{username}/{vault}/{service}`: the named User's Vault.
/// - `/{vault}/{service}`: the Agent owner's Vault first, else a globally unique slug.
///
/// A Service in another User's Vault resolves only with an active opt-in Grant;
/// otherwise the result is a silent `404` identical to a missing Service.
pub async fn resolve_agent_target(
    state: &AppState,
    agent: &Agent,
    target: &AgentTarget<'_>,
    not_found_message: &'static str,
    now: i64,
) -> ApiResult<(Vault, Service)> {
    let not_found = || ApiError::not_found(not_found_message);
    let (vault, service) = match target.username {
        Some(username) => {
            let user = state
                .store
                .get_user_by_username(username)
                .await?
                .filter(|user| user.disabled_at.is_none())
                .ok_or_else(not_found)?;
            let vault = state
                .store
                .get_vault_by_owner_slug(&user.id, target.vault)
                .await?
                .ok_or_else(not_found)?;
            let service = state
                .store
                .get_service_by_vault_slug(&vault.id, target.service)
                .await?
                .ok_or_else(not_found)?;
            (vault, service)
        }
        None => {
            // Try the Agent owner's own Vault first.
            let owned_match = match state
                .store
                .get_vault_by_owner_slug(&agent.owner_user_id, target.vault)
                .await?
            {
                Some(vault) => state
                    .store
                    .get_service_by_vault_slug(&vault.id, target.service)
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
                    if grant.revoked_at.is_some() || grant.expires_at.is_some_and(|exp| exp <= now)
                    {
                        continue;
                    }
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
                        && granter_authorized(state, &grant, &vault, agent).await?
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
        && active_grant(state, agent, &vault, &service, now)
            .await?
            .is_none()
    {
        return Err(not_found());
    }
    Ok((vault, service))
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
    let grant = active_grant(state, agent, &vault, &service, now)
        .await?
        .ok_or_else(not_found)?;
    Ok((vault, service, grant))
}
