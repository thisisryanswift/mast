//! Agent token authentication and Agent → Service authorization.

use http::HeaderMap;
use http::header::AUTHORIZATION;
use mast_core::{
    Agent, AgentId, AgentTokenAttribution, AgentTokenId, Grant, MastResult, SecretString, Service,
    UserId, Vault,
};
use mast_crypto::{parse_agent_token_prefix, verify_agent_token};
use mast_store::Store;

/// An enabled Agent of an enabled User, authenticated by a current token.
///
/// Both direct opaque `mast_ag_...` tokens and inbound OAuth 2.1 access tokens minted by
/// `/oauth2/token` resolve a row in `agent_tokens`, so `token_id`, `token_prefix`, and
/// `token_label` are always populated without ever carrying raw token secrets or hashes.
#[derive(Clone, Debug)]
pub struct VerifiedAgent {
    pub agent: Agent,
    pub token_id: AgentTokenId,
    pub token_prefix: String,
    pub token_label: String,
}

impl VerifiedAgent {
    pub fn token_attribution(&self) -> AgentTokenAttribution {
        AgentTokenAttribution {
            token_id: self.token_id.clone(),
            token_prefix: self.token_prefix.clone(),
            token_label: self.token_label.clone(),
        }
    }
}

/// Why a token was refused. For Audit Events only: never tell the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenDenial {
    pub reason: &'static str,
    /// Set only once the full token matched, so a guessed prefix identifies no Agent.
    pub agent_id: Option<AgentId>,
    /// Set only once the full token matched, so a guessed prefix identifies no Agent token.
    pub token: Option<AgentTokenAttribution>,
}

/// The token of the request's only `Authorization: Bearer` header. Repeated headers are
/// refused because another parser could pick a different one.
pub fn bearer_token(headers: &HeaderMap) -> Option<SecretString> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let (scheme, token) = values.next()?.to_str().ok()?.split_once(' ')?;
    (values.next().is_none() && scheme.eq_ignore_ascii_case("bearer"))
        .then(|| SecretString::new(token.trim()))
}

/// Authenticates an opaque `mast_ag_...` token (architecture §4.2): it must match a
/// stored hash, be neither revoked nor expired, and belong to an enabled Agent of an
/// enabled User.
pub async fn verify_token<S: Store + ?Sized>(
    store: &S,
    token: &str,
    now_ms: i64,
) -> MastResult<Result<VerifiedAgent, TokenDenial>> {
    let deny = |reason, agent_id, token| {
        Ok(Err(TokenDenial {
            reason,
            agent_id,
            token,
        }))
    };
    let Some(prefix) = parse_agent_token_prefix(token) else {
        return deny("malformed agent token", None, None);
    };
    let Some(row) = store.get_agent_token_by_prefix(&prefix).await? else {
        return deny("unknown agent token", None, None);
    };
    if !verify_agent_token(token, &row.token_hash) {
        return deny("invalid agent token", None, None);
    }
    let attr = row.attribution();
    if row.revoked_at.is_some() {
        return deny("revoked agent token", Some(row.agent_id), Some(attr));
    }
    if row.expires_at.is_some_and(|expiry| expiry <= now_ms) {
        return deny("expired agent token", Some(row.agent_id), Some(attr));
    }
    let agent = store.get_agent_by_id(&row.agent_id).await?;
    let Some(agent) = agent.filter(|agent| agent.disabled_at.is_none()) else {
        return deny("agent disabled or missing", Some(row.agent_id), Some(attr));
    };
    if !user_is_enabled(store, &agent.owner_user_id).await? {
        return deny(
            "agent owner disabled or missing",
            Some(row.agent_id),
            Some(attr),
        );
    }
    Ok(Ok(VerifiedAgent {
        agent,
        token_id: row.id,
        token_prefix: row.token_prefix,
        token_label: row.label,
    }))
}

async fn user_is_enabled<S: Store + ?Sized>(store: &S, id: &UserId) -> MastResult<bool> {
    let user = store.get_user_by_id(id).await?;
    Ok(user.is_some_and(|user| user.disabled_at.is_none()))
}

/// Whether `grant` currently entitles `agent` to `service` in `vault`: it belongs to
/// them, the Agent and its owner are enabled, the Grant is neither revoked nor expired, and its
/// granter is enabled and still entitled to it.
pub async fn grant_is_effective<S: Store + ?Sized>(
    store: &S,
    grant: &Grant,
    agent: &Agent,
    vault: &Vault,
    service: &Service,
    now_ms: i64,
) -> MastResult<bool> {
    Ok(grant.agent_id == agent.id
        && grant.service_id == service.id
        && service.vault_id == vault.id
        && agent.disabled_at.is_none()
        && grant.revoked_at.is_none()
        && grant.expires_at.is_none_or(|expiry| expiry > now_ms)
        && user_is_enabled(store, &agent.owner_user_id).await?
        && granter_is_authorized(store, grant, agent, vault).await?)
}

/// ADR-0006 Grant entitlement: a Grant remains effective ONLY while its granter
/// (`grant.granted_by_user_id`) is enabled and still holds a live membership in
/// `vault_members` entitling them to grant that Agent:
/// - `owner` or `editor`: may grant any Agent
/// - `member`: may grant only their own Agents (`agent.owner_user_id == granter`)
///
/// Removed or demoted founders/members immediately lose Grant authority. Disabled Users keep
/// their memberships, so their Grants work again once they are re-enabled.
async fn granter_is_authorized<S: Store + ?Sized>(
    store: &S,
    grant: &Grant,
    agent: &Agent,
    vault: &Vault,
) -> MastResult<bool> {
    Ok(store
        .get_vault_member(&vault.id, &grant.granted_by_user_id)
        .await?
        .is_some_and(|member| {
            member.role.can_grant_any_agent() || agent.owner_user_id == grant.granted_by_user_id
        })
        && user_is_enabled(store, &grant.granted_by_user_id).await?)
}

/// The Agent's effective Grant on `service`, whether or not the Service is enabled. This
/// decides what the Agent may know exists; use [`authorize_service`] before acting on it.
pub async fn active_grant<S: Store + ?Sized>(
    store: &S,
    agent: &Agent,
    vault: &Vault,
    service: &Service,
    now_ms: i64,
) -> MastResult<Option<Grant>> {
    let Some(grant) = store
        .get_grant_by_agent_and_service(&agent.id, &service.id)
        .await?
    else {
        return Ok(None);
    };
    Ok(
        grant_is_effective(store, &grant, agent, vault, service, now_ms)
            .await?
            .then_some(grant),
    )
}

/// The Grant that lets the Agent use `service` now: [`active_grant`] on an enabled
/// Service. Policy Rules still apply to the individual call.
pub async fn authorize_service<S: Store + ?Sized>(
    store: &S,
    agent: &Agent,
    vault: &Vault,
    service: &Service,
    now_ms: i64,
) -> MastResult<Option<Grant>> {
    if !service.enabled {
        return Ok(None);
    }
    active_grant(store, agent, vault, service, now_ms).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token_of(values: &[&str]) -> Option<String> {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(AUTHORIZATION, value.parse().unwrap());
        }
        bearer_token(&headers).map(|token| token.expose_secret().to_owned())
    }

    #[test]
    fn only_a_single_bearer_header_carries_a_token() {
        assert_eq!(token_of(&["Bearer abc"]).as_deref(), Some("abc"));
        assert_eq!(token_of(&["bearer  abc "]).as_deref(), Some("abc"));
        assert_eq!(token_of(&[]), None);
        assert_eq!(token_of(&["abc"]), None);
        assert_eq!(token_of(&["Basic abc"]), None);
        assert_eq!(token_of(&["Bearer abc", "Bearer abc"]), None);
        assert_eq!(token_of(&["Bearer abc", "Basic abc"]), None);
    }
}
