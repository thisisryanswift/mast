//! Who is calling, and which Service their Grant lets them use.

use http::HeaderMap;
use mast_access::agent::{VerifiedAgent, active_grant, bearer_token, verify_token};
use mast_core::*;
use mast_crypto::VaultKeyRing;
use mast_store::Store;

use super::{McpGateway, McpHttpRequest};

#[derive(Clone)]
pub(super) struct CallAccess {
    /// The token the request was authenticated with.
    pub(super) token: AgentTokenAttribution,
    pub(super) agent: Agent,
    pub(super) service: Service,
    pub(super) vault: Vault,
    pub(super) grant: Grant,
}

impl CallAccess {
    /// Whom Audit Events about the request are attributed to.
    pub(super) fn target(&self) -> CallTarget<'_> {
        CallTarget {
            agent: &self.agent,
            token: Some(&self.token),
            vault: &self.vault,
            service: &self.service,
        }
    }
}

impl<S: Store + ?Sized + 'static> McpGateway<S> {
    pub(crate) async fn authenticate_agent(
        &self,
        headers: &HeaderMap,
        now_ms: i64,
    ) -> MastResult<VerifiedAgent> {
        let token = bearer_token(headers).ok_or_else(unauthorized)?;
        verify_token(&*self.store, token.expose_secret(), now_ms)
            .await?
            .map_err(|_| unauthorized())
    }

    /// The enabled MCP Service `service_id` and the Agent's Grant to use it, from current rows.
    pub(crate) async fn granted_service(
        &self,
        agent_id: &AgentId,
        service_id: &ServiceId,
        now_ms: i64,
    ) -> MastResult<Option<(Service, Grant)>> {
        let found = current_grant(&*self.store, agent_id, service_id, now_ms, true).await?;
        Ok(found.filter(|(service, _)| service.enabled))
    }

    /// Only an Agent with an active Grant learns that the Service is disabled.
    pub(super) async fn authorize(&self, req: &McpHttpRequest) -> MastResult<CallAccess> {
        let now_ms = req.now_ms;
        let verified = self.authenticate_agent(&req.headers, now_ms).await?;
        let token = verified.token_attribution();
        let agent = verified.agent;
        let service = self
            .store
            .get_service_by_id(&req.service_id)
            .await?
            .ok_or_else(|| MastError::NotFound("Service".into()))?;
        require_mcp(&service)?;
        let vault = self
            .store
            .get_vault_by_id(&service.vault_id)
            .await?
            .ok_or_else(|| MastError::NotFound("Vault".into()))?;
        let grant = active_grant(&*self.store, &agent, &vault, &service, now_ms)
            .await?
            .ok_or_else(|| MastError::Forbidden("No active Grant".into()))?;
        if let Err(err) = require_enabled(&service) {
            let target = CallTarget {
                agent: &agent,
                token: Some(&token),
                vault: &vault,
                service: &service,
            };
            self.store
                .append_audit_event(AuditRecord::McpServiceDisabled { target }.at(now_ms))
                .await?;
            return Err(err);
        }
        Ok(CallAccess {
            token,
            agent,
            service,
            vault,
            grant,
        })
    }
}

pub(super) fn unauthorized() -> MastError {
    MastError::Unauthorized("Valid Agent token required".into())
}

impl CallAccess {
    /// Fails unless everything this access was granted on still holds, for work that goes on
    /// after the request was authorized. Returns the current rows.
    ///
    /// Never extends the Vault's idle timer: neither a refused check nor traffic that only
    /// the upstream causes may keep a Vault unlocked.
    pub(super) async fn recheck<S: Store + ?Sized>(
        &self,
        store: &S,
        keyring: &VaultKeyRing,
        now_ms: i64,
    ) -> MastResult<(Service, Grant)> {
        store
            .get_agent_token_by_id(&self.token.token_id)
            .await?
            .filter(|token| {
                token.agent_id == self.agent.id
                    && token.revoked_at.is_none()
                    && token.expires_at.is_none_or(|expiry| expiry > now_ms)
            })
            .ok_or_else(unauthorized)?;
        let (service, grant) =
            current_grant(store, &self.agent.id, &self.service.id, now_ms, false)
                .await?
                .filter(|(_, grant)| grant.id == self.grant.id)
                .ok_or_else(|| MastError::Forbidden("No active Grant".into()))?;
        require_enabled(&service)?;
        require_unchanged(&service, &self.service)?;
        if !keyring.is_unlocked(&service.vault_id) {
            return Err(MastError::VaultLocked(service.vault_id.to_string()));
        }
        Ok((service, grant))
    }
}

/// Fails if requests prepared for `seen` may no longer be sent to the saved Service.
pub(super) fn require_unchanged(current: &Service, seen: &Service) -> MastResult<()> {
    if current.vault_id != seen.vault_id
        || current.auth_mode != seen.auth_mode
        || current.upstream_url != seen.upstream_url
        // Holds the egress policy.
        || current.config_json != seen.config_json
    {
        return Err(MastError::Conflict(
            "Service configuration changed; retry".into(),
        ));
    }
    Ok(())
}

/// Fails unless MAST may contact the Service as an MCP server. This tells that a Service is
/// disabled, so it is for work on behalf of a User or MAST itself. For an Agent, check its Grant
/// first, as [`McpGateway::authorize`] does.
pub(crate) fn require_service(service: &Service) -> MastResult<()> {
    require_mcp(service)?;
    require_enabled(service)
}

fn require_mcp(service: &Service) -> MastResult<()> {
    if service.service_kind != ServiceKind::McpRemote {
        return Err(MastError::NotFound("MCP Service".into()));
    }
    Ok(())
}

fn require_enabled(service: &Service) -> MastResult<()> {
    if !service.enabled {
        return Err(MastError::ServiceDisabled("Service is disabled".into()));
    }
    Ok(())
}

/// The MCP Service and the Agent's active Grant on it, whether or not the Service is enabled.
async fn current_grant<S: Store + ?Sized>(
    store: &S,
    agent_id: &AgentId,
    service_id: &ServiceId,
    now_ms: i64,
    include_catalog: bool,
) -> MastResult<Option<(Service, Grant)>> {
    let Some(agent) = store.get_agent_by_id(agent_id).await? else {
        return Ok(None);
    };
    let service = if include_catalog {
        store.get_service_by_id(service_id).await?
    } else {
        store.get_service_by_id_without_catalog(service_id).await?
    };
    let Some(service) = service.filter(|service| require_mcp(service).is_ok()) else {
        return Ok(None);
    };
    let Some(vault) = store.get_vault_by_id(&service.vault_id).await? else {
        return Ok(None);
    };
    Ok(active_grant(store, &agent, &vault, &service, now_ms)
        .await?
        .map(|grant| (service, grant)))
}
