//! Who is calling, and which Service their Grant lets them use.

use http::HeaderMap;
use mast_access::agent::{VerifiedAgent, authorize_service, bearer_token, verify_token};
use mast_core::*;
use mast_crypto::VaultKeyRing;
use mast_store::Store;

use super::{McpGateway, McpHttpRequest};

#[derive(Clone)]
pub(super) struct CallAccess {
    /// The token the request was authenticated with.
    pub(super) token_id: AgentTokenId,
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

    /// The MCP Service `service_id` and the Agent's Grant to use it, from current rows.
    pub(crate) async fn granted_service(
        &self,
        agent_id: &AgentId,
        service_id: &ServiceId,
        now_ms: i64,
    ) -> MastResult<Option<(Service, Grant)>> {
        current_grant(&*self.store, agent_id, service_id, now_ms).await
    }

    pub(super) async fn authorize(&self, req: &McpHttpRequest) -> MastResult<CallAccess> {
        let now_ms = req.now_ms;
        let VerifiedAgent { agent, token_id } =
            self.authenticate_agent(&req.headers, now_ms).await?;
        let service = self
            .store
            .get_service_by_id(&req.service_id)
            .await?
            .ok_or_else(|| MastError::NotFound("Service".into()))?;
        require_service(&service)?;
        let vault = self
            .store
            .get_vault_by_id(&service.vault_id)
            .await?
            .ok_or_else(|| MastError::NotFound("Vault".into()))?;
        let grant = authorize_service(&*self.store, &agent, &vault, &service, now_ms)
            .await?
            .ok_or_else(|| MastError::Forbidden("No active Grant".into()))?;
        Ok(CallAccess {
            token_id,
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
            .get_agent_token_by_id(&self.token_id)
            .await?
            .filter(|token| {
                token.agent_id == self.agent.id
                    && token.revoked_at.is_none()
                    && token.expires_at.is_none_or(|expiry| expiry > now_ms)
            })
            .ok_or_else(unauthorized)?;
        let (service, grant) =
            current_grant_inner(store, &self.agent.id, &self.service.id, now_ms, false)
                .await?
                .filter(|(_, grant)| grant.id == self.grant.id)
                .ok_or_else(|| MastError::Forbidden("No active Grant".into()))?;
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

pub(crate) fn require_service(service: &Service) -> MastResult<()> {
    if !service.enabled || service.service_kind != ServiceKind::McpRemote {
        return Err(MastError::NotFound("MCP Service".into()));
    }
    Ok(())
}

/// See [`McpGateway::granted_service`].
pub(super) async fn current_grant<S: Store + ?Sized>(
    store: &S,
    agent_id: &AgentId,
    service_id: &ServiceId,
    now_ms: i64,
) -> MastResult<Option<(Service, Grant)>> {
    current_grant_inner(store, agent_id, service_id, now_ms, true).await
}

async fn current_grant_inner<S: Store + ?Sized>(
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
    let Some(service) = service.filter(|service| require_service(service).is_ok()) else {
        return Ok(None);
    };
    let Some(vault) = store.get_vault_by_id(&service.vault_id).await? else {
        return Ok(None);
    };
    Ok(authorize_service(store, &agent, &vault, &service, now_ms)
        .await?
        .map(|grant| (service, grant)))
}
