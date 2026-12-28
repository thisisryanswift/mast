//! Who is calling, and which Service their Grant lets them use.

use http::HeaderMap;
use mast_access::agent::{authorize_service, bearer_token, verify_token};
use mast_core::*;
use mast_store::Store;

use super::{McpGateway, McpHttpRequest};

pub(super) struct CallAccess {
    pub(super) agent: Agent,
    pub(super) service: Service,
    pub(super) vault: Vault,
    pub(super) grant: Grant,
}

impl<S: Store + ?Sized + 'static> McpGateway<S> {
    pub(crate) async fn authenticate_agent(
        &self,
        headers: &HeaderMap,
        now_ms: i64,
    ) -> MastResult<Agent> {
        let unauthorized = || MastError::Unauthorized("Valid Agent token required".into());
        let token = bearer_token(headers).ok_or_else(unauthorized)?;
        verify_token(&*self.store, token.expose_secret(), now_ms)
            .await?
            .map(|verified| verified.agent)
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
        self.authorize_at(req, req.now_ms).await
    }

    pub(super) async fn authorize_at(
        &self,
        req: &McpHttpRequest,
        now_ms: i64,
    ) -> MastResult<CallAccess> {
        let agent = self.authenticate_agent(&req.headers, now_ms).await?;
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
            agent,
            service,
            vault,
            grant,
        })
    }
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
    let Some(agent) = store.get_agent_by_id(agent_id).await? else {
        return Ok(None);
    };
    let Some(service) = store
        .get_service_by_id(service_id)
        .await?
        .filter(|service| require_service(service).is_ok())
    else {
        return Ok(None);
    };
    let Some(vault) = store.get_vault_by_id(&service.vault_id).await? else {
        return Ok(None);
    };
    Ok(authorize_service(store, &agent, &vault, &service, now_ms)
        .await?
        .map(|grant| (service, grant)))
}
