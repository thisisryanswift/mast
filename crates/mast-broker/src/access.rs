use mast_core::*;
use mast_policy::{PolicyDecision, PolicyInput, evaluate_policy};
use mast_store::Store;
use serde_json::Value;

/// Reload the current identities and Service configuration at the broker boundary.
pub(crate) async fn load_context(
    store: &impl Store,
    agent_id: &AgentId,
    service_id: &ServiceId,
) -> MastResult<(Agent, Vault, Service)> {
    let agent = store
        .get_agent_by_id(agent_id)
        .await?
        .ok_or_else(|| MastError::Unauthorized("Agent unavailable".into()))?;
    let service = store
        .get_service_by_id(service_id)
        .await?
        .ok_or_else(|| MastError::NotFound("Service".into()))?;
    let vault = store
        .get_vault_by_id(&service.vault_id)
        .await?
        .ok_or_else(|| MastError::NotFound("Vault".into()))?;
    Ok((agent, vault, service))
}

pub(crate) struct Access<'a> {
    pub agent: &'a Agent,
    pub token: Option<&'a AgentTokenAttribution>,
    pub vault: &'a Vault,
    pub service: &'a Service,
    pub now_ms: i64,
}

impl Access<'_> {
    /// Whom Audit Events about the call are attributed to.
    pub fn target(&self) -> CallTarget<'_> {
        CallTarget {
            agent: self.agent,
            token: self.token,
            vault: self.vault,
            service: self.service,
        }
    }

    pub async fn grant(&self, store: &impl Store, expected: Option<&Grant>) -> MastResult<Grant> {
        mast_access::agent::authorize_service(
            store,
            self.agent,
            self.vault,
            self.service,
            self.now_ms,
        )
        .await?
        .filter(|grant| expected.is_none_or(|expected| expected.id == grant.id))
        .ok_or_else(|| MastError::Forbidden("no active Grant for this Service".into()))
    }

    pub async fn policy(
        &self,
        store: &impl Store,
        grant: &Grant,
        capability: &str,
        args: &Value,
    ) -> MastResult<PolicyDecision> {
        let rules = store.list_policy_rules(&grant.id).await?;
        Ok(evaluate_policy(PolicyInput {
            grant: Some(grant),
            rules: &rules,
            active_lease: None,
            capability,
            args,
            now_ms: self.now_ms,
        }))
    }
}

/// What Audit Events say about how a call went: an error's code, never its message.
pub(crate) fn audited<T>(outcome: &MastResult<T>) -> Result<&T, &'static str> {
    outcome.as_ref().map_err(MastError::api_code)
}

/// Refuses a request that was resolved, and perhaps approved, for another endpoint.
pub(crate) fn require_same_endpoint(requested: &Service, current: &Service) -> MastResult<()> {
    if requested.upstream_url != current.upstream_url {
        return Err(MastError::Conflict(
            "service endpoint changed concurrently; retry".into(),
        ));
    }
    Ok(())
}

pub(crate) fn require_allow(decision: PolicyDecision) -> MastResult<()> {
    if matches!(decision, PolicyDecision::Allow { .. }) {
        Ok(())
    } else {
        Err(MastError::Forbidden(
            "capability requires an Allow Policy Rule".into(),
        ))
    }
}
