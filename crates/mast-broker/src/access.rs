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
    pub vault: &'a Vault,
    pub service: &'a Service,
    pub now_ms: i64,
}

impl Access<'_> {
    pub async fn grant(&self, store: &impl Store, expected: Option<&Grant>) -> MastResult<Grant> {
        let forbidden = || MastError::Forbidden("no active Grant for this Service".into());
        if self.agent.disabled_at.is_some()
            || !self.service.enabled
            || self.service.vault_id != self.vault.id
        {
            return Err(forbidden());
        }
        let Some(grant) = store
            .get_grant_by_agent_and_service(&self.agent.id, &self.service.id)
            .await?
            .filter(|grant| {
                grant.agent_id == self.agent.id
                    && grant.service_id == self.service.id
                    && grant.revoked_at.is_none()
                    && grant.expires_at.is_none_or(|expiry| expiry > self.now_ms)
                    && expected.is_none_or(|expected| expected.id == grant.id)
            })
        else {
            return Err(forbidden());
        };
        if !mast_store::grant_granter_is_authorized(store, self.vault, self.agent, &grant).await? {
            return Err(forbidden());
        }
        Ok(grant)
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

    pub async fn audit(
        &self,
        store: &impl Store,
        event_type: &str,
        credential_id: Option<CredentialId>,
        capability: &str,
        outcome: &MastResult<impl Sized>,
        meta: Value,
    ) -> MastResult<()> {
        store
            .append_audit_event(NewAuditEvent {
                id: AuditEventId::new(),
                occurred_at: self.now_ms,
                event_type: event_type.into(),
                actor_kind: ActorKind::Agent,
                actor_id: Some(self.agent.id.to_string()),
                owner_user_id: Some(self.vault.owner_user_id.clone()),
                vault_id: Some(self.vault.id.clone()),
                service_id: Some(self.service.id.clone()),
                credential_id,
                capability: Some(capability.into()),
                decision: if outcome.is_ok() {
                    AuditDecision::Allow
                } else {
                    AuditDecision::Deny
                },
                reason: outcome
                    .as_ref()
                    .err()
                    .map_or("allowed", MastError::api_code)
                    .into(),
                sanitized_meta_json: meta.to_string(),
            })
            .await?;
        Ok(())
    }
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
