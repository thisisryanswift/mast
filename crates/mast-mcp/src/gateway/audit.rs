//! Audit Events for MCP calls.

use mast_core::*;
use mast_policy::safe_capability;
use mast_store::Store;
use serde_json::{Value, json};

use super::McpGateway;
use super::access::CallAccess;

pub(super) struct ToolAudit {
    pub(super) event: &'static str,
    pub(super) args: Value,
    pub(super) matched_rule: Option<PolicyRuleId>,
    pub(super) lease: Option<LeaseId>,
    pub(super) approval: Option<ApprovalRequestId>,
}

impl ToolAudit {
    pub(super) fn metadata(&self) -> Value {
        json!({
            "arguments": self.args,
            "matched_rule_id": self.matched_rule,
            "lease_id": self.lease,
            "approval_id": self.approval,
        })
    }
}

pub(super) struct AuditOutcome<'a> {
    pub(super) event: &'static str,
    pub(super) capability: Option<&'a str>,
    pub(super) decision: AuditDecision,
    pub(super) reason: &'static str,
    pub(super) credential: Option<CredentialId>,
    pub(super) metadata: Value,
}

impl AuditOutcome<'_> {
    pub(super) fn tool<'a>(
        capability: &'a str,
        audit: &ToolAudit,
        decision: AuditDecision,
        reason: &'static str,
    ) -> AuditOutcome<'a> {
        AuditOutcome {
            event: audit.event,
            capability: Some(capability),
            decision,
            reason,
            credential: None,
            metadata: audit.metadata(),
        }
    }

    pub(super) fn list(credential: Option<CredentialId>) -> Self {
        Self {
            event: "mcp.tools_list",
            capability: None,
            decision: AuditDecision::Allow,
            reason: "Filtered tool catalog",
            credential,
            metadata: json!({}),
        }
    }
}

impl<S: Store + ?Sized + 'static> McpGateway<S> {
    pub(super) async fn audit(
        &self,
        access: &CallAccess,
        now: i64,
        outcome: AuditOutcome<'_>,
    ) -> MastResult<()> {
        self.store
            .append_audit_event(NewAuditEvent {
                id: AuditEventId::new(),
                occurred_at: now,
                event_type: outcome.event.into(),
                actor_kind: ActorKind::Agent,
                actor_id: Some(access.agent.id.to_string()),
                owner_user_id: Some(access.vault.owner_user_id.clone()),
                vault_id: Some(access.vault.id.clone()),
                service_id: Some(access.service.id.clone()),
                credential_id: outcome.credential,
                capability: outcome.capability.map(safe_capability),
                decision: outcome.decision,
                reason: outcome.reason.into(),
                sanitized_meta_json: outcome.metadata.to_string(),
            })
            .await?;
        Ok(())
    }
}
