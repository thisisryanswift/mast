//! Which MCP requests need a capability decision, and what an Agent is told about it.

use mast_access::agent::bearer_token;
use mast_core::*;
use mast_jit::{
    CallRecord, CapabilityCall, CapabilityDecision, CredentialUse, Denial, PendingApproval,
    decide_capability,
};
use mast_policy::is_reserved_tool_name;
use mast_store::Store;
use serde_json::{Value, json};

use super::access::{CallAccess, unauthorized};
use super::audit::AuditOutcome;
use super::catalog::CatalogKind;
use super::rpc::{Rpc, capability_call};
use super::{McpGateway, McpHttpRequest, McpHttpResponse};
use crate::oauth::UpstreamAuthHeader;

pub(super) enum Inspection {
    Forward,
    List(Vec<PolicyRule>),
    Catalog(CatalogKind),
    Tool {
        event: &'static str,
        capability: String,
        record: CallRecord,
        auth: UpstreamAuthHeader,
        /// When the call was cleared to run, which can be long after it was made.
        now_ms: i64,
    },
    Refusal(McpHttpResponse),
}

impl<S: Store + ?Sized + 'static> McpGateway<S> {
    pub(super) async fn inspect(
        &self,
        req: &McpHttpRequest,
        access: &CallAccess,
        rpc: &Rpc<'_>,
    ) -> MastResult<Inspection> {
        match rpc.method {
            "tools/call" | "resources/read" | "prompts/get" => {
                self.inspect_tool(req, access, rpc).await
            }
            "tools/list" => Ok(Inspection::List(
                self.store.list_policy_rules(&access.grant.id).await?,
            )),
            method => {
                Ok(CatalogKind::from_method(method)
                    .map_or(Inspection::Forward, Inspection::Catalog))
            }
        }
    }

    pub(super) async fn inspect_tool(
        &self,
        req: &McpHttpRequest,
        access: &CallAccess,
        rpc: &Rpc<'_>,
    ) -> MastResult<Inspection> {
        let (event, capability, args) = capability_call(rpc)?;
        // A rule for the prompt `x` must never authorize a tool the upstream named `prompt:x`.
        if rpc.method == "tools/call" && is_reserved_tool_name(&capability) {
            let reason = "Tool name uses a reserved namespace";
            let record = CallRecord::undecided(&args, access.service.audit_redaction_mode);
            let outcome =
                AuditOutcome::tool(event, &capability, &record, AuditDecision::Deny, reason);
            self.audit(access, req.now_ms, outcome).await?;
            let payload = json!({"mast_error": "policy_denied", "reason": reason});
            return Ok(Inspection::Refusal(rpc.refuse(payload)));
        }
        let call = CapabilityCall {
            token: &bearer_token(&req.headers).ok_or_else(unauthorized)?,
            agent: &access.agent,
            vault: &access.vault,
            service: &access.service,
            grant: &access.grant,
            capability: &capability,
            args: &CallArgs::new(args),
            summary_args: None,
            credential_use: CredentialUse::Brokered,
            event_type: event,
            now_ms: req.now_ms,
        };
        let decision = decide_capability(&*self.store, &self.keyring, &*self.jit, &call).await?;
        let record = match decision {
            CapabilityDecision::Allowed(record) => record,
            CapabilityDecision::Denied(denial) => {
                return Ok(Inspection::Refusal(rpc.refuse(denied(denial))));
            }
            CapabilityDecision::PendingApproval(approval) => {
                return Ok(Inspection::Refusal(rpc.refuse(pending(approval))));
            }
            CapabilityDecision::NotReady { error, .. } => return Err(error),
        };
        // The Credential may have expired while the call was held.
        let now_ms = now_ms().max(req.now_ms);
        let auth = self
            .oauth
            .get_valid_upstream_auth_header(&access.service, now_ms)
            .await;
        let (reason, error) = match auth {
            Ok(auth) => {
                return Ok(Inspection::Tool {
                    event,
                    capability,
                    record,
                    auth,
                    now_ms,
                });
            }
            Err(error @ MastError::VaultLocked(_)) => ("Vault locked", error),
            Err(error) => ("Upstream Credential unavailable", error),
        };
        let outcome = AuditOutcome::tool(event, &capability, &record, AuditDecision::Deny, reason);
        self.audit(access, now_ms, outcome).await?;
        match error {
            MastError::VaultLocked(_) => {
                Ok(Inspection::Refusal(rpc.refuse(denied(Denial::VaultLocked))))
            }
            error => Err(error),
        }
    }
}

/// The structured refusal an Agent gets as its tool result.
fn denied(denial: Denial) -> Value {
    let policy = |reason: &str| json!({"mast_error": "policy_denied", "reason": reason});
    match denial {
        Denial::Policy { reason } => policy(&reason),
        Denial::Approval {
            reason,
            cooldown_until,
        } => json!({
            "mast_error": "policy_denied", "reason": reason, "cooldown_until": cooldown_until,
        }),
        Denial::RateLimited { reason } => json!({"mast_error": "rate_limited", "reason": reason}),
        Denial::TokenLapsed | Denial::AccessWithdrawn => policy("Grant is no longer active"),
        Denial::ServiceChanged => policy("Service endpoint changed"),
        Denial::VaultLocked => json!({"mast_error": "vault_locked", "reason": "Vault is locked"}),
    }
}

fn pending(approval: PendingApproval) -> Value {
    json!({
        "mast_error": "pending_approval",
        "approval_id": approval.approval_id,
        "review_path": approval.review_path,
        "expires_at": approval.expires_at,
        "retry_hint": approval.retry_hint,
    })
}
