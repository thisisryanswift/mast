//! Which MCP requests need a capability decision, and what an Agent is told about it.

use mast_access::agent::bearer_token;
use mast_core::*;
use mast_jit::{
    CapabilityCall, CapabilityDecision, CredentialUse, Denial, PendingApproval, PreparedCredential,
    decide_capability,
};
use mast_policy::is_reserved_tool_name;
use mast_store::Store;
use serde_json::{Value, json};

use super::access::{CallAccess, unauthorized};
use super::catalog::CatalogKind;
use super::rpc::{Rpc, capability_call};
use super::{McpGateway, McpHttpRequest, McpHttpResponse};
use crate::upstream_auth::UpstreamAuthHeader;

pub(super) enum Inspection {
    Forward,
    List(Vec<PolicyRule>),
    Catalog(CatalogKind),
    /// A call that was allowed and recorded, with what it authenticates with upstream.
    Tool(UpstreamAuthHeader),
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
        let (kind, capability, args) = capability_call(rpc)?;
        // A rule for the prompt `x` must never authorize a tool the upstream named `prompt:x`.
        if rpc.method == "tools/call" && is_reserved_tool_name(&capability) {
            let reason = "Tool name uses a reserved namespace";
            let mode = access.service.audit_redaction_mode;
            let refused = AuditRecord::CapabilityDecided {
                kind,
                target: access.target(),
                credential: None,
                outcome: CallOutcome::Denied(reason),
                record: &CallRecord::undecided(&capability, &args, mode),
            };
            self.store
                .append_audit_event(refused.at(req.now_ms))
                .await?;
            let payload = json!({"mast_error": "policy_denied", "reason": reason});
            return Ok(Inspection::Refusal(rpc.refuse(payload)));
        }
        let call = CapabilityCall {
            token: &bearer_token(&req.headers).ok_or_else(unauthorized)?,
            agent: &access.agent,
            agent_token: Some(&access.token),
            vault: &access.vault,
            service: &access.service,
            grant: &access.grant,
            capability: &capability,
            args: &CallArgs::new(args),
            summary_args: None,
            credential_use: CredentialUse::Brokered,
            kind,
            now_ms: req.now_ms,
        };
        let prepare = async {
            let now = now_ms().max(req.now_ms);
            let auth = self.upstream_auth(&access.service, now).await?;
            Ok(PreparedCredential {
                credential_id: auth.credential_id.clone(),
                payload: auth,
            })
        };
        let decision = decide_capability(&*self.store, &self.keyring, &*self.jit, &call, prepare);
        Ok(match decision.await? {
            CapabilityDecision::Allowed(call) => {
                Inspection::Tool(call.payload.with_approval_proof(call.approval_proof))
            }
            CapabilityDecision::Denied(denial) => Inspection::Refusal(rpc.refuse(denied(denial)?)),
            CapabilityDecision::PendingApproval(approval) => {
                Inspection::Refusal(rpc.refuse(pending(approval)))
            }
        })
    }
}

/// The structured refusal an Agent gets as its tool result. A token or Grant that ended and a
/// Credential that does not work are HTTP errors instead, as for any other request.
fn denied(denial: Denial) -> MastResult<Value> {
    let policy = |reason: &str| json!({"mast_error": "policy_denied", "reason": reason});
    Ok(match denial {
        Denial::Policy { reason } => policy(&reason),
        Denial::Approval {
            reason,
            cooldown_until,
        } => json!({
            "mast_error": "policy_denied", "reason": reason, "cooldown_until": cooldown_until,
        }),
        Denial::RateLimited { reason } => json!({"mast_error": "rate_limited", "reason": reason}),
        Denial::TokenLapsed => return Err(unauthorized()),
        Denial::AccessWithdrawn => return Err(MastError::Forbidden("No active Grant".into())),
        Denial::ServiceChanged => policy("Service endpoint changed"),
        Denial::VaultLocked => json!({"mast_error": "vault_locked", "reason": "Vault is locked"}),
        Denial::CredentialUnavailable(error) => return Err(error),
    })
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
