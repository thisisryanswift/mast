//! The port through which a capability decision asks a human.
//!
//! [`JitCoordinator`] is the production adapter; tests script their own.

use std::fmt;

use mast_core::{
    Agent, AgentTokenAttribution, ApprovalRequestId, CallArgs, Grant, LeaseId, MastResult,
    SecretBytes, Service, Vault, now_ms,
};
use mast_policy::safe_capability;
use mast_store::Store;
use serde_json::Value;

use crate::coordinator::{JitCoordinator, JitOutcome, JitRequestInput, PendingApproval};
use crate::proof::{VerifiedApprovalProof, open_approval_proof};

#[derive(Clone)]
pub struct JitCallContext {
    pub grant: Grant,
    pub agent: Agent,
    pub agent_token: Option<AgentTokenAttribution>,
    pub service: Service,
    pub vault: Vault,
    /// The exact capability, which can hold a whole resource URI. Never log it.
    pub capability: String,
    /// The exact arguments.
    pub args: CallArgs,
    /// Shown in place of `args` in history and alerts, if even scrubbed `args` would say too
    /// much there. An adapter that cannot honor it must refuse the call.
    pub summary_args: Option<Value>,
    pub vault_locked: bool,
    /// Whether the call may be held open. If not, only a ticket is of use, never an approval.
    pub may_hold: bool,
}

impl fmt::Debug for JitCallContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JitCallContext")
            .field("grant", &self.grant.id)
            .field("agent", &self.agent.id)
            .field(
                "agent_token_id",
                &self.agent_token.as_ref().map(|t| &t.token_id),
            )
            .field("service", &self.service.id)
            .field("vault", &self.vault.id)
            .field("capability", &safe_capability(&self.capability))
            .field("args", &self.args)
            .field("vault_locked", &self.vault_locked)
            .field("may_hold", &self.may_hold)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
pub enum JitResolution {
    /// By itself this authorizes nothing: the call runs on the unclaimed Lease the approval
    /// left, or without one only if a Policy Rule allows it by now.
    Approved {
        approval_id: ApprovalRequestId,
        lease_id: Option<LeaseId>,
    },
    Pending(PendingApproval),
    Denied {
        reason: String,
        cooldown_until: Option<i64>,
        /// The request that this was decided by, unless there never was one.
        approval_id: Option<ApprovalRequestId>,
    },
    RateLimited {
        reason: String,
    },
}

#[async_trait::async_trait]
pub trait JitApprovalHook: Send + Sync {
    /// Asks for approval of an `ask` call and may hold it open for a while. Access can be
    /// withdrawn meanwhile, so an approval is only good once everything else was rechecked.
    async fn handle_ask(&self, ctx: JitCallContext) -> MastResult<JitResolution>;

    /// Opens an ephemeral Passkey approval proof consumed alongside a single-use Lease.
    fn open_approval_proof(
        &self,
        _approval_id: &ApprovalRequestId,
        _call_hash: &[u8],
        _sealed: &SecretBytes,
        _now_ms: i64,
    ) -> MastResult<Option<VerifiedApprovalProof>> {
        Ok(None)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RejectAskJitHook;

#[async_trait::async_trait]
impl JitApprovalHook for RejectAskJitHook {
    async fn handle_ask(&self, _ctx: JitCallContext) -> MastResult<JitResolution> {
        Ok(JitResolution::Denied {
            reason: "human approval required (JIT coordinator not enabled)".into(),
            cooldown_until: None,
            approval_id: None,
        })
    }
}

#[async_trait::async_trait]
impl<S: Store + 'static> JitApprovalHook for JitCoordinator<S> {
    async fn handle_ask(&self, ctx: JitCallContext) -> MastResult<JitResolution> {
        let input = JitRequestInput {
            grant: ctx.grant,
            agent: ctx.agent,
            agent_token: ctx.agent_token,
            service: ctx.service,
            vault: ctx.vault,
            capability: ctx.capability,
            args: ctx.args,
            summary_args: ctx.summary_args,
            may_hold: ctx.may_hold,
        };
        Ok(match self.request_approval(input, now_ms()).await? {
            JitOutcome::ApprovedInline {
                approval_id,
                lease_id,
            } => JitResolution::Approved {
                approval_id,
                lease_id,
            },
            JitOutcome::PendingTicket(approval) => JitResolution::Pending(approval),
            JitOutcome::Denied {
                reason,
                cooldown_until,
                approval_id,
            } => JitResolution::Denied {
                reason,
                cooldown_until,
                approval_id,
            },
            JitOutcome::RateLimited { reason } => JitResolution::RateLimited { reason },
        })
    }

    fn open_approval_proof(
        &self,
        approval_id: &ApprovalRequestId,
        call_hash: &[u8],
        sealed: &SecretBytes,
        now_ms: i64,
    ) -> MastResult<Option<VerifiedApprovalProof>> {
        open_approval_proof(
            &self.config().channel_enc_key,
            approval_id,
            call_hash,
            sealed,
            now_ms,
        )
        .map(Some)
    }
}
