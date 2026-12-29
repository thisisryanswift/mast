//! The port through which a capability decision asks a human.
//!
//! [`JitCoordinator`] is the production adapter; tests script their own.

use std::fmt;

use mast_core::{
    Agent, ApprovalRequestId, CallArgs, Grant, LeaseId, MastResult, Service, Vault, now_ms,
};
use mast_store::Store;
use serde_json::Value;

use crate::coordinator::{JitCoordinator, JitOutcome, JitRequestInput};

#[derive(Clone)]
pub struct JitCallContext {
    pub grant: Grant,
    pub agent: Agent,
    pub service: Service,
    pub vault: Vault,
    pub capability: String,
    /// The exact arguments.
    pub args: CallArgs,
    /// Shown in place of `args` in history and alerts, if even scrubbed `args` would say too
    /// much there. An adapter that cannot honor it must refuse the call.
    pub summary_args: Option<Value>,
    pub vault_locked: bool,
}

impl fmt::Debug for JitCallContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JitCallContext")
            .field("grant", &self.grant.id)
            .field("agent", &self.agent.id)
            .field("service", &self.service.id)
            .field("vault", &self.vault.id)
            .field("capability", &self.capability)
            .field("args", &self.args)
            .field("vault_locked", &self.vault_locked)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
pub enum JitResolution {
    /// Authorizes this call. If a Lease is supplied, the caller must atomically claim it.
    Approved {
        approval_id: ApprovalRequestId,
        lease_id: Option<LeaseId>,
    },
    Pending {
        approval_id: ApprovalRequestId,
        review_path: String,
        expires_at: i64,
        retry_hint: String,
    },
    Denied {
        reason: String,
        cooldown_until: Option<i64>,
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
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RejectAskJitHook;

#[async_trait::async_trait]
impl JitApprovalHook for RejectAskJitHook {
    async fn handle_ask(&self, _ctx: JitCallContext) -> MastResult<JitResolution> {
        Ok(JitResolution::Denied {
            reason: "human approval required (JIT coordinator not enabled)".into(),
            cooldown_until: None,
        })
    }
}

#[async_trait::async_trait]
impl<S: Store + 'static> JitApprovalHook for JitCoordinator<S> {
    async fn handle_ask(&self, ctx: JitCallContext) -> MastResult<JitResolution> {
        let input = JitRequestInput {
            grant: ctx.grant,
            agent: ctx.agent,
            service: ctx.service,
            vault: ctx.vault,
            capability: ctx.capability,
            args: ctx.args,
            summary_args: ctx.summary_args,
        };
        Ok(match self.request_approval(input, now_ms()).await? {
            // The coordinator already claimed the Lease use, so there is none left to claim.
            JitOutcome::ApprovedInline { approval_id, .. } => JitResolution::Approved {
                approval_id,
                lease_id: None,
            },
            JitOutcome::PendingTicket {
                approval_id,
                review_path,
                expires_at,
                retry_hint,
            } => JitResolution::Pending {
                approval_id,
                review_path,
                expires_at,
                retry_hint,
            },
            JitOutcome::Denied {
                reason,
                cooldown_until,
            } => JitResolution::Denied {
                reason,
                cooldown_until,
            },
            JitOutcome::RateLimited { reason } => JitResolution::RateLimited { reason },
        })
    }
}
