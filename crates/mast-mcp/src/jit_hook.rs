use std::fmt;

use mast_core::{Agent, ApprovalRequestId, Grant, LeaseId, MastResult, Service, Vault};
use serde_json::Value;

#[derive(Clone)]
pub struct JitCallContext {
    pub grant: Grant,
    pub agent: Agent,
    pub service: Service,
    pub vault: Vault,
    pub capability: String,
    pub call_hash: Vec<u8>,
    /// The exact arguments `call_hash` covers. Not scrubbed: never log or audit them.
    pub args: Value,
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
            .field("args", &"[REDACTED]")
            .field("vault_locked", &self.vault_locked)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
pub enum JitResolution {
    /// Authorizes this call. If a Lease is supplied, the gateway must atomically claim it.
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
