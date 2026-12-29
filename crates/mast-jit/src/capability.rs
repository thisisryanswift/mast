//! The one decision about a capability call of an Agent (ADR 0003, ADR 0004).
//!
//! Whether an Agent calls an MCP tool or checks out a login, the order is the same and lives
//! only here: explicit `deny`, then a Lease, then the other Policy Rules, then a human, then
//! everything the call was authorized on once more, because the human may have taken a minute.
//! Only then is the Lease of the approval spent.
//! Callers translate the [`CapabilityDecision`] into their wire format.

use mast_access::agent::{authorize_service, verify_token};
use mast_core::{
    ActorKind, Agent, ApprovalRequestId, AuditDecision, AuditEventId, AuditRedactionMode, CallArgs,
    EphemeralLease, Grant, LeaseId, MastError, MastResult, NewAuditEvent, PolicyRule, PolicyRuleId,
    SecretString, Service, Vault,
};
use mast_crypto::VaultKeyRing;
use mast_policy::{PolicyDecision, PolicyInput, evaluate_policy, safe_capability, scrub_arguments};
use mast_store::Store;
use serde_json::{Value, json};

use crate::coordinator::PendingApproval;
use crate::hook::{JitApprovalHook, JitCallContext, JitResolution};

/// A call of an Agent that was authenticated and holds an active Grant, as of `now_ms`.
pub struct CapabilityCall<'a> {
    /// What the Agent authenticated with. It must still be good after a hold.
    pub token: &'a SecretString,
    pub agent: &'a Agent,
    pub vault: &'a Vault,
    pub service: &'a Service,
    pub grant: &'a Grant,
    pub capability: &'a str,
    /// The exact arguments, which any approval is bound to. Only approvers see them.
    pub args: &'a CallArgs,
    /// Scrubbed and kept in place of `args`, if even scrubbed `args` would say too much.
    pub summary_args: Option<&'a Value>,
    pub credential_use: CredentialUse<'a>,
    /// The type of Audit Event that records this call.
    pub event_type: &'a str,
    pub now_ms: i64,
}

/// Who gets to see the Credential behind a call.
#[derive(Clone, Copy)]
pub enum CredentialUse<'a> {
    /// Only MAST, which runs the call. A Lease also covers what no Policy Rule mentions.
    Brokered,
    /// The Agent. A Lease only ever answers an `ask`, and none is spent before the check says
    /// that there is something to disclose.
    Disclosed(&'a dyn DisclosureCheck),
}

#[async_trait::async_trait]
pub trait DisclosureCheck: Send + Sync {
    /// Whether the Credential could be disclosed right now, including that its Vault is
    /// unlocked. Runs only for a call that is permitted apart from that.
    async fn ready(&self) -> MastResult<()>;
}

#[derive(Debug)]
pub enum CapabilityDecision {
    /// Run the call, and record it with this metadata. Nothing has been audited yet, since only
    /// the caller knows the Credential it uses.
    Allowed(CallRecord),
    /// Already audited.
    Denied(Denial),
    /// Nobody has decided yet. Already audited.
    PendingApproval(PendingApproval),
    /// Permitted, but the [`DisclosureCheck`] failed. No Lease was spent, so the same call can
    /// be retried. Nothing has been audited yet.
    NotReady {
        error: MastError,
        record: CallRecord,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Denial {
    /// By the Policy Rules.
    Policy { reason: String },
    /// By an approver, because nobody may be asked about this call, or because the Lease of
    /// its approval is gone.
    Approval {
        reason: String,
        cooldown_until: Option<i64>,
    },
    /// Too many Approval Requests are pending already.
    RateLimited { reason: String },
    /// During the hold, the Agent's token stopped being valid.
    TokenLapsed,
    /// During the hold, the Agent lost its Grant, or the Service was disabled.
    AccessWithdrawn,
    /// During the hold, the Service changed. The approver only saw the previous one.
    ServiceChanged,
    /// During the hold, the Vault was locked.
    VaultLocked,
}

/// What Audit Events say about a call: its scrubbed arguments and what decided it.
#[derive(Clone, Debug)]
pub struct CallRecord {
    arguments: Value,
    matched_rule: Option<PolicyRuleId>,
    lease: Option<LeaseId>,
    approval: Option<ApprovalRequestId>,
}

impl CallRecord {
    /// For a call that is refused before any decision is made about it.
    pub fn undecided(args: &Value, mode: AuditRedactionMode) -> Self {
        Self {
            arguments: scrub_arguments(args, mode),
            matched_rule: None,
            lease: None,
            approval: None,
        }
    }

    pub fn metadata(&self) -> Value {
        json!({
            "arguments": self.arguments,
            "matched_rule_id": self.matched_rule,
            "lease_id": self.lease,
            "approval_id": self.approval,
        })
    }
}

/// Decides `call`, claiming a Lease or asking a human through `jit` where that is needed.
///
/// - An explicit `deny` beats every Lease and leaves it unused, and so does a locked Vault.
/// - One use of a claimed Lease authorizes one call. [`CredentialUse`] says what a Lease covers.
/// - An approval authorizes only the exact `args`, and only if after the hold the token, Agent,
///   Grant, Service, Vault and Policy Rules still permit it. Until then its Lease is not spent.
/// - Errors are failures to decide. They never authorize anything and are not audited here.
pub async fn decide_capability<S: Store + ?Sized>(
    store: &S,
    keyring: &VaultKeyRing,
    jit: &dyn JitApprovalHook,
    call: &CapabilityCall<'_>,
) -> MastResult<CapabilityDecision> {
    let shown = call.summary_args.unwrap_or(call.args.value());
    let mut decision = Decision {
        store,
        keyring,
        call,
        // Empty beyond the limits: then no Lease for one exact call can match, and approving is
        // refused, but the call is still subject to every other rule.
        call_hash: call
            .args
            .hash(
                call.agent.id.as_str(),
                call.service.id.as_str(),
                call.capability,
            )
            .unwrap_or_default(),
        record: CallRecord::undecided(shown, call.service.audit_redaction_mode),
    };
    decision.run(jit).await
}

struct Decision<'a, S: ?Sized> {
    store: &'a S,
    keyring: &'a VaultKeyRing,
    call: &'a CapabilityCall<'a>,
    call_hash: Vec<u8>,
    record: CallRecord,
}

impl<S: Store + ?Sized> Decision<'_, S> {
    async fn run(&mut self, jit: &dyn JitApprovalHook) -> MastResult<CapabilityDecision> {
        let call = self.call;
        let vault_locked = !self.keyring.is_unlocked(&call.vault.id);
        let rules = self.store.list_policy_rules(&call.grant.id).await?;
        let mut policy = self.evaluate(call.grant, &rules, None, call.now_ms);
        let lease_may_help = match (&policy, call.credential_use) {
            (
                PolicyDecision::Deny {
                    matched_rule_id: Some(_),
                    ..
                },
                _,
            ) => false,
            (_, CredentialUse::Brokered) => !vault_locked,
            // Even while the Vault is locked: whoever holds a Lease was already approved, so
            // nobody is asked again.
            (PolicyDecision::Ask { .. }, CredentialUse::Disclosed(_)) => {
                self.has_matching_lease().await?
            }
            (_, CredentialUse::Disclosed(_)) => false,
        };
        if lease_may_help {
            if let Err(error) = self.ready().await {
                return Ok(self.not_ready(error));
            }
            let claimed = self
                .store
                .try_consume_matching_lease(
                    &call.grant.id,
                    call.capability,
                    &self.call_hash,
                    call.now_ms,
                )
                .await?;
            if let Some(mut lease) = claimed {
                self.record_lease(&lease, call.now_ms).await?;
                // The Store returns the count after the claim. Evaluate the claimed use.
                if lease.remaining_uses == Some(0) {
                    lease.remaining_uses = Some(1);
                }
                policy = self.evaluate(call.grant, &rules, Some(&lease), call.now_ms);
            }
        }
        match policy {
            PolicyDecision::Allow {
                matched_rule_id, ..
            } => {
                self.record.matched_rule = matched_rule_id;
                if !lease_may_help && let Err(error) = self.ready().await {
                    return Ok(self.not_ready(error));
                }
                Ok(CapabilityDecision::Allowed(self.record.clone()))
            }
            PolicyDecision::Deny {
                reason,
                matched_rule_id,
            } => {
                self.record.matched_rule = matched_rule_id;
                let denial = Denial::Policy { reason };
                self.deny(call.now_ms, "Policy denied", denial).await
            }
            PolicyDecision::Ask {
                matched_rule_id, ..
            } => {
                self.record.matched_rule = matched_rule_id;
                self.ask(jit, vault_locked).await
            }
        }
    }

    async fn ask(
        &mut self,
        jit: &dyn JitApprovalHook,
        vault_locked: bool,
    ) -> MastResult<CapabilityDecision> {
        let call = self.call;
        let context = JitCallContext {
            grant: call.grant.clone(),
            agent: call.agent.clone(),
            service: call.service.clone(),
            vault: call.vault.clone(),
            capability: call.capability.to_owned(),
            args: call.args.clone(),
            summary_args: call.summary_args.cloned(),
            vault_locked,
        };
        let resolution = jit.handle_ask(context).await?;
        let now = mast_core::now_ms().max(call.now_ms);
        match resolution {
            JitResolution::Approved {
                approval_id,
                lease_id,
            } => self.after_hold(approval_id, lease_id, now).await,
            JitResolution::Pending(approval) => {
                self.record.approval = Some(approval.approval_id.clone());
                self.audit(now, AuditDecision::Ask, "Approval pending")
                    .await?;
                Ok(CapabilityDecision::PendingApproval(approval))
            }
            JitResolution::Denied {
                reason,
                cooldown_until,
            } => {
                let denial = Denial::Approval {
                    reason,
                    cooldown_until,
                };
                self.deny(now, "Approval denied", denial).await
            }
            JitResolution::RateLimited { reason } => {
                let denial = Denial::RateLimited { reason };
                self.deny(now, "Approval rate limited", denial).await
            }
        }
    }

    /// The hold can last a minute, and the approver decided about the call as it was before.
    async fn after_hold(
        &mut self,
        approval: ApprovalRequestId,
        lease: Option<LeaseId>,
        now: i64,
    ) -> MastResult<CapabilityDecision> {
        let call = self.call;
        self.record.approval = Some(approval.clone());

        let verified = verify_token(self.store, call.token.expose_secret(), now).await?;
        let agent = match verified {
            Ok(verified) if verified.agent.id == call.agent.id => verified.agent,
            other => {
                let reason = other.map_or_else(|denial| denial.reason, |_| "invalid agent token");
                // On record like every other refused token.
                self.append(now, "auth.denied", AuditDecision::Deny, reason)
                    .await?;
                return Ok(CapabilityDecision::Denied(Denial::TokenLapsed));
            }
        };
        let Some((service, grant)) = self.current_grant(&agent, now).await? else {
            let reason = "Grant is no longer active";
            return self.deny(now, reason, Denial::AccessWithdrawn).await;
        };
        if !same_service(&service, call.service) {
            let reason = "Service endpoint changed";
            return self.deny(now, reason, Denial::ServiceChanged).await;
        }
        let rules = self.store.list_policy_rules(&grant.id).await?;
        let allowed_by_rule = match self.evaluate(&grant, &rules, None, now) {
            // Someone narrowed the policy if nothing asks or allows anymore: that refuses the
            // call, too, not only an explicit `deny`.
            PolicyDecision::Deny {
                reason,
                matched_rule_id,
            } => {
                self.record.matched_rule = matched_rule_id;
                let why = "Denied by updated Policy Rule";
                return self.deny(now, why, Denial::Policy { reason }).await;
            }
            PolicyDecision::Allow { .. } => true,
            PolicyDecision::Ask { .. } => false,
        };
        if !self.keyring.is_unlocked(&call.vault.id) {
            return self.deny(now, "Vault locked", Denial::VaultLocked).await;
        }
        if let Err(error) = self.ready().await {
            return Ok(self.not_ready(error));
        }
        // Everything still holds, so now the approval may be used up: its own Lease, never
        // another one that would match, too.
        let claimed = match &lease {
            Some(lease) => {
                self.store
                    .try_consume_lease_by_id(
                        lease,
                        &approval,
                        &grant.id,
                        call.capability,
                        &self.call_hash,
                        now,
                    )
                    .await?
            }
            None => None,
        };
        match claimed {
            Some(lease) => self.record_lease(&lease, now).await?,
            None if allowed_by_rule => {}
            None => {
                let denial = Denial::Approval {
                    reason: "approved lease is no longer available".into(),
                    cooldown_until: None,
                };
                return self.deny(now, "Approval Lease unavailable", denial).await;
            }
        }
        Ok(CapabilityDecision::Allowed(self.record.clone()))
    }

    fn evaluate(
        &self,
        grant: &Grant,
        rules: &[PolicyRule],
        active_lease: Option<&EphemeralLease>,
        now_ms: i64,
    ) -> PolicyDecision {
        evaluate_policy(PolicyInput {
            grant: Some(grant),
            rules,
            active_lease,
            capability: self.call.capability,
            args: self.call.args.value(),
            now_ms,
        })
    }

    /// Without claiming it.
    async fn has_matching_lease(&self) -> MastResult<bool> {
        let call = self.call;
        let leases = self
            .store
            .list_active_leases(&call.grant.id, call.capability, call.now_ms)
            .await?;
        Ok(leases.iter().any(|lease| {
            let exact = lease.call_hash.as_ref();
            exact.is_none_or(|call_hash| *call_hash == self.call_hash)
        }))
    }

    async fn ready(&self) -> MastResult<()> {
        match self.call.credential_use {
            CredentialUse::Brokered => Ok(()),
            CredentialUse::Disclosed(check) => check.ready().await,
        }
    }

    fn not_ready(&self, error: MastError) -> CapabilityDecision {
        CapabilityDecision::NotReady {
            error,
            record: self.record.clone(),
        }
    }

    /// The Service as it is now, if the Agent still holds the same Grant to use it.
    async fn current_grant(&self, agent: &Agent, now: i64) -> MastResult<Option<(Service, Grant)>> {
        let Some(service) = self.store.get_service_by_id(&self.call.service.id).await? else {
            return Ok(None);
        };
        let Some(vault) = self.store.get_vault_by_id(&service.vault_id).await? else {
            return Ok(None);
        };
        let grant = authorize_service(self.store, agent, &vault, &service, now).await?;
        Ok(grant
            .filter(|grant| grant.id == self.call.grant.id)
            .map(|grant| (service, grant)))
    }

    async fn record_lease(&mut self, lease: &EphemeralLease, now: i64) -> MastResult<()> {
        self.record.lease = Some(lease.id.clone());
        self.record.approval = Some(lease.approval_request_id.clone());
        if lease.remaining_uses == Some(0) {
            self.store
                .mark_approval_consumed(&lease.approval_request_id, now)
                .await?;
        }
        Ok(())
    }

    async fn deny(&self, now: i64, reason: &str, denial: Denial) -> MastResult<CapabilityDecision> {
        self.audit(now, AuditDecision::Deny, reason).await?;
        Ok(CapabilityDecision::Denied(denial))
    }

    async fn audit(&self, now: i64, decision: AuditDecision, reason: &str) -> MastResult<()> {
        self.append(now, self.call.event_type, decision, reason)
            .await
    }

    async fn append(
        &self,
        now: i64,
        event_type: &str,
        decision: AuditDecision,
        reason: &str,
    ) -> MastResult<()> {
        let call = self.call;
        self.store
            .append_audit_event(NewAuditEvent {
                id: AuditEventId::new(),
                occurred_at: now,
                event_type: event_type.into(),
                actor_kind: ActorKind::Agent,
                actor_id: Some(call.agent.id.to_string()),
                owner_user_id: Some(call.vault.owner_user_id.clone()),
                vault_id: Some(call.vault.id.clone()),
                service_id: Some(call.service.id.clone()),
                credential_id: None,
                capability: Some(safe_capability(call.capability)),
                decision,
                reason: reason.into(),
                sanitized_meta_json: self.record.metadata().to_string(),
            })
            .await?;
        Ok(())
    }
}

/// Whether a call prepared, and approved, for `seen` may still go to `current`.
fn same_service(current: &Service, seen: &Service) -> bool {
    current.vault_id == seen.vault_id
        && current.service_kind == seen.service_kind
        && current.auth_mode == seen.auth_mode
        && current.upstream_url == seen.upstream_url
        // Holds the egress policy and the opt-in to checkout.
        && current.config_json == seen.config_json
}
