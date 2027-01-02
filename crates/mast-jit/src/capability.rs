//! The one decision about a capability call of an Agent (ADR 0003, ADR 0004).
//!
//! Whether an Agent calls an MCP tool or checks out a login, the order is the same and lives
//! only here: explicit `deny`, then a Lease, then the other Policy Rules, then a human, then
//! everything the call was authorized on once more, because the human may have taken a minute.
//! Only then is the Credential prepared, and only then a Lease spent and the call recorded.
//!
//! Preparing can take a while, too. So everything is checked again after it and before a Lease is
//! spent. The claim then only passes if all that was checked still is the same, and only for a
//! Lease that was found before that check. If it fails, only what is read after that counts.
//!
//! Callers translate the [`CapabilityDecision`] into their wire format.

use std::fmt;

use mast_access::agent::{authorize_service, verify_token};
use mast_core::{
    Agent, AgentTokenAttribution, AgentTokenId, ApprovalRequestId, AuditRecord, AuditRedactionMode,
    CallArgs, CallOutcome, CallRecord, CallTarget, CapabilityKind, CredentialId, EphemeralLease,
    Grant, LeaseId, MastError, MastResult, PolicyRule, Scrubbed, SecretString, Service, Vault,
};
use mast_crypto::VaultKeyRing;
use mast_policy::{PolicyDecision, PolicyInput, evaluate_policy};
use mast_store::{LeaseClaim, LeaseRef, Store};
use serde_json::Value;

use crate::coordinator::PendingApproval;
use crate::hook::{JitApprovalHook, JitCallContext, JitResolution};
use crate::proof::VerifiedApprovalProof;

/// A call of an Agent that was authenticated and holds an active Grant, as of `now_ms`.
pub struct CapabilityCall<'a> {
    /// What the Agent authenticated with. It must still be good after a hold.
    pub token: &'a SecretString,
    pub agent: &'a Agent,
    pub agent_token: Option<&'a AgentTokenAttribution>,
    pub vault: &'a Vault,
    pub service: &'a Service,
    pub grant: &'a Grant,
    pub capability: &'a str,
    /// The exact arguments, which any approval is bound to. Only approvers see them.
    pub args: &'a CallArgs,
    /// Scrubbed and kept in place of `args`, if even scrubbed `args` would say too much.
    pub summary_args: Option<&'a Value>,
    pub credential_use: CredentialUse,
    /// Decides which Audit Event records this call.
    pub kind: CapabilityKind,
    pub now_ms: i64,
}

impl<'a> CapabilityCall<'a> {
    fn target(&self) -> CallTarget<'a> {
        CallTarget {
            agent: self.agent,
            token: self.agent_token,
            vault: self.vault,
            service: self.service,
        }
    }
}

/// Who gets to see the Credential behind a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialUse {
    /// Only MAST, which runs the call. A Lease also covers what no Policy Rule mentions.
    Brokered,
    /// The Agent. A Lease only ever answers an `ask`, and whoever finds theirs used up is
    /// refused rather than asking again.
    Disclosed,
}

/// The Credential for a call, ready to use.
pub struct PreparedCredential<T> {
    /// Recorded with the call. `None` for a Service that needs no Credential.
    pub credential_id: Option<CredentialId>,
    pub payload: T,
}

/// Why there is no Credential for a call, such as a locked Vault or an expired Credential.
#[derive(Debug)]
pub struct Unprepared {
    /// The Credential that could not be used, if there is one.
    pub credential_id: Option<CredentialId>,
    pub error: MastError,
}

impl From<MastError> for Unprepared {
    fn from(error: MastError) -> Self {
        Self {
            credential_id: None,
            error,
        }
    }
}

/// Every outcome has been recorded in an Audit Event.
pub enum CapabilityDecision<T> {
    Allowed(AuthorizedCall<T>),
    Denied(Denial),
    /// Nobody has decided yet.
    PendingApproval(PendingApproval),
}

/// Authorizes running the call once, with the Credential `payload`.
pub struct AuthorizedCall<T> {
    pub payload: T,
    pub record: CallRecord,
    /// Single-use WebAuthn Passkey approval proof (`X-MAST-Approval-Proof`) consumed alongside
    /// the Lease, if the call was approved via `once_passkey`.
    pub approval_proof: Option<VerifiedApprovalProof>,
}

/// Leaves out the payload, which holds Credential material.
impl<T> fmt::Debug for CapabilityDecision<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allowed(call) => f.debug_tuple("Allowed").field(call).finish(),
            Self::Denied(denial) => f.debug_tuple("Denied").field(denial).finish(),
            Self::PendingApproval(approval) => {
                f.debug_tuple("PendingApproval").field(approval).finish()
            }
        }
    }
}

impl<T> fmt::Debug for AuthorizedCall<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizedCall")
            .field("record", &self.record)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub enum Denial {
    /// By the Policy Rules.
    Policy { reason: String },
    /// By an approver, because nobody may be asked about this call, or because the Lease it
    /// was approved with is gone.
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
    /// The call is permitted, but its Vault is locked. No Lease was spent.
    VaultLocked,
    /// The call is permitted, but there is no usable Credential for it. No Lease was spent, so
    /// the same call can be retried once that is fixed.
    CredentialUnavailable(MastError),
}

/// Decides `call`, claiming a Lease or asking a human through `jit` where that is needed, and
/// records the outcome.
///
/// - An explicit `deny` beats every Lease and leaves it unused.
/// - One use of a claimed Lease authorizes one call. [`CredentialUse`] says what a Lease covers.
/// - An approval authorizes only the exact `args`, and only if after the hold the token, Agent,
///   Grant, Service, Vault and Policy Rules still permit it.
/// - `prepare` gets the Credential. It is only polled once nothing else stands in the way of the
///   call, and before a Lease is spent, so a call that cannot run never uses one up. As it can
///   run only once, a call that turns out to need an approval after that gets a ticket without a
///   hold, and nothing that was prepared is kept while anyone waits.
/// - Errors are failures to decide. They never authorize anything and are not audited here.
pub async fn decide_capability<S: Store + ?Sized, T>(
    store: &S,
    keyring: &VaultKeyRing,
    jit: &dyn JitApprovalHook,
    call: &CapabilityCall<'_>,
    prepare: impl Future<Output = Result<PreparedCredential<T>, Unprepared>>,
) -> MastResult<CapabilityDecision<T>> {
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
        shown,
        redaction: call.service.audit_redaction_mode,
        record: CallRecord::undecided(call.capability, shown, call.service.audit_redaction_mode),
        credential_id: None,
        approval_proof: None,
    };
    decision.run(jit, prepare).await
}

trait Prepare<T>: Future<Output = Result<PreparedCredential<T>, Unprepared>> {}
impl<T, F: Future<Output = Result<PreparedCredential<T>, Unprepared>>> Prepare<T> for F {}

/// What a call is permitted by, apart from a Lease.
struct Current {
    policy: PolicyDecision,
    /// What `policy` was decided by.
    rules: Vec<PolicyRule>,
    access: Access,
    token_id: AgentTokenId,
}

/// The rows a call is authorized by.
struct Access {
    agent: Agent,
    vault: Vault,
    service: Service,
    grant: Grant,
}

/// What it means for a call that no Policy Rule matches and its Grant denies such calls.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MissingRule {
    /// Also if the rule was removed meanwhile, which narrows the policy like a `deny`.
    Refuses,
    /// Its Lease is about to be claimed, and covers that (architecture §4.3).
    LeaseStandsIn,
}

/// What the current Policy Rules make of a call without a Lease.
enum ByRule<T> {
    Decided(CapabilityDecision<T>),
    Asks(Box<Access>),
}

struct Decision<'a, S: ?Sized> {
    store: &'a S,
    keyring: &'a VaultKeyRing,
    call: &'a CapabilityCall<'a>,
    call_hash: Vec<u8>,
    /// The arguments that `record` has scrubbed by `redaction`.
    shown: &'a Value,
    redaction: AuditRedactionMode,
    record: CallRecord,
    /// The one that `prepare` came up with.
    credential_id: Option<CredentialId>,
    /// Any single-use Passkey approval proof consumed with the Lease.
    approval_proof: Option<VerifiedApprovalProof>,
}

/// `prepare` is always passed on by value, so no path can run it twice.
impl<S: Store + ?Sized> Decision<'_, S> {
    async fn run<T>(
        &mut self,
        jit: &dyn JitApprovalHook,
        prepare: impl Prepare<T>,
    ) -> MastResult<CapabilityDecision<T>> {
        let call = self.call;
        let vault_locked = !self.keyring.is_unlocked(&call.vault.id);
        let rules = self.store.list_policy_rules(&call.grant.id).await?;
        let policy = self.evaluate(call.grant, &rules, None, self.now());
        let leases = self.usable_leases(&policy, &rules, vault_locked).await?;
        if !leases.is_empty() {
            let payload = match self.prepare(prepare).await? {
                Ok(payload) => payload,
                Err(denied) => return Ok(denied),
            };
            let missing_rule = match call.credential_use {
                CredentialUse::Brokered => MissingRule::LeaseStandsIn,
                CredentialUse::Disclosed => MissingRule::Refuses,
            };
            let current = match self.recheck(missing_rule).await? {
                Ok(current) => current,
                Err(denied) => return Ok(denied),
            };
            if self.claim(jit, &leases, &current).await? {
                return Ok(self.allowed(payload));
            }
            // Another call used it up, or it expired or was revoked.
            return match (self.allow_by_rule(payload).await?, call.credential_use) {
                (ByRule::Decided(decision), _) => Ok(decision),
                // Whoever had a Lease was approved already, so nobody is asked a second time.
                (ByRule::Asks(_), CredentialUse::Disclosed) => self.lease_gone().await,
                (ByRule::Asks(access), CredentialUse::Brokered) => {
                    self.ask_for_ticket(jit, *access).await
                }
            };
        }
        self.record_rule(&policy);
        match policy {
            PolicyDecision::Allow { .. } => {
                let payload = match self.prepare(prepare).await? {
                    Ok(payload) => payload,
                    Err(denied) => return Ok(denied),
                };
                match self.allow_by_rule(payload).await? {
                    ByRule::Decided(decision) => Ok(decision),
                    ByRule::Asks(access) => self.ask_for_ticket(jit, *access).await,
                }
            }
            PolicyDecision::Deny { reason, .. } => {
                self.deny("Policy denied", Denial::Policy { reason }).await
            }
            PolicyDecision::Ask { .. } => {
                let access = Access {
                    agent: call.agent.clone(),
                    vault: call.vault.clone(),
                    service: call.service.clone(),
                    grant: call.grant.clone(),
                };
                self.ask(jit, access, vault_locked, Some(prepare)).await
            }
        }
    }

    /// The Leases this call could run on, without claiming one.
    async fn usable_leases(
        &self,
        policy: &PolicyDecision,
        rules: &[PolicyRule],
        vault_locked: bool,
    ) -> MastResult<Vec<LeaseRef>> {
        let call = self.call;
        match call.credential_use {
            // An approver can unlock the Vault in the same step.
            CredentialUse::Brokered if vault_locked => return Ok(Vec::new()),
            CredentialUse::Disclosed if !matches!(policy, PolicyDecision::Ask { .. }) => {
                return Ok(Vec::new());
            }
            _ => {}
        }
        let now = self.now();
        let leases = self
            .store
            .list_active_leases(&call.grant.id, call.capability, now)
            .await?;
        Ok(leases
            .into_iter()
            .filter(|lease| {
                let exact = lease.call_hash.as_ref();
                exact.is_none_or(|call_hash| *call_hash == self.call_hash)
            })
            .filter(|lease| {
                matches!(
                    self.evaluate(call.grant, rules, Some(lease), now),
                    PolicyDecision::Allow {
                        lease_id: Some(_),
                        ..
                    }
                )
            })
            .map(|lease| LeaseRef {
                lease_id: lease.id,
                approval_id: lease.approval_request_id,
            })
            .collect())
    }

    /// Spends one of `leases`, which were found before the recheck that returned `checked`, and
    /// records the call as allowed in the same transaction. `false`, and nothing is recorded, if
    /// none is left, or if anything that was checked is different by now.
    async fn claim(
        &mut self,
        jit: &dyn JitApprovalHook,
        leases: &[LeaseRef],
        checked: &Current,
    ) -> MastResult<bool> {
        self.rescrub().await?;
        let now = self.now();
        let on_lease = |lease: &EphemeralLease| CallRecord {
            lease: Some(lease.id.clone()),
            approval: Some(lease.approval_request_id.clone()),
            ..self.record.clone()
        };
        let allowed = |lease: &EphemeralLease| {
            let record = on_lease(lease);
            self.decided(CallOutcome::Allowed, &record).at(now)
        };
        let claim = LeaseClaim {
            leases,
            token_id: &checked.token_id,
            grant: &checked.access.grant,
            service: &checked.access.service,
            rules: &checked.rules,
            capability: self.call.capability,
            call_hash: &self.call_hash,
            now_ms: now,
        };
        let claimed = self.store.claim_lease_with_audit(claim, &allowed).await?;
        let Some(claimed) = claimed else {
            return Ok(false);
        };
        let policy_requires_proof = matches!(
            checked.policy,
            PolicyDecision::Ask { approval_mode, .. } if approval_mode.requires_passkey_proof()
        );
        let proof_required = claimed.proof_required || policy_requires_proof;
        let check_now = self.now().max(claimed.claimed_at);
        match &claimed.approval_proof_enc {
            Some(sealed) => {
                let opened = jit.open_approval_proof(
                    &claimed.lease.approval_request_id,
                    &self.call_hash,
                    sealed,
                    check_now,
                )?;
                if proof_required && opened.is_none() {
                    return Err(MastError::Forbidden(
                        "Passkey approval proof is required for this capability".into(),
                    ));
                }
                self.approval_proof = opened;
            }
            None if proof_required => {
                return Err(MastError::Forbidden(
                    "Passkey approval proof is missing or expired".into(),
                ));
            }
            None => {}
        }
        self.record = on_lease(&claimed.lease);
        Ok(true)
    }

    /// Never holds, as an approval would need a second `prepare` or a Credential kept meanwhile.
    /// Only for a Lease or `allow` lost during `prepare`: any other `ask` is held (ADR 0004).
    async fn ask_for_ticket<T>(
        &mut self,
        jit: &dyn JitApprovalHook,
        access: Access,
    ) -> MastResult<CapabilityDecision<T>> {
        self.credential_id = None;
        let prepare = None::<std::future::Pending<Result<PreparedCredential<T>, Unprepared>>>;
        // The recheck that found this `access` found its Vault unlocked.
        self.ask(jit, access, false, prepare).await
    }

    /// Holds the call only if it can still `prepare`.
    async fn ask<T>(
        &mut self,
        jit: &dyn JitApprovalHook,
        access: Access,
        vault_locked: bool,
        prepare: Option<impl Prepare<T>>,
    ) -> MastResult<CapabilityDecision<T>> {
        let call = self.call;
        let context = JitCallContext {
            grant: access.grant,
            agent: access.agent,
            agent_token: call.agent_token.cloned(),
            service: access.service,
            vault: access.vault,
            capability: call.capability.to_owned(),
            args: call.args.clone(),
            summary_args: call.summary_args.cloned(),
            vault_locked,
            may_hold: prepare.is_some(),
        };
        let resolution = jit.handle_ask(context).await?;
        match resolution {
            JitResolution::Approved {
                approval_id,
                lease_id,
            } => {
                self.record.approval = Some(approval_id.clone());
                match prepare {
                    Some(prepare) => self.after_hold(jit, approval_id, lease_id, prepare).await,
                    None => self.lease_gone().await,
                }
            }
            JitResolution::Pending(approval) => {
                self.record.approval = Some(approval.approval_id.clone());
                self.audit(CallOutcome::Pending).await?;
                Ok(CapabilityDecision::PendingApproval(approval))
            }
            JitResolution::Denied {
                reason,
                cooldown_until,
                approval_id,
            } => {
                self.record.approval = approval_id;
                let denial = Denial::Approval {
                    reason,
                    cooldown_until,
                };
                self.deny("Approval denied", denial).await
            }
            JitResolution::RateLimited { reason } => {
                let denial = Denial::RateLimited { reason };
                self.deny("Approval rate limited", denial).await
            }
        }
    }

    /// The hold can last a minute, and the approver decided about the call as it was before.
    async fn after_hold<T>(
        &mut self,
        jit: &dyn JitApprovalHook,
        approval: ApprovalRequestId,
        lease: Option<LeaseId>,
        prepare: impl Prepare<T>,
    ) -> MastResult<CapabilityDecision<T>> {
        if let Err(denied) = self.recheck(MissingRule::Refuses).await? {
            return Ok(denied);
        }
        let payload = match self.prepare(prepare).await? {
            Ok(payload) => payload,
            Err(denied) => return Ok(denied),
        };
        let current = match self.recheck(MissingRule::Refuses).await? {
            Ok(current) => current,
            Err(denied) => return Ok(denied),
        };
        // Everything still holds, so now the approval may be used up: its own Lease, never
        // another one that would match, too.
        if let Some(lease_id) = lease {
            let lease = LeaseRef {
                lease_id,
                approval_id: approval,
            };
            if self.claim(jit, &[lease], &current).await? {
                return Ok(self.allowed(payload));
            }
        }
        match self.allow_by_rule(payload).await? {
            ByRule::Decided(decision) => Ok(decision),
            ByRule::Asks(_) => self.lease_gone().await,
        }
    }

    /// Whether the call would still be permitted, apart from a Lease: by the token, Agent,
    /// Grant and its granter, Service, Policy Rules and Vault as they are now. `Ok` with a
    /// `Deny` only if no Policy Rule matches and [`MissingRule::LeaseStandsIn`].
    async fn recheck<T>(
        &mut self,
        missing_rule: MissingRule,
    ) -> MastResult<Result<Current, CapabilityDecision<T>>> {
        let call = self.call;
        let now = self.now();
        let verified = verify_token(self.store, call.token.expose_secret(), now).await?;
        let (agent, token_id) = match verified {
            Ok(verified) if verified.agent.id == call.agent.id => {
                (verified.agent, verified.token_id)
            }
            other => {
                let reason = other.map_or_else(|denial| denial.reason, |_| "invalid agent token");
                // On record like every other refused token.
                self.rescrub().await?;
                self.append(AuditRecord::CallTokenDenied {
                    target: call.target(),
                    credential: self.credential_id.as_ref(),
                    reason,
                    record: &self.record,
                })
                .await?;
                return Ok(Err(CapabilityDecision::Denied(Denial::TokenLapsed)));
            }
        };
        let Some(access) = self.current_access(agent, now).await? else {
            let reason = "Grant is no longer active";
            return self.deny(reason, Denial::AccessWithdrawn).await.map(Err);
        };
        if !same_service(&access.service, call.service) {
            let reason = "Service endpoint changed";
            return self.deny(reason, Denial::ServiceChanged).await.map(Err);
        }
        let rules = self.store.list_policy_rules(&access.grant.id).await?;
        let policy = self.evaluate(&access.grant, &rules, None, now);
        if let PolicyDecision::Deny {
            reason,
            matched_rule_id,
        } = &policy
            && (matched_rule_id.is_some() || missing_rule == MissingRule::Refuses)
        {
            self.record_rule(&policy);
            let (why, reason) = ("Denied by updated Policy Rule", reason.clone());
            return self.deny(why, Denial::Policy { reason }).await.map(Err);
        }
        if !self.keyring.is_unlocked(&call.vault.id) {
            return self
                .deny("Vault locked", Denial::VaultLocked)
                .await
                .map(Err);
        }
        Ok(Ok(Current {
            policy,
            rules,
            access,
            token_id,
        }))
    }

    /// Decides a call that has its Credential, but no Lease, by the Policy Rules as they are
    /// now. If they ask, the Credential is gone.
    async fn allow_by_rule<T>(&mut self, payload: T) -> MastResult<ByRule<T>> {
        let Current { policy, access, .. } = match self.recheck(MissingRule::Refuses).await? {
            Ok(current) => current,
            Err(denied) => return Ok(ByRule::Decided(denied)),
        };
        self.record_rule(&policy);
        match policy {
            PolicyDecision::Allow { .. } => self.allow(payload).await.map(ByRule::Decided),
            _ => Ok(ByRule::Asks(Box::new(access))),
        }
    }

    /// Runs `prepare`. The error is the audited refusal of a call without a Credential.
    async fn prepare<T>(
        &mut self,
        prepare: impl Prepare<T>,
    ) -> MastResult<Result<T, CapabilityDecision<T>>> {
        let failure = match prepare.await {
            Ok(credential) => {
                self.credential_id = credential.credential_id;
                return Ok(Ok(credential.payload));
            }
            Err(failure) => failure,
        };
        self.credential_id = failure.credential_id;
        self.record.credential_error = Some(failure.error.api_code());
        let (reason, denial) = match failure.error {
            MastError::VaultLocked(_) => ("Vault locked", Denial::VaultLocked),
            error => (
                "Upstream Credential unavailable",
                Denial::CredentialUnavailable(error),
            ),
        };
        self.deny(reason, denial).await.map(Err)
    }

    /// The real time, also after waiting, but never before the call was made.
    fn now(&self) -> i64 {
        mast_core::now_ms().max(self.call.now_ms)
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

    /// What `agent` has access to now, if that still is through the same Grant.
    async fn current_access(&self, agent: Agent, now: i64) -> MastResult<Option<Access>> {
        let Some(service) = self.store.get_service_by_id(&self.call.service.id).await? else {
            return Ok(None);
        };
        let Some(vault) = self.store.get_vault_by_id(&service.vault_id).await? else {
            return Ok(None);
        };
        let grant = authorize_service(self.store, &agent, &vault, &service, now).await?;
        Ok(grant
            .filter(|grant| grant.id == self.call.grant.id)
            .map(|grant| Access {
                agent,
                vault,
                service,
                grant,
            }))
    }

    fn record_rule(&mut self, policy: &PolicyDecision) {
        self.record.matched_rule = match policy {
            PolicyDecision::Allow {
                matched_rule_id, ..
            }
            | PolicyDecision::Ask {
                matched_rule_id, ..
            }
            | PolicyDecision::Deny {
                matched_rule_id, ..
            } => matched_rule_id.clone(),
        };
    }

    /// Records the authorization before the caller can act on it. Without a Lease: claiming one
    /// records it too.
    async fn allow<T>(&mut self, payload: T) -> MastResult<CapabilityDecision<T>> {
        self.audit(CallOutcome::Allowed).await?;
        Ok(self.allowed(payload))
    }

    /// Only for a call that is on record as allowed.
    fn allowed<T>(&mut self, payload: T) -> CapabilityDecision<T> {
        CapabilityDecision::Allowed(AuthorizedCall {
            payload,
            record: self.record.clone(),
            approval_proof: self.approval_proof.take(),
        })
    }

    async fn lease_gone<T>(&mut self) -> MastResult<CapabilityDecision<T>> {
        let denial = Denial::Approval {
            reason: "approved lease is no longer available".into(),
            cooldown_until: None,
        };
        self.deny("Approval Lease unavailable", denial).await
    }

    async fn deny<T>(
        &mut self,
        reason: &'static str,
        denial: Denial,
    ) -> MastResult<CapabilityDecision<T>> {
        self.audit(CallOutcome::Denied(reason)).await?;
        Ok(CapabilityDecision::Denied(denial))
    }

    async fn audit(&mut self, outcome: CallOutcome) -> MastResult<()> {
        self.rescrub().await?;
        self.append(self.decided(outcome, &self.record)).await
    }

    fn decided<'r>(&'r self, outcome: CallOutcome, record: &'r CallRecord) -> AuditRecord<'r> {
        AuditRecord::CapabilityDecided {
            kind: self.call.kind,
            target: self.call.target(),
            credential: self.credential_id.as_ref(),
            outcome,
            record,
        }
    }

    /// What is kept follows the Service as it is now, not as it was before a hold.
    async fn rescrub(&mut self) -> MastResult<()> {
        let service = self
            .store
            .get_service_by_id_without_catalog(&self.call.service.id)
            .await?;
        if let Some(mode) = service.map(|service| service.audit_redaction_mode)
            && mode != self.redaction
        {
            self.redaction = mode;
            self.record.arguments = Scrubbed::arguments(self.shown, mode);
        }
        Ok(())
    }

    async fn append(&self, record: AuditRecord<'_>) -> MastResult<()> {
        self.store.append_audit_event(record.at(self.now())).await?;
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
