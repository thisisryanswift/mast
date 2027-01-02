//! Approval Requests, their Leases and their quick-action tokens.

use async_trait::async_trait;
use mast_core::*;

use super::{EventFor, PasskeyUse};

/// The exact call an approval was given for, as stored when it was verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewedCall {
    /// The exact capability, which the Lease is for. The request only stores its safe form.
    pub capability: String,
    pub call_hash: Vec<u8>,
    pub full_args_enc: SecretBytes,
}

/// An Approval Request without its sealed arguments, which can be megabytes, and with what is
/// shown next to it.
#[derive(Clone, Debug)]
pub struct ApprovalSummary {
    /// Its `full_args_enc` is always `None`; see `sealed_bytes`.
    pub request: ApprovalRequest,
    /// Size of the sealed arguments, if there are any.
    pub sealed_bytes: Option<i64>,
    pub display: ApprovalDisplay,
}

/// The current names around an Approval Request.
#[derive(Clone, Debug)]
pub struct ApprovalDisplay {
    pub agent_slug: String,
    pub service_slug: String,
    pub vault_id: VaultId,
    pub vault_slug: String,
    pub vault_lock_policy: VaultLockPolicy,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PendingOverview {
    pub count: i64,
    /// When the first of them expires, which nothing else announces.
    pub earliest_expires_at: Option<i64>,
}

/// Which Approval Requests to list, newest first.
#[derive(Clone, Debug)]
pub struct ApprovalListFilter {
    /// The effective status: at `now_ms`, a `pending` request past its `expires_at` counts as
    /// `expired`.
    pub status: Option<ApprovalStatus>,
    pub now_ms: i64,
    /// Only requests listed after this one.
    pub before: Option<ApprovalRequestId>,
    pub limit: u32,
}

/// What a decision does to its Approval Request. An approval cannot be expressed without
/// the Lease that makes it usable.
#[derive(Clone, Debug)]
pub enum ApprovalOutcome {
    Denied,
    Approved {
        /// What the approver was shown. The request must still hold exactly this.
        reviewed: Box<ReviewedCall>,
        scope: DecisionScope,
        lease: Box<EphemeralLease>,
        /// The Service endpoint the decision was made for.
        upstream_url: Option<String>,
        /// Allow rule added to the Grant unless it already has an equivalent one.
        promoted_rule: Option<Box<PolicyRule>>,
        /// When set, the Grant's Policy Rules must still match this snapshot under the write lock.
        expected_rules: Option<Vec<PolicyRule>>,
        /// Optional ephemeral Passkey approval proof sealed with the host key.
        approval_proof_enc: Option<SecretBytes>,
        /// Optional verified Passkey assertion whose counter/state update commits atomically.
        passkey_use: Option<Box<PasskeyUse>>,
    },
}

/// A Lease claimed inside `BEGIN IMMEDIATE`, paired with any single-use Passkey approval proof
/// cleared from `approval_requests` in the same transaction.
#[derive(Clone, Debug)]
pub struct ClaimedLease {
    pub lease: EphemeralLease,
    pub approval_proof_enc: Option<SecretBytes>,
    pub proof_required: bool,
    pub claimed_at: i64,
}

/// Input for [`ApprovalRepo::decide_approval_request`].
#[derive(Clone, Debug)]
pub struct ApprovalDecision {
    pub approval_id: ApprovalRequestId,
    pub decided_by: UserId,
    pub outcome: ApprovalOutcome,
    /// Appended in order, after every other write.
    pub audit_events: Vec<NewAuditEvent>,
    pub now_ms: i64,
}

/// A Lease, and the Approval Request that left it.
#[derive(Clone, Debug)]
pub struct LeaseRef {
    pub lease_id: LeaseId,
    pub approval_id: ApprovalRequestId,
}

/// One call that is about to run on a Lease, with the rows it was checked against. A claim
/// passes only if these still say the same.
#[derive(Clone, Copy)]
pub struct LeaseClaim<'a> {
    /// The Leases the caller found before that check. No other Lease is ever claimed.
    pub leases: &'a [LeaseRef],
    /// What the Agent authenticated with.
    pub token_id: &'a AgentTokenId,
    pub grant: &'a Grant,
    pub service: &'a Service,
    /// All Policy Rules of the Grant, as [`GrantRepo::list_policy_rules`](super::GrantRepo::list_policy_rules)
    /// returned them.
    pub rules: &'a [PolicyRule],
    pub capability: &'a str,
    pub call_hash: &'a [u8],
    pub now_ms: i64,
}

#[async_trait]
pub trait ApprovalRepo: Send + Sync {
    /// `upstream_url` is the endpoint the call was made for; `Conflict` if the Service has
    /// since moved.
    async fn create_approval_request(
        &self,
        request: &ApprovalRequest,
        upstream_url: Option<&str>,
    ) -> MastResult<()>;
    /// [`Self::create_approval_request`], with its Audit Event in the same transaction.
    /// `Forbidden`, storing neither, unless the Grant still is what authorizes this Agent to use
    /// this Service, as for [`Self::claim_lease`].
    async fn create_approval_request_with_audit(
        &self,
        request: &ApprovalRequest,
        upstream_url: Option<&str>,
        audit_event: NewAuditEvent,
    ) -> MastResult<()>;
    async fn get_approval_request(
        &self,
        id: &ApprovalRequestId,
    ) -> MastResult<Option<ApprovalRequest>>;
    async fn get_approval_summary(
        &self,
        id: &ApprovalRequestId,
    ) -> MastResult<Option<ApprovalSummary>>;
    /// The requests `approver_user_id` may decide.
    async fn list_approvals_for_approver(
        &self,
        approver_user_id: &UserId,
        filter: &ApprovalListFilter,
    ) -> MastResult<Vec<ApprovalSummary>>;
    /// The unexpired pending requests `approver_user_id` may decide, all together.
    async fn pending_approvals_overview(
        &self,
        approver_user_id: &UserId,
        now_ms: i64,
    ) -> MastResult<PendingOverview>;
    /// The unexpired pending request for this exact call, if it has the arguments an approver
    /// needs.
    async fn find_pending_approval(
        &self,
        grant_id: &GrantId,
        call_hash: &[u8],
        now_ms: i64,
    ) -> MastResult<Option<ApprovalSummary>>;
    /// Pending requests on the Grant that have not expired at `now_ms`.
    async fn count_pending_approvals_for_grant(
        &self,
        grant_id: &GrantId,
        now_ms: i64,
    ) -> MastResult<i64>;
    /// Most recent `denied` request for this exact call decided at or after `since_ms`.
    async fn find_recent_denied_approval(
        &self,
        grant_id: &GrantId,
        call_hash: &[u8],
        since_ms: i64,
    ) -> MastResult<Option<ApprovalSummary>>;
    /// Decides a request, writes its Lease, promoted Policy Rule, and Audit Events, and
    /// invalidates its remaining quick-action tokens in one `BEGIN IMMEDIATE` transaction:
    /// either all of it is stored or none is.
    ///
    /// Returns the updated row, or `Ok(None)` if the request is no longer `pending`, has
    /// expired, or `decided_by` is not an `owner` / `editor` of its Vault, or if an approval
    /// was given for other arguments than the request holds now. An approval
    /// fails with `Forbidden` if its Grant was revoked or has expired. Both expiries are
    /// checked inside the transaction against the later of `now_ms` and the real clock,
    /// because the caller may have waited since reading `now_ms`.
    ///
    /// Fails with `Conflict` if the Service has moved from the outcome's `upstream_url`,
    /// and with `Validation` if the Lease or rule does not belong to the request.
    async fn decide_approval_request(
        &self,
        decision: ApprovalDecision,
    ) -> MastResult<Option<ApprovalRequest>>;
    /// Erases the sealed exact arguments of every request, decided or not, with
    /// `expires_at <= now_ms`; returns how many had any.
    async fn purge_expired_full_args(&self, now_ms: i64) -> MastResult<u64>;

    /// `upstream_url` is the endpoint the decision was made for; `Conflict` if the Service
    /// has since moved. Stores [`lease_capability_key`] in place of the capability; matching
    /// takes and returns the exact one.
    async fn create_lease(
        &self,
        lease: &EphemeralLease,
        upstream_url: Option<&str>,
    ) -> MastResult<()>;
    /// Unrevoked, unexpired leases with uses remaining for the Grant + capability.
    async fn list_active_leases(
        &self,
        grant_id: &GrantId,
        capability: &str,
        now_ms: i64,
    ) -> MastResult<Vec<EphemeralLease>>;
    /// Atomically claims one use of one of `claim.leases` inside `BEGIN IMMEDIATE`.
    ///
    /// The Lease has to be for this Grant + capability, unrevoked, unexpired, with uses
    /// remaining, and its `call_hash` NULL or equal to the call's. Call-bound Leases are
    /// preferred over TTL Leases. Everything the call is authorized by must still hold, too:
    /// - the Agent token and the Grant are neither revoked nor expired, and the Agent and the
    ///   User who owns it are enabled;
    /// - the User who granted it is enabled and still a Vault member who may grant this Agent;
    /// - the Service is enabled, and goes to the same endpoint with the same configuration;
    /// - the Policy Rules and the Grant's action for unknown tools are the ones in `claim`.
    ///
    /// All of that is checked once the write lock is held, against the later of `now_ms` and the
    /// real clock.
    ///
    /// The last use also turns the Approval Request of the Lease from `approved` to `consumed`.
    ///
    /// Returns the Lease with its post-consumption `remaining_uses`, or `Ok(None)` without
    /// having spent anything. Appends no Audit Event: calls are authorized through
    /// [`Self::claim_lease_with_audit`].
    async fn claim_lease(&self, claim: LeaseClaim<'_>) -> MastResult<Option<EphemeralLease>>;
    /// [`Self::claim_lease`], with the Audit Event about the call that runs on the claimed Lease
    /// in the same transaction, returning any ephemeral Passkey approval proof cleared on claim.
    async fn claim_lease_with_audit(
        &self,
        claim: LeaseClaim<'_>,
        audit_event: &EventFor<'_, EphemeralLease>,
    ) -> MastResult<Option<ClaimedLease>>;
    /// Revokes all unrevoked leases on `grant_id`.
    async fn revoke_leases_for_grant(&self, grant_id: &GrantId, now_ms: i64) -> MastResult<u64>;
    /// The stored half of a Panic Lock: revokes all unrevoked leases on any Grant targeting a
    /// Service in `vaults` and appends `vault.panic_lock`, in one `BEGIN IMMEDIATE` transaction.
    /// `locked` are those of `vaults` whose Vault Key was in memory. The caller zeroizes the keys
    /// first, so that they are gone even if this fails: with `Forbidden`, and for all of `vaults`,
    /// if the actor is not `owner` or `editor` of each.
    async fn revoke_leases_for_panic_lock(
        &self,
        vaults: &[VaultId],
        locked: &[VaultId],
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<()>;
}

/// Single-use tokens behind notification quick actions. Deciding an Approval Request
/// ([`ApprovalRepo::decide_approval_request`]) invalidates its tokens too.
#[async_trait]
pub trait ApprovalActionTokenRepo: Send + Sync {
    /// Stores a token if its Approval Request is still pending and unexpired, by the later of
    /// `token.created_at` and the real clock once the write lock is held. Otherwise it could
    /// never be used, and the result is `false`.
    async fn create_approval_action_token(&self, token: &ApprovalActionToken) -> MastResult<bool>;
    /// Atomically marks an unused, unexpired token as used and returns it. `Ok(None)` if it
    /// is unknown, already used or invalidated, or expired.
    async fn consume_approval_action_token(
        &self,
        token_hash: &[u8],
        now_ms: i64,
    ) -> MastResult<Option<ApprovalActionToken>>;
    /// Marks every unused token of the Approval Request as used.
    async fn invalidate_approval_action_tokens(
        &self,
        approval_id: &ApprovalRequestId,
        now_ms: i64,
    ) -> MastResult<()>;
    /// Deletes tokens with `expires_at <= now_ms`; returns how many were removed.
    async fn purge_expired_approval_action_tokens(&self, now_ms: i64) -> MastResult<u64>;
}
