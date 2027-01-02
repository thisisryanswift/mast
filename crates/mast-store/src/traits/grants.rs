//! Grants and their Policy Rules.

use async_trait::async_trait;
use mast_core::*;

/// Optional narrowing for [`GrantRepo::list_grants_for_user`].
#[derive(Clone, Debug, Default)]
pub struct GrantListFilter {
    pub agent_id: Option<AgentId>,
    pub service_id: Option<ServiceId>,
    pub vault_id: Option<VaultId>,
}

/// Combined size limit of the capabilities and constraints of one Grant's Policy Rules.
pub const MAX_POLICY_BYTES: usize = 1024 * 1024;

/// Where a drafted rule's constraints come from.
#[derive(Clone, Debug)]
pub enum RuleConstraints {
    /// Validated constraint JSON.
    Json(String),
    /// The constraints of a rule currently on the Grant, byte for byte.
    CopyOf(PolicyRuleId),
}

#[derive(Clone, Debug)]
pub struct RuleDraft {
    pub capability: String,
    pub effect: PolicyEffect,
    pub approval_mode: ApprovalMode,
    pub constraints: RuleConstraints,
    pub priority: i64,
}

/// What a write was reviewed against. Every mismatch is a `Conflict`.
#[derive(Clone, Debug, Default)]
pub struct GrantExpectation {
    /// Current rule IDs, in any order. Misses changed settings; prefer `grant_revision`.
    pub rule_ids: Option<Vec<PolicyRuleId>>,
    /// [`mast_core::grant_revision`].
    pub grant_revision: Option<String>,
    /// [`mast_core::service_revision`].
    pub service_revision: Option<String>,
    /// The Grant must be neither revoked nor expired when the write commits.
    pub active: bool,
}

/// Input for [`GrantRepo::write_grant_policy`]. `None` fields keep their current value.
#[derive(Clone, Debug)]
pub struct GrantWrite {
    /// The authenticated User. Their right to manage the Grant is checked in the transaction.
    pub actor: UserId,
    pub grant_id: GrantId,
    pub unknown_tool_action: Option<UnknownToolAction>,
    pub max_pending_approvals: Option<i64>,
    pub deny_cooldown_seconds: Option<i64>,
    /// The complete replacement rule set.
    pub rules: Option<Vec<RuleDraft>>,
    /// `Some(false)` restores a revoked Grant and requires both `expected` revisions: its rules
    /// were written for a Service that may have moved while it was revoked.
    pub revoked: Option<bool>,
    pub expected: GrantExpectation,
    /// Decides which Audit Event records the write.
    pub edit: GrantEdit,
    pub now_ms: i64,
}

/// Input for [`GrantRepo::create_grant_policy`]. `grant.granted_by_user_id` is the actor.
#[derive(Clone, Debug)]
pub struct NewGrant {
    pub grant: Grant,
    pub rules: Vec<RuleDraft>,
    pub expected_service_revision: Option<String>,
}

#[async_trait]
pub trait GrantRepo: Send + Sync {
    /// Inserts a Grant as is, checking nobody's authority. Request handlers use
    /// `create_grant_policy`.
    async fn create_grant(&self, grant: &Grant) -> MastResult<()>;
    /// Creates a Grant, its Policy Rules and the `grant.created` Audit Event, after checking
    /// under the write lock that the granting User may still do so.
    async fn create_grant_policy(&self, new: NewGrant) -> MastResult<()>;
    async fn get_grant_by_id(&self, id: &GrantId) -> MastResult<Option<Grant>>;
    async fn get_grant_by_agent_and_service(
        &self,
        agent_id: &AgentId,
        service_id: &ServiceId,
    ) -> MastResult<Option<Grant>>;
    /// Grants visible to `user_id`: they are `owner` or `editor` of the Service's Vault, or
    /// they own the Agent. A plain `member` does not see other Users' Agents' Policy Rules.
    async fn list_grants_for_user(
        &self,
        user_id: &UserId,
        filter: &GrantListFilter,
    ) -> MastResult<Vec<Grant>>;
    /// Unconditional: request handlers use `write_grant_policy`.
    /// Updates mutable fields (`unknown_tool_action`, `max_pending_approvals`,
    /// `deny_cooldown_seconds`, `expires_at`, `revoked_at`, `updated_at`).
    async fn update_grant(&self, grant: &Grant) -> MastResult<()>;
    /// Only the row, without an Audit Event. Users delete Grants through
    /// [`Self::delete_grant_with_audit`].
    async fn delete_grant(&self, id: &GrantId) -> MastResult<bool>;
    /// Deletes the Grant and appends `grant.deleted`. Audits nothing if there is no such Grant.
    /// Checks the actor's authority like [`Self::write_grant_policy`].
    async fn delete_grant_with_audit(
        &self,
        id: &GrantId,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<bool>;
    /// Atomically replaces every Policy Rule on the Grant and revokes active Leases on it.
    /// Every rule's `grant_id` must equal `grant_id` (`Validation` otherwise); nothing changes on error.
    async fn replace_policy_rules(
        &self,
        grant_id: &GrantId,
        rules: &[PolicyRule],
    ) -> MastResult<()>;
    /// Changes a Grant in one transaction: checks the actor's current authority and every
    /// expectation, applies settings, rules and revocation, revokes active Leases, and appends
    /// an Audit Event describing the committed state. Returns the saved Grant. A write that
    /// changes nothing leaves rule IDs and Leases alone. Nothing changes on error.
    async fn write_grant_policy(&self, write: GrantWrite) -> MastResult<Grant>;
    /// Atomically appends a single Policy Rule to its Grant inside `BEGIN IMMEDIATE` without
    /// overwriting concurrent rule edits.
    async fn append_policy_rule(&self, rule: &PolicyRule) -> MastResult<()>;
    /// Rules ordered by `priority` ascending, then `created_at`, then `id`.
    async fn list_policy_rules(&self, grant_id: &GrantId) -> MastResult<Vec<PolicyRule>>;
}
