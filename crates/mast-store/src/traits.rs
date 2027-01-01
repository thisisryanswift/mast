//! Async domain repository traits. No SQL types appear in these signatures.
//!
//! Conventions:
//! - `create_*` take a fully formed domain struct (caller assigns IDs/timestamps).
//!   Duplicate unique keys return `MastError::Conflict`; dangling references return
//!   `MastError::Validation`.
//! - `get_*` return `Ok(None)` when absent. Lookups never fall back to another row.
//! - `update_*` return `MastError::NotFound` when the target row does not exist.
//! - `delete_*` return `Ok(true)` if a row was removed.
//! - Rows are returned as stored; callers enforce revocation/expiry/disabled checks
//!   unless a method documents that it filters them.

use async_trait::async_trait;
pub use mast_core::MfaFactor;
use mast_core::*;

/// Input for [`UserRepo::update_user_password_and_pq_key`].
#[derive(Debug)]
pub struct PasswordChange {
    /// The User as read when the current password was verified.
    pub user: User,
    pub new_password_hash: String,
    /// The PQ key row `new_pq_key` was derived from; `None` if the User had none.
    pub previous_pq_key: Option<UserPqKey>,
    /// Sealed under the new password. Belongs to `user`.
    pub new_pq_key: UserPqKey,
    /// The caller's own session; every other session of the User is deleted.
    pub keep_session: SessionId,
    pub audit_event: NewAuditEvent,
    pub now_ms: i64,
}

/// A verified Passkey assertion, and what it changes on the stored Passkey.
pub struct PasskeyUse {
    pub id: PasskeyId,
    /// The serialized Passkey the assertion was verified against. Never a later read: that
    /// would hide a sign counter that moved in between.
    pub previous_json: String,
    /// The same with the sign counter and backup state of the assertion, if they differ.
    pub next_json: String,
}

/// What a User proved to log in, as it was when verified. Input for
/// [`UserRepo::create_session_with_proof`], which checks it again.
pub enum LoginProof<'a> {
    /// The password alone, which is not enough with TOTP or a strong-auth policy.
    Password { hash: &'a str },
    /// The password and a TOTP or recovery code.
    Code {
        password_hash: &'a str,
        factor: MfaFactor,
        /// `UserTotp::secret_enc` as the code was verified. Every enrollment has its own, and
        /// recovery codes belong to one too.
        totp_secret_enc: &'a [u8],
    },
    /// A Passkey, after the password if one was needed.
    Passkey {
        used: &'a PasskeyUse,
        password_hash: Option<&'a str>,
    },
}

impl LoginProof<'_> {
    /// What the login counts as for step-up: its strongest factor.
    pub fn step_up_method(&self) -> &'static str {
        match self {
            Self::Password { .. } => "password",
            Self::Code { factor, .. } => factor.as_str(),
            Self::Passkey { .. } => "passkey",
        }
    }
}

/// Input for [`UserRepo::create_cli_session`]. Has no times to compare: the store reads the
/// clock once it holds the write lock, however long that took.
#[derive(Debug)]
pub struct CliSessionApproval {
    pub session: SessionId,
    pub user: UserId,
    pub token_hash: Vec<u8>,
    /// The browser session that approves it, and its step-up as the caller saw it, which the
    /// new session inherits.
    pub parent: SessionId,
    pub step_up_at: Option<i64>,
    pub step_up_method: Option<String>,
    pub step_up_window_ms: i64,
    /// When the login ends (Unix milliseconds), and so the session unless it is collected.
    pub deadline: i64,
    /// `occurred_at` is set to the time of the approval.
    pub audit_event: NewAuditEvent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CliSessionOutcome {
    Created,
    /// The approving session ended, or its User was disabled.
    ParentGone,
    /// The step-up is too old, was replaced, or is of a kind the account no longer accepts.
    StepUpChanged,
    /// The login's deadline passed.
    TooLate,
}

/// Changes an admin makes to a User. `None` keeps what is stored; `email: Some(None)` clears it.
#[derive(Clone, Debug, Default)]
pub struct AdminUserPatch {
    pub display_name: Option<String>,
    pub email: Option<Option<String>>,
    pub role: Option<UserRole>,
    pub disabled: Option<bool>,
}

#[async_trait]
pub trait UserRepo: Send + Sync {
    async fn count_users(&self) -> MastResult<i64>;
    /// Atomically creates the first admin User, default Vault, and VaultKeyWrapper inside
    /// `BEGIN IMMEDIATE`. Fails with `MastError::Conflict` if any User already exists.
    async fn bootstrap_initial_admin(
        &self,
        user: &User,
        vault: &Vault,
        wrapper: &VaultKeyWrapper,
    ) -> MastResult<()>;
    async fn create_user(&self, user: &User) -> MastResult<()>;
    async fn get_user_by_id(&self, id: &UserId) -> MastResult<Option<User>>;
    async fn get_user_by_username(&self, username: &str) -> MastResult<Option<User>>;
    async fn list_users(&self) -> MastResult<Vec<User>>;
    /// Updates the User and appends `user.updated`. If they are disabled now or were until now,
    /// also ends all their sessions, expires the pending Approval Requests of their Agents and
    /// revokes those Agents' Leases. All in one `BEGIN IMMEDIATE` transaction. Returns the User as
    /// stored, and whether they have TOTP enabled. Disabling again keeps the first `disabled_at`.
    ///
    /// Fails with `NotFound`, or with `Conflict` if no enabled admin would be left, changing
    /// nothing.
    async fn admin_update_user(
        &self,
        id: &UserId,
        actor: &UserId,
        patch: AdminUserPatch,
        now_ms: i64,
    ) -> MastResult<(User, bool)>;
    /// Deletes the User's TOTP secret, recovery codes and sessions, clears
    /// `require_strong_auth`, and appends `mfa.reset_by_admin`, all in one `BEGIN IMMEDIATE`
    /// transaction. Passkeys stay. Returns the User as stored, who has no TOTP then, and whether
    /// there was a TOTP secret or policy to remove. Fails with `NotFound`, changing nothing.
    async fn admin_reset_user_mfa(
        &self,
        id: &UserId,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<(User, bool)>;

    async fn create_passkey(&self, passkey: &UserPasskey) -> MastResult<()>;
    async fn list_passkeys_for_user(&self, user_id: &UserId) -> MastResult<Vec<UserPasskey>>;
    async fn get_passkey_by_credential_id(
        &self,
        credential_id: &[u8],
    ) -> MastResult<Option<UserPasskey>>;
    /// Records a successful assertion: stores the updated serialized passkey (sign counter, etc.).
    async fn update_passkey_usage(
        &self,
        id: &PasskeyId,
        passkey_json: &str,
        last_used_at: i64,
    ) -> MastResult<()>;
    /// Deletes a passkey only if it belongs to `user_id`.
    async fn delete_passkey(&self, user_id: &UserId, id: &PasskeyId) -> MastResult<bool>;

    /// Inserts `session` unconditionally, for a User who was authenticated by something other
    /// than a [`LoginProof`]: accepting an invite or initial setup, or an identity provider.
    async fn create_session(&self, session: &UserSession) -> MastResult<()>;
    /// Inserts `session` if `proof` still holds, checking everything the proof relied on in the
    /// same `BEGIN IMMEDIATE` transaction:
    ///
    /// - always, that the User exists and is enabled;
    /// - if the password was proved, that it is still the User's password;
    /// - for the password alone, that the User has neither TOTP nor `require_strong_auth`;
    /// - for a code, that TOTP is still enabled with the secret the code was verified against;
    /// - for a Passkey, that the User still has it and that its serialized state is still
    ///   [`PasskeyUse::previous_json`]. Its new state is stored, with `session.created_at` as
    ///   its last use.
    ///
    /// A Passkey without a sign counter usually keeps the same state when used, so this does
    /// not make an assertion single-use. The caller does, by accepting each challenge once.
    ///
    /// Returns `false`, changing nothing, if any of that no longer holds. Fails with
    /// `Validation` if the step-up of `session` is not [`LoginProof::step_up_method`].
    async fn create_session_with_proof(
        &self,
        session: &UserSession,
        proof: &LoginProof<'_>,
    ) -> MastResult<bool>;
    /// Creates a CLI session on the authority of a live browser session and audits it, in one
    /// `BEGIN IMMEDIATE` transaction. Unless the outcome is `Created`, nothing is written.
    async fn create_cli_session(
        &self,
        approval: CliSessionApproval,
    ) -> MastResult<CliSessionOutcome>;
    /// Gives a session created by [`Self::create_cli_session`] its full lifetime, counted from
    /// the approval, and returns it with its User. All of that happens in one transaction, so
    /// the caller has nothing left to check. `None`, and no change, if the session is gone or
    /// expired, its User was disabled, or `deadline` passed. Safe to repeat.
    async fn collect_cli_session(
        &self,
        token_hash: &[u8],
        lifetime_ms: i64,
        deadline: i64,
    ) -> MastResult<Option<(UserSession, User)>>;
    /// Returns the session for `token_hash` only if it has not expired at `now_ms`.
    async fn get_session_by_hash(
        &self,
        token_hash: &[u8],
        now_ms: i64,
    ) -> MastResult<Option<UserSession>>;
    async fn update_session_step_up(
        &self,
        id: &SessionId,
        step_up_at: i64,
        method: &str,
    ) -> MastResult<()>;
    /// Updates `users.require_strong_auth`. Enabling requires at least one Passkey or
    /// enabled TOTP and revokes all sessions other than `keep_session` inside `BEGIN IMMEDIATE`.
    async fn set_user_require_strong_auth(
        &self,
        user_id: &UserId,
        require: bool,
        keep_session: Option<&SessionId>,
        now_ms: i64,
    ) -> MastResult<()>;
    async fn delete_session_by_hash(&self, token_hash: &[u8]) -> MastResult<bool>;
    /// Deletes every session of `user_id` except `keep`; returns how many were removed.
    async fn delete_other_sessions_for_user(
        &self,
        user_id: &UserId,
        keep: &SessionId,
    ) -> MastResult<u64>;
    /// Replaces the password hash and the PQ key sealed under it, deletes the User's other
    /// sessions, and audits the change in one `BEGIN IMMEDIATE` transaction.
    ///
    /// Fails with `Conflict`, changing nothing, if the password hash or PQ key is no longer
    /// the one the caller read.
    async fn update_user_password_and_pq_key(&self, change: PasswordChange) -> MastResult<()>;
    /// Removes sessions with `expires_at <= now_ms`; returns how many were removed.
    async fn delete_expired_sessions(&self, now_ms: i64) -> MastResult<u64>;
}

/// A Credential re-encrypted by a key rotation, with the ciphertext it was made from.
/// Every seal uses a fresh nonce, so the ciphertext identifies the exact revision read.
#[derive(Clone, Debug)]
pub struct ReencryptedCredential {
    pub credential: Credential,
    pub previous_ciphertext: Vec<u8>,
}

#[async_trait]
pub trait VaultRepo: Send + Sync {
    async fn create_vault(&self, vault: &Vault) -> MastResult<()>;
    async fn get_vault_by_id(&self, id: &VaultId) -> MastResult<Option<Vault>>;
    async fn get_vault_by_owner_slug(
        &self,
        owner_user_id: &UserId,
        slug: &str,
    ) -> MastResult<Option<Vault>>;
    /// Resolves a Vault by slug alone (e.g. `/mcp/<vault>/<service>`).
    ///
    /// Fails closed: `Ok(None)` if no Vault matches, `Err(Conflict)` if the slug is
    /// ambiguous across Users. Never picks one of several matches.
    async fn find_unique_vault_by_slug(&self, slug: &str) -> MastResult<Option<Vault>>;
    async fn list_vaults_for_user(&self, owner_user_id: &UserId) -> MastResult<Vec<Vault>>;
    /// All Vaults where `user_id` holds any Vault Membership (`owner`, `editor`, or `member`).
    async fn list_vaults_for_member(
        &self,
        user_id: &UserId,
    ) -> MastResult<Vec<(Vault, VaultMemberRole)>>;
    async fn list_all_auto_unlock_vaults(&self) -> MastResult<Vec<Vault>>;
    /// Updates mutable fields (`slug`, `display_name`, `lock_policy`, `auto_lock_seconds`,
    /// `kek_version`, `unmatched_host_policy`, `updated_at`). Owner and creation time are immutable.
    /// Updates Vault settings. `kek_version` is ignored: only
    /// `rotate_vault_key_atomic` may change it, so a writer holding a stale
    /// [`Vault`] cannot roll back a concurrent rotation.
    async fn update_vault(&self, vault: &Vault) -> MastResult<()>;
    async fn delete_vault(&self, id: &VaultId) -> MastResult<bool>;

    async fn add_vault_key_wrapper(&self, wrapper: &VaultKeyWrapper) -> MastResult<()>;
    async fn list_vault_key_wrappers(&self, vault_id: &VaultId)
    -> MastResult<Vec<VaultKeyWrapper>>;
    async fn delete_vault_key_wrapper_for_user(
        &self,
        vault_id: &VaultId,
        user_id: &UserId,
    ) -> MastResult<u64>;
    /// Atomically rotates a Vault's `kek_version`, replaces active wrappers, and updates
    /// re-encrypted Credentials inside a single `BEGIN IMMEDIATE` transaction.
    ///
    /// Fails with `Conflict`, changing nothing, if a Credential was added, removed, or
    /// replaced since the caller read it.
    async fn rotate_vault_key_atomic(
        &self,
        vault_id: &VaultId,
        new_kek_version: i64,
        wrappers: &[VaultKeyWrapper],
        credentials: &[ReencryptedCredential],
        now_ms: i64,
    ) -> MastResult<()>;
}

/// How an atomic Service update treats existing Credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialInvalidation {
    None,
    /// Delete access/refresh tokens and static secrets, keeping any static `oauth21_client`.
    TokensOnly,
    /// Delete every Credential on the Service (including any `oauth21_client`).
    All,
}

/// Input for [`ServiceRepo::apply_service_patch`]: updates the Service row and applies
/// credential invalidation, optional OAuth client replacement, pending OAuth flow cleanup,
/// and approval/lease expiry inside one `BEGIN IMMEDIATE` transaction.
///
/// What was checked before may be out of date by then, so the transaction checks it again.
#[derive(Clone, Debug)]
pub struct ServicePatch {
    /// The authenticated User. Has to be enabled, and `owner` or `editor` of the Vault.
    pub actor: UserId,
    /// Only an Admin may make this change: it sets private or loopback egress, or moves the
    /// endpoints of a Service that has it.
    pub requires_admin: bool,
    /// [`mast_core::service_revision`] of the Service the change was reviewed against.
    pub expected_service_revision: Option<String>,
    pub service: Service,
    pub invalidation: CredentialInvalidation,
    pub clear_oauth_flows: bool,
    pub expire_approvals_and_leases: bool,
    pub clear_discovered_tools: bool,
    pub replacement_credential: Option<Credential>,
}

/// A Service and what is bound to it, all at one moment.
#[derive(Clone, Debug)]
pub struct ServiceEditSnapshot {
    pub service: Service,
    /// The static `oauth21_client`, still sealed.
    pub oauth_client: Option<Credential>,
    /// The kinds of the stored Credentials, each once, sorted by name.
    pub credential_kinds: Vec<CredentialKind>,
    pub pending_oauth_flows: i64,
    /// Neither decided nor past their expiry.
    pub pending_approvals: i64,
    /// Neither revoked, expired nor used up.
    pub active_leases: i64,
}

/// Input for [`ServiceRepo::create_service_with_credentials`].
#[derive(Clone, Debug)]
pub struct NewService {
    /// The authenticated User. Has to be enabled, and `owner` or `editor` of the Vault.
    pub actor: UserId,
    /// Only an Admin may create it: it has private or loopback egress.
    pub requires_admin: bool,
    /// Complete, including what `config_json` says about the Credentials.
    pub service: Service,
    /// Sealed for `service`, at most one of each kind.
    pub credentials: Vec<Credential>,
}

/// Input for [`ServiceRepo::rotate_credentials`].
#[derive(Clone, Debug)]
pub struct CredentialRotation {
    /// The authenticated User. Has to be enabled, and `owner` or `editor` of the Vault.
    pub actor: UserId,
    /// [`mast_core::service_revision`] of the Service the rotation was prepared for.
    pub expected_service_revision: Option<String>,
    /// The Service as it was when the request was checked and `credentials` were sealed.
    pub service: Service,
    /// Replaces the `config_json` of the Service. `None` leaves the row as it is.
    pub config_json: Option<String>,
    /// Sealed for `service`. Each fills or replaces the slot of its kind.
    pub credentials: Vec<Credential>,
    pub now_ms: i64,
}

#[async_trait]
pub trait ServiceRepo: Send + Sync {
    /// Only the row, without an Audit Event. Users create Services through
    /// [`Self::create_service_with_credentials`].
    async fn create_service(&self, service: &Service) -> MastResult<()>;
    /// Stores a Service, its first Credentials and the `service.created` Audit Event in one
    /// `BEGIN IMMEDIATE` transaction. `Forbidden` if the actor lost the authority to do so, and
    /// `Conflict` if the slug is taken or the Vault Key was rotated. Nothing is left on error.
    async fn create_service_with_credentials(&self, new: NewService) -> MastResult<()>;
    /// Replaces Credentials of a Service, and the settings that go with them, together with the
    /// `credential.rotated` Audit Event in one `BEGIN IMMEDIATE` transaction. Returns the
    /// Service as stored. `Forbidden` if the actor lost the authority to do so, and `Conflict`
    /// if the Service is not the expected one anymore. Nothing changes on error.
    async fn rotate_credentials(&self, rotation: CredentialRotation) -> MastResult<Service>;
    async fn get_service_by_id(&self, id: &ServiceId) -> MastResult<Option<Service>>;
    /// Same as [`Self::get_service_by_id`], omitting `discovered_tools_json` for hot paths
    /// (such as per-message SSE access checks) that do not inspect the cached tool catalog.
    async fn get_service_by_id_without_catalog(
        &self,
        id: &ServiceId,
    ) -> MastResult<Option<Service>>;
    async fn get_service_by_vault_slug(
        &self,
        vault_id: &VaultId,
        slug: &str,
    ) -> MastResult<Option<Service>>;
    async fn list_services_for_vault(&self, vault_id: &VaultId) -> MastResult<Vec<Service>>;
    async fn count_services_for_vault(&self, vault_id: &VaultId) -> MastResult<i64>;
    /// Updates mutable configuration fields. `vault_id`, `created_at`, and the
    /// discovered-tools cache are not changed (see `update_service_discovered_tools`).
    /// Replaces the Service row. Changing `upstream_url` also expires the Service's pending
    /// Approval Requests and revokes its Leases, in the same transaction.
    async fn update_service(&self, service: &Service) -> MastResult<()>;
    /// Atomically applies a Service patch together with credential invalidation/replacement,
    /// pending OAuth flow cleanup, discovered-tool reset, and approval/lease revocation.
    /// `Forbidden` if the actor lost the authority to make it, and `Conflict` if the Service is
    /// no longer the one expected. Nothing changes on error.
    async fn apply_service_patch(&self, patch: ServicePatch) -> MastResult<()>;
    /// Read-only: a Service with everything [`Self::apply_service_patch`] can take away from it.
    /// One read transaction, so a concurrent edit is either in all of it or in none.
    async fn service_edit_snapshot(
        &self,
        id: &ServiceId,
        now_ms: i64,
    ) -> MastResult<Option<ServiceEditSnapshot>>;
    /// Stores a catalog fetched from `synced`, the Service as it was when the sync began.
    /// `Conflict` if its configuration changed meanwhile, when the tools may be another
    /// endpoint's, or if another sync finished meanwhile, when they may be older.
    async fn update_service_discovered_tools(
        &self,
        synced: &Service,
        discovered_tools_json: Option<&str>,
        synced_at: i64,
    ) -> MastResult<()>;
    async fn delete_service(&self, id: &ServiceId) -> MastResult<bool>;
}

#[async_trait]
pub trait CredentialRepo: Send + Sync {
    /// Inserts or replaces the single Credential for `(service_id, credential_kind)`.
    ///
    /// On replace, the original `id` and `created_at` are kept. `vault_id` must match the
    /// Service's Vault (`Validation` otherwise). Returns the stored row.
    ///
    /// `upstream_url` is the endpoint this Credential was obtained for. Fails with
    /// `Conflict` if the Service has moved since, or if the Vault Key was rotated.
    async fn upsert_credential(
        &self,
        credential: &Credential,
        upstream_url: Option<&str>,
    ) -> MastResult<Credential>;
    /// The Credential for `service`. Fails with `Conflict` if the stored Service no longer
    /// has `service.upstream_url`, so a caller holding an outdated row can never send the
    /// Credential for a new endpoint to the previous one.
    async fn get_credential_for_service(
        &self,
        service: &Service,
        kind: CredentialKind,
    ) -> MastResult<Option<Credential>>;
    async fn list_credentials_for_service(
        &self,
        service_id: &ServiceId,
    ) -> MastResult<Vec<Credential>>;
    async fn delete_credentials_for_service(&self, service_id: &ServiceId) -> MastResult<u64>;
}

#[async_trait]
pub trait OAuthFlowRepo: Send + Sync {
    async fn create_oauth_flow(&self, flow: &OAuthPendingFlow) -> MastResult<()>;
    /// Read-only lookup of a pending OAuth flow without consuming it.
    async fn get_oauth_flow(&self, state: &str) -> MastResult<Option<OAuthPendingFlow>>;
    /// Atomically deletes and returns the flow for `state` (single use).
    ///
    /// An expired flow is still deleted but yields `Ok(None)`.
    async fn consume_oauth_flow(&self, state: &str) -> MastResult<Option<OAuthPendingFlow>>;
    async fn purge_expired_oauth_flows(&self, now_ms: i64) -> MastResult<u64>;
}

/// Changes to an Agent. `None` keeps what is stored.
#[derive(Clone, Debug, Default)]
pub struct AgentPatch {
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub disabled: Option<bool>,
}

#[async_trait]
pub trait AgentRepo: Send + Sync {
    async fn create_agent(&self, agent: &Agent) -> MastResult<()>;
    async fn get_agent_by_id(&self, id: &AgentId) -> MastResult<Option<Agent>>;
    async fn get_agent_by_owner_slug(
        &self,
        owner_user_id: &UserId,
        slug: &str,
    ) -> MastResult<Option<Agent>>;
    async fn list_agents_for_user(&self, owner_user_id: &UserId) -> MastResult<Vec<Agent>>;
    async fn list_all_agents(&self) -> MastResult<Vec<Agent>>;
    /// Updates the Agent, appends `agent.updated`, and (when disabled status changes) expires
    /// its pending Approval Requests and revokes its Leases, all in one `BEGIN IMMEDIATE`
    /// transaction. Nothing changes on error.
    async fn update_agent(
        &self,
        id: &AgentId,
        actor: &UserId,
        patch: AgentPatch,
        now_ms: i64,
    ) -> MastResult<Agent>;
    async fn delete_agent(&self, id: &AgentId) -> MastResult<bool>;

    async fn create_agent_token(&self, token: &AgentToken) -> MastResult<()>;
    /// Exchanges the consumed `code` for `token`: stores the token and appends
    /// `oauth.inbound_token_issued` in one `BEGIN IMMEDIATE` transaction. Returns `false`, having
    /// stored neither, unless the token's Agent and the User who owns it are enabled then.
    async fn issue_agent_token_if_enabled(
        &self,
        token: &AgentToken,
        code: &InboundOAuthCode,
    ) -> MastResult<bool>;
    async fn get_agent_token_by_id(&self, id: &AgentTokenId) -> MastResult<Option<AgentToken>>;
    /// Returns the token row for `token_prefix` as stored (including revoked/expired);
    /// the caller must constant-time compare `token_hash` and check revocation/expiry.
    async fn get_agent_token_by_prefix(&self, token_prefix: &str)
    -> MastResult<Option<AgentToken>>;
    async fn list_tokens_for_agent(&self, agent_id: &AgentId) -> MastResult<Vec<AgentToken>>;
    async fn touch_agent_token_last_used(&self, id: &AgentTokenId, now_ms: i64) -> MastResult<()>;
    /// Sets `revoked_at` if not already revoked. Returns `false` if missing or already revoked.
    async fn revoke_agent_token(&self, id: &AgentTokenId, now_ms: i64) -> MastResult<bool>;
}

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
    async fn delete_grant(&self, id: &GrantId) -> MastResult<bool>;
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
        promoted_rule: Option<PolicyRule>,
    },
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
    /// All Policy Rules of the Grant, as [`GrantRepo::list_policy_rules`] returned them.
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
    /// Transitions `approved` → `consumed`. Returns `false` if not currently `approved`.
    async fn mark_approval_consumed(&self, id: &ApprovalRequestId, now_ms: i64)
    -> MastResult<bool>;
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
    /// Returns the Lease with its post-consumption `remaining_uses`, or `Ok(None)` without
    /// having spent anything.
    async fn claim_lease(&self, claim: LeaseClaim<'_>) -> MastResult<Option<EphemeralLease>>;
    /// Revokes all unrevoked leases on `grant_id`.
    async fn revoke_leases_for_grant(&self, grant_id: &GrantId, now_ms: i64) -> MastResult<u64>;
    /// Revokes all unrevoked leases on any Grant targeting a Service in `vault_id`.
    async fn revoke_leases_for_vault(&self, vault_id: &VaultId, now_ms: i64) -> MastResult<u64>;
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

/// Input for [`NotificationRepo::create_notification_channel_with_audit`].
#[derive(Clone, Debug)]
pub struct NewChannel {
    /// Belongs to the authenticated User, who has to be enabled.
    pub channel: NotificationChannel,
    /// Only an Admin may create it: it has private or loopback egress.
    pub requires_admin: bool,
    pub audit_event: NewAuditEvent,
}

/// Input for [`NotificationRepo::update_notification_channel_with_audit`].
#[derive(Clone, Debug)]
pub struct ChannelUpdate {
    /// The authenticated User. Has to be enabled, and to own the channel.
    pub actor: UserId,
    /// Only an Admin may make this change: it sets private or loopback egress, or moves the
    /// target of a channel that has it.
    pub requires_admin: bool,
    /// The channel as it was when the change was decided on.
    pub expected: NotificationChannel,
    /// Replaces the name, configuration, `enabled` and `updated_at` of `expected`.
    pub channel: NotificationChannel,
    pub audit_event: NewAuditEvent,
}

/// Every audited method runs in one `BEGIN IMMEDIATE` transaction, so a channel never changes
/// without its Audit Event, and checks there again what the caller checked before.
#[async_trait]
pub trait NotificationRepo: Send + Sync {
    /// Only the row, without an Audit Event. Users create channels through
    /// [`Self::create_notification_channel_with_audit`].
    async fn create_notification_channel(&self, channel: &NotificationChannel) -> MastResult<()>;
    /// `Forbidden` if the User may not create it anymore.
    async fn create_notification_channel_with_audit(&self, new: NewChannel) -> MastResult<()>;
    async fn get_notification_channel(
        &self,
        id: &NotificationChannelId,
    ) -> MastResult<Option<NotificationChannel>>;
    async fn list_notification_channels_for_user(
        &self,
        user_id: &UserId,
    ) -> MastResult<Vec<NotificationChannel>>;
    /// `NotFound` if the actor has no such channel, `Forbidden` if they may not make the change
    /// anymore, and `Conflict` if the channel is not as `expected`, whenever it changed.
    async fn update_notification_channel_with_audit(&self, update: ChannelUpdate)
    -> MastResult<()>;
    /// Returns `false`, and audits nothing, if the actor has no such channel.
    async fn delete_notification_channel_with_audit(
        &self,
        id: &NotificationChannelId,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<bool>;
}

/// Query for [`AuditRepo::list_audit_events`]. Results are newest (highest `seq`) first.
#[derive(Clone, Debug, Default)]
pub struct AuditListFilter {
    /// Defaults to 100; clamped to `1..=1000`.
    pub limit: Option<u32>,
    /// Only events with `seq < before_seq` (keyset pagination).
    pub before_seq: Option<i64>,
    pub event_types: Vec<String>,
    pub exclude_event_types: Vec<String>,
    pub decision: Option<AuditDecision>,
    pub service_id: Option<ServiceId>,
    pub actor_id: Option<String>,
    pub owner_user_id: Option<UserId>,
}

#[derive(Clone, Copy, Debug)]
pub enum AuditCutoff {
    BeforeSeq(i64),
    BeforeTime(i64),
}

/// The latest checkpoint and all live rows in a single read transaction.
#[async_trait]
pub trait AuditSnapshot: Send {
    fn checkpoint(&self) -> Option<&AuditCheckpoint>;
    /// Ascending from the first stored row, including any overlap with the checkpoint.
    async fn next_page(&mut self, limit: u32) -> MastResult<Vec<AuditEvent>>;
}

#[async_trait]
pub trait AuditRepo: Send + Sync {
    async fn audit_snapshot(&self) -> MastResult<Box<dyn AuditSnapshot>>;
    /// Appends a hash-chained event inside `BEGIN IMMEDIATE`, assigning
    /// `seq = last_seq + 1` and `event_hash = compute_audit_event_hash(seq, prev_hash, event)`.
    async fn append_audit_event(&self, event: NewAuditEvent) -> MastResult<AuditEvent>;
    async fn list_audit_events(&self, filter: &AuditListFilter) -> MastResult<Vec<AuditEvent>>;
    async fn latest_audit_checkpoint(&self) -> MastResult<Option<AuditCheckpoint>>;
    async fn min_audit_seq(&self) -> MastResult<Option<i64>>;
    async fn list_audit_events_after_seq(
        &self,
        after_seq: i64,
        limit: u32,
    ) -> MastResult<Vec<AuditEvent>>;
    /// Highest qualifying live sequence, excluding the live head.
    async fn audit_archive_target(&self, cutoff: AuditCutoff) -> MastResult<Option<i64>>;
    async fn record_checkpoint_and_prune_audit(
        &self,
        checkpoint: &AuditCheckpoint,
    ) -> MastResult<u64>;
    async fn vacuum_after_archive(&self) -> MastResult<()>;
    /// Entire live segment in ascending order. Use bounded pages for verification.
    async fn list_all_audit_events_ordered(&self) -> MastResult<Vec<AuditEvent>>;
}

#[async_trait]
pub trait InviteRepo: Send + Sync {
    async fn create_invite(&self, invite: &UserInvite) -> MastResult<()>;
    async fn get_invite_by_token_hash(&self, token_hash: &[u8]) -> MastResult<Option<UserInvite>>;
    async fn list_invites(&self) -> MastResult<Vec<UserInvite>>;
    async fn delete_invite(&self, id: &UserInviteId) -> MastResult<bool>;
    /// Atomically consumes a valid unaccepted, unexpired invite and creates the new User,
    /// default Vault, and VaultKeyWrapper inside `BEGIN IMMEDIATE`.
    async fn accept_invite_and_create_user(
        &self,
        token_hash: &[u8],
        user: &User,
        vault: &Vault,
        wrapper: &VaultKeyWrapper,
        now_ms: i64,
    ) -> MastResult<UserInvite>;
}

#[async_trait]
pub trait BundleRepo: Send + Sync {
    async fn create_bundle(&self, bundle: &Bundle, services: &[BundleService]) -> MastResult<()>;
    async fn get_bundle_by_id(&self, id: &BundleId) -> MastResult<Option<Bundle>>;
    async fn get_bundle_by_owner_slug(
        &self,
        owner_user_id: &UserId,
        slug: &str,
    ) -> MastResult<Option<Bundle>>;
    /// Returns the Bundle if `slug` is globally unique across users, `None` if absent,
    /// or `MastError::Conflict` if multiple users share `slug`.
    async fn get_bundle_by_slug(&self, slug: &str) -> MastResult<Option<Bundle>>;
    async fn list_bundles_for_user(&self, owner_user_id: &UserId) -> MastResult<Vec<Bundle>>;
    async fn update_bundle(
        &self,
        bundle: &Bundle,
        services: Option<&[BundleService]>,
    ) -> MastResult<()>;
    async fn delete_bundle(&self, id: &BundleId) -> MastResult<bool>;
    async fn list_bundle_services(&self, bundle_id: &BundleId) -> MastResult<Vec<BundleService>>;
}

#[async_trait]
pub trait InboundOAuthRepo: Send + Sync {
    async fn create_inbound_oauth_client(&self, client: &InboundOAuthClient) -> MastResult<()>;
    /// Stores or refreshes a `cimd` client, keeping the original ID, creation time and
    /// outstanding authorization codes. Fails with `Conflict` rather than replace a
    /// client of another kind.
    async fn upsert_inbound_oauth_client(&self, client: &InboundOAuthClient) -> MastResult<()>;
    async fn get_inbound_oauth_client(
        &self,
        client_id: &str,
    ) -> MastResult<Option<InboundOAuthClient>>;
    /// Deletes `cimd` clients whose cached document expired at or before `expired_before`,
    /// unless an authorization code still refers to them.
    async fn purge_expired_inbound_oauth_clients(&self, expired_before: i64) -> MastResult<u64>;
    async fn create_inbound_oauth_code(&self, code: &InboundOAuthCode) -> MastResult<()>;
    /// Creates a code for a `cimd` client whether or not its document is cached. If it is
    /// not, the client row the code needs holds nothing but the `client_id`, with
    /// `cached_until = 0`.
    async fn create_inbound_oauth_document_code(&self, code: &InboundOAuthCode) -> MastResult<()>;
    /// Atomically deletes and returns the authorization code if unexpired. A client row
    /// that existed only for this code goes with it.
    async fn consume_inbound_oauth_code(
        &self,
        code_hash: &[u8],
        now_ms: i64,
    ) -> MastResult<Option<InboundOAuthCode>>;
    async fn purge_expired_inbound_oauth_codes(&self, now_ms: i64) -> MastResult<u64>;
}

#[async_trait]
pub trait OidcRepo: Send + Sync {
    async fn upsert_oidc_identity(&self, identity: &OidcIdentity) -> MastResult<()>;
    async fn get_oidc_identity(
        &self,
        provider_id: &str,
        subject: &str,
    ) -> MastResult<Option<OidcIdentity>>;
}

#[async_trait]
pub trait VaultMemberRepo: Send + Sync {
    async fn upsert_vault_member(&self, member: &VaultMember) -> MastResult<()>;
    async fn get_vault_member(
        &self,
        vault_id: &VaultId,
        user_id: &UserId,
    ) -> MastResult<Option<VaultMember>>;
    async fn list_vault_members(&self, vault_id: &VaultId) -> MastResult<Vec<VaultMember>>;
    /// Returns all User IDs with `owner` or `editor` role on `vault_id`.
    async fn list_vault_approvers(&self, vault_id: &VaultId) -> MastResult<Vec<UserId>>;
    /// Removes a member (and any `user_pq_wrapped` key wrapper for them). Rejects removing
    /// the last `owner` with `MastError::Conflict`.
    async fn remove_vault_member(&self, vault_id: &VaultId, user_id: &UserId) -> MastResult<bool>;
}

#[async_trait]
pub trait UserPqKeyRepo: Send + Sync {
    async fn upsert_user_pq_key(&self, key: &UserPqKey) -> MastResult<()>;
    /// Inserts a per-User PQ keypair only if the User has none yet (`INSERT OR IGNORE`),
    /// so lazy login backfill can never overwrite a keypair created by a password change.
    async fn insert_user_pq_key_if_absent(&self, key: &UserPqKey) -> MastResult<bool>;
    async fn get_user_pq_key(&self, user_id: &UserId) -> MastResult<Option<UserPqKey>>;
}

#[async_trait]
pub trait MfaRepo: Send + Sync {
    /// Stores a pending (`enabled = 0`) TOTP secret for `user_id`, replacing any prior
    /// unconfirmed pending setup. Fails with `Conflict` if TOTP is already enabled.
    async fn upsert_pending_totp(&self, totp: &UserTotp) -> MastResult<()>;
    async fn get_user_totp(&self, user_id: &UserId) -> MastResult<Option<UserTotp>>;
    /// Returns all User IDs that currently have TOTP MFA enabled (`enabled = 1`).
    async fn list_mfa_enabled_user_ids(&self) -> MastResult<Vec<UserId>>;
    /// Atomically flips the exact pending TOTP setup (`enabled = 0 AND secret_enc = ? AND
    /// created_at >= min_created_at`) to enabled, records the confirming `step`, replaces
    /// recovery codes, revokes all other sessions, and marks `keep_session` stepped up via
    /// `totp` inside `BEGIN IMMEDIATE`. Returns `false` if the pending setup was missing,
    /// expired, or replaced concurrently.
    #[allow(clippy::too_many_arguments)]
    async fn enable_user_totp_and_replace_recovery_codes(
        &self,
        user_id: &UserId,
        expected_secret_enc: &[u8],
        step: i64,
        codes: &[UserMfaRecoveryCode],
        keep_session: &SessionId,
        min_created_at: i64,
        now_ms: i64,
    ) -> MastResult<bool>;
    /// Atomically advances `last_used_step` to `step` and resets lockout counters only if
    /// TOTP is enabled with `expected_secret_enc` and `last_used_step < step` (replay guard).
    async fn claim_totp_step(
        &self,
        user_id: &UserId,
        expected_secret_enc: &[u8],
        step: i64,
    ) -> MastResult<bool>;
    /// Atomically consumes one unused recovery code matching `code_hash` for `user_id`
    /// while `user_totp` still has `enabled = 1 AND secret_enc = expected_secret_enc`, and
    /// resets lockout counters.
    async fn consume_recovery_code(
        &self,
        user_id: &UserId,
        expected_secret_enc: &[u8],
        code_hash: &[u8],
        now_ms: i64,
    ) -> MastResult<bool>;
    /// Increments `failed_attempts` on the matching enabled `user_totp` row and sets
    /// exponential `locked_until` backoff once the failure threshold is reached.
    /// Returns `Some((failed_attempts, locked_until))` if the row matched.
    async fn record_mfa_failure(
        &self,
        user_id: &UserId,
        expected_secret_enc: &[u8],
        now_ms: i64,
    ) -> MastResult<Option<(i64, Option<i64>)>>;
    async fn count_unused_recovery_codes(&self, user_id: &UserId) -> MastResult<i64>;
    /// Atomically replaces all recovery codes for a User whose enabled TOTP row still
    /// matches `expected_secret_enc`. Returns `false` if TOTP was disabled or rotated.
    async fn replace_recovery_codes(
        &self,
        user_id: &UserId,
        expected_secret_enc: &[u8],
        codes: &[UserMfaRecoveryCode],
    ) -> MastResult<bool>;
    /// Atomically deletes the User's TOTP row and all recovery codes.
    /// When `expected_secret_enc` is `Some`, checks the row still matches (returns `false` on
    /// concurrent swap). When `enforce_strong_auth_policy` is `true`, refuses to remove TOTP
    /// if `require_strong_auth` is enabled and no Passkeys exist. When `false` (offline
    /// break-glass recovery), also clears `require_strong_auth`.
    async fn disable_user_mfa(
        &self,
        user_id: &UserId,
        expected_secret_enc: Option<&[u8]>,
        enforce_strong_auth_policy: bool,
    ) -> MastResult<bool>;
}

/// Something that can happen to a User while they log in. For [`UserTestSupport`].
#[cfg(feature = "test-support")]
#[derive(Clone, Copy, Debug)]
pub enum UserChange<'a> {
    DisplayName(&'a str),
    Role(UserRole),
    Disabled,
    /// `None` leaves the User without a password.
    PasswordHash(Option<&'a str>),
    StrongAuthRequired,
    /// The serialized state of every Passkey of the User.
    PasskeyState(&'a str),
    PasskeysDeleted,
    /// Replaces any TOTP secret the User has. It is a pending setup unless `enabled`.
    Totp {
        secret_enc: &'a [u8],
        enabled: bool,
    },
    TotpDeleted,
}

/// An open write transaction. Dropping it rolls it back.
#[cfg(feature = "test-support")]
pub struct HeldWrite(pub(crate) sqlx::Transaction<'static, sqlx::Sqlite>);

#[cfg(feature = "test-support")]
impl HeldWrite {
    pub async fn commit(self) -> MastResult<()> {
        self.0.commit().await.map_err(crate::error::map_sqlx)
    }
}

/// Changes to a User that other writers have to wait for, for testing what those do when they
/// lose the race. Never part of a production build.
#[cfg(feature = "test-support")]
#[async_trait]
pub trait UserTestSupport: Send + Sync {
    /// Makes `change` in a `BEGIN IMMEDIATE` transaction that stays open, so that nobody else
    /// sees it or can write until [`HeldWrite::commit`]. Also makes changes no other trait can.
    async fn hold_user_change(
        &self,
        user_id: &UserId,
        change: UserChange<'_>,
    ) -> MastResult<HeldWrite>;
}

/// Damage that no other trait can do to a stored TOTP secret, for testing that callers fail
/// closed. Never part of a production build.
#[cfg(feature = "test-support")]
#[async_trait]
pub trait MfaTestSupport: Send + Sync {
    /// Stores any text as the `suite_id` of the User's TOTP secret. Reading the secret fails
    /// until it is a known suite again. `NotFound` if the User has none.
    async fn overwrite_totp_suite_id(&self, user_id: &UserId, suite_id: &str) -> MastResult<()>;
}

/// Corrupt stored Audit Events without recomputing their hashes. Test builds only.
#[cfg(feature = "test-support")]
#[async_trait]
pub trait AuditTestSupport: Send + Sync {
    async fn alter_archive_digest(&self) -> MastResult<()>;
    async fn truncate_audit_after(&self, seq: i64) -> MastResult<()>;
    async fn alter_audit_reason(&self, seq: i64) -> MastResult<()>;
    async fn move_audit_event(&self, from: i64, to: i64) -> MastResult<()>;
}

/// Every repository, for callers that want a single `Arc<dyn Store>`.
pub trait Store:
    UserRepo
    + MfaRepo
    + VaultRepo
    + VaultMemberRepo
    + UserPqKeyRepo
    + ServiceRepo
    + CredentialRepo
    + OAuthFlowRepo
    + AgentRepo
    + GrantRepo
    + ApprovalRepo
    + ApprovalActionTokenRepo
    + NotificationRepo
    + AuditRepo
    + InviteRepo
    + BundleRepo
    + InboundOAuthRepo
    + OidcRepo
{
}

impl<T> Store for T where
    T: UserRepo
        + MfaRepo
        + VaultRepo
        + VaultMemberRepo
        + UserPqKeyRepo
        + ServiceRepo
        + CredentialRepo
        + OAuthFlowRepo
        + AgentRepo
        + GrantRepo
        + ApprovalRepo
        + ApprovalActionTokenRepo
        + NotificationRepo
        + AuditRepo
        + InviteRepo
        + BundleRepo
        + InboundOAuthRepo
        + OidcRepo
{
}
