//! Users, their Passkeys, sessions and post-quantum keys.

use async_trait::async_trait;
use mast_core::*;

use super::VerifiedCode;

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
#[derive(Clone)]
pub struct PasskeyUse {
    pub id: PasskeyId,
    /// The serialized Passkey the assertion was verified against. Never a later read: that
    /// would hide a sign counter that moved in between.
    pub previous_json: String,
    /// The same with the sign counter and backup state of the assertion, if they differ.
    pub next_json: String,
}

impl std::fmt::Debug for PasskeyUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasskeyUse")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// What a User proved to log in, as it was when verified. Input for
/// [`UserRepo::create_session_with_proof`], which checks it again.
pub enum LoginProof<'a> {
    /// The password alone, which is not enough with TOTP or a strong-auth policy.
    Password { hash: &'a str },
    /// The password and a TOTP or recovery code.
    Code {
        password_hash: &'a str,
        /// `UserTotp::secret_enc` as the code was verified. Every enrollment has its own, and
        /// recovery codes belong to one too.
        totp_secret_enc: &'a [u8],
        code: &'a VerifiedCode,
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
            Self::Code { code, .. } => code.factor().as_str(),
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
    /// Creates the first admin User, their default Vault and its key wrapper, and appends
    /// `auth.setup`, all in one `BEGIN IMMEDIATE` transaction. Fails with `Conflict`, changing
    /// nothing, if any User already exists.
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
    /// `actor` has to be an enabled Admin, or only enabled to change the `display_name` or
    /// `email` of their own account. Changes nothing if it fails: with `Forbidden` if they are
    /// not, with `NotFound`, or with `Conflict` if no enabled admin would be left.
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
    /// there was a TOTP secret or policy to remove. Changes nothing if it fails: with
    /// `Forbidden` if `actor` is not an enabled Admin, or with `NotFound`.
    async fn admin_reset_user_mfa(
        &self,
        id: &UserId,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<(User, bool)>;

    /// Stores the Passkey and appends `auth.passkey_registered`.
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
    /// Deletes a passkey only if it belongs to `user_id`, and appends `auth.passkey_deleted` if
    /// so. Fails with `Conflict` if it is the last factor `require_strong_auth` relies on.
    async fn delete_passkey(
        &self,
        user_id: &UserId,
        id: &PasskeyId,
        now_ms: i64,
    ) -> MastResult<bool>;

    /// Inserts `session` unconditionally, for a User who was authenticated by something other
    /// than a [`LoginProof`]: accepting an invite or initial setup, or an identity provider.
    async fn create_session(&self, session: &UserSession) -> MastResult<()>;
    /// Signs a User in whom an identity provider vouched for: stores `new_link`, if the identity
    /// was not linked to them before, the session and its Audit Event in one `BEGIN IMMEDIATE`
    /// transaction. `Forbidden` if the User is disabled, and `Conflict` if the identity was
    /// linked to another User meanwhile.
    async fn create_oidc_session(
        &self,
        session: &UserSession,
        new_link: Option<&OidcIdentity>,
        audit_event: NewAuditEvent,
    ) -> MastResult<()>;
    /// Inserts `session` if `proof` still holds, checking everything the proof relied on in the
    /// same `BEGIN IMMEDIATE` transaction:
    ///
    /// - always, that the User exists and is enabled;
    /// - if the password was proved, that it is still the User's password;
    /// - for the password alone, that the User has neither TOTP nor `require_strong_auth`;
    /// - for a code, that TOTP is still enabled with the secret the code was verified against, and
    ///   that the code can still be used. It is used up, see [`VerifiedCode`];
    /// - for a Passkey, that the User still has it and that its serialized state is still
    ///   [`PasskeyUse::previous_json`]. Its new state is stored, with `session.created_at` as
    ///   its last use.
    ///
    /// A Passkey without a sign counter usually keeps the same state when used, so this does
    /// not make an assertion single-use. The caller does, by accepting each challenge once.
    ///
    /// `audit_events` are appended in order, after the session.
    ///
    /// Returns `false`, changing nothing, if any of that no longer holds. Fails with
    /// `Validation` if the step-up of `session` is not [`LoginProof::step_up_method`].
    async fn create_session_with_proof(
        &self,
        session: &UserSession,
        proof: &LoginProof<'_>,
        audit_events: Vec<NewAuditEvent>,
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
    /// Uses up the time step of a verified TOTP code, steps `session` up with it, and appends
    /// `auth.step_up`, all in one `BEGIN IMMEDIATE` transaction. Returns `false`, changing
    /// nothing, if the session ended, TOTP is not enabled with `totp_secret_enc` anymore, or a
    /// code of that step or a later one was used already.
    async fn step_up_with_totp(
        &self,
        session: &UserSession,
        totp_secret_enc: &[u8],
        totp_step: i64,
        now_ms: i64,
    ) -> MastResult<bool>;
    /// Updates `users.require_strong_auth`. Enabling requires at least one Passkey or
    /// enabled TOTP and revokes all sessions other than `keep_session`. Appends
    /// `mfa.policy_updated` too, all inside `BEGIN IMMEDIATE`.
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

#[async_trait]
pub trait UserPqKeyRepo: Send + Sync {
    async fn upsert_user_pq_key(&self, key: &UserPqKey) -> MastResult<()>;
    /// Stores the User's first PQ keypair and appends `auth.pq_key_created`, in one
    /// `BEGIN IMMEDIATE` transaction. Returns `false`, changing nothing, if they have one
    /// already, so that a lazy backfill never replaces the keypair of a concurrent password
    /// change, or if they are disabled.
    async fn insert_user_pq_key_if_absent(&self, key: &UserPqKey) -> MastResult<bool>;
    async fn get_user_pq_key(&self, user_id: &UserId) -> MastResult<Option<UserPqKey>>;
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
