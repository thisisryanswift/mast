//! Authenticator apps and recovery codes.

use async_trait::async_trait;
use mast_core::*;

/// A code that was right when it was verified. The write that it authorizes uses it up in its own
/// transaction, which also forgets failed attempts.
pub enum VerifiedCode {
    /// Uses up its time step: no code of that step or an earlier one works anymore.
    Totp { step: i64 },
    /// Appends `mfa.recovery_code_used`, too.
    RecoveryCode { hash: Vec<u8> },
}

impl VerifiedCode {
    pub fn factor(&self) -> MfaFactor {
        match self {
            Self::Totp { .. } => MfaFactor::Totp,
            Self::RecoveryCode { .. } => MfaFactor::RecoveryCode,
        }
    }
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
    /// recovery codes, revokes all other sessions, marks `keep_session` stepped up via
    /// `totp`, and appends `mfa.enrolled` inside `BEGIN IMMEDIATE`. Returns `false` if the
    /// pending setup was missing, expired, or replaced concurrently, or if `keep_session` ended.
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
    /// Whether the User has an unused recovery code with this hash. Only tells whether a code is
    /// right: the write that it authorizes checks that again, and uses it up.
    async fn has_unused_recovery_code(
        &self,
        user_id: &UserId,
        code_hash: &[u8],
    ) -> MastResult<bool>;
    /// Records a wrong code: appends `refused`, increments `failed_attempts` on the matching
    /// enabled `user_totp` row and sets exponential `locked_until` backoff once the failure
    /// threshold is reached, which also appends `mfa.lockout`, all in one `BEGIN IMMEDIATE`
    /// transaction. `refused` is appended even if no row matches anymore.
    /// Returns `Some((failed_attempts, locked_until))` if the row matched.
    async fn record_mfa_failure(
        &self,
        user_id: &UserId,
        expected_secret_enc: &[u8],
        refused: NewAuditEvent,
        now_ms: i64,
    ) -> MastResult<Option<(i64, Option<i64>)>>;
    async fn count_unused_recovery_codes(&self, user_id: &UserId) -> MastResult<i64>;
    /// Atomically replaces all recovery codes for a User whose enabled TOTP row still
    /// matches `expected_secret_enc`, and appends `mfa.recovery_codes_regenerated`.
    /// `code` is what the User proved for it, which this uses up. Returns `false`, changing
    /// nothing, if TOTP was disabled or rotated, or that code used already.
    async fn replace_recovery_codes(
        &self,
        user_id: &UserId,
        expected_secret_enc: &[u8],
        codes: &[UserMfaRecoveryCode],
        code: &VerifiedCode,
        now_ms: i64,
    ) -> MastResult<bool>;
    /// Atomically deletes the User's TOTP row and all recovery codes, and appends
    /// `mfa.disabled`. `code` and the result are as in [`Self::replace_recovery_codes`].
    /// Fails with `Conflict` if `require_strong_auth` is enabled and no Passkeys exist.
    async fn disable_user_mfa(
        &self,
        user_id: &UserId,
        expected_secret_enc: &[u8],
        code: &VerifiedCode,
        now_ms: i64,
    ) -> MastResult<bool>;
    /// Offline break-glass recovery: deletes the User's TOTP row, enabled or not, and all
    /// recovery codes, clears `require_strong_auth`, and appends `mfa.disabled_offline`, all in
    /// one `BEGIN IMMEDIATE` transaction. Returns whether there was a TOTP row or policy to
    /// remove; it is audited either way. Fails with `NotFound` if there is no such User.
    async fn disable_user_mfa_offline(&self, user_id: &UserId, now_ms: i64) -> MastResult<bool>;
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
