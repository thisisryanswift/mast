use async_trait::async_trait;
use mast_core::*;
use sqlx::{Row, SqliteConnection};

use super::audit::append_event;
use super::authority::require_enabled;
use super::users::{live_session, require_user};
use super::{affected, exec_done, map_opt};
use crate::error::map_sqlx;
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::{MfaRepo, verified_factor};

/// Progressive cooldown durations (ms) after consecutive failed TOTP/recovery attempts.
fn lockout_duration_ms(failed_attempts: i64) -> Option<i64> {
    match failed_attempts {
        0..=4 => None,
        5 => Some(30_000),
        6 => Some(60_000),
        7 => Some(300_000),
        _ => Some(900_000),
    }
}

async fn insert_recovery_codes(
    conn: &mut SqliteConnection,
    user_id: &UserId,
    codes: &[UserMfaRecoveryCode],
) -> MastResult<()> {
    delete_recovery_codes(conn, user_id).await?;
    for code in codes {
        if &code.user_id != user_id {
            return Err(MastError::Validation(
                "recovery code user_id mismatch".into(),
            ));
        }
        exec_done(
            sqlx::query(
                "INSERT INTO user_mfa_recovery_codes (id, user_id, code_hash, used_at, created_at) \
                 VALUES (?, ?, ?, ?, ?)",
            )
            .bind(code.id.as_str())
            .bind(code.user_id.as_str())
            .bind(&code.code_hash)
            .bind(code.used_at)
            .bind(code.created_at)
            .execute(&mut *conn)
            .await,
        )?;
    }
    Ok(())
}

async fn unused_recovery_codes(conn: &mut SqliteConnection, user_id: &UserId) -> MastResult<i64> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM user_mfa_recovery_codes WHERE user_id = ? AND used_at IS NULL",
    )
    .bind(user_id.as_str())
    .fetch_one(conn)
    .await
    .map_err(map_sqlx)
}

async fn delete_recovery_codes(conn: &mut SqliteConnection, user_id: &UserId) -> MastResult<()> {
    exec_done(
        sqlx::query("DELETE FROM user_mfa_recovery_codes WHERE user_id = ?")
            .bind(user_id.as_str())
            .execute(conn)
            .await,
    )
}

/// Advances `last_used_step` to `step` and resets the lockout counters. Returns `false`, changing
/// nothing, unless TOTP is enabled with `secret_enc` and no code of that step or a later one was
/// used. `conn` must be inside the transaction of what the code was given for.
pub(super) async fn claim_totp_step(
    conn: &mut SqliteConnection,
    user_id: &UserId,
    secret_enc: &[u8],
    step: i64,
) -> MastResult<bool> {
    affected(
        sqlx::query(
            "UPDATE user_totp \
             SET last_used_step = ?, failed_attempts = 0, locked_until = NULL \
             WHERE user_id = ? AND enabled = 1 AND secret_enc = ? \
               AND (last_used_step IS NULL OR last_used_step < ?)",
        )
        .bind(step)
        .bind(user_id.as_str())
        .bind(secret_enc)
        .bind(step)
        .execute(conn)
        .await,
    )
    .map(|n| n == 1)
}

/// Whether a verified code still is good for a change to the factor it belongs to. Uses up the
/// time step of a TOTP code.
async fn code_holds(
    conn: &mut SqliteConnection,
    user_id: &UserId,
    secret_enc: &[u8],
    totp_step: Option<i64>,
) -> MastResult<bool> {
    match totp_step {
        Some(step) => claim_totp_step(conn, user_id, secret_enc, step).await,
        None => sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM user_totp \
             WHERE user_id = ? AND enabled = 1 AND secret_enc = ?)",
        )
        .bind(user_id.as_str())
        .bind(secret_enc)
        .fetch_one(conn)
        .await
        .map_err(map_sqlx),
    }
}

#[async_trait]
impl MfaRepo for SqliteStore {
    async fn upsert_pending_totp(&self, totp: &UserTotp) -> MastResult<()> {
        if totp.enabled {
            return Err(MastError::Validation(
                "pending TOTP record must have enabled = false".into(),
            ));
        }
        let mut tx = self.begin_immediate().await?;
        let existing_enabled: Option<i64> =
            sqlx::query_scalar("SELECT enabled FROM user_totp WHERE user_id = ?")
                .bind(totp.user_id.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx)?;
        if existing_enabled == Some(1) {
            return Err(MastError::Conflict("TOTP is already enabled".into()));
        }
        exec_done(
            sqlx::query(
                "INSERT INTO user_totp (user_id, suite_id, secret_enc, enabled, last_used_step, \
                 setup_session_id, failed_attempts, locked_until, created_at, enabled_at) \
                 VALUES (?, ?, ?, 0, NULL, ?, 0, NULL, ?, NULL) \
                 ON CONFLICT(user_id) DO UPDATE SET \
                     suite_id = excluded.suite_id, \
                     secret_enc = excluded.secret_enc, \
                     enabled = 0, \
                     last_used_step = NULL, \
                     setup_session_id = excluded.setup_session_id, \
                     failed_attempts = 0, \
                     locked_until = NULL, \
                     created_at = excluded.created_at, \
                     enabled_at = NULL",
            )
            .bind(totp.user_id.as_str())
            .bind(totp.suite_id.as_str())
            .bind(&totp.secret_enc)
            .bind(totp.setup_session_id.as_ref().map(|s| s.as_str()))
            .bind(totp.created_at)
            .execute(&mut *tx)
            .await,
        )?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_user_totp(&self, user_id: &UserId) -> MastResult<Option<UserTotp>> {
        map_opt(
            sqlx::query("SELECT * FROM user_totp WHERE user_id = ?")
                .bind(user_id.as_str())
                .fetch_optional(self.pool())
                .await,
            rows::user_totp,
        )
    }

    async fn list_mfa_enabled_user_ids(&self) -> MastResult<Vec<UserId>> {
        let rows = sqlx::query("SELECT user_id FROM user_totp WHERE enabled = 1")
            .fetch_all(self.pool())
            .await
            .map_err(map_sqlx)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let raw: String = row.try_get("user_id").map_err(map_sqlx)?;
            out.push(UserId::from_string(raw));
        }
        Ok(out)
    }

    async fn enable_user_totp_and_replace_recovery_codes(
        &self,
        user_id: &UserId,
        expected_secret_enc: &[u8],
        step: i64,
        codes: &[UserMfaRecoveryCode],
        keep_session: &SessionId,
        min_created_at: i64,
        now_ms: i64,
    ) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        require_enabled(&mut tx, user_id).await?;
        // Every other session ends below, and this one is stepped up.
        if !live_session(&mut tx, keep_session, user_id, now_ms).await? {
            return Ok(false);
        }
        let updated = affected(
            sqlx::query(
                "UPDATE user_totp \
                 SET enabled = 1, last_used_step = ?, enabled_at = ?, setup_session_id = NULL, \
                     failed_attempts = 0, locked_until = NULL \
                 WHERE user_id = ? AND enabled = 0 AND secret_enc = ? AND created_at >= ?",
            )
            .bind(step)
            .bind(now_ms)
            .bind(user_id.as_str())
            .bind(expected_secret_enc)
            .bind(min_created_at)
            .execute(&mut *tx)
            .await,
        )?;
        if updated == 0 {
            return Ok(false);
        }
        insert_recovery_codes(&mut tx, user_id, codes).await?;
        // Revoke all other sessions atomically so pre-existing password-only sessions
        // cannot survive 2FA enrollment.
        exec_done(
            sqlx::query("DELETE FROM user_sessions WHERE user_id = ? AND id <> ?")
                .bind(user_id.as_str())
                .bind(keep_session.as_str())
                .execute(&mut *tx)
                .await,
        )?;
        // Upgrade the confirming session's step-up assurance to `totp`.
        exec_done(
            sqlx::query(
                "UPDATE user_sessions SET step_up_at = ?, step_up_method = 'totp' \
                 WHERE id = ? AND user_id = ?",
            )
            .bind(now_ms)
            .bind(keep_session.as_str())
            .bind(user_id.as_str())
            .execute(&mut *tx)
            .await,
        )?;
        let event = AuditRecord::MfaEnrolled {
            user: user_id,
            recovery_codes_issued: codes.len(),
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }

    async fn consume_recovery_code(
        &self,
        user_id: &UserId,
        expected_secret_enc: &[u8],
        code_hash: &[u8],
        spent_on: fn(i64) -> RecoveryCodeUse,
        now_ms: i64,
    ) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        require_enabled(&mut tx, user_id).await?;
        let matching_totp: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM user_totp WHERE user_id = ? AND enabled = 1 AND secret_enc = ?",
        )
        .bind(user_id.as_str())
        .bind(expected_secret_enc)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        if matching_totp.is_none() {
            return Ok(false);
        }
        let updated = affected(
            sqlx::query(
                "UPDATE user_mfa_recovery_codes SET used_at = ? \
                 WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
            )
            .bind(now_ms)
            .bind(user_id.as_str())
            .bind(code_hash)
            .execute(&mut *tx)
            .await,
        )?;
        if updated == 0 {
            return Ok(false);
        }
        exec_done(
            sqlx::query(
                "UPDATE user_totp SET failed_attempts = 0, locked_until = NULL \
                 WHERE user_id = ? AND secret_enc = ?",
            )
            .bind(user_id.as_str())
            .bind(expected_secret_enc)
            .execute(&mut *tx)
            .await,
        )?;
        let event = AuditRecord::RecoveryCodeUsed {
            user: user_id,
            spent_on: spent_on(unused_recovery_codes(&mut tx, user_id).await?),
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }

    async fn record_mfa_failure(
        &self,
        user_id: &UserId,
        expected_secret_enc: &[u8],
        refused: NewAuditEvent,
        now_ms: i64,
    ) -> MastResult<Option<(i64, Option<i64>)>> {
        let mut tx = self.begin_immediate().await?;
        append_event(&mut tx, refused).await?;
        let current: Option<i64> = sqlx::query_scalar(
            "SELECT failed_attempts FROM user_totp \
             WHERE user_id = ? AND enabled = 1 AND secret_enc = ?",
        )
        .bind(user_id.as_str())
        .bind(expected_secret_enc)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        let Some(prev) = current else {
            tx.commit().await.map_err(map_sqlx)?;
            return Ok(None);
        };
        let next = prev.saturating_add(1);
        let locked_until = lockout_duration_ms(next).map(|dur| now_ms.saturating_add(dur));
        exec_done(
            sqlx::query(
                "UPDATE user_totp SET failed_attempts = ?, locked_until = ? \
                 WHERE user_id = ? AND enabled = 1 AND secret_enc = ?",
            )
            .bind(next)
            .bind(locked_until)
            .bind(user_id.as_str())
            .bind(expected_secret_enc)
            .execute(&mut *tx)
            .await,
        )?;
        if let Some(locked_until) = locked_until {
            let event = AuditRecord::MfaLockedOut {
                user: user_id,
                failed_attempts: next,
                locked_until,
            }
            .at(now_ms);
            append_event(&mut tx, event).await?;
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(Some((next, locked_until)))
    }

    async fn count_unused_recovery_codes(&self, user_id: &UserId) -> MastResult<i64> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        unused_recovery_codes(&mut conn, user_id).await
    }

    async fn replace_recovery_codes(
        &self,
        user_id: &UserId,
        expected_secret_enc: &[u8],
        codes: &[UserMfaRecoveryCode],
        totp_step: Option<i64>,
        now_ms: i64,
    ) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        require_enabled(&mut tx, user_id).await?;
        if !code_holds(&mut tx, user_id, expected_secret_enc, totp_step).await? {
            return Ok(false);
        }
        insert_recovery_codes(&mut tx, user_id, codes).await?;
        let event = AuditRecord::RecoveryCodesRegenerated {
            user: user_id,
            recovery_codes_issued: codes.len(),
            verified_by: verified_factor(totp_step),
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }

    async fn disable_user_mfa(
        &self,
        user_id: &UserId,
        expected_secret_enc: &[u8],
        totp_step: Option<i64>,
        now_ms: i64,
    ) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        require_enabled(&mut tx, user_id).await?;
        let require_strong: i64 =
            sqlx::query_scalar("SELECT require_strong_auth FROM users WHERE id = ?")
                .bind(user_id.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx)?
                .unwrap_or(0);
        if require_strong != 0 {
            let passkeys: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM user_passkeys WHERE user_id = ?")
                    .bind(user_id.as_str())
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(map_sqlx)?;
            if passkeys == 0 {
                return Err(MastError::Conflict(
                    "Disable 'Require 2FA or Passkey' or register a Passkey before disabling 2FA"
                        .to_string(),
                ));
            }
        }
        if !code_holds(&mut tx, user_id, expected_secret_enc, totp_step).await? {
            return Ok(false);
        }
        exec_done(
            sqlx::query("DELETE FROM user_totp WHERE user_id = ?")
                .bind(user_id.as_str())
                .execute(&mut *tx)
                .await,
        )?;
        delete_recovery_codes(&mut tx, user_id).await?;
        let event = AuditRecord::MfaDisabled {
            user: user_id,
            verified_by: verified_factor(totp_step),
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }

    async fn disable_user_mfa_offline(&self, user_id: &UserId, now_ms: i64) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        let user = require_user(&mut tx, user_id).await?;
        let removed = affected(
            sqlx::query("DELETE FROM user_totp WHERE user_id = ?")
                .bind(user_id.as_str())
                .execute(&mut *tx)
                .await,
        )?;
        delete_recovery_codes(&mut tx, user_id).await?;
        let cleared_policy = affected(
            sqlx::query(
                "UPDATE users SET require_strong_auth = 0, updated_at = ? \
                 WHERE id = ? AND require_strong_auth = 1",
            )
            .bind(now_ms)
            .bind(user_id.as_str())
            .execute(&mut *tx)
            .await,
        )?;
        let changed = removed > 0 || cleared_policy > 0;
        let event = AuditRecord::MfaDisabledOffline {
            user: &user,
            changed,
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(changed)
    }
}

#[cfg(feature = "test-support")]
#[async_trait]
impl crate::traits::MfaTestSupport for SqliteStore {
    async fn overwrite_totp_suite_id(&self, user_id: &UserId, suite_id: &str) -> MastResult<()> {
        super::require_one(
            sqlx::query("UPDATE user_totp SET suite_id = ? WHERE user_id = ?")
                .bind(suite_id)
                .bind(user_id.as_str())
                .execute(self.pool())
                .await,
            "TOTP secret",
        )
    }
}
