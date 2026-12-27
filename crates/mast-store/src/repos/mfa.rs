use async_trait::async_trait;
use mast_core::*;
use sqlx::{Row, SqliteConnection};

use super::{affected, exec_done, map_opt};
use crate::error::map_sqlx;
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::MfaRepo;

async fn insert_recovery_codes(
    conn: &mut SqliteConnection,
    user_id: &UserId,
    codes: &[UserMfaRecoveryCode],
) -> MastResult<()> {
    exec_done(
        sqlx::query("DELETE FROM user_mfa_recovery_codes WHERE user_id = ?")
            .bind(user_id.as_str())
            .execute(&mut *conn)
            .await,
    )?;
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
                "INSERT INTO user_totp (user_id, suite_id, secret_enc, enabled, last_used_step, created_at, enabled_at) \
                 VALUES (?, ?, ?, 0, NULL, ?, NULL) \
                 ON CONFLICT(user_id) DO UPDATE SET \
                     suite_id = excluded.suite_id, \
                     secret_enc = excluded.secret_enc, \
                     enabled = 0, \
                     last_used_step = NULL, \
                     created_at = excluded.created_at, \
                     enabled_at = NULL",
            )
            .bind(totp.user_id.as_str())
            .bind(totp.suite_id.as_str())
            .bind(&totp.secret_enc)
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
        step: i64,
        codes: &[UserMfaRecoveryCode],
        now_ms: i64,
    ) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        let updated = affected(
            sqlx::query(
                "UPDATE user_totp SET enabled = 1, last_used_step = ?, enabled_at = ? \
                 WHERE user_id = ? AND enabled = 0",
            )
            .bind(step)
            .bind(now_ms)
            .bind(user_id.as_str())
            .execute(&mut *tx)
            .await,
        )?;
        if updated == 0 {
            return Ok(false);
        }
        insert_recovery_codes(&mut tx, user_id, codes).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }

    async fn claim_totp_step(&self, user_id: &UserId, step: i64) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        let updated = affected(
            sqlx::query(
                "UPDATE user_totp SET last_used_step = ? \
                 WHERE user_id = ? AND enabled = 1 AND (last_used_step IS NULL OR last_used_step < ?)",
            )
            .bind(step)
            .bind(user_id.as_str())
            .bind(step)
            .execute(&mut *tx)
            .await,
        )?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(updated == 1)
    }

    async fn consume_recovery_code(
        &self,
        user_id: &UserId,
        code_hash: &[u8],
        now_ms: i64,
    ) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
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
        tx.commit().await.map_err(map_sqlx)?;
        Ok(updated == 1)
    }

    async fn count_unused_recovery_codes(&self, user_id: &UserId) -> MastResult<i64> {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_mfa_recovery_codes WHERE user_id = ? AND used_at IS NULL",
        )
        .bind(user_id.as_str())
        .fetch_one(self.pool())
        .await
        .map_err(map_sqlx)
    }

    async fn replace_recovery_codes(
        &self,
        user_id: &UserId,
        codes: &[UserMfaRecoveryCode],
    ) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        let enabled: Option<i64> =
            sqlx::query_scalar("SELECT enabled FROM user_totp WHERE user_id = ?")
                .bind(user_id.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx)?;
        if enabled != Some(1) {
            return Err(MastError::Conflict("TOTP is not enabled".into()));
        }
        insert_recovery_codes(&mut tx, user_id, codes).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(())
    }

    async fn disable_user_mfa(&self, user_id: &UserId) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        exec_done(
            sqlx::query("DELETE FROM user_mfa_recovery_codes WHERE user_id = ?")
                .bind(user_id.as_str())
                .execute(&mut *tx)
                .await,
        )?;
        let removed = affected(
            sqlx::query("DELETE FROM user_totp WHERE user_id = ?")
                .bind(user_id.as_str())
                .execute(&mut *tx)
                .await,
        )?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(removed > 0)
    }
}
