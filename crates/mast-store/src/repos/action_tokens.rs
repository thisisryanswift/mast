use async_trait::async_trait;
use mast_core::*;
use sqlx::SqliteConnection;

use super::{affected, exec_done, map_opt};
use crate::error::map_sqlx;
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::ApprovalActionTokenRepo;

/// Spends every unused token of `approval_id`. Also runs inside the decision transaction.
pub(super) async fn invalidate_for_approval(
    conn: &mut SqliteConnection,
    approval_id: &ApprovalRequestId,
    now_ms: i64,
) -> MastResult<()> {
    exec_done(
        sqlx::query(
            "UPDATE approval_action_tokens SET used_at = ? \
             WHERE approval_request_id = ? AND used_at IS NULL",
        )
        .bind(now_ms)
        .bind(approval_id.as_str())
        .execute(conn)
        .await,
    )
}

#[async_trait]
impl ApprovalActionTokenRepo for SqliteStore {
    async fn create_approval_action_token(&self, t: &ApprovalActionToken) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        // Not before: minting or waiting for the lock may have outlasted the request.
        let now = mast_core::now_ms().max(t.created_at);
        let inserted = affected(
            sqlx::query(
                "INSERT INTO approval_action_tokens (id, token_hash, approval_request_id, \
                 user_id, action, call_hash, expires_at, used_at, created_at) \
                 SELECT ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS ( \
                     SELECT 1 FROM approval_requests WHERE id = ? AND call_hash = ? \
                     AND status = 'pending' AND expires_at > ?)",
            )
            .bind(t.id.as_str())
            .bind(&t.token_hash)
            .bind(t.approval_request_id.as_str())
            .bind(t.user_id.as_str())
            .bind(t.action.as_str())
            .bind(&t.call_hash)
            .bind(t.expires_at)
            .bind(t.used_at)
            .bind(t.created_at)
            .bind(t.approval_request_id.as_str())
            .bind(&t.call_hash)
            .bind(now)
            .execute(&mut *tx)
            .await,
        )?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(inserted > 0)
    }

    async fn consume_approval_action_token(
        &self,
        token_hash: &[u8],
        now_ms: i64,
    ) -> MastResult<Option<ApprovalActionToken>> {
        let mut tx = self.begin_immediate().await?;
        let token = map_opt(
            sqlx::query(
                "UPDATE approval_action_tokens SET used_at = ? \
                 WHERE token_hash = ? AND used_at IS NULL AND expires_at > ? RETURNING *",
            )
            .bind(now_ms)
            .bind(token_hash)
            .bind(now_ms)
            .fetch_optional(&mut *tx)
            .await,
            rows::approval_action_token,
        )?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(token)
    }

    async fn invalidate_approval_action_tokens(
        &self,
        approval_id: &ApprovalRequestId,
        now_ms: i64,
    ) -> MastResult<()> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        invalidate_for_approval(&mut conn, approval_id, now_ms).await
    }

    async fn purge_expired_approval_action_tokens(&self, now_ms: i64) -> MastResult<u64> {
        affected(
            sqlx::query("DELETE FROM approval_action_tokens WHERE expires_at <= ?")
                .bind(now_ms)
                .execute(self.pool())
                .await,
        )
    }
}
