use async_trait::async_trait;
use mast_core::*;

use super::{affected, exec_done, map_all, map_opt};
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::NotificationRepo;

#[async_trait]
impl NotificationRepo for SqliteStore {
    async fn create_notification_channel(&self, c: &NotificationChannel) -> MastResult<()> {
        exec_done(
            sqlx::query(
                "INSERT INTO notification_channels (id, user_id, kind, display_name, config_enc, \
                 enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(c.id.as_str())
            .bind(c.user_id.as_str())
            .bind(c.kind.as_str())
            .bind(&c.display_name)
            .bind(&c.config_enc)
            .bind(i64::from(c.enabled))
            .bind(c.created_at)
            .bind(c.updated_at)
            .execute(self.pool())
            .await,
        )
    }

    async fn get_notification_channel(
        &self,
        id: &NotificationChannelId,
    ) -> MastResult<Option<NotificationChannel>> {
        map_opt(
            sqlx::query("SELECT * FROM notification_channels WHERE id = ?")
                .bind(id.as_str())
                .fetch_optional(self.pool())
                .await,
            rows::notification_channel,
        )
    }

    async fn list_notification_channels_for_user(
        &self,
        user_id: &UserId,
    ) -> MastResult<Vec<NotificationChannel>> {
        map_all(
            sqlx::query(
                "SELECT * FROM notification_channels WHERE user_id = ? ORDER BY created_at, id",
            )
            .bind(user_id.as_str())
            .fetch_all(self.pool())
            .await,
            rows::notification_channel,
        )
    }

    async fn update_notification_channel(&self, c: &NotificationChannel) -> MastResult<bool> {
        affected(
            sqlx::query(
                "UPDATE notification_channels \
                 SET display_name = ?, config_enc = ?, enabled = ?, updated_at = ? \
                 WHERE id = ? AND user_id = ?",
            )
            .bind(&c.display_name)
            .bind(&c.config_enc)
            .bind(i64::from(c.enabled))
            .bind(c.updated_at)
            .bind(c.id.as_str())
            .bind(c.user_id.as_str())
            .execute(self.pool())
            .await,
        )
        .map(|n| n > 0)
    }

    async fn delete_notification_channel(&self, id: &NotificationChannelId) -> MastResult<bool> {
        affected(
            sqlx::query("DELETE FROM notification_channels WHERE id = ?")
                .bind(id.as_str())
                .execute(self.pool())
                .await,
        )
        .map(|n| n > 0)
    }
}
