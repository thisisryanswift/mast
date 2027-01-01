use async_trait::async_trait;
use mast_core::*;
use sqlx::SqliteConnection;

use super::audit::append_event;
use super::{exec_done, map_all, map_opt, require_one};
use crate::error::map_sqlx;
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::{ChannelUpdate, NewChannel, NotificationRepo};

async fn insert_channel(conn: &mut SqliteConnection, c: &NotificationChannel) -> MastResult<()> {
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
        .execute(conn)
        .await,
    )
}

/// The channel `id`, if it is the actor's own. Nobody else may learn that it exists.
async fn own_channel(
    conn: &mut SqliteConnection,
    id: &NotificationChannelId,
    actor: &UserId,
) -> MastResult<Option<NotificationChannel>> {
    map_opt(
        sqlx::query("SELECT * FROM notification_channels WHERE id = ? AND user_id = ?")
            .bind(id.as_str())
            .bind(actor.as_str())
            .fetch_optional(conn)
            .await,
        rows::notification_channel,
    )
}

/// Checks the User under the write lock: the caller's earlier check may predate a demotion.
async fn require_user(
    conn: &mut SqliteConnection,
    actor: &UserId,
    requires_admin: bool,
) -> MastResult<()> {
    let role: Option<String> =
        sqlx::query_scalar("SELECT role FROM users WHERE id = ? AND disabled_at IS NULL")
            .bind(actor.as_str())
            .fetch_optional(conn)
            .await
            .map_err(map_sqlx)?;
    let Some(role) = role else {
        return Err(MastError::Forbidden("Account is disabled".into()));
    };
    if requires_admin && UserRole::parse(&role) != Some(UserRole::Admin) {
        return Err(MastError::Forbidden(
            "Private or loopback egress overrides require an administrator".into(),
        ));
    }
    Ok(())
}

/// Compares everything that an update can change, and not just `updated_at`: two updates can
/// happen within a millisecond.
fn is_unchanged(stored: &NotificationChannel, expected: &NotificationChannel) -> bool {
    stored.kind == expected.kind
        && stored.display_name == expected.display_name
        && stored.config_enc == expected.config_enc
        && stored.enabled == expected.enabled
        && stored.updated_at == expected.updated_at
}

#[async_trait]
impl NotificationRepo for SqliteStore {
    async fn create_notification_channel(&self, c: &NotificationChannel) -> MastResult<()> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        insert_channel(&mut conn, c).await
    }

    async fn create_notification_channel_with_audit(&self, new: NewChannel) -> MastResult<()> {
        let NewChannel {
            channel,
            requires_admin,
            audit_event,
        } = new;
        // Every early return below drops, and so rolls back, the transaction.
        let mut tx = self.begin_immediate().await?;
        require_user(&mut tx, &channel.user_id, requires_admin).await?;
        insert_channel(&mut tx, &channel).await?;
        append_event(&mut tx, audit_event).await?;
        tx.commit().await.map_err(map_sqlx)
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

    async fn update_notification_channel_with_audit(
        &self,
        update: ChannelUpdate,
    ) -> MastResult<()> {
        let ChannelUpdate {
            actor,
            requires_admin,
            expected,
            channel,
            audit_event,
        } = update;
        // Every early return below drops, and so rolls back, the transaction.
        let mut tx = self.begin_immediate().await?;
        let Some(stored) = own_channel(&mut tx, &expected.id, &actor).await? else {
            return Err(MastError::NotFound("Notification channel not found".into()));
        };
        require_user(&mut tx, &actor, requires_admin).await?;
        if !is_unchanged(&stored, &expected) {
            return Err(MastError::Conflict(
                "This Notification Channel changed since it was loaded; reload and retry".into(),
            ));
        }
        require_one(
            sqlx::query(
                "UPDATE notification_channels \
                 SET display_name = ?, config_enc = ?, enabled = ?, updated_at = ? WHERE id = ?",
            )
            .bind(&channel.display_name)
            .bind(&channel.config_enc)
            .bind(i64::from(channel.enabled))
            .bind(channel.updated_at)
            .bind(stored.id.as_str())
            .execute(&mut *tx)
            .await,
            "Notification channel",
        )?;
        append_event(&mut tx, audit_event).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn delete_notification_channel_with_audit(
        &self,
        id: &NotificationChannelId,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        let Some(channel) = own_channel(&mut tx, id, actor).await? else {
            return Ok(false);
        };
        require_user(&mut tx, actor, false).await?;
        require_one(
            sqlx::query("DELETE FROM notification_channels WHERE id = ?")
                .bind(id.as_str())
                .execute(&mut *tx)
                .await,
            "Notification channel",
        )?;
        let event = AuditRecord::ChannelDeleted { channel: &channel }.at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }
}
