//! Notification Channels.

use async_trait::async_trait;
use mast_core::*;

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
