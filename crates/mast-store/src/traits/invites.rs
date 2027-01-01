//! User invites.

use async_trait::async_trait;
use mast_core::*;

#[async_trait]
pub trait InviteRepo: Send + Sync {
    /// Stores the invite and appends `user.invite_created`. `Forbidden` unless the User who
    /// creates it is an enabled Admin.
    async fn create_invite(&self, invite: &UserInvite) -> MastResult<()>;
    async fn get_invite_by_token_hash(&self, token_hash: &[u8]) -> MastResult<Option<UserInvite>>;
    async fn list_invites(&self) -> MastResult<Vec<UserInvite>>;
    /// Deletes the invite and appends `user.invite_deleted`. Audits nothing if there is no such
    /// invite. `Forbidden` unless the actor is an enabled Admin.
    async fn delete_invite(
        &self,
        id: &UserInviteId,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<bool>;
    /// Atomically consumes a valid unaccepted, unexpired invite, creates the new User,
    /// default Vault, and VaultKeyWrapper, and appends `user.registered` inside
    /// `BEGIN IMMEDIATE`.
    async fn accept_invite_and_create_user(
        &self,
        token_hash: &[u8],
        user: &User,
        vault: &Vault,
        wrapper: &VaultKeyWrapper,
        now_ms: i64,
    ) -> MastResult<UserInvite>;
}
