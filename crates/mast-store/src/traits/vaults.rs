//! Vaults, their key wrappers and their members.

use async_trait::async_trait;
use mast_core::*;

/// A Credential re-encrypted by a key rotation, with the ciphertext it was made from.
/// Every seal uses a fresh nonce, so the ciphertext identifies the exact revision read.
#[derive(Clone, Debug)]
pub struct ReencryptedCredential {
    pub credential: Credential,
    pub previous_ciphertext: Vec<u8>,
}

#[async_trait]
pub trait VaultRepo: Send + Sync {
    /// The Vault and its owner's membership, without key wrappers or an Audit Event. Users
    /// create Vaults through [`Self::create_vault_with_audit`].
    async fn create_vault(&self, vault: &Vault) -> MastResult<()>;
    /// Stores a Vault that `vault.owner_user_id` creates, their membership and its first key
    /// wrappers, and appends `vault.created`, all in one `BEGIN IMMEDIATE` transaction.
    ///
    /// Changes nothing if it fails: with `Forbidden` if the User is disabled, `Conflict` if they
    /// have a Vault with that slug, or `Validation` if there is no wrapper or one is not for the
    /// Vault and its `kek_version`.
    async fn create_vault_with_audit(
        &self,
        vault: &Vault,
        wrappers: &[VaultKeyWrapper],
    ) -> MastResult<()>;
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
    /// Updates Vault settings (`slug`, `display_name`, `lock_policy`, `auto_lock_seconds`,
    /// `unmatched_host_policy`, `updated_at`). Owner and creation time are immutable, and
    /// `kek_version` is ignored: only `rotate_vault_key_atomic` may change it, so a writer
    /// holding a stale [`Vault`] cannot roll back a concurrent rotation.
    ///
    /// Appends no Audit Event: Users change settings through [`Self::update_vault_with_audit`].
    async fn update_vault(&self, vault: &Vault) -> MastResult<()>;
    /// [`Self::update_vault`], which also appends `vault.updated` in the same transaction.
    async fn update_vault_with_audit(&self, vault: &Vault, actor: &UserId) -> MastResult<()>;
    /// Only the row, without an Audit Event. Users delete Vaults through
    /// [`Self::delete_vault_with_audit`].
    async fn delete_vault(&self, id: &VaultId) -> MastResult<bool>;
    /// Deletes the Vault and appends `vault.deleted`. Audits nothing if there is no such Vault.
    async fn delete_vault_with_audit(
        &self,
        id: &VaultId,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<bool>;

    /// Only the row, without an Audit Event.
    async fn add_vault_key_wrapper(&self, wrapper: &VaultKeyWrapper) -> MastResult<()>;
    /// [`Self::add_vault_key_wrapper`], with its Audit Event in the same transaction. For
    /// recovery with `mast` on the server itself: it checks nobody's authority.
    async fn add_vault_key_wrapper_with_audit(
        &self,
        wrapper: &VaultKeyWrapper,
        audit_event: NewAuditEvent,
    ) -> MastResult<()>;
    /// Stores the Recovery Kit that `actor` exports and appends `vault.recovery_kit_exported`, in
    /// one `BEGIN IMMEDIATE` transaction. `Forbidden` if they are not an `owner` of the Vault.
    /// `generated_keypair` says whether MAST made the keypair it is sealed for.
    async fn store_recovery_kit(
        &self,
        kit: &VaultKeyWrapper,
        actor: &UserId,
        generated_keypair: bool,
    ) -> MastResult<()>;
    async fn list_vault_key_wrappers(&self, vault_id: &VaultId)
    -> MastResult<Vec<VaultKeyWrapper>>;
    /// Atomically rotates a Vault's `kek_version`, replaces active wrappers, updates
    /// re-encrypted Credentials, and appends `vault.key_rotated` inside a single `BEGIN IMMEDIATE` transaction.
    ///
    /// Fails with `Conflict`, changing nothing, if a Credential was added, removed, or
    /// replaced since the caller read it.
    async fn rotate_vault_key_atomic(
        &self,
        vault_id: &VaultId,
        new_kek_version: i64,
        wrappers: &[VaultKeyWrapper],
        credentials: &[ReencryptedCredential],
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<()>;
}

#[async_trait]
pub trait VaultMemberRepo: Send + Sync {
    /// Only the row, without an Audit Event. Users change memberships through
    /// [`Self::add_vault_member`] and [`Self::change_vault_member_role`].
    async fn upsert_vault_member(&self, member: &VaultMember) -> MastResult<()>;
    /// Adds a member, replaces the key wrappers they have with `wrapper`, if given, and appends
    /// `vault.member_added`, all in one `BEGIN IMMEDIATE` transaction. Fails with `Conflict`,
    /// changing nothing, if they are a member already.
    async fn add_vault_member(
        &self,
        member: &VaultMember,
        wrapper: Option<&VaultKeyWrapper>,
        actor: &UserId,
    ) -> MastResult<()>;
    /// Changes the role of a member and appends `vault.member_updated` in one `BEGIN IMMEDIATE`
    /// transaction. Returns the member as stored. Fails with `NotFound` if they are none, and
    /// with `Conflict` if they are the last `owner` and would not stay one.
    async fn change_vault_member_role(
        &self,
        vault_id: &VaultId,
        user_id: &UserId,
        role: VaultMemberRole,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<VaultMember>;
    async fn get_vault_member(
        &self,
        vault_id: &VaultId,
        user_id: &UserId,
    ) -> MastResult<Option<VaultMember>>;
    async fn list_vault_members(&self, vault_id: &VaultId) -> MastResult<Vec<VaultMember>>;
    /// Returns all User IDs with `owner` or `editor` role on `vault_id`.
    async fn list_vault_approvers(&self, vault_id: &VaultId) -> MastResult<Vec<UserId>>;
    /// Removes a member (and any `user_pq_wrapped` key wrapper for them). Rejects removing
    /// the last `owner` with `MastError::Conflict`. Appends no Audit Event: Users remove members
    /// through [`Self::remove_vault_member_with_audit`].
    async fn remove_vault_member(&self, vault_id: &VaultId, user_id: &UserId) -> MastResult<bool>;
    /// [`Self::remove_vault_member`], which also appends `vault.member_removed` in the same
    /// transaction if it returns `true`.
    async fn remove_vault_member_with_audit(
        &self,
        vault_id: &VaultId,
        user_id: &UserId,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<bool>;
}
