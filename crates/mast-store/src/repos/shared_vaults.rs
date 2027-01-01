use async_trait::async_trait;
use mast_core::*;
use sqlx::SqliteConnection;

use super::audit::append_event;
use super::authority::require_owner;
use super::vaults::insert_key_wrapper;
use super::{affected, exec_done, map_all, map_opt};
use crate::error::map_sqlx;
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::{UserPqKeyRepo, VaultMemberRepo};

async fn find_member(
    conn: &mut SqliteConnection,
    vault_id: &VaultId,
    user_id: &UserId,
) -> MastResult<Option<VaultMember>> {
    map_opt(
        sqlx::query("SELECT * FROM vault_members WHERE vault_id = ? AND user_id = ?")
            .bind(vault_id.as_str())
            .bind(user_id.as_str())
            .fetch_optional(conn)
            .await,
        rows::vault_member,
    )
}

/// Fails with `Conflict` if the Vault has no `owner` besides the one who is about to stop
/// being one.
async fn require_other_owner(
    conn: &mut SqliteConnection,
    vault_id: &VaultId,
    refusal: &str,
) -> MastResult<()> {
    let owners: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM vault_members WHERE vault_id = ? AND role = 'owner'",
    )
    .bind(vault_id.as_str())
    .fetch_one(conn)
    .await
    .map_err(map_sqlx)?;
    if owners <= 1 {
        return Err(MastError::Conflict(refusal.to_string()));
    }
    Ok(())
}

/// Adds the member, or changes the role of one. Never demotes the last owner of a Vault.
/// `stored` is who they are now.
async fn write_member(
    conn: &mut SqliteConnection,
    m: &VaultMember,
    stored: Option<&VaultMember>,
) -> MastResult<()> {
    let is_owner = |m: &VaultMember| m.role == VaultMemberRole::Owner;
    if stored.is_some_and(is_owner) && !is_owner(m) {
        let refusal = "Cannot demote the last owner of a Vault";
        require_other_owner(conn, &m.vault_id, refusal).await?;
    }
    exec_done(
        sqlx::query(
            "INSERT INTO vault_members (vault_id, user_id, role, added_by_user_id, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT (vault_id, user_id) DO UPDATE SET \
             role = excluded.role, updated_at = excluded.updated_at",
        )
        .bind(m.vault_id.as_str())
        .bind(m.user_id.as_str())
        .bind(m.role.as_str())
        .bind(m.added_by_user_id.as_ref().map(|u| u.as_str()))
        .bind(m.created_at)
        .bind(m.updated_at)
        .execute(conn)
        .await,
    )
}

/// Returns whether there was such a member.
async fn remove_member(
    conn: &mut SqliteConnection,
    vault_id: &VaultId,
    user_id: &UserId,
) -> MastResult<bool> {
    let Some(member) = find_member(conn, vault_id, user_id).await? else {
        return Ok(false);
    };
    if member.role == VaultMemberRole::Owner {
        require_other_owner(conn, vault_id, "Cannot remove the last owner of a Vault").await?;
    }
    exec_done(
        sqlx::query("DELETE FROM vault_members WHERE vault_id = ? AND user_id = ?")
            .bind(vault_id.as_str())
            .bind(user_id.as_str())
            .execute(&mut *conn)
            .await,
    )?;
    exec_done(
        sqlx::query(
            "DELETE FROM vault_key_wrappers WHERE vault_id = ? AND user_id = ? \
             AND wrapper_kind = 'user_pq_wrapped'",
        )
        .bind(vault_id.as_str())
        .bind(user_id.as_str())
        .execute(conn)
        .await,
    )?;
    Ok(true)
}

#[async_trait]
impl VaultMemberRepo for SqliteStore {
    async fn upsert_vault_member(&self, m: &VaultMember) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        let stored = find_member(&mut tx, &m.vault_id, &m.user_id).await?;
        write_member(&mut tx, m, stored.as_ref()).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn add_vault_member(
        &self,
        m: &VaultMember,
        wrapper: Option<&VaultKeyWrapper>,
        actor: &UserId,
    ) -> MastResult<()> {
        if wrapper
            .is_some_and(|w| w.vault_id != m.vault_id || w.user_id.as_ref() != Some(&m.user_id))
        {
            return Err(MastError::Validation(
                "key wrapper does not belong to the new member".to_string(),
            ));
        }
        let mut tx = self.begin_immediate().await?;
        require_owner(&mut tx, actor, &m.vault_id).await?;
        if find_member(&mut tx, &m.vault_id, &m.user_id)
            .await?
            .is_some()
        {
            return Err(MastError::Conflict(
                "User is already a member of this Vault".to_string(),
            ));
        }
        if let Some(wrapper) = wrapper {
            exec_done(
                sqlx::query("DELETE FROM vault_key_wrappers WHERE vault_id = ? AND user_id = ?")
                    .bind(m.vault_id.as_str())
                    .bind(m.user_id.as_str())
                    .execute(&mut *tx)
                    .await,
            )?;
            insert_key_wrapper(&mut tx, wrapper).await?;
        }
        write_member(&mut tx, m, None).await?;
        let event = AuditRecord::VaultMemberAdded {
            actor,
            member: m,
            pq_wrapped: wrapper.is_some(),
        }
        .at(m.created_at);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn change_vault_member_role(
        &self,
        vault_id: &VaultId,
        user_id: &UserId,
        role: VaultMemberRole,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<VaultMember> {
        let mut tx = self.begin_immediate().await?;
        require_owner(&mut tx, actor, vault_id).await?;
        let Some(before) = find_member(&mut tx, vault_id, user_id).await? else {
            return Err(MastError::NotFound("Vault member not found".to_string()));
        };
        let member = VaultMember {
            role,
            updated_at: now_ms,
            ..before.clone()
        };
        write_member(&mut tx, &member, Some(&before)).await?;
        let event = AuditRecord::VaultMemberUpdated {
            actor,
            member: &member,
            previous: before.role,
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(member)
    }

    async fn get_vault_member(
        &self,
        vault_id: &VaultId,
        user_id: &UserId,
    ) -> MastResult<Option<VaultMember>> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        find_member(&mut conn, vault_id, user_id).await
    }

    async fn list_vault_members(&self, vault_id: &VaultId) -> MastResult<Vec<VaultMember>> {
        map_all(
            sqlx::query(
                "SELECT * FROM vault_members WHERE vault_id = ? ORDER BY created_at, user_id",
            )
            .bind(vault_id.as_str())
            .fetch_all(self.pool())
            .await,
            rows::vault_member,
        )
    }

    async fn list_vault_approvers(&self, vault_id: &VaultId) -> MastResult<Vec<UserId>> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT user_id FROM vault_members WHERE vault_id = ? AND role IN ('owner', 'editor') \
             ORDER BY created_at, user_id",
        )
        .bind(vault_id.as_str())
        .fetch_all(self.pool())
        .await
        .map_err(map_sqlx)?;
        Ok(rows.into_iter().map(UserId::from).collect())
    }

    async fn remove_vault_member(&self, vault_id: &VaultId, user_id: &UserId) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        let removed = remove_member(&mut tx, vault_id, user_id).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(removed)
    }

    async fn remove_vault_member_with_audit(
        &self,
        vault_id: &VaultId,
        user_id: &UserId,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        require_owner(&mut tx, actor, vault_id).await?;
        if !remove_member(&mut tx, vault_id, user_id).await? {
            return Ok(false);
        }
        let event = AuditRecord::VaultMemberRemoved {
            actor,
            vault: vault_id,
            member: user_id,
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }
}

pub(super) async fn upsert_pq_key(conn: &mut SqliteConnection, k: &UserPqKey) -> MastResult<()> {
    exec_done(
        sqlx::query(
            "INSERT INTO user_pq_keys (user_id, key_version, suite_id, public_key, \
             kdf_params_json, encrypted_secret_key, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (user_id) DO UPDATE SET \
             key_version = excluded.key_version, suite_id = excluded.suite_id, \
             public_key = excluded.public_key, kdf_params_json = excluded.kdf_params_json, \
             encrypted_secret_key = excluded.encrypted_secret_key, updated_at = excluded.updated_at",
        )
        .bind(k.user_id.as_str())
        .bind(k.key_version)
        .bind(k.suite_id.as_str())
        .bind(&k.public_key)
        .bind(&k.kdf_params_json)
        .bind(&k.encrypted_secret_key)
        .bind(k.created_at)
        .bind(k.updated_at)
        .execute(conn)
        .await,
    )
}

#[async_trait]
impl UserPqKeyRepo for SqliteStore {
    async fn upsert_user_pq_key(&self, k: &UserPqKey) -> MastResult<()> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        upsert_pq_key(&mut conn, k).await
    }

    async fn insert_user_pq_key_if_absent(&self, k: &UserPqKey) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        let inserted = affected(
            sqlx::query(
                "INSERT INTO user_pq_keys (user_id, key_version, suite_id, public_key, \
                 kdf_params_json, encrypted_secret_key, created_at, updated_at) \
                 SELECT id, ?, ?, ?, ?, ?, ?, ? FROM users \
                 WHERE id = ? AND disabled_at IS NULL \
                 ON CONFLICT (user_id) DO NOTHING",
            )
            .bind(k.key_version)
            .bind(k.suite_id.as_str())
            .bind(&k.public_key)
            .bind(&k.kdf_params_json)
            .bind(&k.encrypted_secret_key)
            .bind(k.created_at)
            .bind(k.updated_at)
            .bind(k.user_id.as_str())
            .execute(&mut *tx)
            .await,
        )?;
        if inserted == 0 {
            return Ok(false);
        }
        let event = AuditRecord::UserPqKeyCreated { user: &k.user_id }.at(k.created_at);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }

    async fn get_user_pq_key(&self, user_id: &UserId) -> MastResult<Option<UserPqKey>> {
        map_opt(
            sqlx::query("SELECT * FROM user_pq_keys WHERE user_id = ?")
                .bind(user_id.as_str())
                .fetch_optional(self.pool())
                .await,
            rows::user_pq_key,
        )
    }
}
