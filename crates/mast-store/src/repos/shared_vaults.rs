use async_trait::async_trait;
use mast_core::*;
use sqlx::SqliteConnection;

use super::{affected, exec_done, map_all, map_opt};
use crate::error::map_sqlx;
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::{UserPqKeyRepo, VaultMemberRepo};

#[async_trait]
impl VaultMemberRepo for SqliteStore {
    async fn upsert_vault_member(&self, m: &VaultMember) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        // Never allow demoting the last owner of a Vault.
        if m.role != VaultMemberRole::Owner {
            let current_role: Option<String> = sqlx::query_scalar(
                "SELECT role FROM vault_members WHERE vault_id = ? AND user_id = ?",
            )
            .bind(m.vault_id.as_str())
            .bind(m.user_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            if current_role.as_deref() == Some("owner") {
                let owner_count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM vault_members WHERE vault_id = ? AND role = 'owner'",
                )
                .bind(m.vault_id.as_str())
                .fetch_one(&mut *tx)
                .await
                .map_err(map_sqlx)?;
                if owner_count <= 1 {
                    return Err(MastError::Conflict(
                        "Cannot demote the last owner of a Vault".to_string(),
                    ));
                }
            }
        }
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
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn get_vault_member(
        &self,
        vault_id: &VaultId,
        user_id: &UserId,
    ) -> MastResult<Option<VaultMember>> {
        map_opt(
            sqlx::query("SELECT * FROM vault_members WHERE vault_id = ? AND user_id = ?")
                .bind(vault_id.as_str())
                .bind(user_id.as_str())
                .fetch_optional(self.pool())
                .await,
            rows::vault_member,
        )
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
        let current_role: Option<String> =
            sqlx::query_scalar("SELECT role FROM vault_members WHERE vault_id = ? AND user_id = ?")
                .bind(vault_id.as_str())
                .bind(user_id.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx)?;
        let Some(role) = current_role else {
            return Ok(false);
        };
        if role == "owner" {
            let owner_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM vault_members WHERE vault_id = ? AND role = 'owner'",
            )
            .bind(vault_id.as_str())
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            if owner_count <= 1 {
                return Err(MastError::Conflict(
                    "Cannot remove the last owner of a Vault".to_string(),
                ));
            }
        }
        let res = sqlx::query("DELETE FROM vault_members WHERE vault_id = ? AND user_id = ?")
            .bind(vault_id.as_str())
            .bind(user_id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        sqlx::query(
            "DELETE FROM vault_key_wrappers WHERE vault_id = ? AND user_id = ? \
             AND wrapper_kind = 'user_pq_wrapped'",
        )
        .bind(vault_id.as_str())
        .bind(user_id.as_str())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(res.rows_affected() > 0)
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
        affected(
            sqlx::query(
                "INSERT OR IGNORE INTO user_pq_keys (user_id, key_version, suite_id, public_key, \
                 kdf_params_json, encrypted_secret_key, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(k.user_id.as_str())
            .bind(k.key_version)
            .bind(k.suite_id.as_str())
            .bind(&k.public_key)
            .bind(&k.kdf_params_json)
            .bind(&k.encrypted_secret_key)
            .bind(k.created_at)
            .bind(k.updated_at)
            .execute(self.pool())
            .await,
        )
        .map(|n| n > 0)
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
