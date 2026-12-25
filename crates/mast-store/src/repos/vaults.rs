use async_trait::async_trait;
use mast_core::*;

use super::{affected, exec_done, map_all, map_opt, require_one};
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::{ReencryptedCredential, VaultRepo};

#[async_trait]
impl VaultRepo for SqliteStore {
    async fn create_vault(&self, v: &Vault) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        sqlx::query(
            "INSERT INTO vaults (id, owner_user_id, slug, display_name, lock_policy, \
             auto_lock_seconds, kek_version, unmatched_host_policy, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(v.id.as_str())
        .bind(v.owner_user_id.as_str())
        .bind(&v.slug)
        .bind(&v.display_name)
        .bind(v.lock_policy.as_str())
        .bind(v.auto_lock_seconds)
        .bind(v.kek_version)
        .bind(v.unmatched_host_policy.as_str())
        .bind(v.created_at)
        .bind(v.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(crate::error::map_sqlx)?;

        sqlx::query(
            "INSERT OR IGNORE INTO vault_members \
             (vault_id, user_id, role, added_by_user_id, created_at, updated_at) \
             VALUES (?, ?, 'owner', ?, ?, ?)",
        )
        .bind(v.id.as_str())
        .bind(v.owner_user_id.as_str())
        .bind(v.owner_user_id.as_str())
        .bind(v.created_at)
        .bind(v.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(crate::error::map_sqlx)?;

        tx.commit().await.map_err(crate::error::map_sqlx)
    }

    async fn get_vault_by_id(&self, id: &VaultId) -> MastResult<Option<Vault>> {
        map_opt(
            sqlx::query("SELECT * FROM vaults WHERE id = ?")
                .bind(id.as_str())
                .fetch_optional(self.pool())
                .await,
            rows::vault,
        )
    }

    async fn get_vault_by_owner_slug(
        &self,
        owner_user_id: &UserId,
        slug: &str,
    ) -> MastResult<Option<Vault>> {
        map_opt(
            sqlx::query("SELECT * FROM vaults WHERE owner_user_id = ? AND slug = ?")
                .bind(owner_user_id.as_str())
                .bind(slug)
                .fetch_optional(self.pool())
                .await,
            rows::vault,
        )
    }

    async fn find_unique_vault_by_slug(&self, slug: &str) -> MastResult<Option<Vault>> {
        let mut matches = map_all(
            sqlx::query("SELECT * FROM vaults WHERE slug = ? LIMIT 2")
                .bind(slug)
                .fetch_all(self.pool())
                .await,
            rows::vault,
        )?;
        match matches.len() {
            0 => Ok(None),
            1 => Ok(matches.pop()),
            _ => Err(MastError::Conflict(
                "vault slug is ambiguous across users".to_string(),
            )),
        }
    }

    async fn list_vaults_for_user(&self, owner_user_id: &UserId) -> MastResult<Vec<Vault>> {
        map_all(
            sqlx::query("SELECT * FROM vaults WHERE owner_user_id = ? ORDER BY slug")
                .bind(owner_user_id.as_str())
                .fetch_all(self.pool())
                .await,
            rows::vault,
        )
    }

    async fn list_vaults_for_member(
        &self,
        user_id: &UserId,
    ) -> MastResult<Vec<(Vault, VaultMemberRole)>> {
        let fetched = sqlx::query(
            "SELECT v.*, vm.role AS member_role \
             FROM vaults v \
             JOIN vault_members vm ON vm.vault_id = v.id \
             WHERE vm.user_id = ? \
             ORDER BY v.slug, v.id",
        )
        .bind(user_id.as_str())
        .fetch_all(self.pool())
        .await
        .map_err(crate::error::map_sqlx)?;
        let mut out = Vec::with_capacity(fetched.len());
        for row in fetched {
            use sqlx::Row;
            let vault = rows::vault(&row)?;
            let role_raw: String = row.try_get("member_role").map_err(crate::error::map_sqlx)?;
            let role = VaultMemberRole::parse(&role_raw)
                .ok_or_else(|| crate::error::corrupt("member_role", &role_raw))?;
            out.push((vault, role));
        }
        Ok(out)
    }

    async fn list_all_auto_unlock_vaults(&self) -> MastResult<Vec<Vault>> {
        map_all(
            sqlx::query("SELECT * FROM vaults WHERE lock_policy = 'auto_unlock' ORDER BY id")
                .fetch_all(self.pool())
                .await,
            rows::vault,
        )
    }

    async fn update_vault(&self, v: &Vault) -> MastResult<()> {
        require_one(
            sqlx::query(
                "UPDATE vaults SET slug = ?, display_name = ?, lock_policy = ?, \
                 auto_lock_seconds = ?, unmatched_host_policy = ?, updated_at = ? \
                 WHERE id = ?",
            )
            .bind(&v.slug)
            .bind(&v.display_name)
            .bind(v.lock_policy.as_str())
            .bind(v.auto_lock_seconds)
            .bind(v.unmatched_host_policy.as_str())
            .bind(v.updated_at)
            .bind(v.id.as_str())
            .execute(self.pool())
            .await,
            "vault",
        )
    }

    async fn delete_vault(&self, id: &VaultId) -> MastResult<bool> {
        affected(
            sqlx::query("DELETE FROM vaults WHERE id = ?")
                .bind(id.as_str())
                .execute(self.pool())
                .await,
        )
        .map(|n| n > 0)
    }

    async fn add_vault_key_wrapper(&self, w: &VaultKeyWrapper) -> MastResult<()> {
        exec_done(
            sqlx::query(
                "INSERT INTO vault_key_wrappers (id, vault_id, user_id, wrapper_kind, suite_id, \
                 kek_version, kdf_params_json, wrapped_vk, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(w.id.as_str())
            .bind(w.vault_id.as_str())
            .bind(w.user_id.as_ref().map(|u| u.as_str()))
            .bind(w.wrapper_kind.as_str())
            .bind(w.suite_id.as_str())
            .bind(w.kek_version)
            .bind(&w.kdf_params_json)
            .bind(&w.wrapped_vk)
            .bind(w.created_at)
            .execute(self.pool())
            .await,
        )
    }

    async fn list_vault_key_wrappers(
        &self,
        vault_id: &VaultId,
    ) -> MastResult<Vec<VaultKeyWrapper>> {
        map_all(
            sqlx::query(
                "SELECT * FROM vault_key_wrappers WHERE vault_id = ? \
                 ORDER BY kek_version DESC, created_at, id",
            )
            .bind(vault_id.as_str())
            .fetch_all(self.pool())
            .await,
            rows::vault_key_wrapper,
        )
    }

    async fn delete_vault_key_wrapper_for_user(
        &self,
        vault_id: &VaultId,
        user_id: &UserId,
    ) -> MastResult<u64> {
        affected(
            sqlx::query("DELETE FROM vault_key_wrappers WHERE vault_id = ? AND user_id = ?")
                .bind(vault_id.as_str())
                .bind(user_id.as_str())
                .execute(self.pool())
                .await,
        )
    }

    async fn rotate_vault_key_atomic(
        &self,
        vault_id: &VaultId,
        new_kek_version: i64,
        wrappers: &[VaultKeyWrapper],
        credentials: &[ReencryptedCredential],
        now_ms: i64,
    ) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        let old_kek_version = new_kek_version - 1;
        let res = sqlx::query(
            "UPDATE vaults SET kek_version = ?, updated_at = ? \
             WHERE id = ? AND kek_version = ?",
        )
        .bind(new_kek_version)
        .bind(now_ms)
        .bind(vault_id.as_str())
        .bind(old_kek_version)
        .execute(&mut *tx)
        .await
        .map_err(crate::error::map_sqlx)?;
        if res.rows_affected() == 0 {
            return Err(MastError::Conflict(
                "vault key version changed concurrently during rotation".to_string(),
            ));
        }
        let stored_cred_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM credentials WHERE vault_id = ?")
                .bind(vault_id.as_str())
                .fetch_one(&mut *tx)
                .await
                .map_err(crate::error::map_sqlx)?;
        if stored_cred_count as usize != credentials.len() {
            return Err(MastError::Conflict(
                "vault credentials changed concurrently during key rotation".to_string(),
            ));
        }
        sqlx::query("DELETE FROM vault_key_wrappers WHERE vault_id = ?")
            .bind(vault_id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(crate::error::map_sqlx)?;
        for w in wrappers {
            if &w.vault_id != vault_id || w.kek_version != new_kek_version {
                return Err(MastError::Validation(
                    "wrapper vault_id or kek_version mismatch during rotation".to_string(),
                ));
            }
            sqlx::query(
                "INSERT INTO vault_key_wrappers (id, vault_id, user_id, wrapper_kind, suite_id, \
                 kek_version, kdf_params_json, wrapped_vk, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(w.id.as_str())
            .bind(w.vault_id.as_str())
            .bind(w.user_id.as_ref().map(|u| u.as_str()))
            .bind(w.wrapper_kind.as_str())
            .bind(w.suite_id.as_str())
            .bind(w.kek_version)
            .bind(&w.kdf_params_json)
            .bind(&w.wrapped_vk)
            .bind(w.created_at)
            .execute(&mut *tx)
            .await
            .map_err(crate::error::map_sqlx)?;
        }
        for reencrypted in credentials {
            let c = &reencrypted.credential;
            if &c.vault_id != vault_id {
                return Err(MastError::Validation(
                    "credential vault_id mismatch during rotation".to_string(),
                ));
            }
            let updated = sqlx::query(
                "UPDATE credentials SET suite_id = ?, key_version = ?, wrapped_dek = ?, \
                 ciphertext = ?, updated_at = ? WHERE id = ? AND vault_id = ? AND key_version = ? \
                 AND ciphertext = ?",
            )
            .bind(c.suite_id.as_str())
            .bind(c.key_version)
            .bind(&c.wrapped_dek)
            .bind(&c.ciphertext)
            .bind(now_ms)
            .bind(c.id.as_str())
            .bind(vault_id.as_str())
            .bind(old_kek_version)
            .bind(&reencrypted.previous_ciphertext)
            .execute(&mut *tx)
            .await
            .map_err(crate::error::map_sqlx)?;
            if updated.rows_affected() == 0 {
                return Err(MastError::Conflict(
                    "credential changed concurrently during key rotation".to_string(),
                ));
            }
        }
        tx.commit().await.map_err(crate::error::map_sqlx)
    }
}
