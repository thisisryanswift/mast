use async_trait::async_trait;
use mast_core::*;

use super::{affected, exec_done, map_all, map_opt, require_one};
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::VaultRepo;

#[async_trait]
impl VaultRepo for SqliteStore {
    async fn create_vault(&self, v: &Vault) -> MastResult<()> {
        exec_done(
            sqlx::query(
                "INSERT INTO vaults (id, owner_user_id, slug, display_name, lock_policy, \
                 auto_lock_seconds, kek_version, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(v.id.as_str())
            .bind(v.owner_user_id.as_str())
            .bind(&v.slug)
            .bind(&v.display_name)
            .bind(v.lock_policy.as_str())
            .bind(v.auto_lock_seconds)
            .bind(v.kek_version)
            .bind(v.created_at)
            .bind(v.updated_at)
            .execute(self.pool())
            .await,
        )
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
                 auto_lock_seconds = ?, kek_version = ?, updated_at = ? WHERE id = ?",
            )
            .bind(&v.slug)
            .bind(&v.display_name)
            .bind(v.lock_policy.as_str())
            .bind(v.auto_lock_seconds)
            .bind(v.kek_version)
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
                "INSERT INTO vault_key_wrappers (id, vault_id, wrapper_kind, suite_id, \
                 kek_version, kdf_params_json, wrapped_vk, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(w.id.as_str())
            .bind(w.vault_id.as_str())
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
}
