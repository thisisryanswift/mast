use async_trait::async_trait;
use mast_core::*;
use sqlx::SqliteConnection;

use super::audit::append_event;
use super::authority::{require_enabled, require_owner};
use super::{affected, exec_done, map_all, map_opt, require_one};
use crate::error::map_sqlx;
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::{ReencryptedCredential, VaultRepo};

async fn find_vault(conn: &mut SqliteConnection, id: &VaultId) -> MastResult<Option<Vault>> {
    map_opt(
        sqlx::query("SELECT * FROM vaults WHERE id = ?")
            .bind(id.as_str())
            .fetch_optional(conn)
            .await,
        rows::vault,
    )
}

async fn write_settings(conn: &mut SqliteConnection, v: &Vault) -> MastResult<()> {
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
        .execute(conn)
        .await,
        "vault",
    )
}

async fn remove_vault(conn: &mut SqliteConnection, id: &VaultId) -> MastResult<bool> {
    affected(
        sqlx::query("DELETE FROM vaults WHERE id = ?")
            .bind(id.as_str())
            .execute(conn)
            .await,
    )
    .map(|n| n > 0)
}

pub(super) async fn insert_key_wrapper(
    conn: &mut SqliteConnection,
    w: &VaultKeyWrapper,
) -> MastResult<()> {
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
        .execute(conn)
        .await,
    )
}

/// The Vault and its owner's membership. `conn` must be inside a transaction.
pub(super) async fn insert_vault(conn: &mut SqliteConnection, v: &Vault) -> MastResult<()> {
    exec_done(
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
        .execute(&mut *conn)
        .await,
    )?;
    exec_done(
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
        .execute(conn)
        .await,
    )
}

/// The key wrappers a Vault starts with. Without any, nobody could ever unlock it.
pub(super) async fn insert_initial_wrappers(
    conn: &mut SqliteConnection,
    v: &Vault,
    wrappers: &[VaultKeyWrapper],
) -> MastResult<()> {
    let fits = |w: &VaultKeyWrapper| w.vault_id == v.id && w.kek_version == v.kek_version;
    if wrappers.is_empty() || !wrappers.iter().all(fits) {
        return Err(MastError::Validation(
            "key wrappers do not belong to the new Vault".to_string(),
        ));
    }
    for w in wrappers {
        insert_key_wrapper(conn, w).await?;
    }
    Ok(())
}

#[async_trait]
impl VaultRepo for SqliteStore {
    async fn create_vault(&self, v: &Vault) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        insert_vault(&mut tx, v).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn create_vault_with_audit(
        &self,
        v: &Vault,
        wrappers: &[VaultKeyWrapper],
    ) -> MastResult<()> {
        // Every early return below drops, and so rolls back, the transaction.
        let mut tx = self.begin_immediate().await?;
        require_enabled(&mut tx, &v.owner_user_id).await?;
        insert_vault(&mut tx, v).await?;
        insert_initial_wrappers(&mut tx, v, wrappers).await?;
        let event = AuditRecord::VaultCreated {
            actor: &v.owner_user_id,
            vault: v,
            member_pq_wrapped: wrappers
                .iter()
                .any(|w| w.wrapper_kind == WrapperKind::UserPqWrapped),
        }
        .at(v.created_at);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn get_vault_by_id(&self, id: &VaultId) -> MastResult<Option<Vault>> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        find_vault(&mut conn, id).await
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
        .map_err(map_sqlx)?;
        let mut out = Vec::with_capacity(fetched.len());
        for row in fetched {
            use sqlx::Row;
            let vault = rows::vault(&row)?;
            let role_raw: String = row.try_get("member_role").map_err(map_sqlx)?;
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
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        write_settings(&mut conn, v).await
    }

    async fn update_vault_with_audit(&self, v: &Vault, actor: &UserId) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        require_owner(&mut tx, actor, &v.id).await?;
        write_settings(&mut tx, v).await?;
        let event = AuditRecord::VaultUpdated { actor, vault: v }.at(v.updated_at);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn delete_vault(&self, id: &VaultId) -> MastResult<bool> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        remove_vault(&mut conn, id).await
    }

    async fn delete_vault_with_audit(
        &self,
        id: &VaultId,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        let Some(vault) = find_vault(&mut tx, id).await? else {
            return Ok(false);
        };
        require_owner(&mut tx, actor, id).await?;
        remove_vault(&mut tx, id).await?;
        let event = AuditRecord::VaultDeleted {
            actor,
            vault: &vault,
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }

    async fn add_vault_key_wrapper(&self, w: &VaultKeyWrapper) -> MastResult<()> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        insert_key_wrapper(&mut conn, w).await
    }

    async fn add_vault_key_wrapper_with_audit(
        &self,
        w: &VaultKeyWrapper,
        audit_event: NewAuditEvent,
    ) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        insert_key_wrapper(&mut tx, w).await?;
        append_event(&mut tx, audit_event).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn store_recovery_kit(
        &self,
        kit: &VaultKeyWrapper,
        actor: &UserId,
        generated_keypair: bool,
    ) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        require_owner(&mut tx, actor, &kit.vault_id).await?;
        insert_key_wrapper(&mut tx, kit).await?;
        let event = AuditRecord::RecoveryKitExported {
            actor,
            vault: &kit.vault_id,
            generated_keypair,
        }
        .at(kit.created_at);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)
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

    async fn rotate_vault_key_atomic(
        &self,
        vault_id: &VaultId,
        new_kek_version: i64,
        wrappers: &[VaultKeyWrapper],
        credentials: &[ReencryptedCredential],
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        require_owner(&mut tx, actor, vault_id).await?;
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
        .map_err(map_sqlx)?;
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
                .map_err(map_sqlx)?;
        if stored_cred_count as usize != credentials.len() {
            return Err(MastError::Conflict(
                "vault credentials changed concurrently during key rotation".to_string(),
            ));
        }
        sqlx::query("DELETE FROM vault_key_wrappers WHERE vault_id = ?")
            .bind(vault_id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        for w in wrappers {
            if &w.vault_id != vault_id || w.kek_version != new_kek_version {
                return Err(MastError::Validation(
                    "wrapper vault_id or kek_version mismatch during rotation".to_string(),
                ));
            }
            insert_key_wrapper(&mut tx, w).await?;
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
            .map_err(map_sqlx)?;
            if updated.rows_affected() == 0 {
                return Err(MastError::Conflict(
                    "credential changed concurrently during key rotation".to_string(),
                ));
            }
        }
        let event = AuditRecord::VaultKeyRotated {
            actor,
            vault: vault_id,
            kek_version: new_kek_version,
            reencrypted_credentials: credentials.len(),
            wrapper_count: wrappers.len(),
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)
    }
}
