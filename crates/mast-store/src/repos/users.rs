use async_trait::async_trait;
use mast_core::*;

use super::{affected, exec_done, map_all, map_opt, require_one};
use crate::error::map_sqlx;
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::UserRepo;

#[async_trait]
impl UserRepo for SqliteStore {
    async fn count_users(&self) -> MastResult<i64> {
        sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(self.pool())
            .await
            .map_err(map_sqlx)
    }

    async fn bootstrap_initial_admin(
        &self,
        u: &User,
        v: &Vault,
        w: &VaultKeyWrapper,
    ) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        if count > 0 {
            return Err(MastError::Conflict(
                "MAST is already initialized".to_string(),
            ));
        }
        sqlx::query(
            "INSERT INTO users (id, username, display_name, email, password_hash, role, \
             disabled_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(u.id.as_str())
        .bind(&u.username)
        .bind(&u.display_name)
        .bind(&u.email)
        .bind(&u.password_hash)
        .bind(u.role.as_str())
        .bind(u.disabled_at)
        .bind(u.created_at)
        .bind(u.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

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
        .map_err(map_sqlx)?;

        sqlx::query(
            "INSERT INTO vault_members (vault_id, user_id, role, added_by_user_id, \
             created_at, updated_at) VALUES (?, ?, 'owner', ?, ?, ?)",
        )
        .bind(v.id.as_str())
        .bind(u.id.as_str())
        .bind(u.id.as_str())
        .bind(v.created_at)
        .bind(v.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        sqlx::query(
            "INSERT INTO vault_key_wrappers (id, vault_id, user_id, wrapper_kind, suite_id, \
             kek_version, kdf_params_json, wrapped_vk, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(w.id.as_str())
        .bind(w.vault_id.as_str())
        .bind(w.user_id.as_ref().map(|uid| uid.as_str()))
        .bind(w.wrapper_kind.as_str())
        .bind(w.suite_id.as_str())
        .bind(w.kek_version)
        .bind(&w.kdf_params_json)
        .bind(&w.wrapped_vk)
        .bind(w.created_at)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        tx.commit().await.map_err(map_sqlx)
    }

    async fn create_user(&self, u: &User) -> MastResult<()> {
        exec_done(
            sqlx::query(
                "INSERT INTO users (id, username, display_name, email, password_hash, role, \
                 disabled_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(u.id.as_str())
            .bind(&u.username)
            .bind(&u.display_name)
            .bind(&u.email)
            .bind(&u.password_hash)
            .bind(u.role.as_str())
            .bind(u.disabled_at)
            .bind(u.created_at)
            .bind(u.updated_at)
            .execute(self.pool())
            .await,
        )
    }

    async fn get_user_by_id(&self, id: &UserId) -> MastResult<Option<User>> {
        map_opt(
            sqlx::query("SELECT * FROM users WHERE id = ?")
                .bind(id.as_str())
                .fetch_optional(self.pool())
                .await,
            rows::user,
        )
    }

    async fn get_user_by_username(&self, username: &str) -> MastResult<Option<User>> {
        map_opt(
            sqlx::query("SELECT * FROM users WHERE username = ?")
                .bind(username)
                .fetch_optional(self.pool())
                .await,
            rows::user,
        )
    }

    async fn list_users(&self) -> MastResult<Vec<User>> {
        map_all(
            sqlx::query("SELECT * FROM users ORDER BY username")
                .fetch_all(self.pool())
                .await,
            rows::user,
        )
    }

    async fn create_passkey(&self, p: &UserPasskey) -> MastResult<()> {
        exec_done(
            sqlx::query(
                "INSERT INTO user_passkeys (id, user_id, label, credential_id, cose_alg, \
                 passkey_json, last_used_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(p.id.as_str())
            .bind(p.user_id.as_str())
            .bind(&p.label)
            .bind(&p.credential_id)
            .bind(p.cose_alg)
            .bind(&p.passkey_json)
            .bind(p.last_used_at)
            .bind(p.created_at)
            .execute(self.pool())
            .await,
        )
    }

    async fn list_passkeys_for_user(&self, user_id: &UserId) -> MastResult<Vec<UserPasskey>> {
        map_all(
            sqlx::query("SELECT * FROM user_passkeys WHERE user_id = ? ORDER BY created_at, id")
                .bind(user_id.as_str())
                .fetch_all(self.pool())
                .await,
            rows::passkey,
        )
    }

    async fn get_passkey_by_credential_id(
        &self,
        credential_id: &[u8],
    ) -> MastResult<Option<UserPasskey>> {
        map_opt(
            sqlx::query("SELECT * FROM user_passkeys WHERE credential_id = ?")
                .bind(credential_id)
                .fetch_optional(self.pool())
                .await,
            rows::passkey,
        )
    }

    async fn update_passkey_usage(
        &self,
        id: &PasskeyId,
        passkey_json: &str,
        last_used_at: i64,
    ) -> MastResult<()> {
        require_one(
            sqlx::query("UPDATE user_passkeys SET passkey_json = ?, last_used_at = ? WHERE id = ?")
                .bind(passkey_json)
                .bind(last_used_at)
                .bind(id.as_str())
                .execute(self.pool())
                .await,
            "passkey",
        )
    }

    async fn delete_passkey(&self, user_id: &UserId, id: &PasskeyId) -> MastResult<bool> {
        affected(
            sqlx::query("DELETE FROM user_passkeys WHERE id = ? AND user_id = ?")
                .bind(id.as_str())
                .bind(user_id.as_str())
                .execute(self.pool())
                .await,
        )
        .map(|n| n > 0)
    }

    async fn create_session(&self, s: &UserSession) -> MastResult<()> {
        exec_done(
            sqlx::query(
                "INSERT INTO user_sessions (id, user_id, token_hash, step_up_at, expires_at, \
                 created_at) VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(s.id.as_str())
            .bind(s.user_id.as_str())
            .bind(&s.token_hash)
            .bind(s.step_up_at)
            .bind(s.expires_at)
            .bind(s.created_at)
            .execute(self.pool())
            .await,
        )
    }

    async fn get_session_by_hash(
        &self,
        token_hash: &[u8],
        now_ms: i64,
    ) -> MastResult<Option<UserSession>> {
        map_opt(
            sqlx::query("SELECT * FROM user_sessions WHERE token_hash = ? AND expires_at > ?")
                .bind(token_hash)
                .bind(now_ms)
                .fetch_optional(self.pool())
                .await,
            rows::session,
        )
    }

    async fn update_session_step_up(&self, id: &SessionId, step_up_at: i64) -> MastResult<()> {
        require_one(
            sqlx::query("UPDATE user_sessions SET step_up_at = ? WHERE id = ?")
                .bind(step_up_at)
                .bind(id.as_str())
                .execute(self.pool())
                .await,
            "session",
        )
    }

    async fn delete_session_by_hash(&self, token_hash: &[u8]) -> MastResult<bool> {
        affected(
            sqlx::query("DELETE FROM user_sessions WHERE token_hash = ?")
                .bind(token_hash)
                .execute(self.pool())
                .await,
        )
        .map(|n| n > 0)
    }

    async fn delete_expired_sessions(&self, now_ms: i64) -> MastResult<u64> {
        affected(
            sqlx::query("DELETE FROM user_sessions WHERE expires_at <= ?")
                .bind(now_ms)
                .execute(self.pool())
                .await,
        )
    }
}
