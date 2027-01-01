use async_trait::async_trait;
use mast_core::*;
use sqlx::SqliteConnection;

use super::agents::end_pending_access;
use super::audit::append_event;
use super::authority::require_enabled;
use super::mfa::{claim_totp_step, spend_code};
use super::shared_vaults::upsert_pq_key;
use super::slices34::link_oidc_identity;
use super::{affected, exec_done, map_all, map_opt, require_one};
use crate::error::map_sqlx;
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::{
    AdminUserPatch, CliSessionApproval, CliSessionOutcome, LoginProof, PasswordChange, UserRepo,
};

async fn delete_other_sessions(
    conn: &mut SqliteConnection,
    user_id: &UserId,
    keep: &SessionId,
) -> MastResult<u64> {
    affected(
        sqlx::query("DELETE FROM user_sessions WHERE user_id = ? AND id <> ?")
            .bind(user_id.as_str())
            .bind(keep.as_str())
            .execute(conn)
            .await,
    )
}

async fn delete_all_sessions(conn: &mut SqliteConnection, user_id: &UserId) -> MastResult<()> {
    exec_done(
        sqlx::query("DELETE FROM user_sessions WHERE user_id = ?")
            .bind(user_id.as_str())
            .execute(conn)
            .await,
    )
}

pub(super) async fn require_user(conn: &mut SqliteConnection, id: &UserId) -> MastResult<User> {
    map_opt(
        sqlx::query("SELECT * FROM users WHERE id = ?")
            .bind(id.as_str())
            .fetch_optional(conn)
            .await,
        rows::user,
    )?
    .ok_or_else(|| MastError::NotFound("user not found".to_string()))
}

async fn insert_session(conn: &mut SqliteConnection, s: &UserSession) -> MastResult<()> {
    exec_done(
        sqlx::query(
            "INSERT INTO user_sessions (id, user_id, token_hash, step_up_at, step_up_method, \
             expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(s.id.as_str())
        .bind(s.user_id.as_str())
        .bind(&s.token_hash)
        .bind(s.step_up_at)
        .bind(&s.step_up_method)
        .bind(s.expires_at)
        .bind(s.created_at)
        .execute(conn)
        .await,
    )
}

/// Whether the session is the User's and has not expired.
pub(super) async fn live_session(
    conn: &mut SqliteConnection,
    id: &SessionId,
    user_id: &UserId,
    now_ms: i64,
) -> MastResult<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM user_sessions \
         WHERE id = ? AND user_id = ? AND expires_at > ?)",
    )
    .bind(id.as_str())
    .bind(user_id.as_str())
    .bind(now_ms)
    .fetch_one(conn)
    .await
    .map_err(map_sqlx)
}

async fn set_step_up(
    conn: &mut SqliteConnection,
    id: &SessionId,
    step_up_at: i64,
    method: &str,
) -> MastResult<()> {
    require_one(
        sqlx::query("UPDATE user_sessions SET step_up_at = ?, step_up_method = ? WHERE id = ?")
            .bind(step_up_at)
            .bind(method)
            .bind(id.as_str())
            .execute(conn)
            .await,
        "session",
    )
}

/// The encrypted TOTP secret of the User, if TOTP is enabled.
async fn enabled_totp(
    conn: &mut SqliteConnection,
    user_id: &UserId,
) -> MastResult<Option<Vec<u8>>> {
    sqlx::query_scalar("SELECT secret_enc FROM user_totp WHERE user_id = ? AND enabled = 1")
        .bind(user_id.as_str())
        .fetch_optional(conn)
        .await
        .map_err(map_sqlx)
}

/// Checks that `proof` is still enough to log the User of `s` in, and records the use of a
/// Passkey or code. Returns whether it is. Only means something, and may only be committed, in
/// the write transaction that inserts `s`.
async fn apply_login_proof(
    conn: &mut SqliteConnection,
    s: &UserSession,
    proof: &LoginProof<'_>,
) -> MastResult<bool> {
    let user = map_opt(
        sqlx::query("SELECT * FROM users WHERE id = ? AND disabled_at IS NULL")
            .bind(s.user_id.as_str())
            .fetch_optional(&mut *conn)
            .await,
        rows::user,
    )?;
    let Some(user) = user else {
        return Ok(false);
    };
    let proved_password = match proof {
        LoginProof::Password { hash } => Some(*hash),
        LoginProof::Code { password_hash, .. } => Some(*password_hash),
        LoginProof::Passkey { password_hash, .. } => *password_hash,
    };
    if proved_password.is_some() && proved_password != user.password_hash.as_deref() {
        return Ok(false);
    }
    match proof {
        LoginProof::Password { .. } => {
            Ok(!user.require_strong_auth && enabled_totp(conn, &user.id).await?.is_none())
        }
        LoginProof::Code {
            totp_secret_enc,
            code,
            ..
        } => {
            let spent_on = |left| RecoveryCodeUse::Login {
                recovery_codes_remaining: left,
            };
            spend_code(
                conn,
                &user.id,
                totp_secret_enc,
                code,
                spent_on,
                s.created_at,
            )
            .await
        }
        // The serialized Passkey includes its sign counter and backup state, so this refuses an
        // assertion that was verified against older ones.
        LoginProof::Passkey { used, .. } => affected(
            sqlx::query(
                "UPDATE user_passkeys SET passkey_json = ?, last_used_at = ? \
                 WHERE id = ? AND user_id = ? AND passkey_json = ?",
            )
            .bind(&used.next_json)
            .bind(s.created_at)
            .bind(used.id.as_str())
            .bind(user.id.as_str())
            .bind(&used.previous_json)
            .execute(conn)
            .await,
        )
        .map(|n| n > 0),
    }
}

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

    async fn admin_update_user(
        &self,
        id: &UserId,
        actor: &UserId,
        patch: AdminUserPatch,
        now_ms: i64,
    ) -> MastResult<(User, bool)> {
        // Every early return below drops, and so rolls back, the transaction.
        let mut tx = self.begin_immediate().await?;
        let before = require_user(&mut tx, id).await?;
        let mut user = before.clone();
        if let Some(display_name) = patch.display_name {
            user.display_name = display_name;
        }
        if let Some(email) = patch.email {
            user.email = email;
        }
        if let Some(role) = patch.role {
            user.role = role;
        }
        if let Some(disabled) = patch.disabled {
            user.disabled_at = disabled.then(|| before.disabled_at.unwrap_or(now_ms));
        }
        user.updated_at = now_ms;
        let enabled_admin = |u: &User| u.role == UserRole::Admin && u.disabled_at.is_none();
        if enabled_admin(&before) && !enabled_admin(&user) {
            let others: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM users \
                 WHERE role = 'admin' AND disabled_at IS NULL AND id <> ?",
            )
            .bind(id.as_str())
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            if others < 1 {
                return Err(MastError::Conflict(
                    "Cannot demote or disable the last enabled admin".to_string(),
                ));
            }
        }
        exec_done(
            sqlx::query(
                "UPDATE users SET display_name = ?, email = ?, role = ?, disabled_at = ?, \
                 updated_at = ? WHERE id = ?",
            )
            .bind(&user.display_name)
            .bind(&user.email)
            .bind(user.role.as_str())
            .bind(user.disabled_at)
            .bind(user.updated_at)
            .bind(id.as_str())
            .execute(&mut *tx)
            .await,
        )?;
        let disabled_changed = user.disabled_at.is_some() != before.disabled_at.is_some();
        // Re-enabling clears as well: a login or an Agent's call that was under way when the User
        // was disabled may have added a session or request since, which must not come alive now.
        if user.disabled_at.is_some() || disabled_changed {
            delete_all_sessions(&mut tx, id).await?;
            let agents: Vec<String> =
                sqlx::query_scalar("SELECT id FROM agents WHERE owner_user_id = ?")
                    .bind(id.as_str())
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(map_sqlx)?;
            for agent in agents {
                end_pending_access(&mut tx, &agent.into(), now_ms).await?;
            }
        }
        let totp_enabled: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM user_totp WHERE user_id = ? AND enabled = 1)",
        )
        .bind(id.as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        let profile_changed =
            user.display_name != before.display_name || user.email != before.email;
        let event = AuditRecord::UserUpdated {
            actor,
            target: &user,
            profile_changed,
            role_changed: user.role != before.role,
            disabled_changed,
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok((user, totp_enabled))
    }

    async fn admin_reset_user_mfa(
        &self,
        id: &UserId,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<(User, bool)> {
        let mut tx = self.begin_immediate().await?;
        let mut user = require_user(&mut tx, id).await?;
        let removed_totp = affected(
            sqlx::query("DELETE FROM user_totp WHERE user_id = ?")
                .bind(id.as_str())
                .execute(&mut *tx)
                .await,
        )?;
        exec_done(
            sqlx::query("DELETE FROM user_mfa_recovery_codes WHERE user_id = ?")
                .bind(id.as_str())
                .execute(&mut *tx)
                .await,
        )?;
        let changed = removed_totp > 0 || user.require_strong_auth;
        user.require_strong_auth = false;
        user.updated_at = now_ms;
        exec_done(
            sqlx::query("UPDATE users SET require_strong_auth = 0, updated_at = ? WHERE id = ?")
                .bind(user.updated_at)
                .bind(id.as_str())
                .execute(&mut *tx)
                .await,
        )?;
        delete_all_sessions(&mut tx, id).await?;
        let event = AuditRecord::UserMfaResetByAdmin {
            actor,
            target: &user,
            changed,
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok((user, changed))
    }

    async fn create_passkey(&self, p: &UserPasskey) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        require_enabled(&mut tx, &p.user_id).await?;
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
            .execute(&mut *tx)
            .await,
        )?;
        let event = AuditRecord::PasskeyRegistered { passkey: p }.at(p.created_at);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)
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

    async fn delete_passkey(
        &self,
        user_id: &UserId,
        id: &PasskeyId,
        now_ms: i64,
    ) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        require_enabled(&mut tx, user_id).await?;
        let exists: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM user_passkeys WHERE id = ? AND user_id = ?")
                .bind(id.as_str())
                .bind(user_id.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx)?;
        if exists.is_none() {
            return Ok(false);
        }
        let require_strong: i64 =
            sqlx::query_scalar("SELECT require_strong_auth FROM users WHERE id = ?")
                .bind(user_id.as_str())
                .fetch_one(&mut *tx)
                .await
                .map_err(map_sqlx)?;
        if require_strong != 0 {
            let passkey_count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM user_passkeys WHERE user_id = ?")
                    .bind(user_id.as_str())
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(map_sqlx)?;
            let totp_enabled: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM user_totp WHERE user_id = ? AND enabled = 1",
            )
            .bind(user_id.as_str())
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            if passkey_count <= 1 && totp_enabled == 0 {
                return Err(MastError::Conflict(
                    "Disable 'Require 2FA or Passkey' or enable an authenticator app before removing your last Passkey"
                        .to_string(),
                ));
            }
        }
        exec_done(
            sqlx::query("DELETE FROM user_passkeys WHERE id = ? AND user_id = ?")
                .bind(id.as_str())
                .bind(user_id.as_str())
                .execute(&mut *tx)
                .await,
        )?;
        let event = AuditRecord::PasskeyDeleted {
            user: user_id,
            passkey: id,
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }

    async fn create_session(&self, s: &UserSession) -> MastResult<()> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        insert_session(&mut conn, s).await
    }

    async fn create_oidc_session(
        &self,
        s: &UserSession,
        new_link: Option<&OidcIdentity>,
        audit_event: NewAuditEvent,
    ) -> MastResult<()> {
        if new_link.is_some_and(|link| link.user_id != s.user_id) {
            return Err(MastError::Validation(
                "identity does not belong to the user".to_string(),
            ));
        }
        let mut tx = self.begin_immediate().await?;
        require_enabled(&mut tx, &s.user_id).await?;
        if let Some(link) = new_link {
            let current_email: Option<String> =
                sqlx::query_scalar("SELECT email FROM users WHERE id = ? AND disabled_at IS NULL")
                    .bind(s.user_id.as_str())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(map_sqlx)?
                    .flatten();
            let email_matches = match (current_email.as_deref(), link.email.as_deref()) {
                (Some(stored), Some(verified)) => stored.eq_ignore_ascii_case(verified),
                _ => false,
            };
            if !email_matches {
                return Err(MastError::Conflict(
                    "User email no longer matches verified OIDC address".to_string(),
                ));
            }
            link_oidc_identity(&mut tx, link).await?;
        }
        insert_session(&mut tx, s).await?;
        append_event(&mut tx, audit_event).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn create_session_with_proof(
        &self,
        s: &UserSession,
        proof: &LoginProof<'_>,
        audit_events: Vec<NewAuditEvent>,
    ) -> MastResult<bool> {
        if s.step_up_method.as_deref() != Some(proof.step_up_method()) {
            return Err(MastError::Validation(
                "session step-up does not match the login proof".to_string(),
            ));
        }
        // Every early return below drops, and so rolls back, the transaction.
        let mut tx = self.begin_immediate().await?;
        if !apply_login_proof(&mut tx, s, proof).await? {
            return Ok(false);
        }
        insert_session(&mut tx, s).await?;
        for event in audit_events {
            append_event(&mut tx, event).await?;
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }

    async fn create_cli_session(
        &self,
        approval: CliSessionApproval,
    ) -> MastResult<CliSessionOutcome> {
        let mut tx = self.begin_immediate().await?;
        // Not before: waiting for the lock may have outlasted a deadline.
        let now = now_ms();
        if now >= approval.deadline {
            return Ok(CliSessionOutcome::TooLate);
        }
        // The second column holds only while the account would still accept the parent's proof:
        // a password is not enough once 2FA or strong authentication is on, and a code or
        // Passkey proves nothing once that factor was removed.
        let live: Option<(Option<i64>, Option<String>, bool)> = sqlx::query_as(
            "SELECT s.step_up_at, s.step_up_method, \
               CASE s.step_up_method \
                 WHEN 'password' THEN u.require_strong_auth = 0 AND NOT EXISTS \
                   (SELECT 1 FROM user_totp t WHERE t.user_id = u.id AND t.enabled = 1) \
                 WHEN 'totp' THEN EXISTS \
                   (SELECT 1 FROM user_totp t WHERE t.user_id = u.id AND t.enabled = 1) \
                 WHEN 'recovery_code' THEN EXISTS \
                   (SELECT 1 FROM user_totp t WHERE t.user_id = u.id AND t.enabled = 1) \
                 WHEN 'passkey' THEN EXISTS \
                   (SELECT 1 FROM user_passkeys p WHERE p.user_id = u.id) \
                 WHEN 'oidc' THEN 1 \
                 ELSE 0 \
               END \
             FROM user_sessions s JOIN users u ON u.id = s.user_id \
             WHERE s.id = ? AND s.user_id = ? AND s.expires_at > ? AND u.disabled_at IS NULL",
        )
        .bind(approval.parent.as_str())
        .bind(approval.user.as_str())
        .bind(now)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        let Some((step_up_at, method, accepted)) = live else {
            return Ok(CliSessionOutcome::ParentGone);
        };
        let fresh =
            step_up_at.is_some_and(|at| (0..=approval.step_up_window_ms).contains(&(now - at)));
        let unchanged = step_up_at == approval.step_up_at && method == approval.step_up_method;
        if !(fresh && unchanged && accepted) {
            return Ok(CliSessionOutcome::StepUpChanged);
        }
        let session = UserSession {
            id: approval.session,
            user_id: approval.user,
            token_hash: approval.token_hash,
            step_up_at,
            step_up_method: method,
            expires_at: approval.deadline,
            created_at: now,
        };
        insert_session(&mut tx, &session).await?;
        let audit_event = NewAuditEvent {
            occurred_at: now,
            ..approval.audit_event
        };
        append_event(&mut tx, audit_event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(CliSessionOutcome::Created)
    }

    async fn collect_cli_session(
        &self,
        token_hash: &[u8],
        lifetime_ms: i64,
        deadline: i64,
    ) -> MastResult<Option<(UserSession, User)>> {
        let mut tx = self.begin_immediate().await?;
        let now = now_ms();
        if now >= deadline {
            return Ok(None);
        }
        let Some(mut session) = map_opt(
            sqlx::query("SELECT * FROM user_sessions WHERE token_hash = ? AND expires_at > ?")
                .bind(token_hash)
                .bind(now)
                .fetch_optional(&mut *tx)
                .await,
            rows::session,
        )?
        else {
            return Ok(None);
        };
        let Some(user) = map_opt(
            sqlx::query("SELECT * FROM users WHERE id = ? AND disabled_at IS NULL")
                .bind(session.user_id.as_str())
                .fetch_optional(&mut *tx)
                .await,
            rows::user,
        )?
        else {
            return Ok(None);
        };
        session.expires_at = session.created_at.saturating_add(lifetime_ms);
        exec_done(
            sqlx::query("UPDATE user_sessions SET expires_at = ? WHERE id = ?")
                .bind(session.expires_at)
                .bind(session.id.as_str())
                .execute(&mut *tx)
                .await,
        )?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(Some((session, user)))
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

    async fn update_session_step_up(
        &self,
        id: &SessionId,
        step_up_at: i64,
        method: &str,
    ) -> MastResult<()> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        set_step_up(&mut conn, id, step_up_at, method).await
    }

    async fn step_up_with_totp(
        &self,
        session: &UserSession,
        totp_secret_enc: &[u8],
        totp_step: i64,
        now_ms: i64,
    ) -> MastResult<bool> {
        let user_id = &session.user_id;
        let mut tx = self.begin_immediate().await?;
        require_enabled(&mut tx, user_id).await?;
        if !live_session(&mut tx, &session.id, user_id, now_ms).await?
            || !claim_totp_step(&mut tx, user_id, totp_secret_enc, totp_step).await?
        {
            return Ok(false);
        }
        set_step_up(&mut tx, &session.id, now_ms, MfaFactor::Totp.as_str()).await?;
        let event = AuditRecord::StepUpVerified { user: user_id }.at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }

    async fn set_user_require_strong_auth(
        &self,
        user_id: &UserId,
        require: bool,
        keep_session: Option<&SessionId>,
        now_ms: i64,
    ) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        require_enabled(&mut tx, user_id).await?;
        if require {
            let passkey_count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM user_passkeys WHERE user_id = ?")
                    .bind(user_id.as_str())
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(map_sqlx)?;
            let totp_enabled: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM user_totp WHERE user_id = ? AND enabled = 1",
            )
            .bind(user_id.as_str())
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            if passkey_count == 0 && totp_enabled == 0 {
                return Err(MastError::Validation(
                    "Register a Passkey or enable 2FA before disabling password-only login"
                        .to_string(),
                ));
            }
        }
        require_one(
            sqlx::query("UPDATE users SET require_strong_auth = ?, updated_at = ? WHERE id = ?")
                .bind(i64::from(require))
                .bind(now_ms)
                .bind(user_id.as_str())
                .execute(&mut *tx)
                .await,
            "user",
        )?;
        if require && let Some(keep) = keep_session {
            delete_other_sessions(&mut tx, user_id, keep).await?;
        }
        let event = AuditRecord::MfaPolicyUpdated {
            user: user_id,
            require_strong_auth: require,
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)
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

    async fn delete_other_sessions_for_user(
        &self,
        user_id: &UserId,
        keep: &SessionId,
    ) -> MastResult<u64> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        delete_other_sessions(&mut conn, user_id, keep).await
    }

    async fn update_user_password_and_pq_key(&self, change: PasswordChange) -> MastResult<()> {
        let PasswordChange {
            user,
            new_password_hash,
            previous_pq_key,
            new_pq_key,
            keep_session,
            audit_event,
            now_ms,
        } = change;
        if new_pq_key.user_id != user.id {
            return Err(MastError::Validation(
                "PQ key does not belong to the user".to_string(),
            ));
        }
        // Every early return below drops, and so rolls back, the transaction.
        let mut tx = self.begin_immediate().await?;
        let updated = affected(
            sqlx::query(
                "UPDATE users SET password_hash = ?, updated_at = ? \
                 WHERE id = ? AND password_hash IS ? AND disabled_at IS NULL",
            )
            .bind(&new_password_hash)
            .bind(now_ms)
            .bind(user.id.as_str())
            .bind(&user.password_hash)
            .execute(&mut *tx)
            .await,
        )?;
        // Each seal uses a fresh nonce, so the ciphertext identifies the exact revision.
        let current_pq_key: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT encrypted_secret_key FROM user_pq_keys WHERE user_id = ?")
                .bind(user.id.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx)?;
        if updated == 0 || current_pq_key != previous_pq_key.map(|k| k.encrypted_secret_key) {
            return Err(MastError::Conflict(
                "Password was changed concurrently; try again".to_string(),
            ));
        }
        upsert_pq_key(&mut tx, &new_pq_key).await?;
        delete_other_sessions(&mut tx, &user.id, &keep_session).await?;
        append_event(&mut tx, audit_event).await?;
        tx.commit().await.map_err(map_sqlx)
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

#[cfg(feature = "test-support")]
#[async_trait]
impl crate::traits::UserTestSupport for SqliteStore {
    async fn hold_user_change(
        &self,
        user_id: &UserId,
        change: crate::traits::UserChange<'_>,
    ) -> MastResult<crate::traits::HeldWrite> {
        use crate::traits::UserChange::*;
        let id = user_id.as_str();
        let query = match change {
            DisplayName(name) => {
                sqlx::query("UPDATE users SET display_name = ? WHERE id = ?").bind(name)
            }
            Role(role) => sqlx::query("UPDATE users SET role = ? WHERE id = ?").bind(role.as_str()),
            Disabled => sqlx::query("UPDATE users SET disabled_at = ? WHERE id = ?").bind(now_ms()),
            PasswordHash(hash) => {
                sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?").bind(hash)
            }
            StrongAuthRequired => {
                sqlx::query("UPDATE users SET require_strong_auth = 1 WHERE id = ?")
            }
            PasskeyState(json) => {
                sqlx::query("UPDATE user_passkeys SET passkey_json = ? WHERE user_id = ?")
                    .bind(json)
            }
            PasskeysDeleted => sqlx::query("DELETE FROM user_passkeys WHERE user_id = ?"),
            Totp {
                secret_enc,
                enabled,
            } => sqlx::query(
                "INSERT INTO user_totp (suite_id, secret_enc, enabled, created_at, user_id) \
                 VALUES (?, ?, ?, ?, ?) ON CONFLICT (user_id) DO UPDATE SET \
                 secret_enc = excluded.secret_enc, enabled = excluded.enabled",
            )
            .bind(CryptoSuiteId::XChaCha20Poly1305V1.as_str())
            .bind(secret_enc)
            .bind(enabled)
            .bind(now_ms()),
            TotpDeleted => sqlx::query("DELETE FROM user_totp WHERE user_id = ?"),
        };
        let mut tx = self.begin_immediate().await?;
        exec_done(query.bind(id).execute(&mut *tx).await)?;
        Ok(crate::traits::HeldWrite(tx))
    }
}
