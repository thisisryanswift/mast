use async_trait::async_trait;
use mast_core::*;
use sqlx::SqliteConnection;

use super::audit::append_event;
use super::authority::{require_admin, require_enabled};
use super::{affected, exec_done, map_all, map_opt};
use crate::error::map_sqlx;
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::{BundleRepo, InboundOAuthRepo, InviteRepo, OidcRepo};

#[async_trait]
impl InviteRepo for SqliteStore {
    async fn create_invite(&self, inv: &UserInvite) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        require_admin(&mut tx, &inv.created_by_user_id).await?;
        exec_done(
            sqlx::query(
                "INSERT INTO user_invites (id, email, role, token_hash, created_by_user_id, \
                 accepted_by_user_id, expires_at, accepted_at, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(inv.id.as_str())
            .bind(&inv.email)
            .bind(inv.role.as_str())
            .bind(&inv.token_hash)
            .bind(inv.created_by_user_id.as_str())
            .bind(inv.accepted_by_user_id.as_ref().map(|u| u.as_str()))
            .bind(inv.expires_at)
            .bind(inv.accepted_at)
            .bind(inv.created_at)
            .execute(&mut *tx)
            .await,
        )?;
        let event = AuditRecord::InviteCreated { invite: inv }.at(inv.created_at);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn get_invite_by_token_hash(&self, token_hash: &[u8]) -> MastResult<Option<UserInvite>> {
        sqlx::query("SELECT * FROM user_invites WHERE token_hash = ?")
            .bind(token_hash)
            .fetch_optional(self.pool())
            .await
            .map_err(map_sqlx)?
            .as_ref()
            .map(rows::user_invite)
            .transpose()
    }

    async fn list_invites(&self) -> MastResult<Vec<UserInvite>> {
        map_all(
            sqlx::query("SELECT * FROM user_invites ORDER BY created_at DESC, id DESC")
                .fetch_all(self.pool())
                .await,
            rows::user_invite,
        )
    }

    async fn delete_invite(
        &self,
        id: &UserInviteId,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        require_admin(&mut tx, actor).await?;
        let removed = affected(
            sqlx::query("DELETE FROM user_invites WHERE id = ?")
                .bind(id.as_str())
                .execute(&mut *tx)
                .await,
        )?;
        if removed == 0 {
            return Ok(false);
        }
        let event = AuditRecord::InviteDeleted { actor, invite: id }.at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }

    async fn accept_invite_and_create_user(
        &self,
        token_hash: &[u8],
        u: &User,
        v: &Vault,
        w: &VaultKeyWrapper,
        now_ms: i64,
    ) -> MastResult<UserInvite> {
        let mut tx = self.begin_immediate().await?;
        let row = sqlx::query(
            "SELECT * FROM user_invites WHERE token_hash = ? \
             AND accepted_at IS NULL AND expires_at > ?",
        )
        .bind(token_hash)
        .bind(now_ms)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        let Some(row) = row else {
            return Err(MastError::Unauthorized(
                "Invalid, used, or expired invite token".to_string(),
            ));
        };
        let mut invite = rows::user_invite(&row)?;
        let effective_email = if let Some(bound_email) = invite.email.as_deref() {
            if let Some(submitted) = u.email.as_deref()
                && !submitted.eq_ignore_ascii_case(bound_email)
            {
                return Err(MastError::Forbidden(
                    "Invite is bound to a different email address".to_string(),
                ));
            }
            Some(bound_email.to_owned())
        } else {
            u.email.clone()
        };
        let user = User {
            email: effective_email,
            role: invite.role,
            ..u.clone()
        };

        sqlx::query(
            "INSERT INTO users (id, username, display_name, email, password_hash, role, \
             disabled_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(u.id.as_str())
        .bind(&u.username)
        .bind(&u.display_name)
        .bind(&user.email)
        .bind(&u.password_hash)
        .bind(user.role.as_str())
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

        sqlx::query(
            "UPDATE user_invites SET accepted_by_user_id = ?, accepted_at = ? \
             WHERE id = ? AND accepted_at IS NULL",
        )
        .bind(u.id.as_str())
        .bind(now_ms)
        .bind(invite.id.as_str())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        let event = AuditRecord::UserRegistered {
            user: &user,
            vault: &v.id,
            invite: &invite.id,
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        invite.accepted_by_user_id = Some(u.id.clone());
        invite.accepted_at = Some(now_ms);
        Ok(invite)
    }
}

/// Checks that the Bundle's owner is enabled and still a member of the Vault of each Service.
async fn require_bundle_owner(
    conn: &mut SqliteConnection,
    owner: &UserId,
    services: &[BundleService],
) -> MastResult<()> {
    require_enabled(conn, owner).await?;
    for s in services {
        let member: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM services s JOIN vault_members m \
             ON m.vault_id = s.vault_id WHERE s.id = ? AND m.user_id = ?)",
        )
        .bind(s.service_id.as_str())
        .bind(owner.as_str())
        .fetch_one(&mut *conn)
        .await
        .map_err(map_sqlx)?;
        if !member {
            return Err(MastError::NotFound("Service not found".to_string()));
        }
    }
    Ok(())
}

/// `conn` must be inside a transaction.
async fn insert_bundle(
    conn: &mut SqliteConnection,
    b: &Bundle,
    services: &[BundleService],
) -> MastResult<()> {
    if services.iter().any(|s| s.bundle_id != b.id) {
        return Err(MastError::Validation(
            "bundle service bundle_id does not match target bundle".to_string(),
        ));
    }
    sqlx::query(
        "INSERT INTO bundles (id, owner_user_id, slug, display_name, description, \
             created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(b.id.as_str())
    .bind(b.owner_user_id.as_str())
    .bind(&b.slug)
    .bind(&b.display_name)
    .bind(&b.description)
    .bind(b.created_at)
    .bind(b.updated_at)
    .execute(&mut *conn)
    .await
    .map_err(map_sqlx)?;

    for s in services {
        sqlx::query(
            "INSERT INTO bundle_services (id, bundle_id, service_id, tool_prefix, position, \
                 created_at) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(s.id.as_str())
        .bind(s.bundle_id.as_str())
        .bind(s.service_id.as_str())
        .bind(&s.tool_prefix)
        .bind(s.position)
        .bind(s.created_at)
        .execute(&mut *conn)
        .await
        .map_err(map_sqlx)?;
    }
    Ok(())
}

#[async_trait]
impl BundleRepo for SqliteStore {
    async fn create_bundle(&self, b: &Bundle, services: &[BundleService]) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        insert_bundle(&mut tx, b, services).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn create_bundle_with_audit(
        &self,
        b: &Bundle,
        services: &[BundleService],
    ) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        require_bundle_owner(&mut tx, &b.owner_user_id, services).await?;
        insert_bundle(&mut tx, b, services).await?;
        let event = AuditRecord::BundleCreated {
            bundle: b,
            service_count: services.len(),
        }
        .at(b.created_at);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn get_bundle_by_id(&self, id: &BundleId) -> MastResult<Option<Bundle>> {
        map_opt(
            sqlx::query("SELECT * FROM bundles WHERE id = ?")
                .bind(id.as_str())
                .fetch_optional(self.pool())
                .await,
            rows::bundle,
        )
    }

    async fn get_bundle_by_owner_slug(
        &self,
        owner_user_id: &UserId,
        slug: &str,
    ) -> MastResult<Option<Bundle>> {
        map_opt(
            sqlx::query("SELECT * FROM bundles WHERE owner_user_id = ? AND slug = ?")
                .bind(owner_user_id.as_str())
                .bind(slug)
                .fetch_optional(self.pool())
                .await,
            rows::bundle,
        )
    }

    async fn get_bundle_by_slug(&self, slug: &str) -> MastResult<Option<Bundle>> {
        let mut matches = map_all(
            sqlx::query("SELECT * FROM bundles WHERE slug = ? LIMIT 2")
                .bind(slug)
                .fetch_all(self.pool())
                .await,
            rows::bundle,
        )?;
        match matches.len() {
            0 => Ok(None),
            1 => Ok(matches.pop()),
            _ => Err(MastError::Conflict(
                "bundle slug is ambiguous across users".to_string(),
            )),
        }
    }

    async fn list_bundles_for_user(&self, owner_user_id: &UserId) -> MastResult<Vec<Bundle>> {
        map_all(
            sqlx::query("SELECT * FROM bundles WHERE owner_user_id = ? ORDER BY slug")
                .bind(owner_user_id.as_str())
                .fetch_all(self.pool())
                .await,
            rows::bundle,
        )
    }

    async fn update_bundle(
        &self,
        b: &Bundle,
        services: Option<&[BundleService]>,
    ) -> MastResult<()> {
        if let Some(svcs) = services
            && svcs.iter().any(|s| s.bundle_id != b.id)
        {
            return Err(MastError::Validation(
                "bundle service bundle_id does not match target bundle".to_string(),
            ));
        }
        let mut tx = self.begin_immediate().await?;
        require_bundle_owner(&mut tx, &b.owner_user_id, services.unwrap_or_default()).await?;
        let n = affected(
            sqlx::query(
                "UPDATE bundles SET slug = ?, display_name = ?, description = ?, updated_at = ? \
                 WHERE id = ? AND owner_user_id = ?",
            )
            .bind(&b.slug)
            .bind(&b.display_name)
            .bind(&b.description)
            .bind(b.updated_at)
            .bind(b.id.as_str())
            .bind(b.owner_user_id.as_str())
            .execute(&mut *tx)
            .await,
        )?;
        if n == 0 {
            return Err(MastError::NotFound("bundle not found".to_string()));
        }
        if let Some(svcs) = services {
            sqlx::query("DELETE FROM bundle_services WHERE bundle_id = ?")
                .bind(b.id.as_str())
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx)?;
            for s in svcs {
                sqlx::query(
                    "INSERT INTO bundle_services (id, bundle_id, service_id, tool_prefix, \
                     position, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                )
                .bind(s.id.as_str())
                .bind(s.bundle_id.as_str())
                .bind(s.service_id.as_str())
                .bind(&s.tool_prefix)
                .bind(s.position)
                .bind(s.created_at)
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx)?;
            }
        }
        let event = AuditRecord::BundleUpdated {
            bundle: b,
            services_replaced: services.is_some(),
        }
        .at(b.updated_at);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn delete_bundle(&self, id: &BundleId, now_ms: i64) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        let stored = map_opt(
            sqlx::query("SELECT * FROM bundles WHERE id = ?")
                .bind(id.as_str())
                .fetch_optional(&mut *tx)
                .await,
            rows::bundle,
        )?;
        let Some(bundle) = stored else {
            return Ok(false);
        };
        require_enabled(&mut tx, &bundle.owner_user_id).await?;
        exec_done(
            sqlx::query("DELETE FROM bundles WHERE id = ?")
                .bind(id.as_str())
                .execute(&mut *tx)
                .await,
        )?;
        let event = AuditRecord::BundleDeleted { bundle: &bundle }.at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }

    async fn list_bundle_services(&self, bundle_id: &BundleId) -> MastResult<Vec<BundleService>> {
        map_all(
            sqlx::query("SELECT * FROM bundle_services WHERE bundle_id = ? ORDER BY position, id")
                .bind(bundle_id.as_str())
                .fetch_all(self.pool())
                .await,
            rows::bundle_service,
        )
    }
}

/// Stores the code and its Audit Event, if the User is enabled and the Agent is an active one of
/// theirs. `conn` must be inside a `BEGIN IMMEDIATE` transaction.
async fn authorize_client(
    conn: &mut SqliteConnection,
    c: &InboundOAuthCode,
    client_kind: InboundOAuthClientKind,
) -> MastResult<()> {
    require_enabled(conn, &c.user_id).await?;
    let own_agent: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agents \
         WHERE id = ? AND owner_user_id = ? AND disabled_at IS NULL)",
    )
    .bind(c.agent_id.as_str())
    .bind(c.user_id.as_str())
    .fetch_one(&mut *conn)
    .await
    .map_err(map_sqlx)?;
    if !own_agent {
        return Err(MastError::NotFound(
            "Select an active Agent to authorize".to_string(),
        ));
    }
    exec_done(
        sqlx::query(
            "INSERT INTO inbound_oauth_codes (code_hash, client_id, client_name, agent_id, \
             user_id, redirect_uri, code_challenge, expires_at, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&c.code_hash)
        .bind(&c.client_id)
        .bind(&c.client_name)
        .bind(c.agent_id.as_str())
        .bind(c.user_id.as_str())
        .bind(&c.redirect_uri)
        .bind(&c.code_challenge)
        .bind(c.expires_at)
        .bind(c.created_at)
        .execute(&mut *conn)
        .await,
    )?;
    let event = AuditRecord::InboundClientAuthorized {
        code: c,
        client_kind,
    }
    .at(c.created_at);
    append_event(conn, event).await?;
    Ok(())
}

#[async_trait]
impl InboundOAuthRepo for SqliteStore {
    async fn create_inbound_oauth_client(&self, c: &InboundOAuthClient) -> MastResult<()> {
        if c.client_kind != InboundOAuthClientKind::Dcr {
            return Err(MastError::Validation(
                "only dynamically registered clients can be registered".into(),
            ));
        }
        let mut tx = self.begin_immediate().await?;
        exec_done(
            sqlx::query(
                "INSERT INTO inbound_oauth_clients (id, client_id, client_name, \
                 redirect_uris_json, client_kind, cached_until, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(c.id.as_str())
            .bind(&c.client_id)
            .bind(&c.client_name)
            .bind(&c.redirect_uris_json)
            .bind(c.client_kind.as_str())
            .bind(c.cached_until)
            .bind(c.created_at)
            .execute(&mut *tx)
            .await,
        )?;
        let event = AuditRecord::InboundClientRegistered { client: c }.at(c.created_at);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn upsert_inbound_oauth_client(&self, c: &InboundOAuthClient) -> MastResult<()> {
        if c.client_kind != InboundOAuthClientKind::Cimd {
            return Err(MastError::Validation(
                "only metadata document clients can be refreshed".into(),
            ));
        }
        // Not `INSERT OR REPLACE`: that deletes the row, and its codes with it.
        let written = affected(
            sqlx::query(
                "INSERT INTO inbound_oauth_clients (id, client_id, client_name, \
                 redirect_uris_json, client_kind, cached_until, created_at) \
                 VALUES (?, ?, ?, ?, 'cimd', ?, ?) \
                 ON CONFLICT(client_id) DO UPDATE SET client_name = excluded.client_name, \
                 redirect_uris_json = excluded.redirect_uris_json, \
                 cached_until = excluded.cached_until \
                 WHERE inbound_oauth_clients.client_kind = 'cimd'",
            )
            .bind(c.id.as_str())
            .bind(&c.client_id)
            .bind(&c.client_name)
            .bind(&c.redirect_uris_json)
            .bind(c.cached_until)
            .bind(c.created_at)
            .execute(self.pool())
            .await,
        )?;
        if written == 0 {
            return Err(MastError::Conflict(
                "client_id belongs to a registered client".into(),
            ));
        }
        Ok(())
    }

    async fn get_inbound_oauth_client(
        &self,
        client_id: &str,
    ) -> MastResult<Option<InboundOAuthClient>> {
        map_opt(
            sqlx::query("SELECT * FROM inbound_oauth_clients WHERE client_id = ?")
                .bind(client_id)
                .fetch_optional(self.pool())
                .await,
            rows::inbound_oauth_client,
        )
    }

    async fn purge_expired_inbound_oauth_clients(&self, expired_before: i64) -> MastResult<u64> {
        affected(
            sqlx::query(
                "DELETE FROM inbound_oauth_clients \
                 WHERE client_kind = 'cimd' AND cached_until <= ? \
                 AND client_id NOT IN (SELECT client_id FROM inbound_oauth_codes)",
            )
            .bind(expired_before)
            .execute(self.pool())
            .await,
        )
    }

    async fn create_inbound_oauth_code(&self, c: &InboundOAuthCode) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        authorize_client(&mut tx, c, InboundOAuthClientKind::Dcr).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn create_inbound_oauth_document_code(&self, c: &InboundOAuthCode) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        sqlx::query(
            "INSERT INTO inbound_oauth_clients (id, client_id, client_name, \
             redirect_uris_json, client_kind, cached_until, created_at) \
             VALUES (?, ?, '', '[]', 'cimd', 0, ?) ON CONFLICT(client_id) DO NOTHING",
        )
        .bind(InboundOAuthClientId::new().as_str())
        .bind(&c.client_id)
        .bind(c.created_at)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        authorize_client(&mut tx, c, InboundOAuthClientKind::Cimd).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn consume_inbound_oauth_code(
        &self,
        code_hash: &[u8],
        now_ms: i64,
    ) -> MastResult<Option<InboundOAuthCode>> {
        let mut tx = self.begin_immediate().await?;
        let row = sqlx::query("DELETE FROM inbound_oauth_codes WHERE code_hash = ? RETURNING *")
            .bind(code_hash)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        let code = row.as_ref().map(rows::inbound_oauth_code).transpose()?;
        if let Some(code) = &code {
            sqlx::query(
                "DELETE FROM inbound_oauth_clients \
                 WHERE client_id = ? AND client_kind = 'cimd' AND cached_until = 0 \
                 AND client_id NOT IN (SELECT client_id FROM inbound_oauth_codes)",
            )
            .bind(&code.client_id)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(code.filter(|c| c.expires_at > now_ms))
    }

    async fn purge_expired_inbound_oauth_codes(&self, now_ms: i64) -> MastResult<u64> {
        affected(
            sqlx::query("DELETE FROM inbound_oauth_codes WHERE expires_at <= ?")
                .bind(now_ms)
                .execute(self.pool())
                .await,
        )
    }
}

/// Links the identity to its User, or refreshes the email of the link. `Conflict` if it belongs
/// to another User by now.
pub(super) async fn link_oidc_identity(
    conn: &mut SqliteConnection,
    ident: &OidcIdentity,
) -> MastResult<()> {
    let linked = affected(
        sqlx::query(
            "INSERT INTO oidc_identities (id, user_id, provider_id, subject, email, created_at) \
             VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT(provider_id, subject) DO UPDATE SET email = excluded.email \
             WHERE oidc_identities.user_id = excluded.user_id",
        )
        .bind(ident.id.as_str())
        .bind(ident.user_id.as_str())
        .bind(&ident.provider_id)
        .bind(&ident.subject)
        .bind(&ident.email)
        .bind(ident.created_at)
        .execute(conn)
        .await,
    )?;
    if linked == 0 {
        return Err(MastError::Conflict(
            "identity is linked to another User".to_string(),
        ));
    }
    Ok(())
}

#[async_trait]
impl OidcRepo for SqliteStore {
    async fn get_oidc_identity(
        &self,
        provider_id: &str,
        subject: &str,
    ) -> MastResult<Option<OidcIdentity>> {
        map_opt(
            sqlx::query("SELECT * FROM oidc_identities WHERE provider_id = ? AND subject = ?")
                .bind(provider_id)
                .bind(subject)
                .fetch_optional(self.pool())
                .await,
            rows::oidc_identity,
        )
    }
}
