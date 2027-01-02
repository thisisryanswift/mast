use async_trait::async_trait;
use mast_core::*;
use sqlx::{Row, SqliteConnection};

use super::audit::append_event;
use super::authority::require_editor;
use super::grants::require_service_revision;
use super::{affected, exec_done, map_all, map_opt, require_one};
use crate::error::{corrupt, endpoint_changed, map_sqlx};
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::{
    CredentialInvalidation, CredentialRepo, CredentialRotation, EventFor, NewService,
    OAuthFlowRepo, ServiceEditSnapshot, ServicePatch, ServiceRepo,
};

async fn insert_service(conn: &mut SqliteConnection, s: &Service) -> MastResult<()> {
    exec_done(
        sqlx::query(
            "INSERT INTO services (id, vault_id, slug, display_name, service_kind, \
             upstream_url, mcp_transport, auth_mode, config_json, audit_redaction_mode, \
             discovered_tools_json, tools_synced_at, enabled, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(s.id.as_str())
        .bind(s.vault_id.as_str())
        .bind(&s.slug)
        .bind(&s.display_name)
        .bind(s.service_kind.as_str())
        .bind(&s.upstream_url)
        .bind(s.mcp_transport.map(|t| t.as_str()))
        .bind(s.auth_mode.as_str())
        .bind(&s.config_json)
        .bind(s.audit_redaction_mode.as_str())
        .bind(&s.discovered_tools_json)
        .bind(s.tools_synced_at)
        .bind(i64::from(s.enabled))
        .bind(s.created_at)
        .bind(s.updated_at)
        .execute(conn)
        .await,
    )
}

/// Fills or replaces a slot. A replaced Credential keeps its ID and creation time.
async fn upsert_slot(conn: &mut SqliteConnection, c: &Credential) -> MastResult<Credential> {
    let row = sqlx::query(
        "INSERT INTO credentials (id, vault_id, service_id, credential_kind, suite_id, \
         key_version, wrapped_dek, ciphertext, expires_at, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (service_id, credential_kind) DO UPDATE SET \
         suite_id = excluded.suite_id, key_version = excluded.key_version, \
         wrapped_dek = excluded.wrapped_dek, ciphertext = excluded.ciphertext, \
         expires_at = excluded.expires_at, updated_at = excluded.updated_at \
         RETURNING *",
    )
    .bind(c.id.as_str())
    .bind(c.vault_id.as_str())
    .bind(c.service_id.as_str())
    .bind(c.credential_kind.as_str())
    .bind(c.suite_id.as_str())
    .bind(c.key_version)
    .bind(&c.wrapped_dek)
    .bind(&c.ciphertext)
    .bind(c.expires_at)
    .bind(c.created_at)
    .bind(c.updated_at)
    .fetch_one(conn)
    .await
    .map_err(map_sqlx)?;
    rows::credential(&row)
}

/// Stores Credentials that were sealed for `service`, which has to exist. Refuses any that
/// nobody could decrypt, because a rotation has replaced the Vault Key since.
async fn store_sealed(
    conn: &mut SqliteConnection,
    service: &Service,
    credentials: &[Credential],
) -> MastResult<()> {
    if credentials.is_empty() {
        return Ok(());
    }
    let kek_version: i64 = sqlx::query_scalar("SELECT kek_version FROM vaults WHERE id = ?")
        .bind(service.vault_id.as_str())
        .fetch_one(&mut *conn)
        .await
        .map_err(map_sqlx)?;
    for c in credentials {
        if c.vault_id != service.vault_id || c.service_id != service.id {
            return Err(MastError::Validation(
                "credential does not belong to this service".to_string(),
            ));
        }
        if c.key_version != kek_version {
            return Err(vault_key_rotated());
        }
        upsert_slot(conn, c).await?;
    }
    Ok(())
}

async fn find_service(conn: &mut SqliteConnection, id: &ServiceId) -> MastResult<Option<Service>> {
    map_opt(
        sqlx::query("SELECT * FROM services WHERE id = ?")
            .bind(id.as_str())
            .fetch_optional(conn)
            .await,
        rows::service,
    )
}

async fn remove_service(conn: &mut SqliteConnection, id: &ServiceId) -> MastResult<bool> {
    affected(
        sqlx::query("DELETE FROM services WHERE id = ?")
            .bind(id.as_str())
            .execute(conn)
            .await,
    )
    .map(|n| n > 0)
}

fn vault_key_rotated() -> MastError {
    MastError::Conflict("vault key was rotated concurrently; retry".to_string())
}

/// Stores a catalog fetched from `synced`, if the Service still is as it was then.
async fn write_catalog(
    conn: &mut SqliteConnection,
    synced: &Service,
    discovered_tools_json: Option<&str>,
    synced_at: i64,
) -> MastResult<()> {
    let updated = affected(
        sqlx::query(
            "UPDATE services SET discovered_tools_json = ?, tools_synced_at = ? \
                 WHERE id = ? AND service_kind = ? AND upstream_url IS ? AND mcp_transport IS ? \
                 AND auth_mode = ? AND config_json = ? AND enabled = ? AND updated_at = ? \
                 AND tools_synced_at IS ? AND discovered_tools_json IS ?",
        )
        .bind(discovered_tools_json)
        .bind(synced_at)
        .bind(synced.id.as_str())
        .bind(synced.service_kind.as_str())
        .bind(&synced.upstream_url)
        .bind(synced.mcp_transport.map(|t| t.as_str()))
        .bind(synced.auth_mode.as_str())
        .bind(&synced.config_json)
        .bind(i64::from(synced.enabled))
        // Replacing the OAuth client changes nothing else, but may change the account.
        .bind(synced.updated_at)
        .bind(synced.tools_synced_at)
        .bind(&synced.discovered_tools_json)
        .execute(&mut *conn)
        .await,
    )?;
    if updated > 0 {
        return Ok(());
    }
    if find_service(conn, &synced.id).await?.is_none() {
        return Err(MastError::NotFound("service".to_string()));
    }
    Err(MastError::Conflict(
        "This Service changed, or another sync finished, while its tools were syncing; sync \
             again"
            .to_string(),
    ))
}

/// Fills or replaces a slot with a Credential obtained for `upstream_url`.
async fn write_credential(
    conn: &mut SqliteConnection,
    c: &Credential,
    upstream_url: Option<&str>,
) -> MastResult<Credential> {
    let service_vault: Option<(String, i64, Option<String>)> = sqlx::query_as(
            "SELECT v.id, v.kek_version, s.upstream_url FROM services s JOIN vaults v ON v.id = s.vault_id \
             WHERE s.id = ?",
        )
        .bind(c.service_id.as_str())
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_sqlx)?;
    match service_vault {
        None => return Err(MastError::Validation("service does not exist".to_string())),
        Some((v, _, _)) if v != c.vault_id.as_str() => {
            return Err(MastError::Validation(
                "credential vault does not match service vault".to_string(),
            ));
        }
        // Never bind a Credential to a host it was not obtained for.
        Some((_, _, endpoint)) if endpoint.as_deref() != upstream_url => {
            return Err(endpoint_changed());
        }
        // Sealed under a Vault Key that a rotation has since replaced: storing it
        // would leave a Credential nobody can decrypt.
        Some((_, kek_version, _)) if kek_version != c.key_version => {
            return Err(vault_key_rotated());
        }
        Some(_) => {}
    }
    upsert_slot(conn, c).await
}

#[async_trait]
impl ServiceRepo for SqliteStore {
    async fn create_service(&self, s: &Service) -> MastResult<()> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        insert_service(&mut conn, s).await
    }

    async fn create_service_with_credentials(&self, new: NewService) -> MastResult<()> {
        let NewService {
            actor,
            requires_admin,
            service,
            credentials,
        } = new;
        // Every early return below drops, and so rolls back, the transaction.
        let mut tx = self.begin_immediate().await?;
        require_editor(&mut tx, &actor, &service.vault_id, requires_admin).await?;
        insert_service(&mut tx, &service).await?;
        store_sealed(&mut tx, &service, &credentials).await?;
        let event = AuditRecord::ServiceCreated {
            actor: &actor,
            service: &service,
            ssh_ca_generated: credentials
                .iter()
                .any(|c| c.credential_kind == CredentialKind::SshCaKey),
        }
        .at(service.created_at);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn rotate_credentials(&self, rotation: CredentialRotation) -> MastResult<Service> {
        let CredentialRotation {
            actor,
            expected_service_revision,
            service: read,
            config_json,
            credentials,
            now_ms,
        } = rotation;
        let rotated = credentials
            .iter()
            .map(|c| match c.credential_kind {
                CredentialKind::StaticSecret => Ok(RotatedCredential::StaticSecret),
                CredentialKind::GenericLogin => Ok(RotatedCredential::GenericLogin),
                CredentialKind::SshCaKey => Ok(RotatedCredential::SshCa),
                CredentialKind::Oauth21Client | CredentialKind::Oauth21Tokens => Err(
                    MastError::Validation("OAuth Credentials cannot be rotated".into()),
                ),
            })
            .collect::<MastResult<Vec<_>>>()?;
        if rotated.is_empty() {
            return Err(MastError::Validation("no Credential to rotate".into()));
        }
        // Every early return below drops, and so rolls back, the transaction.
        let mut tx = self.begin_immediate().await?;
        let Some(mut service) = find_service(&mut tx, &read.id).await? else {
            return Err(MastError::NotFound("service".into()));
        };
        require_editor(&mut tx, &actor, &service.vault_id, false).await?;
        require_service_revision(&mut tx, &service.id, expected_service_revision.as_deref())
            .await?;
        // Never bind a Credential to a host it was not entered for.
        if service.upstream_url != read.upstream_url {
            return Err(endpoint_changed());
        }
        if service.service_kind != read.service_kind
            || service.auth_mode != read.auth_mode
            || service.config_json != read.config_json
        {
            return Err(MastError::Conflict(
                "This Service changed while its Credential was being replaced; reload and retry"
                    .to_string(),
            ));
        }
        store_sealed(&mut tx, &service, &credentials).await?;
        if let Some(config_json) = config_json {
            service.config_json = config_json;
            service.updated_at = now_ms;
            require_one(
                sqlx::query("UPDATE services SET config_json = ?, updated_at = ? WHERE id = ?")
                    .bind(&service.config_json)
                    .bind(service.updated_at)
                    .bind(service.id.as_str())
                    .execute(&mut *tx)
                    .await,
                "service",
            )?;
        }
        let event = AuditRecord::CredentialRotated {
            actor: &actor,
            service: &service,
            rotated: &rotated,
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(service)
    }

    async fn get_service_by_id(&self, id: &ServiceId) -> MastResult<Option<Service>> {
        map_opt(
            sqlx::query("SELECT * FROM services WHERE id = ?")
                .bind(id.as_str())
                .fetch_optional(self.pool())
                .await,
            rows::service,
        )
    }

    async fn get_service_by_id_without_catalog(
        &self,
        id: &ServiceId,
    ) -> MastResult<Option<Service>> {
        map_opt(
            sqlx::query(
                "SELECT id, vault_id, slug, display_name, service_kind, upstream_url, \
                 mcp_transport, auth_mode, config_json, audit_redaction_mode, \
                 NULL AS discovered_tools_json, tools_synced_at, enabled, created_at, updated_at \
                 FROM services WHERE id = ?",
            )
            .bind(id.as_str())
            .fetch_optional(self.pool())
            .await,
            rows::service,
        )
    }

    async fn get_service_by_vault_slug(
        &self,
        vault_id: &VaultId,
        slug: &str,
    ) -> MastResult<Option<Service>> {
        map_opt(
            sqlx::query("SELECT * FROM services WHERE vault_id = ? AND slug = ?")
                .bind(vault_id.as_str())
                .bind(slug)
                .fetch_optional(self.pool())
                .await,
            rows::service,
        )
    }

    async fn list_services_for_vault(&self, vault_id: &VaultId) -> MastResult<Vec<Service>> {
        map_all(
            sqlx::query("SELECT * FROM services WHERE vault_id = ? ORDER BY slug")
                .bind(vault_id.as_str())
                .fetch_all(self.pool())
                .await,
            rows::service,
        )
    }

    async fn count_services_for_vault(&self, vault_id: &VaultId) -> MastResult<i64> {
        sqlx::query_scalar("SELECT COUNT(*) FROM services WHERE vault_id = ?")
            .bind(vault_id.as_str())
            .fetch_one(self.pool())
            .await
            .map_err(map_sqlx)
    }

    async fn update_service(&self, s: &Service) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        let moved: bool =
            sqlx::query_scalar("SELECT upstream_url IS NOT ? FROM services WHERE id = ?")
                .bind(&s.upstream_url)
                .bind(s.id.as_str())
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx)?
                .unwrap_or(false);
        require_one(
            sqlx::query(
                "UPDATE services SET slug = ?, display_name = ?, service_kind = ?, \
                 upstream_url = ?, mcp_transport = ?, auth_mode = ?, config_json = ?, \
                 audit_redaction_mode = ?, enabled = ?, updated_at = ? WHERE id = ?",
            )
            .bind(&s.slug)
            .bind(&s.display_name)
            .bind(s.service_kind.as_str())
            .bind(&s.upstream_url)
            .bind(s.mcp_transport.map(|t| t.as_str()))
            .bind(s.auth_mode.as_str())
            .bind(&s.config_json)
            .bind(s.audit_redaction_mode.as_str())
            .bind(i64::from(s.enabled))
            .bind(s.updated_at)
            .bind(s.id.as_str())
            .execute(&mut *tx)
            .await,
            "service",
        )?;
        if moved {
            // Approvers decided on calls to the previous endpoint.
            sqlx::query(
                "UPDATE approval_requests SET status = 'expired', full_args_enc = NULL \
                 WHERE service_id = ? AND status = 'pending'",
            )
            .bind(s.id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            sqlx::query(
                "UPDATE approval_requests SET approval_proof_enc = NULL \
                 WHERE service_id = ? AND approval_proof_enc IS NOT NULL",
            )
            .bind(s.id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            sqlx::query(
                "UPDATE ephemeral_leases SET revoked_at = ? WHERE revoked_at IS NULL \
                 AND grant_id IN (SELECT id FROM grants WHERE service_id = ?)",
            )
            .bind(s.updated_at)
            .bind(s.id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        }
        tx.commit().await.map_err(map_sqlx)
    }

    async fn apply_service_patch(&self, patch: ServicePatch) -> MastResult<()> {
        let ServicePatch {
            actor,
            requires_admin,
            expected_service_revision,
            service: s,
            invalidation,
            clear_oauth_flows,
            expire_approvals_and_leases,
            clear_discovered_tools,
            replacement_credential,
            audit_event,
        } = patch;
        let mut tx = self.begin_immediate().await?;
        let existing_meta: Option<(String, i64, Option<String>)> = sqlx::query_as(
            "SELECT v.id, v.kek_version, s.upstream_url FROM services s \
             JOIN vaults v ON v.id = s.vault_id WHERE s.id = ?",
        )
        .bind(s.id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        let Some((vault_id, kek_version, prev_url)) = existing_meta else {
            return Err(MastError::NotFound("service".into()));
        };
        require_editor(&mut tx, &actor, &vault_id.as_str().into(), requires_admin).await?;
        require_service_revision(&mut tx, &s.id, expected_service_revision.as_deref()).await?;
        if let Some(c) = &replacement_credential {
            if c.vault_id.as_str() != vault_id {
                return Err(MastError::Validation(
                    "credential vault does not match service vault".to_string(),
                ));
            }
            if c.key_version != kek_version {
                return Err(vault_key_rotated());
            }
        }
        let moved = prev_url != s.upstream_url;
        match invalidation {
            CredentialInvalidation::None => {}
            CredentialInvalidation::TokensOnly => {
                exec_done(
                    sqlx::query(
                        "DELETE FROM credentials WHERE service_id = ? AND credential_kind <> ?",
                    )
                    .bind(s.id.as_str())
                    .bind(CredentialKind::Oauth21Client.as_str())
                    .execute(&mut *tx)
                    .await,
                )?;
            }
            CredentialInvalidation::All => {
                exec_done(
                    sqlx::query("DELETE FROM credentials WHERE service_id = ?")
                        .bind(s.id.as_str())
                        .execute(&mut *tx)
                        .await,
                )?;
            }
        }
        if clear_oauth_flows {
            exec_done(
                sqlx::query("DELETE FROM oauth_pending_flows WHERE service_id = ?")
                    .bind(s.id.as_str())
                    .execute(&mut *tx)
                    .await,
            )?;
        }
        if let Some(c) = &replacement_credential {
            upsert_slot(&mut tx, c).await?;
        }
        if clear_discovered_tools {
            require_one(
                sqlx::query(
                    "UPDATE services SET slug = ?, display_name = ?, service_kind = ?, \
                     upstream_url = ?, mcp_transport = ?, auth_mode = ?, config_json = ?, \
                     audit_redaction_mode = ?, discovered_tools_json = NULL, tools_synced_at = NULL, \
                     enabled = ?, updated_at = ? WHERE id = ?",
                )
                .bind(&s.slug)
                .bind(&s.display_name)
                .bind(s.service_kind.as_str())
                .bind(&s.upstream_url)
                .bind(s.mcp_transport.map(|t| t.as_str()))
                .bind(s.auth_mode.as_str())
                .bind(&s.config_json)
                .bind(s.audit_redaction_mode.as_str())
                .bind(i64::from(s.enabled))
                .bind(s.updated_at)
                .bind(s.id.as_str())
                .execute(&mut *tx)
                .await,
                "service",
            )?;
        } else {
            require_one(
                sqlx::query(
                    "UPDATE services SET slug = ?, display_name = ?, service_kind = ?, \
                     upstream_url = ?, mcp_transport = ?, auth_mode = ?, config_json = ?, \
                     audit_redaction_mode = ?, enabled = ?, updated_at = ? WHERE id = ?",
                )
                .bind(&s.slug)
                .bind(&s.display_name)
                .bind(s.service_kind.as_str())
                .bind(&s.upstream_url)
                .bind(s.mcp_transport.map(|t| t.as_str()))
                .bind(s.auth_mode.as_str())
                .bind(&s.config_json)
                .bind(s.audit_redaction_mode.as_str())
                .bind(i64::from(s.enabled))
                .bind(s.updated_at)
                .bind(s.id.as_str())
                .execute(&mut *tx)
                .await,
                "service",
            )?;
        }
        if moved || expire_approvals_and_leases {
            sqlx::query(
                "UPDATE approval_requests SET status = 'expired', full_args_enc = NULL \
                 WHERE service_id = ? AND status = 'pending'",
            )
            .bind(s.id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            sqlx::query(
                "UPDATE approval_requests SET approval_proof_enc = NULL \
                 WHERE service_id = ? AND approval_proof_enc IS NOT NULL",
            )
            .bind(s.id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            sqlx::query(
                "UPDATE ephemeral_leases SET revoked_at = ? WHERE revoked_at IS NULL \
                 AND grant_id IN (SELECT id FROM grants WHERE service_id = ?)",
            )
            .bind(s.updated_at)
            .bind(s.id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        }
        append_event(&mut tx, audit_event).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn service_edit_snapshot(
        &self,
        id: &ServiceId,
        now_ms: i64,
    ) -> MastResult<Option<ServiceEditSnapshot>> {
        // One statement is one read transaction, and has nothing to clean up if the caller is
        // dropped halfway.
        let row = sqlx::query(
            "SELECT s.*, \
             c.id AS client_id, c.vault_id AS client_vault_id, c.suite_id AS client_suite_id, \
             c.key_version AS client_key_version, c.wrapped_dek AS client_wrapped_dek, \
             c.ciphertext AS client_ciphertext, c.expires_at AS client_expires_at, \
             c.created_at AS client_created_at, c.updated_at AS client_updated_at, \
             (SELECT group_concat(DISTINCT credential_kind) FROM credentials \
                 WHERE service_id = s.id) AS credential_kinds, \
             (SELECT COUNT(*) FROM oauth_pending_flows \
                 WHERE service_id = s.id AND expires_at > ?1) AS pending_oauth_flows, \
             (SELECT COUNT(*) FROM approval_requests \
                 WHERE service_id = s.id AND status = 'pending' AND expires_at > ?1) \
                 AS pending_approvals, \
             (SELECT COUNT(*) FROM ephemeral_leases \
                 WHERE grant_id IN (SELECT id FROM grants WHERE service_id = s.id) \
                 AND revoked_at IS NULL AND expires_at > ?1 \
                 AND (remaining_uses IS NULL OR remaining_uses > 0)) AS active_leases \
             FROM services s LEFT JOIN credentials c \
                 ON c.service_id = s.id AND c.credential_kind = ?2 \
             WHERE s.id = ?3",
        )
        .bind(now_ms)
        .bind(CredentialKind::Oauth21Client.as_str())
        .bind(id.as_str())
        .fetch_optional(self.pool())
        .await
        .map_err(map_sqlx)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let kinds: Option<String> = row.try_get("credential_kinds").map_err(map_sqlx)?;
        let mut credential_kinds = kinds
            .iter()
            .flat_map(|kinds| kinds.split(','))
            .map(|raw| {
                CredentialKind::parse(raw)
                    .ok_or_else(|| corrupt("credentials.credential_kind", raw))
            })
            .collect::<MastResult<Vec<_>>>()?;
        credential_kinds.sort_unstable_by_key(CredentialKind::as_str);
        let count = |column: &str| row.try_get::<i64, _>(column).map_err(map_sqlx);
        let service = rows::service(&row)?;
        Ok(Some(ServiceEditSnapshot {
            oauth_client: rows::joined_oauth_client(&row, &service)?,
            credential_kinds,
            pending_oauth_flows: count("pending_oauth_flows")?,
            pending_approvals: count("pending_approvals")?,
            active_leases: count("active_leases")?,
            service,
        }))
    }

    async fn update_service_discovered_tools(
        &self,
        synced: &Service,
        discovered_tools_json: Option<&str>,
        synced_at: i64,
    ) -> MastResult<()> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        write_catalog(&mut conn, synced, discovered_tools_json, synced_at).await
    }

    async fn update_service_discovered_tools_with_audit(
        &self,
        synced: &Service,
        discovered_tools_json: Option<&str>,
        synced_at: i64,
        actor: &UserId,
        audit_event: NewAuditEvent,
    ) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        require_editor(&mut tx, actor, &synced.vault_id, false).await?;
        write_catalog(&mut tx, synced, discovered_tools_json, synced_at).await?;
        append_event(&mut tx, audit_event).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn delete_service(&self, id: &ServiceId) -> MastResult<bool> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        remove_service(&mut conn, id).await
    }

    async fn delete_service_with_audit(
        &self,
        id: &ServiceId,
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<bool> {
        let mut tx = self.begin_immediate().await?;
        let Some(service) = find_service(&mut tx, id).await? else {
            return Ok(false);
        };
        require_editor(&mut tx, actor, &service.vault_id, false).await?;
        remove_service(&mut tx, id).await?;
        let event = AuditRecord::ServiceDeleted {
            actor,
            service: &service,
        }
        .at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(true)
    }
}

#[async_trait]
impl CredentialRepo for SqliteStore {
    async fn upsert_credential(
        &self,
        c: &Credential,
        upstream_url: Option<&str>,
    ) -> MastResult<Credential> {
        let mut tx = self.begin_immediate().await?;
        let stored = write_credential(&mut tx, c, upstream_url).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(stored)
    }

    async fn upsert_credential_with_audit(
        &self,
        c: &Credential,
        upstream_url: Option<&str>,
        actor: &UserId,
        audit_event: &EventFor<'_, Credential>,
    ) -> MastResult<Credential> {
        let mut tx = self.begin_immediate().await?;
        require_editor(&mut tx, actor, &c.vault_id, false).await?;
        let stored = write_credential(&mut tx, c, upstream_url).await?;
        append_event(&mut tx, audit_event(&stored)).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(stored)
    }

    async fn get_credential_for_service(
        &self,
        service: &Service,
        kind: CredentialKind,
    ) -> MastResult<Option<Credential>> {
        // One statement reads one snapshot, so the endpoint and Credential belong together.
        let row = sqlx::query(
            "SELECT s.upstream_url IS ? AS endpoint_current, c.* FROM services s \
             LEFT JOIN credentials c ON c.service_id = s.id AND c.credential_kind = ? \
             WHERE s.id = ?",
        )
        .bind(&service.upstream_url)
        .bind(kind.as_str())
        .bind(service.id.as_str())
        .fetch_optional(self.pool())
        .await
        .map_err(map_sqlx)?;
        let Some(row) = row else {
            return Ok(None);
        };
        if !row
            .try_get::<bool, _>("endpoint_current")
            .map_err(map_sqlx)?
        {
            return Err(endpoint_changed());
        }
        let id: Option<String> = row.try_get("id").map_err(map_sqlx)?;
        id.map(|_| rows::credential(&row)).transpose()
    }

    async fn list_credentials_for_service(
        &self,
        service_id: &ServiceId,
    ) -> MastResult<Vec<Credential>> {
        map_all(
            sqlx::query("SELECT * FROM credentials WHERE service_id = ? ORDER BY credential_kind")
                .bind(service_id.as_str())
                .fetch_all(self.pool())
                .await,
            rows::credential,
        )
    }

    async fn delete_credentials_for_service(&self, service_id: &ServiceId) -> MastResult<u64> {
        affected(
            sqlx::query("DELETE FROM credentials WHERE service_id = ?")
                .bind(service_id.as_str())
                .execute(self.pool())
                .await,
        )
    }
}

#[async_trait]
impl OAuthFlowRepo for SqliteStore {
    async fn create_oauth_flow(&self, f: &OAuthPendingFlow) -> MastResult<()> {
        exec_done(
            sqlx::query(
                "INSERT INTO oauth_pending_flows (state, service_id, initiated_by_user, \
                 pkce_verifier_enc, redirect_uri, issuer, token_endpoint, client_id, \
                 client_secret_enc, expires_at, created_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&f.state)
            .bind(f.service_id.as_str())
            .bind(f.initiated_by_user.as_str())
            .bind(&f.pkce_verifier_enc)
            .bind(&f.redirect_uri)
            .bind(&f.issuer)
            .bind(&f.token_endpoint)
            .bind(&f.client_id)
            .bind(&f.client_secret_enc)
            .bind(f.expires_at)
            .bind(f.created_at)
            .execute(self.pool())
            .await,
        )
    }

    async fn get_oauth_flow(&self, state: &str) -> MastResult<Option<OAuthPendingFlow>> {
        map_opt(
            sqlx::query("SELECT * FROM oauth_pending_flows WHERE state = ?")
                .bind(state)
                .fetch_optional(self.pool())
                .await,
            rows::oauth_flow,
        )
    }

    async fn consume_oauth_flow(&self, state: &str) -> MastResult<Option<OAuthPendingFlow>> {
        let mut tx = self.begin_immediate().await?;
        let row = sqlx::query("DELETE FROM oauth_pending_flows WHERE state = ? RETURNING *")
            .bind(state)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        let flow = row.as_ref().map(rows::oauth_flow).transpose()?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(flow.filter(|f| f.expires_at > now_ms()))
    }

    async fn purge_expired_oauth_flows(&self, now_ms: i64) -> MastResult<u64> {
        affected(
            sqlx::query("DELETE FROM oauth_pending_flows WHERE expires_at <= ?")
                .bind(now_ms)
                .execute(self.pool())
                .await,
        )
    }
}
