use async_trait::async_trait;
use mast_core::*;
use sqlx::SqliteConnection;

use super::action_tokens::invalidate_for_approval;
use super::audit::append_event;
use super::authority::{require_editor, require_enabled};
use super::grants::{insert_policy_rule, rules_of};
use super::users::use_passkey;
use super::{affected, exec_done, map_all, map_opt};
use crate::error::{endpoint_changed, map_sqlx};
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::{
    ApprovalDecision, ApprovalListFilter, ApprovalOutcome, ApprovalRepo, ApprovalSummary,
    ClaimedLease, EventFor, LeaseClaim, PendingOverview,
};

/// Selects everything but the sealed arguments, of which it only tells the size. SQLite reads
/// that from the row's header.
macro_rules! select_summary {
    () => {
        "SELECT ar.id, ar.grant_id, ar.agent_id, ar.agent_token_id, ar.agent_token_prefix, \
         ar.agent_token_label, ar.service_id, ar.approver_user_id, \
         ar.capability, ar.call_hash, ar.sanitized_args_json, NULL AS full_args_enc, \
         ar.approval_mode, NULL AS approval_proof_enc, \
         length(ar.full_args_enc) AS sealed_bytes, ar.status, ar.decision_scope, \
         ar.decided_by_user_id, ar.decided_at, ar.consumed_at, ar.expires_at, ar.created_at, \
         ag.slug AS agent_slug, s.slug AS service_slug, v.id AS vault_id, v.slug AS vault_slug, \
         v.lock_policy AS vault_lock_policy \
         FROM approval_requests ar JOIN agents ag ON ag.id = ar.agent_id \
         JOIN services s ON s.id = ar.service_id JOIN vaults v ON v.id = s.vault_id"
    };
}

/// Inserts are conditional on the Service still having the caller's `upstream_url`.
fn require_current_endpoint(inserted: u64) -> MastResult<()> {
    if inserted == 0 {
        return Err(endpoint_changed());
    }
    Ok(())
}

async fn insert_lease(
    conn: &mut SqliteConnection,
    l: &EphemeralLease,
    upstream_url: Option<&str>,
) -> MastResult<()> {
    let inserted = affected(
        sqlx::query(
            "INSERT INTO ephemeral_leases (id, approval_request_id, grant_id, capability, \
                 call_hash, remaining_uses, expires_at, revoked_at, created_at) \
                 SELECT ?, ?, ?, ?, ?, ?, ?, ?, ? \
                 WHERE EXISTS (SELECT 1 FROM grants g JOIN services s ON s.id = g.service_id \
                 WHERE g.id = ? AND s.upstream_url IS ?)",
        )
        .bind(l.id.as_str())
        .bind(l.approval_request_id.as_str())
        .bind(l.grant_id.as_str())
        .bind(lease_capability_key(l.grant_id.as_str(), &l.capability))
        .bind(&l.call_hash)
        .bind(l.remaining_uses)
        .bind(l.expires_at)
        .bind(l.revoked_at)
        .bind(l.created_at)
        .bind(l.grant_id.as_str())
        .bind(upstream_url)
        .execute(conn)
        .await,
    )?;
    require_current_endpoint(inserted)
}

/// Adds `rule` unless the Grant already has the same rule, whatever its priority.
async fn promote_rule(conn: &mut SqliteConnection, rule: &PolicyRule) -> MastResult<()> {
    let existing: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM policy_rules WHERE grant_id = ? AND capability = ? AND effect = ? \
         AND TRIM(constraints_json) = ? LIMIT 1",
    )
    .bind(rule.grant_id.as_str())
    .bind(&rule.capability)
    .bind(rule.effect.as_str())
    .bind(&rule.constraints_json)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_sqlx)?;
    if existing.is_none() {
        insert_policy_rule(conn, rule).await?;
    }
    Ok(())
}

/// Whether the Agent may use the Service through the Grant now: the Grant is between the two and
/// active, they and the User who owns the Agent are enabled, and so is the User who granted it,
/// who still is a Vault member that may grant this Agent.
async fn grant_authorizes(
    conn: &mut SqliteConnection,
    grant_id: &GrantId,
    agent_id: &AgentId,
    service_id: &ServiceId,
    now_ms: i64,
) -> MastResult<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM grants g \
         JOIN agents a ON a.id = g.agent_id \
         JOIN services s ON s.id = g.service_id \
         JOIN vault_members m ON m.vault_id = s.vault_id \
             AND m.user_id = g.granted_by_user_id \
         JOIN users u ON u.id = m.user_id \
         JOIN users o ON o.id = a.owner_user_id \
         WHERE g.id = ? AND g.agent_id = ? AND g.service_id = ? \
         AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > ?) \
         AND a.disabled_at IS NULL AND s.enabled = 1 \
         AND u.disabled_at IS NULL AND o.disabled_at IS NULL \
         AND (m.role IN ('owner', 'editor') OR a.owner_user_id = m.user_id))",
    )
    .bind(grant_id.as_str())
    .bind(agent_id.as_str())
    .bind(service_id.as_str())
    .bind(now_ms)
    .fetch_one(conn)
    .await
    .map_err(map_sqlx)
}

/// `upstream_url` is the endpoint the call was made for.
async fn insert_request(
    conn: &mut SqliteConnection,
    r: &ApprovalRequest,
    upstream_url: Option<&str>,
) -> MastResult<()> {
    let inserted = affected(
        sqlx::query(
            "INSERT INTO approval_requests (id, grant_id, agent_id, agent_token_id, \
                 agent_token_prefix, agent_token_label, service_id, \
                 approver_user_id, capability, call_hash, sanitized_args_json, full_args_enc, \
                 approval_mode, approval_proof_required, approval_proof_enc, \
                 status, decision_scope, decided_by_user_id, decided_at, consumed_at, \
                 expires_at, created_at) \
                 SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? \
                 WHERE EXISTS (SELECT 1 FROM services WHERE id = ? AND upstream_url IS ?)",
        )
        .bind(r.id.as_str())
        .bind(r.grant_id.as_str())
        .bind(r.agent_id.as_str())
        .bind(r.agent_token_id.as_ref().map(|t| t.as_str()))
        .bind(&r.agent_token_prefix)
        .bind(&r.agent_token_label)
        .bind(r.service_id.as_str())
        .bind(r.approver_user_id.as_str())
        .bind(&r.capability)
        .bind(&r.call_hash)
        .bind(&r.sanitized_args_json)
        .bind(r.full_args_enc.as_ref().map(SecretBytes::expose_secret))
        .bind(r.approval_mode.as_str())
        .bind(i64::from(r.approval_mode.requires_passkey_proof()))
        .bind(
            r.approval_proof_enc
                .as_ref()
                .map(SecretBytes::expose_secret),
        )
        .bind(r.status.as_str())
        .bind(r.decision_scope.map(|s| s.as_str()))
        .bind(r.decided_by_user_id.as_ref().map(|u| u.as_str()))
        .bind(r.decided_at)
        .bind(r.consumed_at)
        .bind(r.expires_at)
        .bind(r.created_at)
        .bind(r.service_id.as_str())
        .bind(upstream_url)
        .execute(conn)
        .await,
    )?;
    require_current_endpoint(inserted)
}

/// Spends one use of one of the claimed Leases, and with its last use the Approval Request it
/// came from. `conn` must be inside a `BEGIN IMMEDIATE` transaction, which may only be committed
/// if this returns a Lease.
async fn take_lease(
    conn: &mut SqliteConnection,
    claim: LeaseClaim<'_>,
) -> MastResult<Option<ClaimedLease>> {
    let LeaseClaim {
        leases,
        token_id,
        grant,
        service,
        rules,
        capability,
        call_hash,
        now_ms,
    } = claim;
    let candidates: Vec<_> = leases
        .iter()
        .map(|lease| [lease.lease_id.as_str(), lease.approval_id.as_str()])
        .collect();
    let candidates = serde_json::json!(candidates).to_string();
    // Waiting for the write lock can outlast the Lease, the token and the Grant.
    let now_ms = mast_core::now_ms().max(now_ms);
    if !grant_authorizes(conn, &grant.id, &grant.agent_id, &service.id, now_ms).await? {
        return Ok(None);
    }
    let claimable = sqlx::query(
        "SELECT l.* FROM ephemeral_leases l \
             JOIN grants g ON g.id = l.grant_id \
             JOIN agent_tokens t ON t.agent_id = g.agent_id \
             JOIN services s ON s.id = g.service_id \
             WHERE l.grant_id = ?1 AND l.capability = ?2 \
             AND l.revoked_at IS NULL AND l.expires_at > ?3 \
             AND (l.remaining_uses IS NULL OR l.remaining_uses > 0) \
             AND (l.call_hash IS NULL OR l.call_hash = ?4) \
             AND g.unknown_tool_action = ?7 \
             AND t.id = ?5 AND t.revoked_at IS NULL \
             AND (t.expires_at IS NULL OR t.expires_at > ?3) \
             AND s.id = ?8 AND s.vault_id = ?9 AND s.service_kind = ?10 \
             AND s.auth_mode = ?11 AND s.upstream_url IS ?12 AND s.config_json = ?13 \
             AND EXISTS (SELECT 1 FROM json_each(?6) c \
                 WHERE json_extract(c.value, '$[0]') = l.id \
                 AND json_extract(c.value, '$[1]') = l.approval_request_id) \
             ORDER BY (l.call_hash IS NULL), l.expires_at, l.id LIMIT 1",
    )
    .bind(grant.id.as_str())
    .bind(lease_capability_key(grant.id.as_str(), capability))
    .bind(now_ms)
    .bind(call_hash)
    .bind(token_id.as_str())
    .bind(candidates)
    .bind(grant.unknown_tool_action.as_str())
    .bind(service.id.as_str())
    .bind(service.vault_id.as_str())
    .bind(service.service_kind.as_str())
    .bind(service.auth_mode.as_str())
    .bind(&service.upstream_url)
    .bind(&service.config_json)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_sqlx)?;
    let Some(row) = claimable else {
        return Ok(None);
    };
    // Appending a rule does not revoke the Leases, unlike replacing all of them.
    let current = rules_of(conn, &grant.id).await?;
    let same = |(a, b): (&PolicyRule, &PolicyRule)| a.id == b.id && a.content() == b.content();
    if current.len() != rules.len() || !current.iter().zip(rules).all(same) {
        return Ok(None);
    }
    let mut lease = rows::lease(&row)?;
    lease.capability = capability.to_owned();
    let proof_meta: Option<(String, i64, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT approval_mode, approval_proof_required, approval_proof_enc \
         FROM approval_requests WHERE id = ?",
    )
    .bind(lease.approval_request_id.as_str())
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_sqlx)?;
    let (proof_required, approval_proof_enc) = match proof_meta {
        Some((mode_raw, req_flag, proof_bytes)) => {
            let mode = ApprovalMode::parse(&mode_raw).ok_or_else(|| {
                MastError::Storage(format!(
                    "invalid approval_mode `{mode_raw}` in approval_requests"
                ))
            })?;
            (mode.requires_passkey_proof() || req_flag != 0, proof_bytes)
        }
        None => (false, None),
    };
    // Fail closed inside the `BEGIN IMMEDIATE` transaction before spending or auditing if a
    // Passkey-proof-required request lacks its ephemeral proof envelope.
    if proof_required && approval_proof_enc.is_none() {
        return Err(MastError::Forbidden(
            "Passkey approval proof is missing or expired".to_string(),
        ));
    }
    if let Some(uses) = lease.remaining_uses {
        // Guarded decrement: even outside IMMEDIATE this cannot go below zero.
        let n = affected(
            sqlx::query(
                "UPDATE ephemeral_leases SET remaining_uses = remaining_uses - 1 \
                     WHERE id = ? AND remaining_uses > 0",
            )
            .bind(lease.id.as_str())
            .execute(&mut *conn)
            .await,
        )?;
        if n != 1 {
            return Ok(None);
        }
        lease.remaining_uses = Some(uses - 1);
    }
    if lease.remaining_uses == Some(0) {
        exec_done(
            sqlx::query(
                "UPDATE approval_requests SET status = 'consumed', consumed_at = ?, \
                 approval_proof_enc = NULL WHERE id = ? AND status = 'approved'",
            )
            .bind(now_ms)
            .bind(lease.approval_request_id.as_str())
            .execute(&mut *conn)
            .await,
        )?;
    } else if approval_proof_enc.is_some() {
        exec_done(
            sqlx::query("UPDATE approval_requests SET approval_proof_enc = NULL WHERE id = ?")
                .bind(lease.approval_request_id.as_str())
                .execute(&mut *conn)
                .await,
        )?;
    }
    Ok(Some(ClaimedLease {
        lease,
        approval_proof_enc: approval_proof_enc.map(SecretBytes::new),
        proof_required,
        claimed_at: now_ms,
    }))
}

#[async_trait]
impl ApprovalRepo for SqliteStore {
    async fn create_approval_request(
        &self,
        r: &ApprovalRequest,
        upstream_url: Option<&str>,
    ) -> MastResult<()> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        insert_request(&mut conn, r, upstream_url).await
    }

    async fn create_approval_request_with_audit(
        &self,
        r: &ApprovalRequest,
        upstream_url: Option<&str>,
        audit_event: NewAuditEvent,
    ) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        // Waiting for the write lock can outlast the Grant.
        let now = mast_core::now_ms().max(r.created_at);
        if !grant_authorizes(&mut tx, &r.grant_id, &r.agent_id, &r.service_id, now).await? {
            return Err(MastError::Forbidden(
                "The Agent may not use this Service through its Grant anymore".to_string(),
            ));
        }
        insert_request(&mut tx, r, upstream_url).await?;
        append_event(&mut tx, audit_event).await?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn get_approval_request(
        &self,
        id: &ApprovalRequestId,
    ) -> MastResult<Option<ApprovalRequest>> {
        map_opt(
            sqlx::query("SELECT * FROM approval_requests WHERE id = ?")
                .bind(id.as_str())
                .fetch_optional(self.pool())
                .await,
            rows::approval_request,
        )
    }

    async fn get_approval_summary(
        &self,
        id: &ApprovalRequestId,
    ) -> MastResult<Option<ApprovalSummary>> {
        map_opt(
            sqlx::query(concat!(select_summary!(), " WHERE ar.id = ?"))
                .bind(id.as_str())
                .fetch_optional(self.pool())
                .await,
            rows::approval_summary,
        )
    }

    async fn list_approvals_for_approver(
        &self,
        approver_user_id: &UserId,
        filter: &ApprovalListFilter,
    ) -> MastResult<Vec<ApprovalSummary>> {
        let before = filter.before.as_ref().map(|id| id.as_str());
        map_all(
            sqlx::query(concat!(
                select_summary!(),
                " JOIN vault_members vm ON vm.vault_id = s.vault_id AND vm.user_id = ? \
                 WHERE vm.role IN ('owner', 'editor') \
                   AND (? IS NULL OR ? = CASE \
                       WHEN ar.status = 'pending' AND ar.expires_at <= ? THEN 'expired' \
                       ELSE ar.status END) \
                   AND (? IS NULL OR (ar.created_at, ar.id) < \
                       (SELECT created_at, id FROM approval_requests WHERE id = ?)) \
                 ORDER BY ar.created_at DESC, ar.id DESC LIMIT ?"
            ))
            .bind(approver_user_id.as_str())
            .bind(filter.status.map(|s| s.as_str()))
            .bind(filter.status.map(|s| s.as_str()))
            .bind(filter.now_ms)
            .bind(before)
            .bind(before)
            .bind(filter.limit)
            .fetch_all(self.pool())
            .await,
            rows::approval_summary,
        )
    }

    async fn pending_approvals_overview(
        &self,
        approver_user_id: &UserId,
        now_ms: i64,
    ) -> MastResult<PendingOverview> {
        let (count, earliest_expires_at) = sqlx::query_as(
            "SELECT COUNT(*), MIN(ar.expires_at) FROM approval_requests ar \
             JOIN services s ON s.id = ar.service_id \
             JOIN vault_members vm ON vm.vault_id = s.vault_id AND vm.user_id = ? \
             WHERE vm.role IN ('owner', 'editor') AND ar.status = 'pending' AND ar.expires_at > ?",
        )
        .bind(approver_user_id.as_str())
        .bind(now_ms)
        .fetch_one(self.pool())
        .await
        .map_err(map_sqlx)?;
        Ok(PendingOverview {
            count,
            earliest_expires_at,
        })
    }

    async fn find_pending_approval(
        &self,
        grant_id: &GrantId,
        call_hash: &[u8],
        now_ms: i64,
    ) -> MastResult<Option<ApprovalSummary>> {
        map_opt(
            // Uses `idx_approvals_status_grant`.
            sqlx::query(concat!(
                select_summary!(),
                " WHERE ar.status = 'pending' AND ar.grant_id = ? AND ar.call_hash = ? \
                 AND ar.expires_at > ? AND ar.full_args_enc IS NOT NULL \
                 ORDER BY ar.created_at DESC, ar.id DESC LIMIT 1"
            ))
            .bind(grant_id.as_str())
            .bind(call_hash)
            .bind(now_ms)
            .fetch_optional(self.pool())
            .await,
            rows::approval_summary,
        )
    }

    async fn count_pending_approvals_for_grant(
        &self,
        grant_id: &GrantId,
        now_ms: i64,
    ) -> MastResult<i64> {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM approval_requests \
             WHERE status = 'pending' AND grant_id = ? AND expires_at > ?",
        )
        .bind(grant_id.as_str())
        .bind(now_ms)
        .fetch_one(self.pool())
        .await
        .map_err(map_sqlx)
    }

    async fn find_recent_denied_approval(
        &self,
        grant_id: &GrantId,
        call_hash: &[u8],
        since_ms: i64,
    ) -> MastResult<Option<ApprovalSummary>> {
        map_opt(
            sqlx::query(concat!(
                select_summary!(),
                " WHERE ar.status = 'denied' AND ar.grant_id = ? AND ar.call_hash = ? \
                 AND ar.decided_at >= ? ORDER BY ar.decided_at DESC, ar.id DESC LIMIT 1"
            ))
            .bind(grant_id.as_str())
            .bind(call_hash)
            .bind(since_ms)
            .fetch_optional(self.pool())
            .await,
            rows::approval_summary,
        )
    }

    async fn decide_approval_request(
        &self,
        decision: ApprovalDecision,
    ) -> MastResult<Option<ApprovalRequest>> {
        let ApprovalDecision {
            approval_id,
            decided_by,
            outcome,
            audit_events,
            now_ms,
        } = decision;
        let (status, scope, reviewed, proof_enc) = match &outcome {
            ApprovalOutcome::Denied => (ApprovalStatus::Denied, None, None, None),
            ApprovalOutcome::Approved {
                scope,
                reviewed,
                approval_proof_enc,
                ..
            } => (
                ApprovalStatus::Approved,
                Some(*scope),
                Some(reviewed),
                approval_proof_enc.as_ref().map(SecretBytes::expose_secret),
            ),
        };
        // Every early return below drops, and so rolls back, the transaction.
        let mut tx = self.begin_immediate().await?;
        // The caller read the clock before deriving a password or waiting for this lock.
        let checked_at = mast_core::now_ms().max(now_ms);
        let decided = map_opt(
            sqlx::query(
                "UPDATE approval_requests SET status = ?, decision_scope = ?, \
                 decided_by_user_id = ?, decided_at = ?, approval_proof_enc = ?, \
                 approval_proof_required = CASE WHEN ? IS NOT NULL THEN 1 ELSE approval_proof_required END \
                 WHERE id = ? AND status = 'pending' AND expires_at > ? \
                   AND (? = 'denied' OR (call_hash = ? AND full_args_enc = ?)) \
                   AND EXISTS ( \
                       SELECT 1 FROM users u \
                       WHERE u.id = ? AND u.disabled_at IS NULL \
                   ) \
                   AND EXISTS ( \
                       SELECT 1 FROM services s \
                       JOIN vault_members vm ON vm.vault_id = s.vault_id \
                       WHERE s.id = approval_requests.service_id \
                         AND vm.user_id = ? \
                         AND vm.role IN ('owner', 'editor') \
                   ) \
                 RETURNING *",
            )
            .bind(status.as_str())
            .bind(scope.map(|s| s.as_str()))
            .bind(decided_by.as_str())
            .bind(now_ms)
            .bind(proof_enc)
            .bind(proof_enc)
            .bind(approval_id.as_str())
            .bind(checked_at)
            .bind(status.as_str())
            .bind(reviewed.map(|r| r.call_hash.as_slice()))
            .bind(reviewed.map(|r| r.full_args_enc.expose_secret()))
            .bind(decided_by.as_str())
            .bind(decided_by.as_str())
            .fetch_optional(&mut *tx)
            .await,
            rows::approval_request,
        )?;
        let Some(decided) = decided else {
            return Ok(None);
        };
        if let ApprovalOutcome::Approved {
            lease,
            upstream_url,
            promoted_rule,
            reviewed,
            expected_rules,
            passkey_use,
            ..
        } = &outcome
        {
            if lease.approval_request_id != decided.id
                || lease.grant_id != decided.grant_id
                || lease.capability != reviewed.capability
                || promoted_rule
                    .as_ref()
                    .is_some_and(|rule| rule.grant_id != decided.grant_id)
            {
                return Err(MastError::Validation(
                    "lease or policy rule does not belong to the approval request".to_string(),
                ));
            }
            if let Some(used) = passkey_use
                && !use_passkey(&mut tx, &decided_by, used, now_ms).await?
            {
                return Err(MastError::Unauthorized(
                    "Passkey verification failed".to_string(),
                ));
            }
            if !grant_authorizes(
                &mut tx,
                &decided.grant_id,
                &decided.agent_id,
                &decided.service_id,
                checked_at,
            )
            .await?
            {
                return Err(MastError::Forbidden(
                    "The Agent may not use this Service through its Grant anymore".to_string(),
                ));
            }
            if let Some(expected) = expected_rules {
                let current = rules_of(&mut tx, &decided.grant_id).await?;
                let same =
                    |(a, b): (&PolicyRule, &PolicyRule)| a.id == b.id && a.content() == b.content();
                if current.len() != expected.len() || !current.iter().zip(expected).all(same) {
                    return Err(MastError::Conflict(
                        "Grant policy rules changed while deciding; reload and retry".to_string(),
                    ));
                }
            }
            insert_lease(&mut tx, lease, upstream_url.as_deref()).await?;
            if let Some(rule) = promoted_rule {
                promote_rule(&mut tx, rule).await?;
            }
        }
        invalidate_for_approval(&mut tx, &decided.id, now_ms).await?;
        for event in audit_events {
            append_event(&mut tx, event).await?;
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(Some(decided))
    }

    async fn purge_expired_full_args(&self, now_ms: i64) -> MastResult<u64> {
        let mut tx = self.begin_immediate().await?;
        let purged_args = affected(
            sqlx::query(
                "UPDATE approval_requests SET full_args_enc = NULL \
                 WHERE full_args_enc IS NOT NULL AND expires_at <= ?",
            )
            .bind(now_ms)
            .execute(&mut *tx)
            .await,
        )?;
        // Never clear `approval_proof_enc` on an `approved` request while its single-use Lease is
        // still active (`l.expires_at > now_ms`); clear only once the Lease expires, is consumed,
        // or is revoked.
        sqlx::query(
            "UPDATE approval_requests SET approval_proof_enc = NULL \
             WHERE approval_proof_enc IS NOT NULL AND ( \
                 status <> 'approved' \
                 OR NOT EXISTS ( \
                     SELECT 1 FROM ephemeral_leases l \
                     WHERE l.approval_request_id = approval_requests.id \
                       AND l.revoked_at IS NULL AND l.expires_at > ? \
                       AND (l.remaining_uses IS NULL OR l.remaining_uses > 0) \
                 ) \
             )",
        )
        .bind(now_ms)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(purged_args)
    }

    async fn create_lease(
        &self,
        lease: &EphemeralLease,
        upstream_url: Option<&str>,
    ) -> MastResult<()> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        insert_lease(&mut conn, lease, upstream_url).await
    }

    async fn list_active_leases(
        &self,
        grant_id: &GrantId,
        capability: &str,
        now_ms: i64,
    ) -> MastResult<Vec<EphemeralLease>> {
        let mut leases = map_all(
            sqlx::query(
                "SELECT * FROM ephemeral_leases WHERE grant_id = ? AND capability = ? \
                 AND revoked_at IS NULL AND expires_at > ? \
                 AND (remaining_uses IS NULL OR remaining_uses > 0) \
                 ORDER BY expires_at, id",
            )
            .bind(grant_id.as_str())
            .bind(lease_capability_key(grant_id.as_str(), capability))
            .bind(now_ms)
            .fetch_all(self.pool())
            .await,
            rows::lease,
        )?;
        for lease in &mut leases {
            lease.capability = capability.to_owned();
        }
        Ok(leases)
    }

    async fn claim_lease(&self, claim: LeaseClaim<'_>) -> MastResult<Option<EphemeralLease>> {
        let mut tx = self.begin_immediate().await?;
        let Some(claimed) = take_lease(&mut tx, claim).await? else {
            return Ok(None);
        };
        tx.commit().await.map_err(map_sqlx)?;
        Ok(Some(claimed.lease))
    }

    async fn claim_lease_with_audit(
        &self,
        claim: LeaseClaim<'_>,
        audit_event: &EventFor<'_, EphemeralLease>,
    ) -> MastResult<Option<ClaimedLease>> {
        let mut tx = self.begin_immediate().await?;
        let Some(claimed) = take_lease(&mut tx, claim).await? else {
            return Ok(None);
        };
        append_event(&mut tx, audit_event(&claimed.lease)).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(Some(claimed))
    }

    async fn revoke_leases_for_grant(&self, grant_id: &GrantId, now_ms: i64) -> MastResult<u64> {
        let mut tx = self.begin_immediate().await?;
        let revoked = affected(
            sqlx::query(
                "UPDATE ephemeral_leases SET revoked_at = ? \
                 WHERE grant_id = ? AND revoked_at IS NULL",
            )
            .bind(now_ms)
            .bind(grant_id.as_str())
            .execute(&mut *tx)
            .await,
        )?;
        sqlx::query(
            "UPDATE approval_requests SET approval_proof_enc = NULL \
             WHERE grant_id = ? AND approval_proof_enc IS NOT NULL",
        )
        .bind(grant_id.as_str())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(revoked)
    }

    async fn revoke_leases_for_panic_lock(
        &self,
        vaults: &[VaultId],
        locked: &[VaultId],
        actor: &UserId,
        now_ms: i64,
    ) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        require_enabled(&mut tx, actor).await?;
        for vault_id in vaults {
            require_editor(&mut tx, actor, vault_id, false).await?;
            exec_done(
                sqlx::query(
                    "UPDATE ephemeral_leases SET revoked_at = ? \
                     WHERE revoked_at IS NULL AND grant_id IN ( \
                         SELECT g.id FROM grants g \
                         JOIN services s ON s.id = g.service_id \
                         WHERE s.vault_id = ? \
                     )",
                )
                .bind(now_ms)
                .bind(vault_id.as_str())
                .execute(&mut *tx)
                .await,
            )?;
            exec_done(
                sqlx::query(
                    "UPDATE approval_requests SET approval_proof_enc = NULL \
                     WHERE approval_proof_enc IS NOT NULL AND service_id IN ( \
                         SELECT id FROM services WHERE vault_id = ? \
                     )",
                )
                .bind(vault_id.as_str())
                .execute(&mut *tx)
                .await,
            )?;
        }
        let event = AuditRecord::VaultPanicLocked { actor, locked }.at(now_ms);
        append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)
    }
}
