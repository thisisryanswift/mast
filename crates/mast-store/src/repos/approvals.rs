use async_trait::async_trait;
use mast_core::*;

use super::{affected, map_all, map_opt};
use crate::error::{endpoint_changed, map_sqlx};
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::ApprovalRepo;

/// Inserts are conditional on the Service still having the caller's `upstream_url`.
fn require_current_endpoint(inserted: u64) -> MastResult<()> {
    if inserted == 0 {
        return Err(endpoint_changed());
    }
    Ok(())
}

#[async_trait]
impl ApprovalRepo for SqliteStore {
    async fn create_approval_request(
        &self,
        r: &ApprovalRequest,
        upstream_url: Option<&str>,
    ) -> MastResult<()> {
        let inserted = affected(
            sqlx::query(
                "INSERT INTO approval_requests (id, grant_id, agent_id, service_id, \
                 approver_user_id, capability, call_hash, sanitized_args_json, status, \
                 decision_scope, decided_by_user_id, decided_at, consumed_at, expires_at, \
                 created_at) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? \
                 WHERE EXISTS (SELECT 1 FROM services WHERE id = ? AND upstream_url IS ?)",
            )
            .bind(r.id.as_str())
            .bind(r.grant_id.as_str())
            .bind(r.agent_id.as_str())
            .bind(r.service_id.as_str())
            .bind(r.approver_user_id.as_str())
            .bind(&r.capability)
            .bind(&r.call_hash)
            .bind(&r.sanitized_args_json)
            .bind(r.status.as_str())
            .bind(r.decision_scope.map(|s| s.as_str()))
            .bind(r.decided_by_user_id.as_ref().map(|u| u.as_str()))
            .bind(r.decided_at)
            .bind(r.consumed_at)
            .bind(r.expires_at)
            .bind(r.created_at)
            .bind(r.service_id.as_str())
            .bind(upstream_url)
            .execute(self.pool())
            .await,
        )?;
        require_current_endpoint(inserted)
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

    async fn list_approval_requests_for_approver(
        &self,
        approver_user_id: &UserId,
        status: Option<ApprovalStatus>,
    ) -> MastResult<Vec<ApprovalRequest>> {
        map_all(
            sqlx::query(
                "SELECT ar.* FROM approval_requests ar \
                 JOIN services s ON s.id = ar.service_id \
                 JOIN vault_members vm ON vm.vault_id = s.vault_id AND vm.user_id = ? \
                 WHERE vm.role IN ('owner', 'editor') \
                   AND (? IS NULL OR ar.status = ?) \
                 ORDER BY ar.created_at DESC, ar.id DESC",
            )
            .bind(approver_user_id.as_str())
            .bind(status.map(|s| s.as_str()))
            .bind(status.map(|s| s.as_str()))
            .fetch_all(self.pool())
            .await,
            rows::approval_request,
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
    ) -> MastResult<Option<ApprovalRequest>> {
        map_opt(
            sqlx::query(
                "SELECT * FROM approval_requests WHERE status = 'denied' AND grant_id = ? \
                 AND call_hash = ? AND decided_at >= ? ORDER BY decided_at DESC, id DESC LIMIT 1",
            )
            .bind(grant_id.as_str())
            .bind(call_hash)
            .bind(since_ms)
            .fetch_optional(self.pool())
            .await,
            rows::approval_request,
        )
    }

    async fn decide_approval_request(
        &self,
        id: &ApprovalRequestId,
        decided_by: &UserId,
        status: ApprovalStatus,
        scope: Option<DecisionScope>,
        now_ms: i64,
    ) -> MastResult<Option<ApprovalRequest>> {
        if !matches!(status, ApprovalStatus::Approved | ApprovalStatus::Denied) {
            return Err(MastError::Validation(
                "approval decision must be approved or denied".to_string(),
            ));
        }
        map_opt(
            sqlx::query(
                "UPDATE approval_requests SET status = ?, decision_scope = ?, \
                 decided_by_user_id = ?, decided_at = ? \
                 WHERE id = ? AND status = 'pending' AND expires_at > ? \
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
            .bind(id.as_str())
            .bind(now_ms)
            .bind(decided_by.as_str())
            .fetch_optional(self.pool())
            .await,
            rows::approval_request,
        )
    }

    async fn mark_approval_consumed(
        &self,
        id: &ApprovalRequestId,
        now_ms: i64,
    ) -> MastResult<bool> {
        affected(
            sqlx::query(
                "UPDATE approval_requests SET status = 'consumed', consumed_at = ? \
                 WHERE id = ? AND status = 'approved'",
            )
            .bind(now_ms)
            .bind(id.as_str())
            .execute(self.pool())
            .await,
        )
        .map(|n| n > 0)
    }

    async fn create_lease(&self, l: &EphemeralLease, upstream_url: Option<&str>) -> MastResult<()> {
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
            .bind(&l.capability)
            .bind(&l.call_hash)
            .bind(l.remaining_uses)
            .bind(l.expires_at)
            .bind(l.revoked_at)
            .bind(l.created_at)
            .bind(l.grant_id.as_str())
            .bind(upstream_url)
            .execute(self.pool())
            .await,
        )?;
        require_current_endpoint(inserted)
    }

    async fn list_active_leases(
        &self,
        grant_id: &GrantId,
        capability: &str,
        now_ms: i64,
    ) -> MastResult<Vec<EphemeralLease>> {
        map_all(
            sqlx::query(
                "SELECT * FROM ephemeral_leases WHERE grant_id = ? AND capability = ? \
                 AND revoked_at IS NULL AND expires_at > ? \
                 AND (remaining_uses IS NULL OR remaining_uses > 0) \
                 ORDER BY expires_at, id",
            )
            .bind(grant_id.as_str())
            .bind(capability)
            .bind(now_ms)
            .fetch_all(self.pool())
            .await,
            rows::lease,
        )
    }

    async fn try_consume_matching_lease(
        &self,
        grant_id: &GrantId,
        capability: &str,
        call_hash: &[u8],
        now_ms: i64,
    ) -> MastResult<Option<EphemeralLease>> {
        let mut tx = self.begin_immediate().await?;
        let candidate = sqlx::query(
            "SELECT * FROM ephemeral_leases WHERE grant_id = ? AND capability = ? \
             AND revoked_at IS NULL AND expires_at > ? \
             AND (remaining_uses IS NULL OR remaining_uses > 0) \
             AND (call_hash IS NULL OR call_hash = ?) \
             ORDER BY (call_hash IS NULL), expires_at, id LIMIT 1",
        )
        .bind(grant_id.as_str())
        .bind(capability)
        .bind(now_ms)
        .bind(call_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        let Some(row) = candidate else {
            return Ok(None);
        };
        let mut lease = rows::lease(&row)?;
        if let Some(uses) = lease.remaining_uses {
            // Guarded decrement: even outside IMMEDIATE this cannot go below zero.
            let n = affected(
                sqlx::query(
                    "UPDATE ephemeral_leases SET remaining_uses = remaining_uses - 1 \
                     WHERE id = ? AND remaining_uses > 0",
                )
                .bind(lease.id.as_str())
                .execute(&mut *tx)
                .await,
            )?;
            if n != 1 {
                return Ok(None);
            }
            lease.remaining_uses = Some(uses - 1);
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(Some(lease))
    }

    async fn revoke_leases_for_grant(&self, grant_id: &GrantId, now_ms: i64) -> MastResult<u64> {
        affected(
            sqlx::query(
                "UPDATE ephemeral_leases SET revoked_at = ? \
                 WHERE grant_id = ? AND revoked_at IS NULL",
            )
            .bind(now_ms)
            .bind(grant_id.as_str())
            .execute(self.pool())
            .await,
        )
    }

    async fn revoke_leases_for_vault(&self, vault_id: &VaultId, now_ms: i64) -> MastResult<u64> {
        affected(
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
            .execute(self.pool())
            .await,
        )
    }
}
