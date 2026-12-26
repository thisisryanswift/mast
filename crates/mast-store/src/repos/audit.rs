use async_trait::async_trait;
use mast_core::*;
use sqlx::{QueryBuilder, SqliteConnection};

use super::map_all;
use crate::error::{corrupt, map_sqlx};
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::{AuditListFilter, AuditRepo};

const DEFAULT_LIMIT: u32 = 100;
const MAX_LIMIT: u32 = 1000;

/// Appends the next link of the hash chain. `conn` must be inside a `BEGIN IMMEDIATE`
/// transaction, so that no other writer can claim the same `seq`.
pub(super) async fn append_event(
    conn: &mut SqliteConnection,
    event: NewAuditEvent,
) -> MastResult<AuditEvent> {
    let last: Option<(i64, Vec<u8>)> =
        sqlx::query_as("SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1")
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_sqlx)?;
    let (last_seq, prev_hash) = match last {
        Some((seq, hash)) if hash.len() == AUDIT_HASH_LEN => (seq, hash),
        Some((_, hash)) => return Err(corrupt("event_hash", &format!("{} bytes", hash.len()))),
        None => (0, AUDIT_GENESIS_PREV_HASH.to_vec()),
    };
    let seq = last_seq + 1;
    let event_hash = compute_audit_event_hash(seq, &prev_hash, &event);

    sqlx::query(
        "INSERT INTO audit_events (seq, id, occurred_at, event_type, actor_kind, actor_id, \
             owner_user_id, vault_id, service_id, credential_id, capability, decision, reason, \
             sanitized_meta_json, prev_hash, event_hash) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(seq)
    .bind(event.id.as_str())
    .bind(event.occurred_at)
    .bind(&event.event_type)
    .bind(event.actor_kind.as_str())
    .bind(&event.actor_id)
    .bind(event.owner_user_id.as_ref().map(|v| v.as_str()))
    .bind(event.vault_id.as_ref().map(|v| v.as_str()))
    .bind(event.service_id.as_ref().map(|v| v.as_str()))
    .bind(event.credential_id.as_ref().map(|v| v.as_str()))
    .bind(&event.capability)
    .bind(event.decision.as_str())
    .bind(&event.reason)
    .bind(&event.sanitized_meta_json)
    .bind(&prev_hash)
    .bind(&event_hash)
    .execute(&mut *conn)
    .await
    .map_err(map_sqlx)?;

    Ok(AuditEvent {
        seq,
        id: event.id,
        occurred_at: event.occurred_at,
        event_type: event.event_type,
        actor_kind: event.actor_kind,
        actor_id: event.actor_id,
        owner_user_id: event.owner_user_id,
        vault_id: event.vault_id,
        service_id: event.service_id,
        credential_id: event.credential_id,
        capability: event.capability,
        decision: event.decision,
        reason: event.reason,
        sanitized_meta_json: event.sanitized_meta_json,
        prev_hash,
        event_hash,
    })
}

#[async_trait]
impl AuditRepo for SqliteStore {
    async fn append_audit_event(&self, event: NewAuditEvent) -> MastResult<AuditEvent> {
        let mut tx = self.begin_immediate().await?;
        let event = append_event(&mut tx, event).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(event)
    }

    async fn list_audit_events(&self, filter: &AuditListFilter) -> MastResult<Vec<AuditEvent>> {
        let limit = filter.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
        let mut qb = QueryBuilder::new("SELECT * FROM audit_events WHERE 1 = 1");
        if let Some(before) = filter.before_seq {
            qb.push(" AND seq < ").push_bind(before);
        }
        if let Some(decision) = filter.decision {
            qb.push(" AND decision = ").push_bind(decision.as_str());
        }
        if let Some(service_id) = &filter.service_id {
            qb.push(" AND service_id = ").push_bind(service_id.as_str());
        }
        if let Some(actor_id) = &filter.actor_id {
            qb.push(" AND actor_id = ").push_bind(actor_id.as_str());
        }
        if let Some(owner) = &filter.owner_user_id {
            qb.push(" AND owner_user_id = ").push_bind(owner.as_str());
        }
        qb.push(" ORDER BY seq DESC LIMIT ")
            .push_bind(i64::from(limit));
        map_all(qb.build().fetch_all(self.pool()).await, rows::audit_event)
    }

    async fn list_all_audit_events_ordered(&self) -> MastResult<Vec<AuditEvent>> {
        map_all(
            sqlx::query("SELECT * FROM audit_events ORDER BY seq ASC")
                .fetch_all(self.pool())
                .await,
            rows::audit_event,
        )
    }
}
