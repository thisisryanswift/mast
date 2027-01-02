use async_trait::async_trait;
use mast_core::*;
use sqlx::{QueryBuilder, SqliteConnection};

use super::map_all;
use crate::error::{corrupt, map_sqlx};
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::{AuditCutoff, AuditListFilter, AuditRepo, AuditSnapshot};

const DEFAULT_LIMIT: u32 = 100;
const MAX_LIMIT: u32 = 1000;

/// Appends the next link of the hash chain. `conn` must be inside a `BEGIN IMMEDIATE`
/// transaction, so that no other writer can claim the same `seq`.
pub(super) async fn append_event(
    conn: &mut SqliteConnection,
    event: NewAuditEvent,
) -> MastResult<AuditEvent> {
    let live: Option<(i64, Vec<u8>, Option<i64>)> = sqlx::query_as(
        "SELECT seq, event_hash, (SELECT MAX(seq) FROM audit_checkpoints)
         FROM audit_events ORDER BY seq DESC LIMIT 1",
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_sqlx)?;
    let last = match live {
        Some((seq, _, Some(checkpoint))) if seq <= checkpoint => {
            return Err(MastError::Storage(
                "live audit head overlaps an archive".into(),
            ));
        }
        Some((seq, hash, _)) => Some((seq, hash)),
        None => {
            if sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM audit_checkpoints)")
                .fetch_one(&mut *conn)
                .await
                .map_err(map_sqlx)?
            {
                return Err(MastError::Storage(
                    "corrupt audit chain: missing live Audit Events after checkpoint".into(),
                ));
            }
            None
        }
    };
    let (last_seq, prev_hash) = match last {
        Some((seq, _)) if seq <= 0 => {
            return Err(MastError::Storage("invalid audit sequence".into()));
        }
        Some((seq, hash)) if hash.len() == AUDIT_HASH_LEN => (seq, hash),
        Some((_, hash)) => return Err(corrupt("event_hash", &format!("{} bytes", hash.len()))),
        None => (0, AUDIT_GENESIS_PREV_HASH.to_vec()),
    };
    let seq = last_seq
        .checked_add(1)
        .ok_or_else(|| MastError::Storage("audit sequence exhausted".into()))?;
    let event_hash = compute_audit_event_hash(seq, &prev_hash, &event);

    sqlx::query(
        "INSERT INTO audit_events (seq, id, occurred_at, event_type, actor_kind, actor_id, \
             agent_token_id, agent_token_prefix, agent_token_label, \
             owner_user_id, vault_id, service_id, credential_id, capability, decision, reason, \
             sanitized_meta_json, prev_hash, event_hash) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(seq)
    .bind(event.id.as_str())
    .bind(event.occurred_at)
    .bind(&event.event_type)
    .bind(event.actor_kind.as_str())
    .bind(&event.actor_id)
    .bind(event.agent_token_id.as_ref().map(|v| v.as_str()))
    .bind(&event.agent_token_prefix)
    .bind(&event.agent_token_label)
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
        agent_token_id: event.agent_token_id,
        agent_token_prefix: event.agent_token_prefix,
        agent_token_label: event.agent_token_label,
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

async fn latest_checkpoint(conn: &mut SqliteConnection) -> MastResult<Option<AuditCheckpoint>> {
    let row = sqlx::query_as(
        "SELECT seq, event_hash, archived_count, archive_sha256, archived_at
         FROM audit_checkpoints ORDER BY seq DESC LIMIT 1",
    )
    .fetch_optional(conn)
    .await
    .map_err(map_sqlx)?;
    Ok(row.map(
        |(seq, event_hash, archived_count, archive_sha256, archived_at)| AuditCheckpoint {
            seq,
            event_hash,
            archived_count,
            archive_sha256,
            archived_at,
        },
    ))
}

struct ReadSnapshot {
    tx: sqlx::Transaction<'static, sqlx::Sqlite>,
    checkpoint: Option<AuditCheckpoint>,
    next: Option<i64>,
}

#[async_trait]
impl AuditSnapshot for ReadSnapshot {
    fn checkpoint(&self) -> Option<&AuditCheckpoint> {
        self.checkpoint.as_ref()
    }

    async fn next_page(&mut self, limit: u32) -> MastResult<Vec<AuditEvent>> {
        let Some(next) = self.next else {
            return Ok(Vec::new());
        };
        let events = map_all(
            sqlx::query("SELECT * FROM audit_events WHERE seq >= ? ORDER BY seq LIMIT ?")
                .bind(next)
                .bind(limit.clamp(1, MAX_LIMIT))
                .fetch_all(&mut *self.tx)
                .await,
            rows::audit_event,
        )?;
        self.next = events.last().and_then(|event| event.seq.checked_add(1));
        Ok(events)
    }
}

#[async_trait]
impl AuditRepo for SqliteStore {
    async fn audit_snapshot(&self) -> MastResult<Box<dyn AuditSnapshot>> {
        let mut tx = self.pool().begin().await.map_err(map_sqlx)?;
        let checkpoint = latest_checkpoint(&mut tx).await?;
        Ok(Box::new(ReadSnapshot {
            tx,
            checkpoint,
            next: Some(i64::MIN),
        }))
    }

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
        for (clause, types) in [
            (" AND event_type IN (", &filter.event_types),
            (" AND event_type NOT IN (", &filter.exclude_event_types),
        ] {
            if !types.is_empty() {
                let mut values = qb.push(clause).separated(", ");
                for name in types {
                    values.push_bind(name);
                }
                qb.push(")");
            }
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
        if let Some(token_id) = &filter.agent_token_id {
            qb.push(" AND agent_token_id = ")
                .push_bind(token_id.as_str());
            if let Some(owner) = &filter.owner_user_id {
                qb.push(
                    " AND actor_kind = 'agent' AND EXISTS \
                     (SELECT 1 FROM agents ag WHERE ag.id = audit_events.actor_id AND ag.owner_user_id = ",
                )
                .push_bind(owner.as_str())
                .push(")");
            }
        }
        if let Some(owner) = &filter.owner_user_id {
            qb.push(" AND owner_user_id = ").push_bind(owner.as_str());
        }
        qb.push(" ORDER BY seq DESC LIMIT ")
            .push_bind(i64::from(limit));
        map_all(qb.build().fetch_all(self.pool()).await, rows::audit_event)
    }

    async fn latest_audit_checkpoint(&self) -> MastResult<Option<AuditCheckpoint>> {
        latest_checkpoint(&mut *self.pool().acquire().await.map_err(map_sqlx)?).await
    }

    async fn min_audit_seq(&self) -> MastResult<Option<i64>> {
        sqlx::query_scalar("SELECT MIN(seq) FROM audit_events")
            .fetch_one(self.pool())
            .await
            .map_err(map_sqlx)
    }

    async fn list_audit_events_after_seq(
        &self,
        after_seq: i64,
        limit: u32,
    ) -> MastResult<Vec<AuditEvent>> {
        map_all(
            sqlx::query("SELECT * FROM audit_events WHERE seq > ? ORDER BY seq ASC LIMIT ?")
                .bind(after_seq)
                .bind(limit)
                .fetch_all(self.pool())
                .await,
            rows::audit_event,
        )
    }

    async fn audit_archive_target(&self, cutoff: AuditCutoff) -> MastResult<Option<i64>> {
        let mut query = QueryBuilder::new(
            "SELECT MAX(seq) FROM audit_events
             WHERE seq < (SELECT MAX(seq) FROM audit_events)
             AND seq > COALESCE((SELECT MAX(seq) FROM audit_checkpoints), 0)",
        );
        match cutoff {
            AuditCutoff::BeforeSeq(seq) => query.push(" AND seq < ").push_bind(seq),
            // Timestamps may go backwards. Stop at the first recent row in sequence order.
            AuditCutoff::BeforeTime(time) => query
                .push(
                    " AND seq < COALESCE((SELECT MIN(seq) FROM audit_events WHERE occurred_at >= ",
                )
                .push_bind(time)
                .push("), (SELECT MAX(seq) FROM audit_events))"),
        };
        query
            .build_query_scalar()
            .fetch_one(self.pool())
            .await
            .map_err(map_sqlx)
    }

    async fn record_checkpoint_and_prune_audit(
        &self,
        checkpoint: &AuditCheckpoint,
    ) -> MastResult<u64> {
        let mut tx = self.begin_immediate().await?;
        let seq = checkpoint.seq;
        if seq <= 0
            || checkpoint.archived_count <= 0
            || checkpoint.event_hash.len() != AUDIT_HASH_LEN
            || checkpoint.archive_sha256.len() != 32
        {
            return Err(MastError::Validation("invalid audit checkpoint".into()));
        }
        let previous = latest_checkpoint(&mut tx).await?;
        // Never supersede a checkpoint that has lost its live evidence.
        if let Some(prior) = &previous {
            let marker = super::map_opt(
                sqlx::query(
                    "SELECT * FROM audit_events WHERE event_type = 'audit.archived'
                     ORDER BY seq DESC LIMIT 1",
                )
                .fetch_optional(&mut *tx)
                .await,
                rows::audit_event,
            )?;
            if !marker
                .is_some_and(|event| event.seq > prior.seq && prior.matches_archive_event(&event))
            {
                return Err(MastError::Storage(
                    "missing or mismatched audit archive event".into(),
                ));
            }
        }
        let previous = previous.map_or(0, |cp| cp.seq);
        if previous < 0 || seq <= previous || seq - previous != checkpoint.archived_count {
            return Err(MastError::Conflict(
                "audit checkpoint does not extend the previous archive".into(),
            ));
        }
        // Require a matching boundary on both sides, keeping at least one live event.
        let anchored: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM audit_events a JOIN audit_events b ON b.seq = a.seq + 1
             WHERE a.seq = ? AND a.event_hash = ? AND b.prev_hash = a.event_hash)",
        )
        .bind(seq)
        .bind(&checkpoint.event_hash)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        if !anchored {
            return Err(MastError::Conflict(
                "audit archive boundary is missing or changed".into(),
            ));
        }
        sqlx::query(
            "INSERT INTO audit_checkpoints (seq, event_hash, archived_count, archive_sha256, archived_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(seq)
        .bind(&checkpoint.event_hash)
        .bind(checkpoint.archived_count)
        .bind(&checkpoint.archive_sha256)
        .bind(checkpoint.archived_at)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        let deleted = sqlx::query("DELETE FROM audit_events WHERE seq <= ?")
            .bind(seq)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?
            .rows_affected();
        if deleted != checkpoint.archived_count as u64 {
            return Err(MastError::Conflict(
                "audit archive row count changed".into(),
            ));
        }
        append_event(&mut tx, checkpoint.archived_event(previous + 1)).await?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(deleted)
    }

    async fn vacuum_after_archive(&self) -> MastResult<()> {
        let mut conn = self.pool().acquire().await.map_err(map_sqlx)?;
        sqlx::query("VACUUM")
            .execute(&mut *conn)
            .await
            .map_err(map_sqlx)?;
        // SQLite reports a blocked checkpoint as a result row, not a SQL error.
        let busy: i64 = sqlx::query_scalar("PRAGMA wal_checkpoint(TRUNCATE)")
            .fetch_one(&mut *conn)
            .await
            .map_err(map_sqlx)?;
        if busy != 0 {
            return Err(MastError::Storage("audit WAL checkpoint busy".into()));
        }
        Ok(())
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

#[cfg(feature = "test-support")]
#[async_trait]
impl crate::traits::AuditTestSupport for SqliteStore {
    async fn alter_archive_digest(&self) -> MastResult<()> {
        super::exec_done(
            sqlx::query("UPDATE audit_checkpoints SET archive_sha256 = zeroblob(32)")
                .execute(self.pool())
                .await,
        )
    }

    async fn truncate_audit_after(&self, seq: i64) -> MastResult<()> {
        super::exec_done(
            sqlx::query("DELETE FROM audit_events WHERE seq > ?")
                .bind(seq)
                .execute(self.pool())
                .await,
        )
    }

    async fn alter_audit_reason(&self, seq: i64) -> MastResult<()> {
        sqlx::query("UPDATE audit_events SET reason = 'changed' WHERE seq = ?")
            .bind(seq)
            .execute(self.pool())
            .await
            .map_err(map_sqlx)?;
        Ok(())
    }

    async fn move_audit_event(&self, from: i64, to: i64) -> MastResult<()> {
        sqlx::query("UPDATE audit_events SET seq = ? WHERE seq = ?")
            .bind(to)
            .bind(from)
            .execute(self.pool())
            .await
            .map_err(map_sqlx)?;
        Ok(())
    }
}
