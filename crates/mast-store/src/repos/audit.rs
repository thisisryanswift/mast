use async_trait::async_trait;
use mast_core::*;
use sqlx::Row;
use sqlx::sqlite::SqliteRow;
use sqlx::{QueryBuilder, SqliteConnection};

use super::{authority, map_all, map_opt};
use crate::error::{corrupt, map_sqlx};
use crate::rows;
use crate::store::SqliteStore;
use crate::traits::{AuditCutoff, AuditListFilter, AuditRepo, AuditSnapshot};

const DEFAULT_LIMIT: u32 = 100;
const MAX_LIMIT: u32 = 1000;

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_checkpoint_signature(sig: &AuditCheckpointSignature) -> MastResult<()> {
    if !is_lower_hex_64(&sig.key_id) || sig.public_key.is_empty() || sig.signature.is_empty() {
        return Err(MastError::Validation(
            "invalid audit checkpoint signature metadata".into(),
        ));
    }
    Ok(())
}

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

fn decode_archive_checkpoint(row: &SqliteRow) -> MastResult<AuditCheckpoint> {
    let seq: i64 = row.try_get("seq").map_err(map_sqlx)?;
    let event_hash: Vec<u8> = row.try_get("event_hash").map_err(map_sqlx)?;
    let archived_count: i64 = row.try_get("archived_count").map_err(map_sqlx)?;
    let archive_sha256: Vec<u8> = row.try_get("archive_sha256").map_err(map_sqlx)?;
    let archived_at: i64 = row.try_get("archived_at").map_err(map_sqlx)?;
    let suite_id: Option<String> = row.try_get("suite_id").map_err(map_sqlx)?;
    let key_id: Option<String> = row.try_get("key_id").map_err(map_sqlx)?;
    let public_key: Option<String> = row.try_get("public_key").map_err(map_sqlx)?;
    let signature: Option<Vec<u8>> = row.try_get("signature").map_err(map_sqlx)?;
    let signed_at: Option<i64> = row.try_get("signed_at").map_err(map_sqlx)?;

    let signature = match (suite_id, key_id, public_key, signature, signed_at) {
        (None, None, None, None, None) => None,
        (Some(raw_suite), Some(key_id), Some(public_key), Some(signature), Some(signed_at)) => {
            let suite_id = AuditSignatureSuiteId::parse(&raw_suite)
                .ok_or_else(|| corrupt("audit_checkpoints.suite_id", &raw_suite))?;
            if !is_lower_hex_64(&key_id) || public_key.is_empty() || signature.is_empty() {
                return Err(corrupt(
                    "audit_checkpoints.signature",
                    "malformed signature metadata",
                ));
            }
            Some(AuditCheckpointSignature {
                suite_id,
                key_id,
                public_key,
                signature,
                signed_at,
            })
        }
        _ => {
            return Err(corrupt(
                "audit_checkpoints.signature",
                "incomplete signature columns",
            ));
        }
    };

    Ok(AuditCheckpoint {
        seq,
        event_hash,
        archived_count,
        archive_sha256,
        archived_at,
        signature,
    })
}

fn decode_live_checkpoint(row: &SqliteRow) -> MastResult<LiveAuditCheckpoint> {
    let seq: i64 = row.try_get("seq").map_err(map_sqlx)?;
    let event_hash: Vec<u8> = row.try_get("event_hash").map_err(map_sqlx)?;
    let raw_suite: String = row.try_get("suite_id").map_err(map_sqlx)?;
    let key_id: String = row.try_get("key_id").map_err(map_sqlx)?;
    let public_key: String = row.try_get("public_key").map_err(map_sqlx)?;
    let signature: Vec<u8> = row.try_get("signature").map_err(map_sqlx)?;
    let signed_at: i64 = row.try_get("signed_at").map_err(map_sqlx)?;

    let suite_id = AuditSignatureSuiteId::parse(&raw_suite)
        .ok_or_else(|| corrupt("audit_live_checkpoints.suite_id", &raw_suite))?;
    if event_hash.len() != AUDIT_HASH_LEN
        || !is_lower_hex_64(&key_id)
        || public_key.is_empty()
        || signature.is_empty()
    {
        return Err(corrupt(
            "audit_live_checkpoints",
            "malformed signed live checkpoint",
        ));
    }
    Ok(LiveAuditCheckpoint {
        seq,
        event_hash,
        signature: AuditCheckpointSignature {
            suite_id,
            key_id,
            public_key,
            signature,
            signed_at,
        },
    })
}

async fn latest_checkpoint(conn: &mut SqliteConnection) -> MastResult<Option<AuditCheckpoint>> {
    map_opt(
        sqlx::query(
            "SELECT seq, event_hash, archived_count, archive_sha256, archived_at,
                    suite_id, key_id, public_key, signature, signed_at
             FROM audit_checkpoints ORDER BY seq DESC LIMIT 1",
        )
        .fetch_optional(conn)
        .await,
        decode_archive_checkpoint,
    )
}

async fn list_archive_checkpoints(conn: &mut SqliteConnection) -> MastResult<Vec<AuditCheckpoint>> {
    map_all(
        sqlx::query(
            "SELECT seq, event_hash, archived_count, archive_sha256, archived_at,
                    suite_id, key_id, public_key, signature, signed_at
             FROM audit_checkpoints ORDER BY seq ASC",
        )
        .fetch_all(conn)
        .await,
        decode_archive_checkpoint,
    )
}

async fn list_live_checkpoints(
    conn: &mut SqliteConnection,
) -> MastResult<Vec<LiveAuditCheckpoint>> {
    map_all(
        sqlx::query(
            "SELECT seq, event_hash, suite_id, key_id, public_key, signature, signed_at
             FROM audit_live_checkpoints ORDER BY seq ASC",
        )
        .fetch_all(conn)
        .await,
        decode_live_checkpoint,
    )
}

struct ReadSnapshot {
    tx: sqlx::Transaction<'static, sqlx::Sqlite>,
    archive_checkpoints: Vec<AuditCheckpoint>,
    live_checkpoints: Vec<LiveAuditCheckpoint>,
    next: Option<i64>,
}

#[async_trait]
impl AuditSnapshot for ReadSnapshot {
    fn archive_checkpoints(&self) -> &[AuditCheckpoint] {
        &self.archive_checkpoints
    }

    fn live_checkpoints(&self) -> &[LiveAuditCheckpoint] {
        &self.live_checkpoints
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
        let archive_checkpoints = list_archive_checkpoints(&mut tx).await?;
        let live_checkpoints = list_live_checkpoints(&mut tx).await?;
        Ok(Box::new(ReadSnapshot {
            tx,
            archive_checkpoints,
            live_checkpoints,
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

    async fn latest_audit_event(&self) -> MastResult<Option<AuditEvent>> {
        map_opt(
            sqlx::query("SELECT * FROM audit_events ORDER BY seq DESC LIMIT 1")
                .fetch_optional(self.pool())
                .await,
            rows::audit_event,
        )
    }

    async fn latest_audit_checkpoint(&self) -> MastResult<Option<AuditCheckpoint>> {
        latest_checkpoint(&mut *self.pool().acquire().await.map_err(map_sqlx)?).await
    }

    async fn latest_live_audit_checkpoint(&self) -> MastResult<Option<LiveAuditCheckpoint>> {
        map_opt(
            sqlx::query(
                "SELECT seq, event_hash, suite_id, key_id, public_key, signature, signed_at
                 FROM audit_live_checkpoints ORDER BY seq DESC LIMIT 1",
            )
            .fetch_optional(self.pool())
            .await,
            decode_live_checkpoint,
        )
    }

    async fn record_live_audit_checkpoint(
        &self,
        actor: Option<&UserId>,
        checkpoint: &LiveAuditCheckpoint,
    ) -> MastResult<()> {
        if checkpoint.seq <= 0 || checkpoint.event_hash.len() != AUDIT_HASH_LEN {
            return Err(MastError::Validation(
                "invalid live audit checkpoint".into(),
            ));
        }
        validate_checkpoint_signature(&checkpoint.signature)?;

        let mut tx = self.begin_immediate().await?;
        if let Some(user_id) = actor {
            authority::require_admin(&mut tx, user_id).await?;
        }
        let max_archive_seq: i64 =
            sqlx::query_scalar("SELECT COALESCE(MAX(seq), 0) FROM audit_checkpoints")
                .fetch_one(&mut *tx)
                .await
                .map_err(map_sqlx)?;
        if checkpoint.seq <= max_archive_seq {
            return Err(MastError::Conflict(
                "live audit checkpoint overlaps an archived segment".into(),
            ));
        }
        if actor.is_some() {
            let latest: Option<(i64, Vec<u8>)> = sqlx::query_as(
                "SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1",
            )
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            if !latest
                .is_some_and(|(seq, hash)| seq == checkpoint.seq && hash == checkpoint.event_hash)
            {
                return Err(MastError::Conflict(
                    "live audit head advanced or changed before checkpoint commit".into(),
                ));
            }
        } else {
            let matching_event: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM audit_events WHERE seq = ? AND event_hash = ?)",
            )
            .bind(checkpoint.seq)
            .bind(&checkpoint.event_hash)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            if !matching_event {
                return Err(MastError::Conflict(
                    "audit checkpoint target event is missing or changed".into(),
                ));
            }
        }

        let existing = map_opt(
            sqlx::query(
                "SELECT seq, event_hash, suite_id, key_id, public_key, signature, signed_at
                 FROM audit_live_checkpoints WHERE seq = ?",
            )
            .bind(checkpoint.seq)
            .fetch_optional(&mut *tx)
            .await,
            decode_live_checkpoint,
        )?;
        if let Some(existing) = existing {
            if actor.is_some() || existing != *checkpoint {
                return Err(MastError::Conflict(
                    "live audit checkpoint already exists at this sequence".into(),
                ));
            }
            tx.commit().await.map_err(map_sqlx)?;
            return Ok(());
        }

        let sig = &checkpoint.signature;
        sqlx::query(
            "INSERT INTO audit_live_checkpoints
                (seq, event_hash, suite_id, key_id, public_key, signature, signed_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(checkpoint.seq)
        .bind(&checkpoint.event_hash)
        .bind(sig.suite_id.as_str())
        .bind(&sig.key_id)
        .bind(&sig.public_key)
        .bind(&sig.signature)
        .bind(sig.signed_at)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;

        if let Some(user_id) = actor {
            let audit = AuditRecord::AuditCheckpointSigned {
                actor: user_id,
                checkpoint,
            }
            .at(sig.signed_at);
            append_event(&mut tx, audit).await?;
        }

        tx.commit().await.map_err(map_sqlx)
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
        let seq = checkpoint.seq;
        if seq <= 0
            || checkpoint.archived_count <= 0
            || checkpoint.event_hash.len() != AUDIT_HASH_LEN
            || checkpoint.archive_sha256.len() != 32
        {
            return Err(MastError::Validation("invalid audit checkpoint".into()));
        }
        if let Some(sig) = &checkpoint.signature {
            validate_checkpoint_signature(sig)?;
        }
        let mut tx = self.begin_immediate().await?;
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
        let covered_live = map_all(
            sqlx::query(
                "SELECT seq, event_hash, suite_id, key_id, public_key, signature, signed_at
                 FROM audit_live_checkpoints WHERE seq <= ? ORDER BY seq ASC",
            )
            .bind(seq)
            .fetch_all(&mut *tx)
            .await,
            decode_live_checkpoint,
        )?;
        // Prevent unsigned downgrade if any prior archive or covered live checkpoint was signed.
        if checkpoint.signature.is_none() {
            let any_prior_signed: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM audit_checkpoints WHERE suite_id IS NOT NULL)",
            )
            .fetch_one(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            if any_prior_signed || !covered_live.is_empty() {
                return Err(MastError::Conflict(
                    "unsigned archive checkpoint cannot supersede a signed checkpoint".into(),
                ));
            }
        }
        // Refuse to prune any covered live checkpoint that contradicts stored events or the archive key.
        for live_cp in &covered_live {
            let stored_hash: Option<Vec<u8>> =
                sqlx::query_scalar("SELECT event_hash FROM audit_events WHERE seq = ?")
                    .bind(live_cp.seq)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(map_sqlx)?;
            if stored_hash.as_deref() != Some(live_cp.event_hash.as_slice()) {
                return Err(MastError::Conflict(
                    "covered live audit checkpoint does not match stored Audit Event".into(),
                ));
            }
            if let Some(archive_sig) = &checkpoint.signature
                && (live_cp.signature.suite_id != archive_sig.suite_id
                    || live_cp.signature.key_id != archive_sig.key_id
                    || live_cp.signature.public_key != archive_sig.public_key)
            {
                return Err(MastError::Conflict(
                    "covered live audit checkpoint key does not match archive signing key".into(),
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
            "INSERT INTO audit_checkpoints (
                seq, event_hash, archived_count, archive_sha256, archived_at,
                suite_id, key_id, public_key, signature, signed_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(seq)
        .bind(&checkpoint.event_hash)
        .bind(checkpoint.archived_count)
        .bind(&checkpoint.archive_sha256)
        .bind(checkpoint.archived_at)
        .bind(checkpoint.signature.as_ref().map(|s| s.suite_id.as_str()))
        .bind(checkpoint.signature.as_ref().map(|s| s.key_id.as_str()))
        .bind(checkpoint.signature.as_ref().map(|s| s.public_key.as_str()))
        .bind(
            checkpoint
                .signature
                .as_ref()
                .map(|s| s.signature.as_slice()),
        )
        .bind(checkpoint.signature.as_ref().map(|s| s.signed_at))
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        sqlx::query("DELETE FROM audit_live_checkpoints WHERE seq <= ?")
            .bind(seq)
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

    async fn tamper_live_checkpoint_signature(
        &self,
        seq: i64,
        byte_index: usize,
    ) -> MastResult<()> {
        let mut sig: Vec<u8> =
            sqlx::query_scalar("SELECT signature FROM audit_live_checkpoints WHERE seq = ?")
                .bind(seq)
                .fetch_one(self.pool())
                .await
                .map_err(map_sqlx)?;
        sig[byte_index] ^= 0x01;
        super::exec_done(
            sqlx::query("UPDATE audit_live_checkpoints SET signature = ? WHERE seq = ?")
                .bind(&sig)
                .bind(seq)
                .execute(self.pool())
                .await,
        )
    }

    async fn strip_checkpoint_signatures(&self) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        sqlx::query("DELETE FROM audit_live_checkpoints")
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        sqlx::query(
            "UPDATE audit_checkpoints
             SET suite_id = NULL, key_id = NULL, public_key = NULL, signature = NULL, signed_at = NULL",
        )
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)
    }

    async fn strip_archive_checkpoint_signature_at(&self, seq: i64) -> MastResult<()> {
        super::exec_done(
            sqlx::query(
                "UPDATE audit_checkpoints
                 SET suite_id = NULL, key_id = NULL, public_key = NULL, signature = NULL, signed_at = NULL
                 WHERE seq = ?",
            )
            .bind(seq)
            .execute(self.pool())
            .await,
        )
    }

    async fn overwrite_live_checkpoint(&self, checkpoint: &LiveAuditCheckpoint) -> MastResult<()> {
        let sig = &checkpoint.signature;
        super::exec_done(
            sqlx::query(
                "INSERT OR REPLACE INTO audit_live_checkpoints
                    (seq, event_hash, suite_id, key_id, public_key, signature, signed_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(checkpoint.seq)
            .bind(&checkpoint.event_hash)
            .bind(sig.suite_id.as_str())
            .bind(&sig.key_id)
            .bind(&sig.public_key)
            .bind(&sig.signature)
            .bind(sig.signed_at)
            .execute(self.pool())
            .await,
        )
    }

    async fn forge_rewritten_audit_chain(
        &self,
        events: &[NewAuditEvent],
        clear_checkpoints: bool,
    ) -> MastResult<()> {
        let mut tx = self.begin_immediate().await?;
        if clear_checkpoints {
            sqlx::query("DELETE FROM audit_live_checkpoints")
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx)?;
            sqlx::query("DELETE FROM audit_checkpoints")
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx)?;
        }
        sqlx::query("DELETE FROM audit_events")
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        let mut prev_hash = AUDIT_GENESIS_PREV_HASH.to_vec();
        for (idx, event) in events.iter().enumerate() {
            let seq = (idx as i64) + 1;
            let event_hash = compute_audit_event_hash(seq, &prev_hash, event);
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
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            prev_hash = event_hash;
        }
        tx.commit().await.map_err(map_sqlx)
    }
}
