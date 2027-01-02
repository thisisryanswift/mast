//! The hash-chained audit log.

use async_trait::async_trait;
use mast_core::*;

/// Query for [`AuditRepo::list_audit_events`]. Results are newest (highest `seq`) first.
#[derive(Clone, Debug, Default)]
pub struct AuditListFilter {
    /// Defaults to 100; clamped to `1..=1000`.
    pub limit: Option<u32>,
    /// Only events with `seq < before_seq` (keyset pagination).
    pub before_seq: Option<i64>,
    pub event_types: Vec<String>,
    pub exclude_event_types: Vec<String>,
    pub decision: Option<AuditDecision>,
    pub service_id: Option<ServiceId>,
    pub actor_id: Option<String>,
    pub agent_token_id: Option<AgentTokenId>,
    pub owner_user_id: Option<UserId>,
}

#[derive(Clone, Copy, Debug)]
pub enum AuditCutoff {
    BeforeSeq(i64),
    BeforeTime(i64),
}

/// All archive checkpoints, signed live checkpoints, and all live rows in a single read transaction.
#[async_trait]
pub trait AuditSnapshot: Send {
    fn archive_checkpoints(&self) -> &[AuditCheckpoint];
    fn checkpoint(&self) -> Option<&AuditCheckpoint> {
        self.archive_checkpoints().last()
    }
    fn live_checkpoints(&self) -> &[LiveAuditCheckpoint];
    /// Ascending from the first stored row, including any overlap with the checkpoint.
    async fn next_page(&mut self, limit: u32) -> MastResult<Vec<AuditEvent>>;
}

#[async_trait]
pub trait AuditRepo: Send + Sync {
    async fn audit_snapshot(&self) -> MastResult<Box<dyn AuditSnapshot>>;
    /// Appends a hash-chained event inside `BEGIN IMMEDIATE`, assigning
    /// `seq = last_seq + 1` and `event_hash = compute_audit_event_hash(seq, prev_hash, event)`.
    ///
    /// Only for what changes nothing in the store: refusals, reads and brokered calls, and what
    /// happens in memory alone, such as unlocking a Vault. Never pair it with another write. A
    /// crash or error between the two would leave a change nobody can see in the log, so that
    /// write has to append the event in its own transaction.
    async fn append_audit_event(&self, event: NewAuditEvent) -> MastResult<AuditEvent>;
    async fn list_audit_events(&self, filter: &AuditListFilter) -> MastResult<Vec<AuditEvent>>;
    async fn latest_audit_event(&self) -> MastResult<Option<AuditEvent>>;
    async fn latest_audit_checkpoint(&self) -> MastResult<Option<AuditCheckpoint>>;
    async fn latest_live_audit_checkpoint(&self) -> MastResult<Option<LiveAuditCheckpoint>>;
    async fn record_live_audit_checkpoint(
        &self,
        actor: Option<&UserId>,
        checkpoint: &LiveAuditCheckpoint,
    ) -> MastResult<()>;
    async fn min_audit_seq(&self) -> MastResult<Option<i64>>;
    async fn list_audit_events_after_seq(
        &self,
        after_seq: i64,
        limit: u32,
    ) -> MastResult<Vec<AuditEvent>>;
    /// Highest qualifying live sequence, excluding the live head.
    async fn audit_archive_target(&self, cutoff: AuditCutoff) -> MastResult<Option<i64>>;
    async fn record_checkpoint_and_prune_audit(
        &self,
        checkpoint: &AuditCheckpoint,
    ) -> MastResult<u64>;
    async fn vacuum_after_archive(&self) -> MastResult<()>;
    /// Entire live segment in ascending order. Use bounded pages for verification.
    async fn list_all_audit_events_ordered(&self) -> MastResult<Vec<AuditEvent>>;
}

/// Corrupt stored Audit Events or checkpoints to test fail-closed verification. Test builds only.
#[cfg(feature = "test-support")]
#[async_trait]
pub trait AuditTestSupport: Send + Sync {
    async fn alter_archive_digest(&self) -> MastResult<()>;
    async fn truncate_audit_after(&self, seq: i64) -> MastResult<()>;
    async fn alter_audit_reason(&self, seq: i64) -> MastResult<()>;
    async fn move_audit_event(&self, from: i64, to: i64) -> MastResult<()>;
    async fn tamper_live_checkpoint_signature(&self, seq: i64, byte_index: usize)
    -> MastResult<()>;
    async fn strip_checkpoint_signatures(&self) -> MastResult<()>;
    async fn strip_archive_checkpoint_signature_at(&self, seq: i64) -> MastResult<()>;
    async fn overwrite_live_checkpoint(&self, checkpoint: &LiveAuditCheckpoint) -> MastResult<()>;
    async fn forge_rewritten_audit_chain(
        &self,
        events: &[NewAuditEvent],
        clear_checkpoints: bool,
    ) -> MastResult<()>;
}
