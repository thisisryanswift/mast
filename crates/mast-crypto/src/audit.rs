use mast_core::{
    AUDIT_GENESIS_PREV_HASH, AUDIT_HASH_LEN, AuditEvent, MastError, MastResult, NewAuditEvent,
    compute_audit_event_hash,
};

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct AuditVerificationReport {
    pub valid: bool,
    /// Number of entries examined, including the first invalid entry if present.
    pub checked_count: usize,
    pub first_invalid_seq: Option<i64>,
    /// Hash of the last verified entry, if any.
    pub head_hash_hex: Option<String>,
}

/// A single pass over live events or an archived segment.
pub struct AuditChainVerifier {
    next_seq: Option<i64>,
    previous: Vec<u8>,
    verified: usize,
    first_invalid_seq: Option<i64>,
}

impl AuditChainVerifier {
    pub fn from_genesis() -> Self {
        Self {
            next_seq: Some(1),
            previous: AUDIT_GENESIS_PREV_HASH.to_vec(),
            verified: 0,
            first_invalid_seq: None,
        }
    }

    pub fn from_checkpoint(checkpoint_seq: i64, checkpoint_hash: Vec<u8>) -> MastResult<Self> {
        if !(0..i64::MAX).contains(&checkpoint_seq) || checkpoint_hash.len() != AUDIT_HASH_LEN {
            return Err(MastError::Validation("invalid audit checkpoint".into()));
        }
        Ok(Self {
            next_seq: Some(checkpoint_seq + 1),
            previous: checkpoint_hash,
            verified: 0,
            first_invalid_seq: None,
        })
    }

    /// Failure is sticky. Later calls cannot advance the last verified head.
    pub fn push(&mut self, event: &AuditEvent) -> bool {
        if self.first_invalid_seq.is_some() {
            return false;
        }
        if Some(event.seq) != self.next_seq
            || event.prev_hash != self.previous
            || !valid_hash(event)
        {
            self.first_invalid_seq = Some(event.seq);
            return false;
        }
        self.verified += 1;
        self.previous.clone_from(&event.event_hash);
        self.next_seq = event.seq.checked_add(1);
        true
    }

    /// The head covers only successfully verified events. An empty segment
    /// returns no head even if verification started at a checkpoint.
    pub fn finish(self) -> AuditVerificationReport {
        let valid = self.first_invalid_seq.is_none();
        AuditVerificationReport {
            valid,
            checked_count: self.verified + usize::from(!valid),
            first_invalid_seq: self.first_invalid_seq,
            head_hash_hex: (self.verified > 0).then(|| hex::encode(self.previous)),
        }
    }
}

/// Verify a chain from genesis. Detecting removal of a valid suffix requires
/// comparing the resulting head to a trusted checkpoint.
pub fn verify_audit_chain(events: &[AuditEvent]) -> AuditVerificationReport {
    let mut verifier = AuditChainVerifier::from_genesis();
    for event in events {
        if !verifier.push(event) {
            break;
        }
    }
    verifier.finish()
}

fn valid_hash(event: &AuditEvent) -> bool {
    if serde_json::from_str::<serde_json::Value>(&event.sanitized_meta_json).is_err() {
        return false;
    }
    let input = NewAuditEvent {
        id: event.id.clone(),
        occurred_at: event.occurred_at,
        event_type: event.event_type.clone(),
        actor_kind: event.actor_kind,
        actor_id: event.actor_id.clone(),
        agent_token_id: event.agent_token_id.clone(),
        agent_token_prefix: event.agent_token_prefix.clone(),
        agent_token_label: event.agent_token_label.clone(),
        owner_user_id: event.owner_user_id.clone(),
        vault_id: event.vault_id.clone(),
        service_id: event.service_id.clone(),
        credential_id: event.credential_id.clone(),
        capability: event.capability.clone(),
        decision: event.decision,
        reason: event.reason.clone(),
        sanitized_meta_json: event.sanitized_meta_json.clone(),
    };
    event.event_hash == compute_audit_event_hash(event.seq, &event.prev_hash, &input)
}

mod archive;
pub use archive::{AuditArchive, AuditArchiveSummary, verify_audit_archive};
