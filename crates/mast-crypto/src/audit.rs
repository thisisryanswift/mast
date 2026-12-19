use mast_core::{AUDIT_GENESIS_PREV_HASH, AuditEvent, NewAuditEvent, compute_audit_event_hash};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditVerificationReport {
    pub valid: bool,
    /// Number of entries examined, including the first invalid entry if present.
    pub checked_count: usize,
    pub first_invalid_seq: Option<i64>,
    /// Hash of the last verified entry, if any.
    pub head_hash_hex: Option<String>,
}

/// Verify a chain from genesis. Detecting removal of a valid suffix requires
/// comparing the resulting head to a trusted checkpoint.
pub fn verify_audit_chain(events: &[AuditEvent]) -> AuditVerificationReport {
    let mut previous = AUDIT_GENESIS_PREV_HASH.as_slice();
    let mut checked_count = 0;
    let mut first_invalid_seq = None;
    let mut head = None;
    for (index, event) in events.iter().enumerate() {
        checked_count += 1;
        if Some(event.seq) != i64::try_from(index + 1).ok()
            || event.prev_hash != previous
            || !valid_hash(event)
        {
            first_invalid_seq = Some(event.seq);
            break;
        }
        previous = &event.event_hash;
        head = Some(previous);
    }
    AuditVerificationReport {
        valid: first_invalid_seq.is_none(),
        checked_count,
        first_invalid_seq,
        head_hash_hex: head.map(hex::encode),
    }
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
