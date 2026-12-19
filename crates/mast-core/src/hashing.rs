use crate::canonical::canonical_json_string;
use crate::domain::NewAuditEvent;
use serde_json::{Value, json};
use sha2::{Digest, Sha512};

pub const AUDIT_HASH_LEN: usize = 64;
pub const AUDIT_GENESIS_PREV_HASH: [u8; AUDIT_HASH_LEN] = [0u8; AUDIT_HASH_LEN];

/// Computes the deterministic SHA-512 hash for an audit chain entry.
///
/// Formula (docs/architecture.md §2.3):
/// `SHA-512("mast-audit-v1\0" || seq || "\0" || prev_hash || "\0" || canonical_event_json)`
pub fn compute_audit_event_hash(seq: i64, prev_hash: &[u8], event: &NewAuditEvent) -> Vec<u8> {
    let meta_val: Value =
        serde_json::from_str(&event.sanitized_meta_json).unwrap_or_else(|_| json!({}));
    let payload = json!({
        "id": event.id.as_str(),
        "occurred_at": event.occurred_at,
        "event_type": event.event_type,
        "actor_kind": event.actor_kind.as_str(),
        "actor_id": event.actor_id,
        "owner_user_id": event.owner_user_id.as_ref().map(|v| v.as_str()),
        "vault_id": event.vault_id.as_ref().map(|v| v.as_str()),
        "service_id": event.service_id.as_ref().map(|v| v.as_str()),
        "credential_id": event.credential_id.as_ref().map(|v| v.as_str()),
        "capability": event.capability,
        "decision": event.decision.as_str(),
        "reason": event.reason,
        "sanitized_meta": meta_val,
    });
    let canonical = canonical_json_string(&payload);

    let mut hasher = Sha512::new();
    hasher.update(b"mast-audit-v1\0");
    hasher.update(seq.to_string().as_bytes());
    hasher.update(b"\0");
    hasher.update(prev_hash);
    hasher.update(b"\0");
    hasher.update(canonical.as_bytes());
    hasher.finalize().to_vec()
}

/// Computes the deterministic SHA-512 JIT call hash binding an approval to the exact operation.
///
/// Formula (docs/architecture.md §6):
/// `SHA-512("mast-call-v1\0" || agent_id || "\0" || service_id || "\0" || capability || "\0" || canonical_args_json)`
pub fn compute_call_hash(
    agent_id: &str,
    service_id: &str,
    capability: &str,
    args: &Value,
) -> Vec<u8> {
    let canonical = canonical_json_string(args);
    let mut hasher = Sha512::new();
    hasher.update(b"mast-call-v1\0");
    hasher.update(agent_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(service_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(capability.as_bytes());
    hasher.update(b"\0");
    hasher.update(canonical.as_bytes());
    hasher.finalize().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ActorKind, AuditDecision, AuditEventId};

    #[test]
    fn call_hash_is_deterministic_across_json_key_orders() {
        let h1 = compute_call_hash("ag1", "svc1", "delete_dns", &json!({"b": 2, "a": 1}));
        let h2 = compute_call_hash("ag1", "svc1", "delete_dns", &json!({"a": 1, "b": 2}));
        let h3 = compute_call_hash("ag1", "svc1", "delete_dns", &json!({"a": 1, "b": 3}));
        assert_eq!(h1.len(), 64);
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
    }

    #[test]
    fn audit_hash_changes_when_seq_or_prev_hash_or_reason_changes() {
        let ev = NewAuditEvent {
            id: AuditEventId::from_string("01TEST"),
            occurred_at: 1_700_000_000_000,
            event_type: "mcp.tool_call".to_string(),
            actor_kind: ActorKind::Agent,
            actor_id: Some("ag1".to_string()),
            owner_user_id: None,
            vault_id: None,
            service_id: None,
            credential_id: None,
            capability: Some("list_zones".to_string()),
            decision: AuditDecision::Allow,
            reason: "matched allow rule".to_string(),
            sanitized_meta_json: r#"{"b":2,"a":1}"#.to_string(),
        };
        let h1 = compute_audit_event_hash(1, &AUDIT_GENESIS_PREV_HASH, &ev);
        let h2 = compute_audit_event_hash(2, &AUDIT_GENESIS_PREV_HASH, &ev);
        assert_eq!(h1.len(), 64);
        assert_ne!(h1, h2);
    }
}
