//! Typed Audit Events in the stored `SHA-512` chain.

mod common;
use common::*;
use mast_core::*;
use mast_store::AuditRepo;

#[tokio::test]
async fn typed_records_are_chained_exactly_as_rendered() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let target = CallTarget {
        agent: &f.agent,
        vault: &f.vault,
        service: &f.service,
    };
    let record = CallRecord::undecided(
        Scrubbed::by_policy("list_zones".into()),
        Scrubbed::by_policy(serde_json::json!({ "limit": 5 })),
    );
    let rendered = [
        AuditRecord::VaultUnlocked {
            actor: &f.user.id,
            vault: &f.vault,
        },
        AuditRecord::CapabilityDecided {
            kind: CapabilityKind::McpTool,
            target,
            credential: None,
            outcome: CallOutcome::Denied("Policy denied"),
            record: &record,
        },
        // Nobody to attribute it to.
        AuditRecord::PasswordLoginDenied { user: None },
    ]
    .map(|record| record.at(T0));
    for event in &rendered {
        s.append_audit_event(event.clone()).await.unwrap();
    }

    let stored = s.list_all_audit_events_ordered().await.unwrap();
    assert_valid_chain(&stored);
    assert_eq!(stored.len(), rendered.len());
    let mut prev = AUDIT_GENESIS_PREV_HASH.to_vec();
    for (stored, rendered) in stored.iter().zip(&rendered) {
        // Hashing what was rendered gives the stored hash, so nothing changed on the way.
        prev = compute_audit_event_hash(stored.seq, &prev, rendered);
        assert_eq!(stored.event_hash, prev, "{}", rendered.event_type);
    }
}
