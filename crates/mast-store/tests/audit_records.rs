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
        "list_zones",
        &serde_json::json!({ "limit": 5 }),
        AuditRedactionMode::TruncatedScrubbed,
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

#[tokio::test]
async fn pruning_requires_a_matching_prefix_and_retains_the_live_head() {
    let db = TempDb::new();
    let s = mast_store::SqliteStore::connect(&db.url()).await.unwrap();
    let first = s.append_audit_event(audit_event("first")).await.unwrap();
    let checkpoint = AuditCheckpoint {
        seq: first.seq,
        event_hash: first.event_hash.clone(),
        archived_count: 1,
        archive_sha256: vec![1; 32],
        archived_at: T0,
    };
    assert!(
        s.record_checkpoint_and_prune_audit(&checkpoint)
            .await
            .is_err()
    );
    s.append_audit_event(audit_event("next")).await.unwrap();
    for bad in [
        AuditCheckpoint {
            event_hash: vec![0; 64],
            ..checkpoint.clone()
        },
        AuditCheckpoint {
            archive_sha256: vec![0; 31],
            ..checkpoint.clone()
        },
        AuditCheckpoint {
            archived_count: 2,
            ..checkpoint.clone()
        },
    ] {
        assert!(s.record_checkpoint_and_prune_audit(&bad).await.is_err());
    }
    assert!(s.latest_audit_checkpoint().await.unwrap().is_none());
    assert_eq!(s.min_audit_seq().await.unwrap(), Some(1));
    assert_eq!(
        s.record_checkpoint_and_prune_audit(&checkpoint)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        s.latest_audit_checkpoint().await.unwrap(),
        Some(checkpoint.clone())
    );
    assert!(
        s.record_checkpoint_and_prune_audit(&checkpoint)
            .await
            .is_err()
    );
    assert_eq!(s.min_audit_seq().await.unwrap(), Some(2));
    assert_eq!(
        s.list_audit_events_after_seq(1, 1).await.unwrap()[0].prev_hash,
        first.event_hash
    );

    // Simulate losing all live rows. Appends must still continue from the archive.
    use sqlx::Connection;
    let mut conn = sqlx::SqliteConnection::connect(&db.url()).await.unwrap();
    sqlx::query("DELETE FROM audit_events")
        .execute(&mut conn)
        .await
        .unwrap();
    let resumed = s.append_audit_event(audit_event("resumed")).await.unwrap();
    assert_eq!(resumed.seq, 2);
    assert_eq!(resumed.prev_hash, first.event_hash);

    // A stray live head must never restart the chain inside an archived segment.
    sqlx::query("UPDATE audit_events SET seq = 1")
        .execute(&mut conn)
        .await
        .unwrap();
    assert!(s.append_audit_event(audit_event("stale")).await.is_err());
}
