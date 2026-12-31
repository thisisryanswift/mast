mod common;

use common::Harness;
use mast_core::{AuditCheckpoint, AuditRecord};
use mast_store::AuditRepo;
use mast_store::traits::AuditTestSupport;
use reqwest::StatusCode;
use serde_json::{Value, json};

#[tokio::test]
async fn verification_pages_from_the_checkpoint_and_reports_the_first_corrupt_row() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let store = h.state.store.clone();
    let first = store
        .list_audit_events_after_seq(0, 1)
        .await
        .unwrap()
        .remove(0);
    for i in 0..1001 {
        store
            .append_audit_event(AuditRecord::PasswordLoginDenied { user: None }.at(i))
            .await
            .unwrap();
    }
    let all = h
        .post("/audit/verify", json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(all["valid"], true);
    assert_eq!(all["checkpoint_seq"], Value::Null);
    let count = all["checked_count"].as_i64().unwrap();
    assert!(count >= 1002);
    store
        .record_checkpoint_and_prune_audit(&AuditCheckpoint {
            seq: 1,
            event_hash: first.event_hash.clone(),
            archived_count: 1,
            archive_sha256: vec![1; 32],
            archived_at: 1,
        })
        .await
        .unwrap();
    let live = h
        .post("/audit/verify", json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(live["valid"], true);
    assert_eq!(live["checked_count"], count);
    assert_eq!(live["checkpoint_seq"], 1);
    assert_eq!(live["checkpoint_hash_hex"], hex::encode(first.event_hash));
    assert_ne!(live["head_hash_hex"], all["head_hash_hex"]);
    assert_eq!(live["archive_sha256_hex"], "01".repeat(32));
    assert_eq!(live["archived_at"], 1);

    store
        .append_audit_event(AuditRecord::PasswordLoginDenied { user: None }.at(1002))
        .await
        .unwrap();
    store.alter_audit_reason(count + 2).await.unwrap();
    let bad = h
        .post("/audit/verify", json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(bad["valid"], false);
    assert_eq!(bad["first_invalid_seq"], count + 2);
    assert_eq!(bad["checked_count"], count + 1);
    assert_eq!(bad["head_hash_hex"], live["head_hash_hex"]);

    // Move the bad suffix behind the cursor. The remaining live chain alone would verify.
    store.move_audit_event(count + 2, 1).await.unwrap();
    let stray = h
        .post("/audit/verify", json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(stray["valid"], false);
    assert_eq!(stray["first_invalid_seq"], 1);
    assert_eq!(stray["checked_count"], 1);
    assert_eq!(stray["head_hash_hex"], Value::Null);
}

#[tokio::test]
async fn event_filters_are_exact_intersect_with_exclusions_and_validate_both_lists() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    h.create_agent("build").await;
    for (query, expected) in [
        (
            "event_type=auth.setup,agent.created&exclude_event_types=auth.setup",
            vec!["agent.created"],
        ),
        ("event_type=auth.setup", vec!["auth.setup"]),
        ("event_type=auth.set", vec![]),
        (
            "event_type=auth.setup&exclude_event_types=auth.setup",
            vec![],
        ),
    ] {
        let body = h
            .get(&format!("/audit?{query}"))
            .await
            .expect_status(StatusCode::OK);
        let types: Vec<_> = body["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["event_type"].as_str().unwrap())
            .collect();
        assert_eq!(types, expected, "{query}");
    }
    for key in ["event_type", "exclude_event_types"] {
        for value in [
            "",
            "a,,b",
            "a,",
            "UPPER",
            "a%20b",
            "%C3%A9",
            "a*b",
            &"x".repeat(129),
            &["a"; 33].join(","),
        ] {
            let body = h
                .get(&format!("/audit?{key}={value}"))
                .await
                .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(body["error"]["code"], "validation_error");
        }
        h.get(&format!("/audit?{key}={}", ["a.b_9-d"; 32].join(",")))
            .await
            .expect_status(StatusCode::OK);
    }
}

#[tokio::test]
async fn a_checkpoint_requires_a_matching_live_archive_event_even_when_all_links_verify() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let store = h.state.store.clone();
    let first = store
        .list_audit_events_after_seq(0, 1)
        .await
        .unwrap()
        .remove(0);
    let retained = store
        .append_audit_event(AuditRecord::PasswordLoginDenied { user: None }.at(1))
        .await
        .unwrap();
    store
        .record_checkpoint_and_prune_audit(&AuditCheckpoint {
            seq: 1,
            event_hash: first.event_hash,
            archived_count: 1,
            archive_sha256: vec![1; 32],
            archived_at: 2,
        })
        .await
        .unwrap();

    store.alter_archive_digest().await.unwrap();
    let changed = h
        .post("/audit/verify", json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(changed["valid"], false);
    assert_eq!(changed["first_invalid_seq"], 2);
    assert_eq!(changed["checked_count"], retained.seq);

    // Removing the archive event leaves the old head intact, as with a forged checkpoint.
    for last in [retained.seq, 1] {
        store.truncate_audit_after(last).await.unwrap();
        let missing = h
            .post("/audit/verify", json!({}))
            .await
            .expect_status(StatusCode::OK);
        assert_eq!(missing["valid"], false);
        assert_eq!(missing["first_invalid_seq"], 2);
        assert_eq!(missing["checked_count"], last - 1);
    }
}
