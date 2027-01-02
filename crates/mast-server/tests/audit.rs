mod common;

use common::Harness;
use mast_core::{AuditCheckpoint, AuditRecord};
use mast_store::AuditRepo;
use mast_store::AuditTestSupport;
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
            signature: None,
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
            signature: None,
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

#[tokio::test]
async fn signed_checkpoint_and_verifying_key_endpoints_enforce_rbac_and_detect_db_tampering() {
    use common::PASSWORD;
    use mast_core::{AUDIT_SIGNING_SECRET_KEY_PREFIX, AuditCheckpointKind, LiveAuditCheckpoint};
    use mast_crypto::{AuditCheckpointClaim, AuditSigningKey, AuditVerifyingKey};
    use reqwest::Method;

    let mut h = Harness::start().await;
    h.setup_admin().await;
    let (member_cookie, _, _) = h.invite_user("bob", PASSWORD).await;

    // Anonymous callers are rejected fail-closed (401) on all audit endpoints.
    assert_eq!(
        h.anonymous(Method::GET, "/api/v1/audit/verifying-key", None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        h.anonymous(Method::GET, "/api/v1/audit/verify", None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        h.req_with_cookie(Method::POST, "/audit/checkpoint", Some(json!({})), None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    // Missing CSRF header on POST /audit/checkpoint is rejected (403).
    assert_eq!(
        h.browser(Method::POST, "/api/v1/audit/checkpoint")
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Both Admin and Member can read the public verifying key; private key material never leaks.
    let vk_admin = h
        .get("/audit/verifying-key")
        .await
        .expect_status(StatusCode::OK);
    let vk_member = h
        .req_with_cookie(
            Method::GET,
            "/audit/verifying-key",
            None,
            member_cookie.as_deref(),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(vk_admin, vk_member);
    assert_eq!(vk_admin["v"], 1);
    assert_eq!(vk_admin["suite_id"], "ed25519-mldsa65-v1");
    assert!(
        !vk_admin
            .to_string()
            .contains(AUDIT_SIGNING_SECRET_KEY_PREFIX)
    );
    let exported_vk = AuditVerifyingKey::parse(&vk_admin.to_string()).unwrap();

    // Member is forbidden (403) from creating an instance-wide signed checkpoint, and records neither checkpoint nor Audit Event.
    let store = h.state.store.clone();
    let before_member_seq = store.latest_audit_event().await.unwrap().unwrap().seq;
    let member_cp = h
        .req_with_cookie(
            Method::POST,
            "/audit/checkpoint",
            Some(json!({})),
            member_cookie.as_deref(),
        )
        .await
        .expect_status(StatusCode::FORBIDDEN);
    assert_eq!(member_cp["error"]["code"], "forbidden");
    assert!(
        store
            .latest_live_audit_checkpoint()
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store.latest_audit_event().await.unwrap().unwrap().seq,
        before_member_seq
    );

    // Admin signs a live checkpoint at the current head; signature verifies offline with exported_vk,
    // and an `audit.checkpoint_signed` event is committed atomically at `cp_seq + 1`.
    let created = h
        .post("/audit/checkpoint", json!({}))
        .await
        .expect_status(StatusCode::OK);
    let cp = &created["checkpoint"];
    let cp_seq = cp["seq"].as_i64().unwrap();
    assert_eq!(cp_seq, before_member_seq);
    assert_eq!(cp["kind"], "live");
    assert_eq!(cp["suite_id"], "ed25519-mldsa65-v1");
    assert_eq!(cp["key_id"], exported_vk.key_id());
    let head_after_cp = store.latest_audit_event().await.unwrap().unwrap();
    assert_eq!(head_after_cp.seq, cp_seq + 1);
    assert_eq!(head_after_cp.event_type, "audit.checkpoint_signed");
    assert_eq!(head_after_cp.actor_kind, mast_core::ActorKind::User);
    let cp_event_meta: Value = serde_json::from_str(&head_after_cp.sanitized_meta_json).unwrap();
    assert_eq!(cp_event_meta["seq"], cp_seq);
    assert_eq!(cp_event_meta["key_id"], exported_vk.key_id());
    let claim = AuditCheckpointClaim {
        suite_id: exported_vk.suite_id(),
        key_id: cp["key_id"].as_str().unwrap().to_owned(),
        seq: cp_seq,
        event_hash_hex: cp["event_hash_hex"].as_str().unwrap().to_owned(),
        kind: AuditCheckpointKind::Live,
        archive_sha256_hex: None,
        signed_at: cp["signed_at"].as_i64().unwrap(),
    };
    exported_vk
        .verify_checkpoint_base64(&claim, cp["signature"].as_str().unwrap())
        .unwrap();

    // Both GET and POST /audit/verify report the verified signed checkpoint.
    for method in [Method::GET, Method::POST] {
        let verified = h
            .req(method, "/audit/verify", None)
            .await
            .expect_status(StatusCode::OK);
        assert_eq!(verified["valid"], true);
        assert_eq!(verified["signature_valid"], true);
        assert_eq!(verified["signed_checkpoint"]["seq"], cp_seq);
        assert_eq!(verified["signed_checkpoint"]["kind"], "live");
        assert_eq!(
            verified["signed_checkpoint"]["key_id"],
            exported_vk.key_id()
        );
    }

    // Flipping 1 bit in Ed25519 half (byte 0) fails verification; restoring and flipping ML-DSA-65 half (byte 128) also fails.
    store
        .tamper_live_checkpoint_signature(cp_seq, 0)
        .await
        .unwrap();
    let bad_ed = h
        .post("/audit/verify", json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(bad_ed["valid"], false);
    assert_eq!(bad_ed["signature_valid"], false);
    assert_eq!(bad_ed["first_invalid_seq"], cp_seq);

    // Attempting to sign a new HTTP checkpoint while an existing checkpoint fails verification MUST reject (409)
    // without appending an event or masking the tampered checkpoint!
    let count_before_reject = store.latest_audit_event().await.unwrap().unwrap().seq;
    let refused_on_tamper = h
        .post("/audit/checkpoint", json!({}))
        .await
        .expect_status(StatusCode::CONFLICT);
    assert_eq!(refused_on_tamper["error"]["code"], "conflict");
    assert_eq!(
        store.latest_audit_event().await.unwrap().unwrap().seq,
        count_before_reject
    );
    let still_bad = h
        .post("/audit/verify", json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(still_bad["valid"], false);
    assert_eq!(still_bad["first_invalid_seq"], cp_seq);

    store
        .tamper_live_checkpoint_signature(cp_seq, 0)
        .await
        .unwrap();

    store
        .tamper_live_checkpoint_signature(cp_seq, 128)
        .await
        .unwrap();
    let bad_pq = h
        .post("/audit/verify", json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(bad_pq["valid"], false);
    assert_eq!(bad_pq["signature_valid"], false);
    assert_eq!(bad_pq["first_invalid_seq"], cp_seq);
    // Restore ML-DSA-65 bit so cp_seq is clean again before testing rogue-key and chain-rewrite rejections.
    store
        .tamper_live_checkpoint_signature(cp_seq, 128)
        .await
        .unwrap();
    assert_eq!(
        h.post("/audit/verify", json!({}))
            .await
            .expect_status(StatusCode::OK)["valid"],
        true
    );

    // Replacing a live checkpoint with one signed by a rogue keypair is caught by /audit/verify AND refuses /audit/checkpoint (409)!
    let rogue = AuditSigningKey::generate();
    let head = store.latest_audit_event().await.unwrap().unwrap();
    let rogue_sig = rogue
        .sign_live_checkpoint(head.seq, &head.event_hash, 999)
        .unwrap();
    store
        .overwrite_live_checkpoint(&LiveAuditCheckpoint {
            seq: head.seq,
            event_hash: head.event_hash,
            signature: rogue_sig,
        })
        .await
        .unwrap();
    let bad_key = h
        .post("/audit/verify", json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(bad_key["valid"], false);
    assert_eq!(bad_key["signature_valid"], false);
    h.post("/audit/checkpoint", json!({}))
        .await
        .expect_status(StatusCode::CONFLICT);

    // Forging a fresh SHA-512 chain from genesis in SQLite is rejected by both /audit/verify and /audit/checkpoint!
    let forged_events = [
        AuditRecord::PasswordLoginDenied { user: None }.at(10),
        AuditRecord::PasswordLoginDenied { user: None }.at(20),
    ];
    store
        .forge_rewritten_audit_chain(&forged_events, false)
        .await
        .unwrap();
    let rewritten = h
        .post("/audit/verify", json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(rewritten["valid"], false);
    h.post("/audit/checkpoint", json!({}))
        .await
        .expect_status(StatusCode::CONFLICT);
}
