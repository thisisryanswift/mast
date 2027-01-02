//! Typed Audit Events in the stored `SHA-512` chain.

mod common;
use common::*;
use mast_core::*;
use mast_store::{AuditRepo, UserRepo};

#[tokio::test]
async fn typed_records_are_chained_exactly_as_rendered() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let token_attr = AgentTokenAttribution {
        token_id: AgentTokenId::new(),
        token_prefix: "aaaaaaaaaaaa".into(),
        token_label: "codex".into(),
    };
    let target = CallTarget {
        agent: &f.agent,
        token: Some(&token_attr),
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
        signature: None,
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
    // Even an error on the final append must roll back the checkpoint and the prune.
    use sqlx::Connection;
    let mut conn = sqlx::SqliteConnection::connect(&db.url()).await.unwrap();
    sqlx::query(
        "CREATE TRIGGER refuse_archive BEFORE INSERT ON audit_events
         WHEN NEW.event_type = 'audit.archived' BEGIN SELECT RAISE(ABORT, 'refused'); END",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    assert!(
        s.record_checkpoint_and_prune_audit(&checkpoint)
            .await
            .is_err()
    );
    assert!(s.latest_audit_checkpoint().await.unwrap().is_none());
    assert_eq!(s.min_audit_seq().await.unwrap(), Some(1));
    sqlx::query("DROP TRIGGER refuse_archive")
        .execute(&mut conn)
        .await
        .unwrap();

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

    let live = s.list_audit_events_after_seq(1, 3).await.unwrap();
    assert_eq!(live.len(), 2);
    let archived = &live[1];
    assert_eq!(archived.seq, 3);
    assert_eq!(archived.prev_hash, live[0].event_hash);
    assert_eq!(archived.event_type, "audit.archived");
    assert_eq!(archived.occurred_at, T0);
    let meta: serde_json::Value = serde_json::from_str(&archived.sanitized_meta_json).unwrap();
    assert_eq!(meta["from_seq"], 1);
    assert_eq!(meta["to_seq"], 1);
    assert_eq!(meta["archive_sha256_hex"], "01".repeat(32));

    // A stray live head must never restart the chain inside an archived segment.
    sqlx::query("DELETE FROM audit_events WHERE seq > 2")
        .execute(&mut conn)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_events SET seq = 1")
        .execute(&mut conn)
        .await
        .unwrap();
    assert!(s.append_audit_event(audit_event("stale")).await.is_err());

    sqlx::query("DELETE FROM audit_events")
        .execute(&mut conn)
        .await
        .unwrap();
    let error = s
        .append_audit_event(audit_event("resumed"))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("missing live Audit Events"));
    assert_eq!(s.min_audit_seq().await.unwrap(), None);
}

#[tokio::test]
async fn verification_snapshot_survives_an_archive_commit_between_pages() {
    let db = TempDb::new();
    let store = mast_store::SqliteStore::connect(&db.url()).await.unwrap();
    for _ in 0..3 {
        store.append_audit_event(audit_event("live")).await.unwrap();
    }
    let mut snapshot = store.audit_snapshot().await.unwrap();
    assert!(snapshot.checkpoint().is_none());
    assert_eq!(snapshot.next_page(1).await.unwrap()[0].seq, 1);
    let boundary = store
        .list_audit_events_after_seq(1, 1)
        .await
        .unwrap()
        .remove(0);
    store
        .record_checkpoint_and_prune_audit(&AuditCheckpoint {
            seq: 2,
            event_hash: boundary.event_hash,
            archived_count: 2,
            archive_sha256: vec![2; 32],
            archived_at: T0,
            signature: None,
        })
        .await
        .unwrap();

    let rest = snapshot.next_page(5).await.unwrap();
    assert_eq!(
        rest.iter().map(|event| event.seq).collect::<Vec<_>>(),
        [2, 3]
    );
    assert!(snapshot.checkpoint().is_none());
    let mut fresh = store.audit_snapshot().await.unwrap();
    assert_eq!(fresh.checkpoint().unwrap().seq, 2);
    let live = fresh.next_page(5).await.unwrap();
    assert_eq!(live[0].seq, 3);
    assert_eq!(live[1].event_type, "audit.archived");
}

#[tokio::test]
async fn a_clock_rollback_cannot_pull_recent_events_into_the_old_prefix() {
    use mast_store::traits::AuditCutoff;
    let s = store().await;
    for seq in 1..=10 {
        let mut event = audit_event("clock");
        event.occurred_at = if seq == 9 { 0 } else { T0 + seq };
        s.append_audit_event(event).await.unwrap();
    }
    for (cutoff, expected) in [(T0, None), (T0 + 4, Some(3)), (T0 + 11, Some(9))] {
        assert_eq!(
            s.audit_archive_target(AuditCutoff::BeforeTime(cutoff))
                .await
                .unwrap(),
            expected
        );
    }
}

#[tokio::test]
async fn vacuum_truncates_the_wal_even_before_the_last_connection_closes() {
    let db = TempDb::new();
    let store = mast_store::SqliteStore::connect(&db.url()).await.unwrap();
    store.append_audit_event(audit_event("live")).await.unwrap();
    store.vacuum_after_archive().await.unwrap();
    let wal = db.path.with_extension("db-wal");
    assert_eq!(wal.metadata().unwrap().len(), 0);
    store.close().await;
}

#[tokio::test]
async fn a_new_archive_cannot_hide_a_missing_checkpoint_event() {
    use sqlx::Connection;
    let db = TempDb::new();
    let store = mast_store::SqliteStore::connect(&db.url()).await.unwrap();
    let first = store
        .append_audit_event(audit_event("first"))
        .await
        .unwrap();
    let next = store.append_audit_event(audit_event("next")).await.unwrap();
    store.append_audit_event(audit_event("head")).await.unwrap();
    let checkpoint = AuditCheckpoint {
        seq: first.seq,
        event_hash: first.event_hash,
        archived_count: 1,
        archive_sha256: vec![1; 32],
        archived_at: T0,
        signature: None,
    };
    store
        .record_checkpoint_and_prune_audit(&checkpoint)
        .await
        .unwrap();

    let mut conn = sqlx::SqliteConnection::connect(&db.url()).await.unwrap();
    sqlx::query("DELETE FROM audit_events WHERE event_type = 'audit.archived'")
        .execute(&mut conn)
        .await
        .unwrap();
    let second = AuditCheckpoint {
        seq: next.seq,
        event_hash: next.event_hash,
        archive_sha256: vec![2; 32],
        ..checkpoint.clone()
    };
    assert!(
        store
            .record_checkpoint_and_prune_audit(&second)
            .await
            .is_err()
    );
    assert_eq!(
        store.latest_audit_checkpoint().await.unwrap(),
        Some(checkpoint)
    );
    assert_eq!(store.min_audit_seq().await.unwrap(), Some(2));
}

#[tokio::test]
async fn upgrading_a_pre_0009_database_preserves_the_sha512_audit_chain_and_binds_new_token_attribution()
 {
    use mast_store::{ApprovalRepo, AuditListFilter};
    use sqlx::Connection;
    use sqlx::sqlite::SqliteConnectOptions;

    let db = TempDb::new();
    let opts = SqliteConnectOptions::new()
        .filename(&db.path)
        .create_if_missing(true);
    let mut conn = sqlx::SqliteConnection::connect_with(&opts).await.unwrap();
    let mut pre_0009 = sqlx::migrate!("./migrations");
    let mut list = pre_0009.migrations.into_owned();
    list.retain(|m| m.version < 9);
    assert_eq!(list.len(), 8);
    pre_0009.migrations = std::borrow::Cow::Owned(list);
    pre_0009.run(&mut conn).await.unwrap();

    // Seed pre-0009 entity rows + an Approval Request without the 0009 columns.
    let (user_id, vault_id, service_id, agent_id, grant_id, approval_id) = (
        UserId::new(),
        VaultId::new(),
        ServiceId::new(),
        AgentId::new(),
        GrantId::new(),
        ApprovalRequestId::new(),
    );
    sqlx::query(
        "INSERT INTO users (id, username, display_name, role, created_at, updated_at) \
         VALUES (?, 'alice', 'Alice', 'admin', ?, ?)",
    )
    .bind(user_id.as_str())
    .bind(T0)
    .bind(T0)
    .execute(&mut conn)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO vaults (id, owner_user_id, slug, display_name, lock_policy, kek_version, created_at, updated_at) \
         VALUES (?, ?, 'personal', 'Personal', 'auto_unlock', 1, ?, ?)",
    )
    .bind(vault_id.as_str())
    .bind(user_id.as_str())
    .bind(T0)
    .bind(T0)
    .execute(&mut conn)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO services (id, vault_id, slug, display_name, service_kind, auth_mode, created_at, updated_at) \
         VALUES (?, ?, 'dns', 'DNS', 'mcp_remote', 'none', ?, ?)",
    )
    .bind(service_id.as_str())
    .bind(vault_id.as_str())
    .bind(T0)
    .bind(T0)
    .execute(&mut conn)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agents (id, owner_user_id, slug, display_name, created_at, updated_at) \
         VALUES (?, ?, 'workstation', 'Workstation', ?, ?)",
    )
    .bind(agent_id.as_str())
    .bind(user_id.as_str())
    .bind(T0)
    .bind(T0)
    .execute(&mut conn)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO grants (id, agent_id, service_id, granted_by_user_id, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(grant_id.as_str())
    .bind(agent_id.as_str())
    .bind(service_id.as_str())
    .bind(user_id.as_str())
    .bind(T0)
    .bind(T0)
    .execute(&mut conn)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO approval_requests (id, grant_id, agent_id, service_id, approver_user_id, \
             capability, call_hash, sanitized_args_json, status, expires_at, created_at) \
         VALUES (?, ?, ?, ?, ?, 'delete_dns', ?, '{}', 'pending', ?, ?)",
    )
    .bind(approval_id.as_str())
    .bind(grant_id.as_str())
    .bind(agent_id.as_str())
    .bind(service_id.as_str())
    .bind(user_id.as_str())
    .bind(vec![0x11_u8; 64])
    .bind(T0 + 60_000)
    .bind(T0)
    .execute(&mut conn)
    .await
    .unwrap();

    // Insert 2 pre-0009 hash-chained audit_events rows (before agent_token_* columns existed).
    let legacy_1 = audit_event("legacy.one");
    let hash_1 = compute_audit_event_hash(1, &AUDIT_GENESIS_PREV_HASH, &legacy_1);
    let legacy_2 = audit_event("legacy.two");
    let hash_2 = compute_audit_event_hash(2, &hash_1, &legacy_2);
    for (seq, ev, prev, hash) in [
        (
            1_i64,
            &legacy_1,
            AUDIT_GENESIS_PREV_HASH.as_slice(),
            hash_1.as_slice(),
        ),
        (2_i64, &legacy_2, hash_1.as_slice(), hash_2.as_slice()),
    ] {
        sqlx::query(
            "INSERT INTO audit_events (seq, id, occurred_at, event_type, actor_kind, actor_id, \
                 owner_user_id, vault_id, service_id, credential_id, capability, decision, reason, \
                 sanitized_meta_json, prev_hash, event_hash) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(seq)
        .bind(ev.id.as_str())
        .bind(ev.occurred_at)
        .bind(&ev.event_type)
        .bind(ev.actor_kind.as_str())
        .bind(&ev.actor_id)
        .bind(ev.owner_user_id.as_ref().map(|v| v.as_str()))
        .bind(ev.vault_id.as_ref().map(|v| v.as_str()))
        .bind(ev.service_id.as_ref().map(|v| v.as_str()))
        .bind(ev.credential_id.as_ref().map(|v| v.as_str()))
        .bind(&ev.capability)
        .bind(ev.decision.as_str())
        .bind(&ev.reason)
        .bind(&ev.sanitized_meta_json)
        .bind(prev)
        .bind(hash)
        .execute(&mut conn)
        .await
        .unwrap();
    }
    conn.close().await.unwrap();

    // Opening SqliteStore applies migration 0009_token_attribution.sql.
    let store = mast_store::SqliteStore::connect(&db.url()).await.unwrap();
    let migrated_approval = store
        .get_approval_request(&approval_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(migrated_approval.agent_token_id, None);
    assert_eq!(migrated_approval.agent_token_prefix, None);
    assert_eq!(migrated_approval.agent_token_label, None);

    let tok_id = AgentTokenId::new();
    let mut post_0009 = audit_event("mcp.tool_call");
    post_0009.actor_kind = ActorKind::Agent;
    post_0009.actor_id = Some(agent_id.to_string());
    post_0009.owner_user_id = Some(user_id.clone());
    post_0009.agent_token_id = Some(tok_id.clone());
    post_0009.agent_token_prefix = Some("aaaaaaaaaaaa".into());
    post_0009.agent_token_label = Some("codex".into());
    store.append_audit_event(post_0009).await.unwrap();

    let all = store.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].event_hash, hash_1);
    assert_eq!(all[1].event_hash, hash_2);
    assert_eq!(all[2].agent_token_id.as_ref(), Some(&tok_id));
    assert_eq!(all[2].agent_token_prefix.as_deref(), Some("aaaaaaaaaaaa"));
    assert_eq!(all[2].agent_token_label.as_deref(), Some("codex"));
    assert_valid_chain(&all);

    // Token filter + owner_user_id isolation at the repository seam.
    let matching = store
        .list_audit_events(&AuditListFilter {
            owner_user_id: Some(user_id),
            agent_token_id: Some(tok_id.clone()),
            limit: Some(50),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(matching.len(), 1);
    assert_eq!(matching[0].seq, 3);

    let other_user = store
        .list_audit_events(&AuditListFilter {
            owner_user_id: Some(UserId::new()),
            agent_token_id: Some(tok_id),
            limit: Some(50),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(other_user.is_empty());

    // Tampering with agent_token_label in SQLite invalidates the SHA-512 hash chain.
    let mut tamper_conn = sqlx::SqliteConnection::connect(&db.url()).await.unwrap();
    sqlx::query("UPDATE audit_events SET agent_token_label = 'forged' WHERE seq = 3")
        .execute(&mut tamper_conn)
        .await
        .unwrap();
    let tampered = store.list_all_audit_events_ordered().await.unwrap();
    let recomputed = compute_audit_event_hash(
        tampered[2].seq,
        &tampered[2].prev_hash,
        &NewAuditEvent {
            id: tampered[2].id.clone(),
            occurred_at: tampered[2].occurred_at,
            event_type: tampered[2].event_type.clone(),
            actor_kind: tampered[2].actor_kind,
            actor_id: tampered[2].actor_id.clone(),
            agent_token_id: tampered[2].agent_token_id.clone(),
            agent_token_prefix: tampered[2].agent_token_prefix.clone(),
            agent_token_label: tampered[2].agent_token_label.clone(),
            owner_user_id: tampered[2].owner_user_id.clone(),
            vault_id: tampered[2].vault_id.clone(),
            service_id: tampered[2].service_id.clone(),
            credential_id: tampered[2].credential_id.clone(),
            capability: tampered[2].capability.clone(),
            decision: tampered[2].decision,
            reason: tampered[2].reason.clone(),
            sanitized_meta_json: tampered[2].sanitized_meta_json.clone(),
        },
    );
    assert_ne!(tampered[2].event_hash, recomputed);
}

#[tokio::test]
async fn signed_live_and_archive_checkpoints_enforce_admin_rbac_and_prevent_unsigned_downgrade() {
    let s = store().await;
    let mut admin = user("admin");
    admin.role = UserRole::Admin;
    s.create_user(&admin).await.unwrap();
    let member = user("member");
    s.create_user(&member).await.unwrap();

    let first = s.append_audit_event(audit_event("first")).await.unwrap();

    let sig = AuditCheckpointSignature {
        suite_id: AuditSignatureSuiteId::Ed25519MlDsa65V1,
        key_id: "a".repeat(64),
        public_key: "mast-vk1-test".into(),
        signature: vec![0x55; 128],
        signed_at: T0,
    };
    let live_first = LiveAuditCheckpoint {
        seq: first.seq,
        event_hash: first.event_hash.clone(),
        signature: sig.clone(),
    };

    // Non-admin User is rejected under BEGIN IMMEDIATE, recording neither checkpoint nor event.
    let err = s
        .record_live_audit_checkpoint(Some(&member.id), &live_first)
        .await
        .unwrap_err();
    assert!(matches!(err, MastError::Forbidden(_)));
    assert!(s.latest_live_audit_checkpoint().await.unwrap().is_none());
    assert_eq!(s.list_all_audit_events_ordered().await.unwrap().len(), 1);

    // Mismatched event_hash is rejected for both Admin and offline calls.
    let bad_hash = LiveAuditCheckpoint {
        seq: first.seq,
        event_hash: vec![0; 64],
        signature: sig.clone(),
    };
    assert!(matches!(
        s.record_live_audit_checkpoint(Some(&admin.id), &bad_hash)
            .await,
        Err(MastError::Conflict(_))
    ));
    assert!(matches!(
        s.record_live_audit_checkpoint(None, &bad_hash).await,
        Err(MastError::Conflict(_))
    ));

    // Fresh-head Admin checkpoint succeeds and atomically appends `audit.checkpoint_signed` at `seq + 1` (seq 2).
    s.record_live_audit_checkpoint(Some(&admin.id), &live_first)
        .await
        .unwrap();
    let post_admin_events = s.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(post_admin_events.len(), 2);
    let second = post_admin_events[1].clone();
    assert_eq!(second.seq, first.seq + 1);
    assert_eq!(second.event_type, "audit.checkpoint_signed");
    assert_eq!(second.actor_kind, ActorKind::User);
    assert_eq!(second.actor_id.as_deref(), Some(admin.id.as_str()));
    let signed_meta: serde_json::Value = serde_json::from_str(&second.sanitized_meta_json).unwrap();
    assert_eq!(signed_meta["seq"], first.seq);
    assert_eq!(signed_meta["key_id"], sig.key_id);

    // Re-submitting an Admin checkpoint at `first.seq` or overwriting offline with a conflicting key MUST fail with Conflict.
    assert!(matches!(
        s.record_live_audit_checkpoint(Some(&admin.id), &live_first)
            .await,
        Err(MastError::Conflict(_))
    ));
    let mut conflicting_sig = live_first.clone();
    conflicting_sig.signature.key_id = "b".repeat(64);
    assert!(matches!(
        s.record_live_audit_checkpoint(None, &conflicting_sig).await,
        Err(MastError::Conflict(_))
    ));

    // Append `third` (seq 3) and `fourth` (seq 4); a stale-head Admin checkpoint targeting `third.seq`
    // (after `fourth` has already committed) MUST return Conflict and record neither checkpoint nor Audit Event!
    let third = s.append_audit_event(audit_event("third")).await.unwrap();
    let fourth = s.append_audit_event(audit_event("fourth")).await.unwrap();
    let live_third = LiveAuditCheckpoint {
        seq: third.seq,
        event_hash: third.event_hash.clone(),
        signature: sig.clone(),
    };
    assert!(matches!(
        s.record_live_audit_checkpoint(Some(&admin.id), &live_third)
            .await,
        Err(MastError::Conflict(_))
    ));
    assert_eq!(
        s.latest_live_audit_checkpoint().await.unwrap().unwrap().seq,
        first.seq
    );
    assert_eq!(s.list_all_audit_events_ordered().await.unwrap().len(), 4);

    // Offline (`actor = None`) checkpointing on an existing live event appends no trailing event and is idempotent on identical data.
    s.record_live_audit_checkpoint(None, &live_third)
        .await
        .unwrap();
    s.record_live_audit_checkpoint(None, &live_third)
        .await
        .unwrap();
    assert_eq!(s.list_all_audit_events_ordered().await.unwrap().len(), 4);
    assert_eq!(
        s.latest_live_audit_checkpoint().await.unwrap().unwrap().seq,
        third.seq
    );

    // An unsigned archive checkpoint covering `seq <= 2` must NOT supersede a signed live checkpoint!
    let unsigned_archive = AuditCheckpoint {
        seq: second.seq,
        event_hash: second.event_hash.clone(),
        archived_count: 2,
        archive_sha256: vec![9; 32],
        archived_at: T0,
        signature: None,
    };
    assert!(
        s.record_checkpoint_and_prune_audit(&unsigned_archive)
            .await
            .is_err()
    );

    // An archive checkpoint signed by a DIFFERENT key than a covered live checkpoint MUST fail with Conflict!
    let mut wrong_key_sig = sig.clone();
    wrong_key_sig.key_id = "c".repeat(64);
    let wrong_key_archive = AuditCheckpoint {
        signature: Some(wrong_key_sig),
        ..unsigned_archive.clone()
    };
    assert!(matches!(
        s.record_checkpoint_and_prune_audit(&wrong_key_archive)
            .await,
        Err(MastError::Conflict(_))
    ));

    // A signed archive checkpoint with matching key covering `seq <= 2` succeeds, prunes `live_first`, and keeps `live_third`.
    let signed_archive = AuditCheckpoint {
        signature: Some(sig.clone()),
        ..unsigned_archive
    };
    assert_eq!(
        s.record_checkpoint_and_prune_audit(&signed_archive)
            .await
            .unwrap(),
        2
    );
    let second_archive = AuditCheckpoint {
        seq: fourth.seq,
        event_hash: fourth.event_hash,
        archived_count: 2,
        archive_sha256: vec![8; 32],
        archived_at: T0 + 1,
        signature: Some(sig),
    };
    assert_eq!(
        s.record_checkpoint_and_prune_audit(&second_archive)
            .await
            .unwrap(),
        2
    );
    let snapshot = s.audit_snapshot().await.unwrap();
    assert_eq!(snapshot.archive_checkpoints().len(), 2);
    assert_eq!(snapshot.archive_checkpoints()[0].seq, second.seq);
    assert_eq!(snapshot.archive_checkpoints()[1].seq, fourth.seq);
    assert_eq!(snapshot.checkpoint().unwrap().seq, fourth.seq);
    assert!(snapshot.live_checkpoints().is_empty());
}

#[tokio::test]
async fn pruning_refuses_to_delete_a_covered_live_checkpoint_that_contradicts_stored_events() {
    use mast_store::AuditTestSupport;

    let s = store().await;
    let first = s.append_audit_event(audit_event("first")).await.unwrap();
    let second = s.append_audit_event(audit_event("second")).await.unwrap();
    s.append_audit_event(audit_event("third")).await.unwrap();

    let sig = AuditCheckpointSignature {
        suite_id: AuditSignatureSuiteId::Ed25519MlDsa65V1,
        key_id: "d".repeat(64),
        public_key: "mast-vk1-test".into(),
        signature: vec![0x77; 128],
        signed_at: T0,
    };
    // Simulate a live checkpoint at seq 1 whose event_hash no longer matches audit_events[1].
    s.overwrite_live_checkpoint(&LiveAuditCheckpoint {
        seq: first.seq,
        event_hash: vec![0xee; 64],
        signature: sig.clone(),
    })
    .await
    .unwrap();

    let archive = AuditCheckpoint {
        seq: second.seq,
        event_hash: second.event_hash,
        archived_count: 2,
        archive_sha256: vec![4; 32],
        archived_at: T0,
        signature: Some(sig),
    };
    assert!(matches!(
        s.record_checkpoint_and_prune_audit(&archive).await,
        Err(MastError::Conflict(_))
    ));
    // Evidence at seq 1 was NOT deleted or pruned!
    assert_eq!(
        s.latest_live_audit_checkpoint().await.unwrap().unwrap().seq,
        first.seq
    );
    assert_eq!(s.min_audit_seq().await.unwrap(), Some(1));
}
