//! Single-use quick-action tokens and atomic account password changes.

mod common;

use common::*;
use mast_core::*;
use mast_store::*;

fn token(
    request: &ApprovalRequest,
    user: &UserId,
    action: QuickDecisionAction,
    hash: u8,
) -> ApprovalActionToken {
    ApprovalActionToken {
        id: ApprovalActionTokenId::new(),
        token_hash: vec![hash; 64],
        approval_request_id: request.id.clone(),
        user_id: user.clone(),
        action,
        call_hash: request.call_hash.clone(),
        expires_at: T0 + 1_000,
        used_at: None,
        created_at: T0,
    }
}

/// A pending request with an `approve_once` token (hash 1) and a `deny` token (hash 2).
async fn request_with_tokens(s: &SqliteStore, f: &Fixture) -> ApprovalRequest {
    let request = approval(&f.grant, &f.user.id, vec![9; 64]);
    s.create_approval_request(&request, f.service.upstream_url.as_deref())
        .await
        .unwrap();
    for (action, hash) in [
        (QuickDecisionAction::ApproveOnce, 1),
        (QuickDecisionAction::Deny, 2),
    ] {
        assert!(create(s, &token(&request, &f.user.id, action, hash)).await);
    }
    request
}

async fn create(s: &SqliteStore, token: &ApprovalActionToken) -> bool {
    s.create_approval_action_token(token).await.unwrap()
}

async fn consume(s: &SqliteStore, hash: u8, now: i64) -> Option<ApprovalActionToken> {
    s.consume_approval_action_token(&[hash; 64], now)
        .await
        .unwrap()
}

#[tokio::test]
async fn action_tokens_are_single_use_even_under_concurrency() {
    let db = TempDb::new();
    let s = SqliteStore::connect(&db.url()).await.unwrap();
    let f = fixture(&s, "alice").await;
    let request = request_with_tokens(&s, &f).await;

    assert!(consume(&s, 77, T0).await.is_none(), "unknown token");
    let attempts = (0..8).map(|_| {
        let s = s.clone();
        tokio::spawn(async move { consume(&s, 1, T0 + 5).await })
    });
    let mut won = Vec::new();
    for attempt in attempts.collect::<Vec<_>>() {
        won.extend(attempt.await.unwrap());
    }
    assert_eq!(won.len(), 1);
    assert_eq!(won[0].action, QuickDecisionAction::ApproveOnce);
    assert_eq!(won[0].approval_request_id, request.id);
    assert_eq!(won[0].call_hash, request.call_hash);
    assert_eq!(won[0].used_at, Some(T0 + 5));
    assert!(
        consume(&s, 2, T0 + 5).await.is_some(),
        "sibling is separate"
    );
}

#[tokio::test]
async fn tokens_are_only_made_for_requests_that_are_still_pending() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let request = request_with_tokens(&s, &f).await;
    let late = |change: &dyn Fn(&mut ApprovalActionToken)| {
        let mut token = token(&request, &f.user.id, QuickDecisionAction::Deny, 3);
        change(&mut token);
        token
    };
    assert!(!create(&s, &late(&|t| t.call_hash = vec![8; 64])).await);
    assert!(!create(&s, &late(&|t| t.created_at = FAR_FUTURE)).await);
    // Expired by now, whatever the minting code thought the time was.
    let mut lapsed = approval(&f.grant, &f.user.id, vec![9; 64]);
    lapsed.expires_at = now_ms() - 1;
    s.create_approval_request(&lapsed, f.service.upstream_url.as_deref())
        .await
        .unwrap();
    assert!(!create(&s, &late(&|t| t.approval_request_id = lapsed.id.clone())).await);
    assert!(create(&s, &late(&|t| t.token_hash = vec![4; 64])).await);
    s.decide_approval_request(deny(&request, &f.user.id, T0 + 1))
        .await
        .unwrap()
        .unwrap();
    assert!(!create(&s, &late(&|_| ())).await);
    assert!(consume(&s, 3, T0 + 2).await.is_none());
}

#[tokio::test]
async fn expired_action_tokens_are_refused_and_purged() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    request_with_tokens(&s, &f).await;
    assert!(consume(&s, 1, T0 + 1_000).await.is_none());
    assert_eq!(
        s.purge_expired_approval_action_tokens(T0 + 999)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        s.purge_expired_approval_action_tokens(T0 + 1_000)
            .await
            .unwrap(),
        2
    );
    assert!(consume(&s, 2, T0).await.is_none());
}

#[tokio::test]
async fn invalidation_and_any_decision_spend_every_token_of_that_request_only() {
    let s = store().await;
    let f = fixture(&s, "alice").await;
    let first = request_with_tokens(&s, &f).await;
    let other = approval(&f.grant, &f.user.id, vec![8; 64]);
    s.create_approval_request(&other, f.service.upstream_url.as_deref())
        .await
        .unwrap();
    for hash in [3, 4] {
        assert!(
            create(
                &s,
                &token(&other, &f.user.id, QuickDecisionAction::Deny, hash)
            )
            .await
        );
    }

    s.invalidate_approval_action_tokens(&first.id, T0)
        .await
        .unwrap();
    assert!(consume(&s, 1, T0).await.is_none());
    assert!(consume(&s, 2, T0).await.is_none());
    assert!(
        consume(&s, 3, T0).await.is_some(),
        "other request untouched"
    );

    let decided = s
        .decide_approval_request(deny(&other, &f.user.id, T0))
        .await
        .unwrap();
    assert!(decided.is_some());
    assert!(consume(&s, 4, T0).await.is_none(), "decision spends it");
}

fn session(user: &User, hash: u8) -> UserSession {
    UserSession {
        id: SessionId::new(),
        user_id: user.id.clone(),
        token_hash: vec![hash; 64],
        step_up_at: None,
        step_up_method: None,
        expires_at: FAR_FUTURE,
        created_at: T0,
    }
}

async fn live_sessions(s: &SqliteStore, hashes: &[u8]) -> Vec<u8> {
    let mut live = Vec::new();
    for hash in hashes {
        if s.get_session_by_hash(&[*hash; 64], T0)
            .await
            .unwrap()
            .is_some()
        {
            live.push(*hash);
        }
    }
    live
}

fn pq_key(user: &User, sealed: u8) -> UserPqKey {
    UserPqKey {
        user_id: user.id.clone(),
        key_version: 1,
        suite_id: CryptoSuiteId::MlKem768X25519XChaCha20Poly1305V1,
        public_key: "pub".into(),
        kdf_params_json: "{}".into(),
        encrypted_secret_key: vec![sealed; 8],
        created_at: T0,
        updated_at: T0,
    }
}

fn change(user: &User, previous: Option<UserPqKey>, keep: &UserSession) -> PasswordChange {
    PasswordChange {
        user: user.clone(),
        new_password_hash: "new-hash".into(),
        previous_pq_key: previous,
        new_pq_key: pq_key(user, 2),
        keep_session: keep.id.clone(),
        audit_event: audit_event("password changed"),
        now_ms: T0 + 1,
    }
}

#[tokio::test]
async fn delete_other_sessions_keeps_the_callers_session_and_other_users() {
    let s = store().await;
    let (alice, bob) = (user("alice"), user("bob"));
    s.create_user(&alice).await.unwrap();
    s.create_user(&bob).await.unwrap();
    let mine = session(&alice, 1);
    for row in [
        &mine,
        &session(&alice, 2),
        &session(&alice, 3),
        &session(&bob, 4),
    ] {
        s.create_session(row).await.unwrap();
    }
    assert_eq!(
        s.delete_other_sessions_for_user(&alice.id, &mine.id)
            .await
            .unwrap(),
        2
    );
    assert_eq!(live_sessions(&s, &[1, 2, 3, 4]).await, [1, 4]);
}

#[tokio::test]
async fn password_change_replaces_hash_and_pq_key_and_revokes_other_sessions() {
    let s = store().await;
    let alice = user("alice");
    s.create_user(&alice).await.unwrap();
    s.upsert_user_pq_key(&pq_key(&alice, 1)).await.unwrap();
    let mine = session(&alice, 1);
    s.create_session(&mine).await.unwrap();
    s.create_session(&session(&alice, 2)).await.unwrap();

    s.update_user_password_and_pq_key(change(&alice, Some(pq_key(&alice, 1)), &mine))
        .await
        .unwrap();
    let row = s.get_user_by_id(&alice.id).await.unwrap().unwrap();
    assert_eq!(row.password_hash.as_deref(), Some("new-hash"));
    let key = s.get_user_pq_key(&alice.id).await.unwrap().unwrap();
    assert_eq!(key.encrypted_secret_key, vec![2; 8]);
    assert_eq!(live_sessions(&s, &[1, 2]).await, [1]);
    assert_eq!(s.list_all_audit_events_ordered().await.unwrap().len(), 1);
}

#[tokio::test]
async fn password_change_from_a_stale_read_changes_nothing() {
    let s = store().await;
    let alice = user("alice");
    s.create_user(&alice).await.unwrap();
    s.upsert_user_pq_key(&pq_key(&alice, 1)).await.unwrap();
    let mine = session(&alice, 1);
    s.create_session(&mine).await.unwrap();
    s.create_session(&session(&alice, 2)).await.unwrap();

    let mut stale_user = alice.clone();
    stale_user.password_hash = Some("an older hash".into());
    for stale in [
        change(&stale_user, Some(pq_key(&alice, 1)), &mine),
        // A key created since the read must never be replaced: Vaults are wrapped to it.
        change(&alice, None, &mine),
        change(&alice, Some(pq_key(&alice, 7)), &mine),
    ] {
        let err = s.update_user_password_and_pq_key(stale).await.unwrap_err();
        assert!(matches!(err, MastError::Conflict(_)), "{err:?}");
    }
    let row = s.get_user_by_id(&alice.id).await.unwrap().unwrap();
    assert_eq!(row.password_hash, alice.password_hash);
    let key = s.get_user_pq_key(&alice.id).await.unwrap().unwrap();
    assert_eq!(key.encrypted_secret_key, vec![1; 8]);
    assert_eq!(live_sessions(&s, &[1, 2]).await, [1, 2]);
    assert!(s.list_all_audit_events_ordered().await.unwrap().is_empty());
}

#[tokio::test]
async fn session_creation_requires_matching_password_and_pq_backfill_is_idempotent() {
    let s = store().await;
    let alice = user("alice");
    s.create_user(&alice).await.unwrap();
    let initial_key = pq_key(&alice, 1);
    assert!(s.insert_user_pq_key_if_absent(&initial_key).await.unwrap());
    // A second concurrent backfill must never overwrite an existing keypair.
    assert!(
        !s.insert_user_pq_key_if_absent(&pq_key(&alice, 9))
            .await
            .unwrap()
    );
    assert_eq!(
        s.get_user_pq_key(&alice.id)
            .await
            .unwrap()
            .unwrap()
            .encrypted_secret_key,
        vec![1; 8]
    );

    let password = LoginProof::Password {
        hash: alice.password_hash.as_deref().unwrap(),
    };
    let login = |hash| UserSession {
        step_up_method: Some("password".into()),
        ..session(&alice, hash)
    };
    let mine = login(1);
    assert!(
        s.create_session_with_proof(&mine, &password, vec![])
            .await
            .unwrap()
    );
    s.update_user_password_and_pq_key(change(&alice, Some(initial_key), &mine))
        .await
        .unwrap();

    // A login that verified the old password before the change must not mint a live session.
    assert!(
        !s.create_session_with_proof(&login(2), &password, vec![])
            .await
            .unwrap()
    );
    assert_eq!(live_sessions(&s, &[1, 2]).await, [1]);
}
