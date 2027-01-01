//! Race-safety of `BEGIN IMMEDIATE` paths, on both the in-memory pool and a
//! real file-backed WAL database with multiple pooled connections.

mod common;

use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use common::*;
use mast_core::*;
use mast_store::*;

async fn concurrent_audit_appends(s: SqliteStore) {
    let s = Arc::new(s);
    let tasks: Vec<_> = (0..20)
        .map(|i| {
            let s = Arc::clone(&s);
            tokio::spawn(async move {
                s.append_audit_event(audit_event(&format!("task-{i}")))
                    .await
                    .unwrap()
                    .seq
            })
        })
        .collect();
    let mut seqs = Vec::new();
    for t in tasks {
        seqs.push(t.await.unwrap());
    }
    seqs.sort_unstable();
    assert_eq!(seqs, (1..=20).collect::<Vec<i64>>());

    let chain = s.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(chain.len(), 20);
    assert_valid_chain(&chain);
}

async fn concurrent_single_use_lease(s: SqliteStore) {
    let f = fixture(&s, "alice").await;
    let call_hash = compute_call_hash(
        f.agent.id.as_str(),
        f.service.id.as_str(),
        "delete_dns",
        &serde_json::json!({"zone": "example.com"}),
    );
    let req = approval(&f.grant, &f.user.id, call_hash.clone());
    s.create_approval_request(&req, f.service.upstream_url.as_deref())
        .await
        .unwrap();
    s.create_lease(
        &EphemeralLease {
            id: LeaseId::new(),
            approval_request_id: req.id.clone(),
            grant_id: f.grant.id.clone(),
            capability: "delete_dns".to_string(),
            call_hash: Some(call_hash.clone()),
            remaining_uses: Some(1),
            expires_at: FAR_FUTURE,
            revoked_at: None,
            created_at: T0,
        },
        f.service.upstream_url.as_deref(),
    )
    .await
    .unwrap();

    let s = Arc::new(s);
    let call_hash = Arc::new(call_hash);
    let tasks: Vec<_> = (0..10)
        .map(|_| {
            let s = Arc::clone(&s);
            let grant = f.grant.clone();
            let call_hash = Arc::clone(&call_hash);
            tokio::spawn(async move { claim_any(&s, &grant, "delete_dns", &call_hash, T0).await })
        })
        .collect();
    let mut wins = 0;
    for t in tasks {
        if t.await.unwrap().is_some() {
            wins += 1;
        }
    }
    assert_eq!(wins, 1, "exactly one consumer may win a single-use lease");
    assert!(
        s.list_active_leases(&f.grant.id, "delete_dns", T0)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_audit_appends_in_memory() {
    concurrent_audit_appends(store().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_audit_appends_file_wal() {
    let db = TempDb::new();
    concurrent_audit_appends(SqliteStore::connect(&db.url()).await.unwrap()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_single_use_lease_in_memory() {
    concurrent_single_use_lease(store().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_single_use_lease_file_wal() {
    let db = TempDb::new();
    concurrent_single_use_lease(SqliteStore::connect(&db.url()).await.unwrap()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_oauth_consume_returns_flow_once() {
    let db = TempDb::new();
    let s = SqliteStore::connect(&db.url()).await.unwrap();
    let f = fixture(&s, "alice").await;
    let now = now_ms();
    s.create_oauth_flow(&OAuthPendingFlow {
        state: "race".to_string(),
        service_id: f.service.id.clone(),
        initiated_by_user: f.user.id.clone(),
        pkce_verifier_enc: vec![1; 32],
        redirect_uri: "https://mast.example.com/cb".to_string(),
        issuer: None,
        token_endpoint: "https://auth.example.com/token".to_string(),
        client_id: "c".to_string(),
        client_secret_enc: None,
        expires_at: now + 600_000,
        created_at: now,
    })
    .await
    .unwrap();
    let s = Arc::new(s);
    let tasks: Vec<_> = (0..10)
        .map(|_| {
            let s = Arc::clone(&s);
            tokio::spawn(async move { s.consume_oauth_flow("race").await.unwrap() })
        })
        .collect();
    let mut wins = 0;
    for t in tasks {
        if t.await.unwrap().is_some() {
            wins += 1;
        }
    }
    assert_eq!(wins, 1);
}

/// A client can disconnect while its handler waits for `BEGIN IMMEDIATE`, or for any later step
/// of a write. Whenever that happens, the abandoned transaction must not keep the write lock, and
/// it is stored either completely or not at all.
async fn abandoned_writes_release_the_lock(s: SqliteStore) {
    let (mut finished, mut stored_unseen) = (0, 0);
    let mut stored = 0;
    for round in 0..1_500_u32 {
        // Busy polling reaches every await point; each round gives up after a few more polls.
        let mut polls_left = round % 300;
        let mut write = Box::pin(s.append_audit_event(audit_event("abandoned")));
        let result = std::future::poll_fn(|cx| {
            if polls_left == 0 {
                return Poll::Ready(None);
            }
            polls_left -= 1;
            if let Poll::Ready(result) = write.as_mut().poll(cx) {
                return Poll::Ready(Some(result));
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await;
        drop(write);
        let next = tokio::time::timeout(
            Duration::from_secs(10),
            s.append_audit_event(audit_event("next")),
        )
        .await
        .unwrap_or_else(|_| panic!("round {round}: the write lock was never released"))
        .unwrap_or_else(|error| panic!("round {round}: {error}"));
        // The next event's number tells whether the abandoned one was stored.
        let was_stored = next.seq == stored + 2;
        assert!(was_stored || next.seq == stored + 1, "round {round}");
        match result {
            Some(result) => {
                let event = result.unwrap_or_else(|error| panic!("round {round}: {error}"));
                assert_eq!((event.seq, was_stored), (stored + 1, true), "round {round}");
                finished += 1;
            }
            None => stored_unseen += i64::from(was_stored),
        }
        stored = next.seq;
    }
    assert!(
        finished > 0 && finished < 1_500,
        "{finished} writes finished"
    );
    let events = s.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(events.len() as i64, 1_500 + finished + stored_unseen);
    assert_valid_chain(&events);
}

/// The first poll cannot get past `BEGIN IMMEDIATE`, so dropping the write then stores nothing.
#[tokio::test]
async fn a_write_dropped_after_its_first_poll_is_not_stored() {
    let s = store().await;
    let mut write = Box::pin(s.append_audit_event(audit_event("abandoned")));
    let first = std::future::poll_fn(|cx| Poll::Ready(write.as_mut().poll(cx))).await;
    assert!(first.is_pending());
    drop(write);
    let next = s.append_audit_event(audit_event("next")).await.unwrap();
    assert_eq!(next.seq, 1);
}

#[tokio::test]
async fn abandoned_writes_release_the_lock_in_memory() {
    abandoned_writes_release_the_lock(store().await).await;
}

#[tokio::test]
async fn abandoned_writes_release_the_lock_on_file_backed_wal() {
    let db = TempDb::new();
    abandoned_writes_release_the_lock(SqliteStore::connect(&db.url()).await.unwrap()).await;
}

/// An edit that moves a Service deletes what is bound to it. A snapshot has the Service before
/// that with all of it, or the Service after that with nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edit_snapshot_never_mixes_two_states_of_a_service() {
    const MOVED: &str = "https://moved.example.com/mcp";
    let db = TempDb::new();
    let s = SqliteStore::connect(&db.url()).await.unwrap();
    let f = fixture(&s, "alice").await;
    let (mut before, mut after) = (0, 0);
    for round in 0..40 {
        let service = service(&f.service.vault_id, &format!("s{round}"));
        s.create_service(&service).await.unwrap();
        for kind in [CredentialKind::Oauth21Client, CredentialKind::Oauth21Tokens] {
            let stored = Credential {
                id: CredentialId::new(),
                vault_id: service.vault_id.clone(),
                service_id: service.id.clone(),
                credential_kind: kind,
                suite_id: CryptoSuiteId::XChaCha20Poly1305V1,
                key_version: 1,
                wrapped_dek: vec![1],
                ciphertext: vec![2],
                expires_at: None,
                created_at: T0,
                updated_at: T0,
            };
            let url = service.upstream_url.as_deref();
            s.upsert_credential(&stored, url).await.unwrap();
        }
        let readers: Vec<_> = (0..3)
            .map(|_| {
                let (s, id) = (s.clone(), service.id.clone());
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    loop {
                        let found = s.service_edit_snapshot(&id, now_ms()).await;
                        let found = found.unwrap().unwrap();
                        let moved = found.service.upstream_url.as_deref() == Some(MOVED);
                        seen.push((
                            moved,
                            found.credential_kinds.len(),
                            found.oauth_client.is_some(),
                        ));
                        if moved {
                            return seen;
                        }
                    }
                })
            })
            .collect();
        tokio::task::yield_now().await;
        let mut moved = service.clone();
        moved.upstream_url = Some(MOVED.into());
        s.apply_service_patch(ServicePatch {
            actor: f.user.id.clone(),
            requires_admin: false,
            expected_service_revision: Some(service_revision(&service)),
            service: moved,
            invalidation: CredentialInvalidation::All,
            clear_oauth_flows: true,
            expire_approvals_and_leases: true,
            clear_discovered_tools: true,
            replacement_credential: None,
            audit_event: audit_event("patched"),
        })
        .await
        .unwrap();
        for reader in readers {
            for seen in reader.await.unwrap() {
                match seen {
                    (false, 2, true) => before += 1,
                    (true, 0, false) => after += 1,
                    mixed => panic!("(moved, kinds, client) = {mixed:?}"),
                }
            }
        }
    }
    assert!(before > 0 && after > 0, "{before} before, {after} after");
}

fn oauth_token(f: &Fixture, n: u8) -> (AgentToken, InboundOAuthCode) {
    let token = AgentToken {
        id: AgentTokenId::new(),
        agent_id: f.agent.id.clone(),
        label: "oauth:App".into(),
        token_prefix: format!("mast_ag_{n:04}"),
        token_hash: vec![n; 64],
        expires_at: Some(FAR_FUTURE),
        revoked_at: None,
        last_used_at: None,
        created_at: T0,
    };
    let code = InboundOAuthCode {
        code_hash: vec![n; 32],
        client_id: "client".into(),
        client_name: "App".into(),
        agent_id: f.agent.id.clone(),
        user_id: f.user.id.clone(),
        redirect_uri: "https://app.example.test/cb".into(),
        code_challenge: "c".into(),
        expires_at: FAR_FUTURE,
        created_at: T0,
    };
    (token, code)
}

/// The numbers of the events of `event_type`.
async fn seqs(s: &SqliteStore, event_type: &str) -> Vec<i64> {
    let events = s.list_all_audit_events_ordered().await.unwrap();
    assert_valid_chain(&events);
    let events = events.iter().filter(|e| e.event_type == event_type);
    events.map(|event| event.seq).collect()
}

/// The issuance starts while both are still enabled as far as it can read, and waits for the
/// write lock of whoever disables one.
#[tokio::test]
async fn no_token_is_issued_once_a_disable_that_was_first_to_write_commits() {
    for (disabled, issues) in [
        (Some("users"), false),
        (Some("agents"), false),
        (None, true),
    ] {
        let db = TempDb::new();
        let s = SqliteStore::connect(&db.url()).await.unwrap();
        let raw = sqlx::SqlitePool::connect(&db.url()).await.unwrap();
        let f = fixture(&s, "alice").await;
        let (token, code) = oauth_token(&f, 1);
        let mut writer = raw.begin_with("BEGIN IMMEDIATE").await.unwrap();
        if let Some(table) = disabled {
            sqlx::query(&format!("UPDATE {table} SET disabled_at = 1"))
                .execute(&mut *writer)
                .await
                .unwrap();
        }
        let mut issue = Box::pin(s.issue_agent_token_if_enabled(&token, &code));
        let waited = tokio::time::timeout(Duration::from_millis(100), &mut issue).await;
        assert!(waited.is_err(), "it has to wait for the write lock");
        writer.commit().await.unwrap();

        assert_eq!(issue.await.unwrap(), issues, "{disabled:?}");
        let stored = s.list_tokens_for_agent(&f.agent.id).await.unwrap();
        assert_eq!(stored.len(), usize::from(issues), "{disabled:?}");
        let issued = seqs(&s, "oauth.inbound_token_issued").await;
        assert_eq!(issued.len(), usize::from(issues), "{disabled:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_issuance_that_races_a_disable_comes_before_it_or_stores_nothing() {
    for round in 0..20 {
        let db = TempDb::new();
        let s = SqliteStore::connect(&db.url()).await.unwrap();
        let f = fixture(&s, "alice").await;
        let tokens: Vec<_> = (0..4).map(|n| oauth_token(&f, n)).collect();
        let issuers: Vec<_> = tokens
            .into_iter()
            .map(|(token, code)| {
                let s = s.clone();
                tokio::spawn(async move {
                    let issued = s.issue_agent_token_if_enabled(&token, &code).await;
                    issued.unwrap()
                })
            })
            .collect();
        let patch = AdminUserPatch {
            disabled: Some(true),
            ..Default::default()
        };
        let admin = User {
            role: UserRole::Admin,
            ..user("root")
        };
        s.create_user(&admin).await.unwrap();
        s.admin_update_user(&f.user.id, &admin.id, patch, T0)
            .await
            .unwrap();
        let mut issued = 0;
        for issuer in issuers {
            issued += usize::from(issuer.await.unwrap());
        }
        let stored = s.list_tokens_for_agent(&f.agent.id).await.unwrap();
        assert_eq!(stored.len(), issued, "round {round}");
        let events = seqs(&s, "oauth.inbound_token_issued").await;
        assert_eq!(events.len(), issued, "round {round}");
        let disabled = seqs(&s, "user.updated").await[0];
        assert!(events.iter().all(|seq| *seq < disabled), "round {round}");
    }
}
