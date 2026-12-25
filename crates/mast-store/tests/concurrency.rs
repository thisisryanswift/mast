//! Race-safety of `BEGIN IMMEDIATE` paths, on both the in-memory pool and a
//! real file-backed WAL database with multiple pooled connections.

mod common;

use std::sync::Arc;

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
            expires_at: T0 + 60_000,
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
            let grant_id = f.grant.id.clone();
            let call_hash = Arc::clone(&call_hash);
            tokio::spawn(async move {
                s.try_consume_matching_lease(&grant_id, "delete_dns", &call_hash, T0)
                    .await
                    .unwrap()
            })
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
