//! What a password login answers when the User changes after the password was read, and
//! before the session exists.

use std::time::Duration;

use mast_core::*;
use mast_store::{PasswordChange, UserPqKeyRepo, UserRepo};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

mod common;
use common::{Harness, PASSWORD, Reply};

/// Runs `test` with a single thread for blocking work, which [`login_during`] keeps busy.
fn with_one_blocking_thread(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(test);
}

/// Logs in with the right password, making `change` after the login has read the User and
/// before it verifies the password, which needs the blocking thread.
async fn login_during(h: &Harness, change: impl AsyncFnOnce(User)) -> Reply {
    let (release, released) = std::sync::mpsc::channel::<()>();
    let blocker = tokio::task::spawn_blocking(move || released.recv());
    let kdfs = &h.state.kdf_semaphore;
    let idle = kdfs.available_permits();
    let body = json!({ "username": "alice", "password": PASSWORD });
    let login = h.req_with_cookie(Method::POST, "/auth/login", Some(body), None);
    let change = async {
        // The login takes a permit once it has read the User.
        while kdfs.available_permits() == idle {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let user = h.state.store.get_user_by_username("alice").await;
        change(user.unwrap().unwrap()).await;
        assert_eq!(kdfs.available_permits(), idle - 1, "still verifying");
        release.send(()).unwrap();
    };
    let deadline = Duration::from_secs(30);
    let both = async { tokio::join!(login, change).0 };
    let reply = tokio::time::timeout(deadline, both).await.unwrap();
    blocker.await.unwrap().unwrap();
    reply
}

/// The reasons of the denied logins in the audit log.
async fn denials(h: &mut Harness) -> Vec<Value> {
    let audit = h.req(Method::GET, "/audit", None).await;
    let events = audit.body["events"].as_array().unwrap();
    events
        .iter()
        .filter(|event| event["event_type"] == "auth.denied")
        .map(|event| event["reason"].clone())
        .collect()
}

fn assert_refused(reply: &Reply) {
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        reply.body,
        json!({ "error": {
            "code": "unauthorized",
            "message": "Invalid username or password",
            "details": {},
        }})
    );
    assert!(common::extract_session_cookie(&reply.headers).is_none());
}

#[test]
fn a_password_login_overtaken_by_a_password_change_is_a_wrong_password() {
    with_one_blocking_thread(async {
        let mut h = Harness::start().await;
        h.setup_admin().await;
        let unchanged = login_during(&h, async |_| {}).await;
        assert_eq!(unchanged.status, StatusCode::OK, "{:?}", unchanged.body);
        assert!(denials(&mut h).await.is_empty());

        let store = h.state.store.clone();
        let token = h.cookie.as_deref().unwrap().split_once('=').unwrap().1;
        let hash = mast_server::auth::hash_token(token);
        let mine = store.get_session_by_hash(&hash, now_ms()).await;
        let mine = mine.unwrap().unwrap();
        let refused = login_during(&h, async |user| {
            let key = store.get_user_pq_key(&user.id).await.unwrap().unwrap();
            let change = PasswordChange {
                new_password_hash: "another hash".into(),
                previous_pq_key: Some(key.clone()),
                new_pq_key: key,
                keep_session: mine.id,
                audit_event: NewAuditEvent {
                    id: AuditEventId::new(),
                    occurred_at: now_ms(),
                    event_type: "auth.password_changed".into(),
                    actor_kind: ActorKind::User,
                    actor_id: Some(user.id.to_string()),
                    owner_user_id: Some(user.id.clone()),
                    vault_id: None,
                    service_id: None,
                    credential_id: None,
                    capability: None,
                    decision: AuditDecision::Info,
                    reason: "test".into(),
                    sanitized_meta_json: "{}".into(),
                    agent_token_id: None,
                    agent_token_prefix: None,
                    agent_token_label: None,
                },
                now_ms: now_ms(),
                user,
            };
            store.update_user_password_and_pq_key(change).await.unwrap();
        })
        .await;
        assert_refused(&refused);
        assert_eq!(denials(&mut h).await, ["invalid username or password"]);
    });
}

#[test]
fn a_password_login_overtaken_by_a_strong_auth_policy_is_refused() {
    with_one_blocking_thread(async {
        let mut h = Harness::start().await;
        h.setup_admin().await;
        let store = h.state.store.clone();
        let refused = login_during(&h, async |user| {
            let passkey = UserPasskey {
                id: PasskeyId::new(),
                user_id: user.id.clone(),
                label: "key".into(),
                credential_id: vec![1; 16],
                cose_alg: -7,
                passkey_json: "{}".into(),
                last_used_at: None,
                created_at: now_ms(),
            };
            store.create_passkey(&passkey).await.unwrap();
            store
                .set_user_require_strong_auth(&user.id, true, None, now_ms())
                .await
                .unwrap();
        })
        .await;
        assert_refused(&refused);
        assert_eq!(denials(&mut h).await, ["invalid username or password"]);
    });
}
