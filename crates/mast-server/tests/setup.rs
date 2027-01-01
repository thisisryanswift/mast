//! Creating the first User: once, and only with the setup token if the server asks for one.

mod common;

use std::sync::Arc;

use common::{Harness, PASSWORD, Reply};
use mast_core::{MastError, SecretString};
use mast_crypto::Key256;
use mast_server::{AppState, ServerConfig};
use mast_store::{AuditRepo, SqliteStore, UserRepo};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const TOKEN: &str = "setup-token-for-this-test";

async fn with_token() -> Harness {
    Harness::start_with(|config| config.setup_token = Some(SecretString::new(TOKEN))).await
}

fn body(username: &str, token: Option<&str>) -> Value {
    let mut body = json!({
        "username": username, "display_name": "Admin", "password": PASSWORD,
    });
    if let Some(token) = token {
        body["setup_token"] = token.into();
    }
    body
}

async fn token_required(h: &mut Harness) -> Value {
    let status = h.get("/auth/status").await.expect_status(StatusCode::OK);
    status["setup_token_required"].clone()
}

#[tokio::test]
async fn setup_needs_no_token_unless_the_server_was_given_one() {
    let mut h = Harness::start().await;
    assert_eq!(token_required(&mut h).await, false);
    // A client that sends one anyway is not refused for it.
    h.post("/auth/setup", body("alice", Some("unasked")))
        .await
        .expect_status(StatusCode::CREATED);
    assert_eq!(token_required(&mut h).await, false);
}

#[tokio::test]
async fn setup_needs_the_token_the_server_was_given() {
    let mut h = with_token().await;
    assert_eq!(token_required(&mut h).await, true);
    let longer = format!("{TOKEN}x");
    for wrong in [
        None,
        Some(""),
        Some("wrong"),
        Some(&TOKEN[1..]),
        Some(longer.as_str()),
    ] {
        let refused = h.post("/auth/setup", body("alice", wrong)).await;
        let refused = refused.expect_status(StatusCode::FORBIDDEN);
        assert_eq!(refused["error"]["code"], "forbidden");
        assert!(!refused.to_string().contains(TOKEN), "echoes the token");
    }
    assert_eq!(h.state.store.count_users().await.unwrap(), 0);
    assert!(h.cookie.is_none());

    h.post("/auth/setup", body("alice", Some(TOKEN)))
        .await
        .expect_status(StatusCode::CREATED);
    assert!(h.cookie.is_some());
    // It is good for nothing anymore, and nobody is asked for it.
    assert_eq!(token_required(&mut h).await, false);
    for again in [Some(TOKEN), Some("wrong"), None] {
        h.post("/auth/setup", body("mallory", again))
            .await
            .expect_status(StatusCode::CONFLICT);
    }
    assert_eq!(h.state.store.count_users().await.unwrap(), 1);
}

#[tokio::test]
async fn guessing_the_setup_token_is_rate_limited() {
    let mut h = with_token().await;
    let mut refused = Vec::new();
    for _ in 0..21 {
        let reply = h.post("/auth/setup", body("alice", Some("wrong"))).await;
        refused.push(reply.status);
    }
    assert_eq!(refused.pop(), Some(StatusCode::TOO_MANY_REQUESTS));
    assert!(refused.iter().all(|s| *s == StatusCode::FORBIDDEN));
    // Otherwise a guesser could tell a right guess from a wrong one all the same.
    h.post("/auth/setup", body("alice", Some(TOKEN)))
        .await
        .expect_status(StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(h.state.store.count_users().await.unwrap(), 0);
}

#[tokio::test]
async fn a_server_does_not_start_with_an_empty_or_padded_setup_token_or_print_it() {
    let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
    let mut config = ServerConfig::new("http://127.0.0.1:8443");
    let mut start = |token: String| {
        config.setup_token = Some(SecretString::new(token));
        assert!(!format!("{config:?}").contains(TOKEN), "printed");
        AppState::new(store.clone(), Key256::generate(), config.clone()).err()
    };
    // The Setup page strips what surrounds a pasted token, so nobody could enter these there.
    for refused in [
        String::new(),
        " \n".into(),
        format!("{TOKEN} "),
        format!("{TOKEN}\n"),
        format!("\t{TOKEN}"),
        format!("\u{feff}{TOKEN}"),
    ] {
        let error = start(refused).expect("refused");
        assert!(matches!(error, MastError::Validation(_)));
        assert!(!format!("{error:?} {error}").contains(TOKEN), "printed");
    }
    assert!(start(TOKEN.into()).is_none());
    assert!(start(format!("two words {TOKEN}")).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_several_setups_at_once_one_creates_the_only_user() {
    let h = Harness::start().await;
    let setups: Vec<_> = (0..4)
        .map(|n| {
            let request = h.api(Method::POST, "/auth/setup");
            let request = request.json(&body(&format!("admin-{n}"), None));
            tokio::spawn(async move { Reply::read(request.send().await.unwrap()).await.status })
        })
        .collect();
    let mut created = 0;
    for setup in setups {
        match setup.await.unwrap() {
            StatusCode::CREATED => created += 1,
            other => assert_eq!(other, StatusCode::CONFLICT),
        }
    }
    assert_eq!(created, 1);
    let store = &h.state.store;
    assert_eq!(store.count_users().await.unwrap(), 1);
    let events = store.list_all_audit_events_ordered().await.unwrap();
    let types: Vec<_> = events.iter().map(|e| e.event_type.as_str()).collect();
    assert_eq!(types, ["auth.setup", "auth.pq_key_created"]);
}
