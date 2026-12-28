//! `POST /api/v1/auth/cli/*`: the browser-approved, PKCE-bound CLI login handoff.

use std::sync::Arc;
use std::time::Duration;

use mast_core::now_ms;
use mast_crypto::Key256;
use mast_server::cli_login::code_challenge;
use mast_server::{AppState, ServerConfig};
use mast_store::{SqliteStore, UserRepo};
use reqwest::header::{CACHE_CONTROL, COOKIE, SET_COOKIE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery staple";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

struct Server {
    base: String,
    state: AppState,
    client: reqwest::Client,
    /// The signed-in browser's cookie.
    browser: String,
}

struct Reply {
    status: StatusCode,
    headers: reqwest::header::HeaderMap,
    body: Value,
}

impl Reply {
    fn session_cookie(&self) -> Option<String> {
        let value = self.headers.get(SET_COOKIE)?.to_str().unwrap();
        Some(value.split(';').next().unwrap().to_owned())
    }
}

struct Login {
    id: String,
    code: String,
}

impl Login {
    fn decision(&self) -> Value {
        json!({ "login_id": self.id, "user_code": self.code })
    }
}

impl Server {
    async fn start() -> Self {
        Self::with_config(|_| {}).await
    }

    async fn with_config(configure: impl FnOnce(&mut ServerConfig)) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
        let mut config = ServerConfig::new(base.clone());
        configure(&mut config);
        let state = AppState::new(store, Key256::generate(), config).unwrap();
        let served = state.clone();
        tokio::spawn(async move { mast_server::serve(listener, served).await.unwrap() });
        let mut server = Self {
            base,
            state,
            client: reqwest::Client::new(),
            browser: String::new(),
        };
        let setup = server
            .post(
                "/auth/setup",
                json!({ "username": "alice", "display_name": "Alice", "password": PASSWORD }),
                None,
            )
            .await;
        assert_eq!(setup.status, StatusCode::CREATED);
        server.browser = setup.session_cookie().unwrap();
        server
    }

    async fn send(&self, request: reqwest::RequestBuilder, cookie: Option<&str>) -> Reply {
        let request = match cookie {
            Some(cookie) => request.header(COOKIE, cookie),
            None => request,
        };
        let response = request.send().await.unwrap();
        Reply {
            status: response.status(),
            headers: response.headers().clone(),
            body: response.json().await.unwrap_or(Value::Null),
        }
    }

    async fn post(&self, path: &str, body: Value, cookie: Option<&str>) -> Reply {
        let request = self
            .client
            .request(Method::POST, format!("{}/api/v1{path}", self.base))
            .header("X-MAST-CSRF", "1")
            .json(&body);
        self.send(request, cookie).await
    }

    async fn get(&self, path: &str, cookie: &str) -> Reply {
        let request = self.client.get(format!("{}/api/v1{path}", self.base));
        self.send(request, Some(cookie)).await
    }

    async fn start_login(&self) -> Login {
        let body = json!({ "code_challenge": code_challenge(VERIFIER), "label": "test laptop" });
        let reply = self.post("/auth/cli/start", body, None).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        Login {
            id: reply.body["login_id"].as_str().unwrap().to_owned(),
            code: reply.body["user_code"].as_str().unwrap().to_owned(),
        }
    }

    async fn poll(&self, login: &Login, verifier: &str) -> Reply {
        let body = json!({ "login_id": login.id, "code_verifier": verifier });
        self.post("/auth/cli/poll", body, None).await
    }

    async fn decide(&self, verb: &str, login: &Login) -> Reply {
        let path = format!("/auth/cli/{verb}");
        self.post(&path, login.decision(), Some(&self.browser))
            .await
    }

    async fn set_step_up_age(&self, age_ms: i64) {
        let token = self.browser.strip_prefix("mast_session=").unwrap();
        let session = self
            .state
            .store
            .get_session_by_hash(&mast_server::auth::hash_token(token), now_ms())
            .await
            .unwrap()
            .unwrap();
        self.state
            .store
            .update_session_step_up(&session.id, now_ms() - age_ms, "password")
            .await
            .unwrap();
    }

    async fn audit_events(&self, event_type: &str) -> Vec<Value> {
        let audit = self.get("/audit", &self.browser).await;
        audit.body["events"]
            .as_array()
            .unwrap_or_else(|| panic!("{}", audit.body))
            .iter()
            .filter(|event| event["event_type"] == event_type)
            .cloned()
            .collect()
    }
}

#[tokio::test]
async fn an_approved_login_gives_the_verifier_holder_a_session_exactly_once() {
    let server = Server::start().await;
    let started = server
        .post(
            "/auth/cli/start",
            json!({ "code_challenge": code_challenge(VERIFIER), "label": "test laptop" }),
            None,
        )
        .await;
    assert_eq!(started.status, StatusCode::OK);
    assert_eq!(started.body["expires_in"], 300);
    assert_eq!(started.body["poll_interval"], 2);
    let login = Login {
        id: started.body["login_id"].as_str().unwrap().into(),
        code: started.body["user_code"].as_str().unwrap().into(),
    };
    assert_eq!(login.code.len(), 9);
    assert_eq!(&login.code[4..5], "-");
    assert_eq!(
        started.body["authorize_url"],
        format!(
            "{}/cli-login?id={}&code={}&label=test+laptop",
            server.base, login.id, login.code
        )
    );

    let pending = server.poll(&login, VERIFIER).await;
    assert_eq!(pending.status, StatusCode::OK);
    assert_eq!(pending.body, json!({ "status": "pending" }));
    assert!(pending.session_cookie().is_none());

    let approved = server.decide("approve", &login).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    assert_eq!(approved.body, json!({ "status": "approved" }));
    assert!(approved.session_cookie().is_none());

    // Neither a wrong verifier nor a second approval disturbs the waiting session.
    let wrong = server.poll(&login, &VERIFIER.to_lowercase()).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert!(wrong.session_cookie().is_none());
    let again = server.decide("approve", &login).await;
    assert_eq!(again.status, StatusCode::CONFLICT);

    let collected = server.poll(&login, VERIFIER).await;
    assert_eq!(collected.status, StatusCode::OK, "{}", collected.body);
    assert_eq!(collected.headers[CACHE_CONTROL], "no-store");
    assert_eq!(collected.body["status"], "approved");
    assert_eq!(collected.body["user"]["username"], "alice");
    assert_eq!(collected.body["user"]["role"], "admin");
    assert!(collected.body["expires_at"].as_i64().unwrap() > now_ms());
    let cookie = collected.session_cookie().unwrap();
    assert_ne!(cookie, server.browser);
    assert!(
        !collected
            .body
            .to_string()
            .contains(cookie.strip_prefix("mast_session=").unwrap())
    );
    let me = server.get("/auth/me", &cookie).await;
    assert_eq!(me.body["user"]["username"], "alice");

    let replay = server.poll(&login, VERIFIER).await;
    assert_eq!(replay.status, StatusCode::NOT_FOUND);
    assert!(replay.session_cookie().is_none());

    let events = server.audit_events("cli_login_approved").await;
    assert_eq!(events.len(), 1);
    let event = events[0].to_string();
    assert!(event.contains("test laptop"), "{event}");
    for secret in [VERIFIER, &cookie[13..], &login.id, &login.code] {
        assert!(!event.contains(secret), "{event}");
    }
}

#[tokio::test]
async fn approving_needs_a_recent_step_up_which_the_cli_inherits_unextended() {
    let server = Server::start().await;
    let login = server.start_login().await;

    let anonymous = server
        .post("/auth/cli/approve", login.decision(), None)
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    // Recent enough for ordinary management, but not to hand on to another client.
    server.set_step_up_age(90_000).await;
    let stale = server.decide("approve", &login).await;
    assert_eq!(stale.status, StatusCode::FORBIDDEN);
    assert_eq!(stale.body["error"]["code"], "step_up_required");
    assert_eq!(
        server.poll(&login, VERIFIER).await.body["status"],
        "pending"
    );

    server.set_step_up_age(30_000).await;
    let browser = server.get("/auth/me", &server.browser).await;
    assert_eq!(
        server.decide("approve", &login).await.status,
        StatusCode::OK
    );
    let cookie = server
        .poll(&login, VERIFIER)
        .await
        .session_cookie()
        .unwrap();
    let cli = server.get("/auth/me", &cookie).await;
    assert_eq!(
        cli.body["step_up_valid_until"],
        browser.body["step_up_valid_until"]
    );
}

#[tokio::test]
async fn decisions_need_the_csrf_header_and_the_matching_user_code() {
    let server = Server::start().await;
    let (login, other) = (server.start_login().await, server.start_login().await);

    let request = server
        .client
        .post(format!("{}/api/v1/auth/cli/approve", server.base))
        .json(&login.decision());
    let no_csrf = server.send(request, Some(&server.browser)).await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);

    let mixed = Login {
        id: login.id.clone(),
        code: other.code.clone(),
    };
    for verb in ["approve", "deny"] {
        assert_eq!(
            server.decide(verb, &mixed).await.status,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        server.poll(&login, VERIFIER).await.body["status"],
        "pending"
    );
}

#[tokio::test]
async fn a_denied_login_stops_polling_and_cannot_be_approved() {
    let server = Server::start().await;
    let login = server.start_login().await;
    let anonymous = server.post("/auth/cli/deny", login.decision(), None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    // Denying is always safe, so it needs no step-up.
    server.set_step_up_age(3_600_000).await;
    assert_eq!(server.decide("deny", &login).await.status, StatusCode::OK);
    server.set_step_up_age(0).await;
    assert_eq!(
        server.decide("approve", &login).await.status,
        StatusCode::CONFLICT
    );
    let poll = server.poll(&login, VERIFIER).await;
    assert_eq!(poll.status, StatusCode::FORBIDDEN);
    assert!(poll.session_cookie().is_none());
    assert_eq!(server.audit_events("cli_login_denied").await.len(), 1);
    assert!(server.audit_events("cli_login_approved").await.is_empty());
}

#[tokio::test]
async fn an_expired_login_can_be_neither_approved_nor_collected() {
    let server = Server::with_config(|c| c.cli_login_ttl = Duration::ZERO).await;
    let login = server.start_login().await;
    assert_eq!(
        server.decide("approve", &login).await.status,
        StatusCode::GONE
    );
    assert_eq!(server.poll(&login, VERIFIER).await.status, StatusCode::GONE);
    server.state.sweep().await;
    assert_eq!(
        server.poll(&login, VERIFIER).await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn a_session_revoked_before_pickup_is_not_handed_out() {
    let server = Server::start().await;
    let login = server.start_login().await;
    assert_eq!(
        server.decide("approve", &login).await.status,
        StatusCode::OK
    );
    let changed = server
        .post(
            "/auth/change-password",
            json!({ "current_password": PASSWORD, "new_password": "another very strong passphrase" }),
            Some(&server.browser),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    let poll = server.poll(&login, VERIFIER).await;
    assert_eq!(poll.status, StatusCode::GONE);
    assert!(poll.session_cookie().is_none());
}

#[tokio::test]
async fn malformed_starts_are_refused_and_starts_are_rate_limited() {
    let server = Server::start().await;
    let challenge = code_challenge(VERIFIER);
    for body in [
        json!({ "code_challenge": "short" }),
        json!({ "code_challenge": challenge, "label": "x".repeat(65) }),
        json!({ "code_challenge": challenge, "label": "evil\u{202e}label" }),
    ] {
        let reply = server.post("/auth/cli/start", body, None).await;
        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let mut statuses = Vec::new();
    for _ in 0..18 {
        let body = json!({ "code_challenge": challenge });
        statuses.push(server.post("/auth/cli/start", body, None).await.status);
    }
    assert_eq!(statuses[..17], [StatusCode::OK; 17]);
    assert_eq!(statuses[17], StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn polling_is_rate_limited() {
    let server = Server::start().await;
    let login = server.start_login().await;
    let mut limited = None;
    for attempt in 1..=300 {
        if server.poll(&login, VERIFIER).await.status == StatusCode::TOO_MANY_REQUESTS {
            limited = Some(attempt);
            break;
        }
    }
    assert_eq!(limited, Some(241));
}
