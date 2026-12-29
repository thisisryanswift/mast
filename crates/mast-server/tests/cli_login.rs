//! `POST /api/v1/auth/cli/*`: the browser-approved, PKCE-bound CLI login handoff.

use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use mast_core::{
    ActorKind, AuditDecision, AuditEventId, NewAuditEvent, UserId, UserSession, now_ms,
};
use mast_crypto::Key256;
use mast_server::auth::AuthUser;
use mast_server::cli_login::{CliLoginPoll, code_challenge};
use mast_server::{AppState, ServerConfig};
use mast_store::{AuditRepo, SqliteStore, UserRepo};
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
            // A stuck server must fail the test, not hang it.
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()
                .unwrap(),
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

    async fn inspect(&self, login: &Login, cookie: Option<&str>) -> Reply {
        let body = json!({ "login_id": login.id, "user_code": login.code });
        self.post("/auth/cli/inspect", body, cookie).await
    }

    /// A decision by whoever `cookie` belongs to, on the login as it was shown to `shown`.
    async fn decide_as(&self, verb: &str, login: &Login, shown: &str, cookie: &str) -> Reply {
        let body = self.decision(login, shown).await;
        self.post(&format!("/auth/cli/{verb}"), body, Some(cookie))
            .await
    }

    async fn decide(&self, verb: &str, login: &Login) -> Reply {
        self.decide_as(verb, login, &self.browser, &self.browser)
            .await
    }

    /// The token does not depend on the login's state, so this works for ended logins too.
    async fn decision(&self, login: &Login, shown: &str) -> Value {
        let session = self.session(shown).await;
        json!({
            "login_id": login.id,
            "user_code": login.code,
            "consent_token": self.state.cli_logins.consent_token(
                &login.id,
                &session.id,
                &session.user_id,
            ),
        })
    }

    async fn session(&self, cookie: &str) -> UserSession {
        let token = cookie.strip_prefix("mast_session=").unwrap();
        self.state
            .store
            .get_session_by_hash(&mast_server::auth::hash_token(token), now_ms())
            .await
            .unwrap()
            .unwrap()
    }

    /// Creates another User and signs them in.
    async fn sign_in_another_user(&self, username: &str) -> String {
        let mut user = self
            .state
            .store
            .get_user_by_username("alice")
            .await
            .unwrap()
            .unwrap();
        user.id = UserId::new();
        user.username = username.into();
        self.state.store.create_user(&user).await.unwrap();
        let credentials = json!({ "username": username, "password": PASSWORD });
        let reply = self.post("/auth/login", credentials, None).await;
        reply.session_cookie().unwrap()
    }

    /// Whether the login has an approved session waiting, without collecting it.
    fn is_approved(&self, login: &Login) -> bool {
        matches!(
            self.state.cli_logins.poll(&login.id, VERIFIER),
            Ok(CliLoginPoll::Approved(..))
        )
    }

    /// For calling handlers directly, which allows dropping them halfway.
    async fn auth_user(&self) -> AuthUser {
        let session = self.session(&self.browser).await;
        let store = &self.state.store;
        let user = store.get_user_by_id(&session.user_id).await;
        AuthUser {
            user: user.unwrap().unwrap(),
            session,
        }
    }

    async fn set_step_up_age(&self, age_ms: i64) {
        let session = self.session(&self.browser).await;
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
            "{}/cli-login?id={}&code={}",
            server.base.replace("127.0.0.1", "localhost"),
            login.id,
            login.code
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

    let decision = server.decision(&login, &server.browser).await;
    let anonymous = server.post("/auth/cli/approve", decision, None).await;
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
        .json(&server.decision(&login, &server.browser).await);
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
    let decision = server.decision(&login, &server.browser).await;
    let anonymous = server.post("/auth/cli/deny", decision, None).await;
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
        json!({ "code_challenge": challenge, "padding": "x".repeat(5000) }),
    ] {
        let reply = server.post("/auth/cli/start", body, None).await;
        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let mut statuses = Vec::new();
    for _ in 0..17 {
        let body = json!({ "code_challenge": challenge });
        statuses.push(server.post("/auth/cli/start", body, None).await.status);
    }
    assert_eq!(statuses[..16], [StatusCode::OK; 16]);
    assert_eq!(statuses[16], StatusCode::TOO_MANY_REQUESTS);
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

#[tokio::test]
async fn the_approval_page_learns_the_label_and_the_approving_user_from_the_server() {
    let server = Server::start().await;
    let login = server.start_login().await;
    assert_eq!(
        server.inspect(&login, None).await.status,
        StatusCode::UNAUTHORIZED
    );
    let shown = server.inspect(&login, Some(&server.browser)).await;
    assert_eq!(shown.status, StatusCode::OK, "{}", shown.body);
    assert_eq!(shown.body["status"], "pending");
    assert_eq!(shown.body["label"], "test laptop");
    assert_eq!(shown.body["user"]["username"], "alice");
    assert!(shown.body["expires_in"].as_u64().unwrap() <= 300);

    let guessed = Login {
        id: login.id.clone(),
        code: "AAAA-AAAA".into(),
    };
    let guess = server.inspect(&guessed, Some(&server.browser)).await;
    assert_eq!(guess.status, StatusCode::NOT_FOUND);

    let decision = json!({
        "login_id": login.id,
        "user_code": login.code,
        "consent_token": shown.body["consent_token"],
    });
    let approved = server
        .post("/auth/cli/approve", decision, Some(&server.browser))
        .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let decided = server.inspect(&login, Some(&server.browser)).await;
    assert_eq!(decided.status, StatusCode::CONFLICT);

    let mut last = StatusCode::OK;
    for _ in 0..20 {
        last = server.inspect(&login, Some(&server.browser)).await.status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_decision_counts_only_for_the_user_and_session_it_was_shown_to() {
    let server = Server::start().await;
    let login = server.start_login().await;
    let bob = server.sign_in_another_user("bob").await;
    for verb in ["approve", "deny"] {
        let switched = server.decide_as(verb, &login, &server.browser, &bob).await;
        assert_eq!(switched.status, StatusCode::CONFLICT);
        assert_eq!(switched.body["error"]["details"]["consent_changed"], true);
    }

    // The same User, signed in again: also a page that shows an outdated state.
    let credentials = json!({ "username": "alice", "password": PASSWORD });
    let again = server.post("/auth/login", credentials, None).await;
    let again = again.session_cookie().unwrap();
    let switched = server
        .decide_as("approve", &login, &server.browser, &again)
        .await;
    assert_eq!(switched.status, StatusCode::CONFLICT);

    // Switching while the step-up dialog is open: the retry is refused even though Bob's
    // session is freshly stepped up.
    server.set_step_up_age(90_000).await;
    let challenged = server.decide("approve", &login).await;
    assert_eq!(challenged.body["error"]["code"], "step_up_required");
    let retried = server
        .decide_as("approve", &login, &server.browser, &bob)
        .await;
    assert_eq!(retried.status, StatusCode::CONFLICT);

    let missing = json!({ "login_id": login.id, "user_code": login.code });
    let missing = server
        .post("/auth/cli/approve", missing, Some(&server.browser))
        .await;
    assert_eq!(missing.status, StatusCode::UNPROCESSABLE_ENTITY);

    assert_eq!(
        server.poll(&login, VERIFIER).await.body["status"],
        "pending"
    );
    // Stepping up in the same session does not invalidate what was shown.
    server.set_step_up_age(0).await;
    assert_eq!(
        server.decide("approve", &login).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_late_pickup_does_not_extend_the_session() {
    const TTL_MS: i64 = 3_600_000;
    let server = Server::with_config(|c| c.session_ttl_ms = TTL_MS).await;
    let login = server.start_login().await;
    let before = now_ms();
    assert_eq!(
        server.decide("approve", &login).await.status,
        StatusCode::OK
    );
    let after = now_ms();
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let collected = server.poll(&login, VERIFIER).await;
    let expires_at = collected.body["expires_at"].as_i64().unwrap();
    assert!((before + TTL_MS..=after + TTL_MS).contains(&expires_at));
    let cookie = collected.headers[SET_COOKIE].to_str().unwrap();
    let max_age: i64 = cookie
        .split("Max-Age=")
        .nth(1)
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert!(max_age < TTL_MS / 1000, "{max_age}");
    let session = server.session(&collected.session_cookie().unwrap()).await;
    assert_eq!(session.expires_at, expires_at);
}

#[tokio::test]
async fn malformed_verifiers_are_refused_without_disturbing_the_login() {
    let server = Server::start().await;
    let login = server.start_login().await;
    for bad in ["", "short", &"A".repeat(3000)] {
        let reply = server.poll(&login, bad).await;
        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    assert_eq!(
        server.poll(&login, VERIFIER).await.body["status"],
        "pending"
    );
}

/// Polls `handler` exactly `polls` times, each time it has something to do, and then drops it, as
/// when its client disconnects. Returns its response if it finished before that.
async fn disconnect_after<T>(polls: usize, handler: impl Future<Output = T>) -> Option<T> {
    let mut handler = Box::pin(handler);
    let mut left = polls;
    std::future::poll_fn(move |cx| {
        left -= 1;
        match handler.as_mut().poll(cx) {
            Poll::Ready(response) => Poll::Ready(Some(response)),
            Poll::Pending if left == 0 => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

#[tokio::test]
async fn disconnecting_clients_leave_no_half_made_decision_or_pickup() {
    let test = async {
        let server = Server::start().await;
        let mut collected_at = None;
        let mut logins = 0;
        for polls in 1..=15 {
            logins += 1;
            if !disconnect_during_login(&server, polls).await {
                collected_at = Some(polls);
                break;
            }
        }
        // The first poll never gets past the start of the transaction, so that one is always cut
        // short. With enough polls the pickup finishes.
        assert!(
            collected_at.is_some_and(|polls| polls > 1),
            "{collected_at:?}"
        );
        let approvals = server.audit_events("cli_login_approved").await;
        assert_eq!(approvals.len(), logins);
        let events = server
            .state
            .store
            .list_all_audit_events_ordered()
            .await
            .unwrap();
        assert!(mast_crypto::verify_audit_chain(&events).valid);
    };
    tokio::time::timeout(Duration::from_secs(60), test)
        .await
        .expect("a disconnected client blocked the server");
}

/// Disconnects during the approval and then during the pickup of one login. Returns whether the
/// pickup was cut short.
async fn disconnect_during_login(server: &Server, polls: usize) -> bool {
    use axum::extract::State;
    use mast_server::routes::ApiJson;
    use mast_server::routes::cli_login;

    let login = server.start_login().await;
    let auth = server.auth_user().await;
    let body = server.decision(&login, &server.browser).await;
    let body = serde_json::from_value(body).unwrap();
    let state = State(server.state.clone());
    let approval = disconnect_after(polls, cli_login::approve(state, auth, ApiJson(body))).await;
    if let Some(response) = approval {
        assert_eq!(response.unwrap().0, json!({ "status": "approved" }));
    }
    let mut approved = false;
    for _ in 0..250 {
        if server.is_approved(&login) {
            approved = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(approved, "the approval was abandoned");

    let body = json!({ "login_id": login.id, "code_verifier": VERIFIER });
    let body = serde_json::from_value(body).unwrap();
    let state = State(server.state.clone());
    let pickup = cli_login::poll(state, cli_login::PollQuota, ApiJson(body));
    let finished = disconnect_after(polls, pickup).await;
    let next = server.poll(&login, VERIFIER).await;
    let interrupted = finished.is_none();
    let cookie = match finished {
        Some(response) => {
            // This client has the session, so there is no second one.
            let response = response.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(next.status, StatusCode::NOT_FOUND);
            assert!(next.session_cookie().is_none());
            let cookie = response.headers()[SET_COOKIE].to_str().unwrap();
            cookie.split(';').next().unwrap().to_owned()
        }
        None => {
            assert_eq!(next.body["status"], "approved", "{}", next.body);
            next.session_cookie().unwrap()
        }
    };
    let me = server.get("/auth/me", &cookie).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["user"]["username"], "alice");
    interrupted
}

#[tokio::test]
async fn storage_faults_keep_a_denial_final_and_a_session_collectable() {
    use axum::extract::State;
    use mast_server::routes::ApiJson;
    use mast_server::routes::cli_login;

    let server = Server::start().await;
    let (denied, approved) = (server.start_login().await, server.start_login().await);
    assert_eq!(
        server.decide("approve", &approved).await.status,
        StatusCode::OK
    );
    let auth = server.auth_user().await;
    let body = server.decision(&denied, &server.browser).await;
    server.state.store.close().await;

    // Neither attempt can be audited, and neither is reported as done.
    for _ in 0..2 {
        let body = serde_json::from_value(body.clone()).unwrap();
        let state = State(server.state.clone());
        let failed = cli_login::deny(state, auth.clone(), ApiJson(body)).await;
        assert_eq!(
            failed.unwrap_err().status,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        let poll = server.poll(&denied, VERIFIER).await;
        assert_eq!(poll.status, StatusCode::FORBIDDEN);
    }
    // The session is not lost either.
    for _ in 0..2 {
        let poll = server.poll(&approved, VERIFIER).await;
        assert_eq!(poll.status, StatusCode::INTERNAL_SERVER_ERROR);
    }
}

#[tokio::test]
async fn an_uncollected_session_ends_by_itself_and_is_revoked() {
    let ttl = Duration::from_millis(300);
    let server = Server::with_config(|c| c.cli_login_ttl = ttl).await;
    let login = server.start_login().await;
    let user = server.session(&server.browser).await.user_id;
    assert_eq!(
        server.decide("approve", &login).await.status,
        StatusCode::OK
    );
    tokio::time::sleep(ttl * 2).await;
    assert_eq!(server.poll(&login, VERIFIER).await.status, StatusCode::GONE);
    server.state.sweep().await;
    assert_eq!(
        server.poll(&login, VERIFIER).await.status,
        StatusCode::NOT_FOUND
    );
    // Only the browser's own session is left.
    let keep = server.session(&server.browser).await.id;
    let others = server
        .state
        .store
        .delete_other_sessions_for_user(&user, &keep)
        .await
        .unwrap();
    assert_eq!(others, 0);
}

#[tokio::test]
async fn session_cookies_are_redacted_in_debug_output() {
    let server = Server::start().await;
    let token = "very-secret".into();
    let cookie = mast_server::auth::session_cookie_value(&server.state, &token, now_ms() + 5_000);
    let cookie = cookie.unwrap();
    assert!(cookie.is_sensitive());
    assert!(!format!("{cookie:?}").contains("very-secret"));
}

#[tokio::test]
async fn retrying_a_denial_records_who_made_it_not_who_retried() {
    let server = Server::start().await;
    let login = server.start_login().await;
    let bob = server.sign_in_another_user("bob").await;
    // Both have the page open.
    for browser in [&server.browser, &bob] {
        let shown = server.inspect(&login, Some(browser)).await;
        assert_eq!(shown.status, StatusCode::OK);
    }
    // Alice denies, but her event cannot be saved.
    let alice = server.session(&server.browser).await.user_id;
    let logins = &server.state.cli_logins;
    let event = |label: Option<&str>| NewAuditEvent {
        id: AuditEventId::new(),
        occurred_at: 1,
        event_type: "cli_login_denied".into(),
        actor_kind: ActorKind::User,
        actor_id: Some(alice.to_string()),
        owner_user_id: Some(alice.clone()),
        vault_id: None,
        service_id: None,
        credential_id: None,
        capability: None,
        decision: AuditDecision::Deny,
        reason: "test".into(),
        sanitized_meta_json: json!({ "label": label }).to_string(),
    };
    drop(logins.begin_denial(&login.id, &login.code, event).unwrap());

    let retried = server.decide_as("deny", &login, &bob, &bob).await;
    assert_eq!(retried.status, StatusCode::OK, "{}", retried.body);
    let events = server.audit_events("cli_login_denied").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["actor_id"], alice.to_string());
    assert_eq!(events[0]["occurred_at"], 1);
    let again = server.decide_as("deny", &login, &bob, &bob).await;
    assert_eq!(again.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn approving_late_does_not_extend_the_login() {
    let ttl = Duration::from_millis(900);
    let server = Server::with_config(|c| c.cli_login_ttl = ttl).await;
    let begun = std::time::Instant::now();
    let login = server.start_login().await;
    tokio::time::sleep(ttl / 2).await;
    assert_eq!(
        server.decide("approve", &login).await.status,
        StatusCode::OK
    );
    tokio::time::sleep((ttl + Duration::from_millis(50)).saturating_sub(begun.elapsed())).await;
    let poll = server.poll(&login, VERIFIER).await;
    assert_eq!(poll.status, StatusCode::GONE);
    assert!(poll.session_cookie().is_none());
}

#[tokio::test]
async fn revoking_an_uncollected_session_is_retried_by_its_hash() {
    let ttl = Duration::from_millis(500);
    let server = Server::with_config(|c| c.cli_login_ttl = ttl).await;
    let login = server.start_login().await;
    assert_eq!(
        server.decide("approve", &login).await.status,
        StatusCode::OK
    );
    tokio::time::sleep(ttl).await;
    server.state.store.close().await;
    for _ in 0..2 {
        server.state.sweep().await;
        let remembered = server.state.cli_logins.purge_expired();
        assert_eq!(remembered.len(), 1);
        assert_eq!(remembered[0].0, login.id);
        // A SHA-512 digest, not a bearer token.
        assert_eq!(remembered[0].1.len(), 64);
    }
}
