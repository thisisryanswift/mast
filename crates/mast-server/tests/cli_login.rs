//! `POST /api/v1/auth/cli/*`: the browser-approved, PKCE-bound CLI login handoff.

use std::task::Poll;
use std::time::Duration;

use mast_core::{ActorKind, AuditDecision, AuditEventId, NewAuditEvent, UserId, now_ms};
use mast_server::ServerConfig;
use mast_server::auth::AuthUser;
use mast_server::cli_login::{CliLoginPoll, code_challenge};
use mast_store::{AuditRepo, UserRepo};
use reqwest::header::{CACHE_CONTROL, SET_COOKIE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

mod common;
use common::{Harness, PASSWORD, Reply};

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

struct Login {
    id: String,
    code: String,
}

impl Reply {
    /// Any cookie, so that its absence means that none was set.
    fn cookie(&self) -> Option<String> {
        let value = self.headers.get(SET_COOKIE)?.to_str().unwrap();
        Some(value.split(';').next().unwrap().to_owned())
    }
}

/// A server with `alice` signed in, in the browser that approves logins.
async fn start() -> Harness {
    start_with(|_| {}).await
}

async fn start_with(configure: impl FnOnce(&mut ServerConfig)) -> Harness {
    let mut server = Harness::start_with(configure).await;
    // A stuck server must fail the test, not hang it.
    server.client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    server.setup_admin().await;
    assert!(server.cookie.is_some(), "setup started no session");
    server
}

impl Harness {
    /// The signed-in browser's cookie.
    fn browser_cookie(&self) -> &str {
        self.cookie.as_deref().unwrap()
    }

    async fn post_as(&self, path: &str, body: Value, cookie: Option<&str>) -> Reply {
        self.req_with_cookie(Method::POST, path, Some(body), cookie)
            .await
    }

    async fn get_as(&self, path: &str, cookie: &str) -> Reply {
        self.req_with_cookie(Method::GET, path, None, Some(cookie))
            .await
    }

    async fn start_login(&self) -> Login {
        self.start_login_as("test laptop").await
    }

    async fn start_login_as(&self, label: &str) -> Login {
        let body = json!({ "code_challenge": code_challenge(VERIFIER), "label": label });
        let reply = self.post_as("/auth/cli/start", body, None).await;
        assert_eq!(reply.status, StatusCode::OK);
        Login {
            id: reply.body["login_id"].as_str().unwrap().to_owned(),
            code: reply.body["user_code"].as_str().unwrap().to_owned(),
        }
    }

    async fn poll(&self, login: &Login, verifier: &str) -> Reply {
        let body = json!({ "login_id": login.id, "code_verifier": verifier });
        self.post_as("/auth/cli/poll", body, None).await
    }

    async fn inspect(&self, login: &Login, cookie: Option<&str>) -> Reply {
        let body = json!({ "login_id": login.id, "user_code": login.code });
        self.post_as("/auth/cli/inspect", body, cookie).await
    }

    /// A decision by whoever `cookie` belongs to, on the login as it was shown to `shown`.
    async fn decide_login_as(&self, verb: &str, login: &Login, shown: &str, cookie: &str) -> Reply {
        let body = self.decision(login, shown).await;
        self.post_as(&format!("/auth/cli/{verb}"), body, Some(cookie))
            .await
    }

    async fn decide_login(&self, verb: &str, login: &Login) -> Reply {
        self.decide_login_as(verb, login, self.browser_cookie(), self.browser_cookie())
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
        user.email = None;
        self.state.store.create_user(&user).await.unwrap();
        let credentials = json!({ "username": username, "password": PASSWORD });
        let reply = self.post_as("/auth/login", credentials, None).await;
        reply.cookie().unwrap()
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
        let session = self.session(self.browser_cookie()).await;
        let store = &self.state.store;
        let user = store.get_user_by_id(&session.user_id).await;
        AuthUser {
            user: user.unwrap().unwrap(),
            session,
        }
    }

    async fn audit_events(&self, event_type: &str) -> Vec<Value> {
        let audit = self.get_as("/audit", self.browser_cookie()).await;
        audit.body["events"]
            .as_array()
            .expect("audit response should contain an events array")
            .iter()
            .filter(|event| event["event_type"] == event_type)
            .cloned()
            .collect()
    }
}

#[tokio::test]
async fn an_approved_login_gives_the_verifier_holder_a_session_exactly_once() {
    let server = start().await;
    let started = server
        .post_as(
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
    let authorize_url = format!(
        "{}/cli-login?id={}&code={}",
        server.base.replace("127.0.0.1", "localhost"),
        login.id,
        login.code
    );
    assert!(
        started.body["authorize_url"] == authorize_url,
        "the login has another authorize_url"
    );

    let pending = server.poll(&login, VERIFIER).await;
    assert_eq!(pending.status, StatusCode::OK);
    assert!(
        pending.body == json!({ "status": "pending" }),
        "the login is not just pending"
    );
    assert!(pending.cookie().is_none());

    let approved = server.decide_login("approve", &login).await;
    assert_eq!(approved.status, StatusCode::OK);
    assert!(
        approved.body == json!({ "status": "approved" }),
        "the login is not just approved"
    );
    assert!(approved.cookie().is_none());

    // Neither a wrong verifier nor a second approval disturbs the waiting session.
    let wrong = server.poll(&login, &VERIFIER.to_lowercase()).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert!(wrong.cookie().is_none());
    let again = server.decide_login("approve", &login).await;
    assert_eq!(again.status, StatusCode::CONFLICT);

    let collected = server.poll(&login, VERIFIER).await;
    assert_eq!(collected.status, StatusCode::OK);
    assert_eq!(collected.headers[CACHE_CONTROL], "no-store");
    assert_eq!(collected.body["status"], "approved");
    assert_eq!(collected.body["user"]["username"], "alice");
    assert_eq!(collected.body["user"]["role"], "admin");
    assert!(collected.body["expires_at"].as_i64().unwrap() > now_ms());
    let cookie = collected.cookie().unwrap();
    assert!(
        cookie != server.browser_cookie(),
        "the CLI got the browser's session"
    );
    assert!(
        !collected
            .body
            .to_string()
            .contains(cookie.strip_prefix("mast_session=").unwrap())
    );
    let me = server.get_as("/auth/me", &cookie).await;
    assert_eq!(me.body["user"]["username"], "alice");

    let replay = server.poll(&login, VERIFIER).await;
    assert_eq!(replay.status, StatusCode::NOT_FOUND);
    assert!(replay.cookie().is_none());

    let events = server.audit_events("cli_login_approved").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["sanitized_meta"]["step_up_method"], "password");
    let event = events[0].to_string();
    assert!(event.contains("test laptop"));
    for secret in [VERIFIER, &cookie[13..], &login.id, &login.code] {
        assert!(!event.contains(secret), "a secret is in the Audit Event");
    }
}

#[tokio::test]
async fn a_label_that_looks_like_a_credential_is_shown_but_not_audited() {
    let server = start().await;
    for verb in ["approve", "deny"] {
        let login = server.start_login_as("laptop mast_ag_s3ntinel").await;
        let shown = server.inspect(&login, Some(server.browser_cookie())).await;
        assert_eq!(shown.body["label"], "laptop mast_ag_s3ntinel");
        let decided = server.decide_login(verb, &login).await;
        assert_eq!(decided.status, StatusCode::OK, "{verb}");
    }
    for event_type in ["cli_login_approved", "cli_login_denied"] {
        let events = server.audit_events(event_type).await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["sanitized_meta"]["label"], "[REDACTED]");
    }
}

#[tokio::test]
async fn approving_needs_a_recent_step_up_which_the_cli_inherits_unextended() {
    let server = start().await;
    let login = server.start_login().await;

    let decision = server.decision(&login, server.browser_cookie()).await;
    let anonymous = server.post_as("/auth/cli/approve", decision, None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    // Recent enough for ordinary management, but not to hand on to another client.
    server.set_step_up_age(90_000).await;
    let stale = server.decide_login("approve", &login).await;
    assert_eq!(stale.status, StatusCode::FORBIDDEN);
    assert_eq!(stale.body["error"]["code"], "step_up_required");
    assert_eq!(
        server.poll(&login, VERIFIER).await.body["status"],
        "pending"
    );

    server.set_step_up_age(30_000).await;
    let browser = server.get_as("/auth/me", server.browser_cookie()).await;
    assert_eq!(
        server.decide_login("approve", &login).await.status,
        StatusCode::OK
    );
    let cookie = server.poll(&login, VERIFIER).await.cookie().unwrap();
    let cli = server.get_as("/auth/me", &cookie).await;
    assert_eq!(
        cli.body["step_up_valid_until"],
        browser.body["step_up_valid_until"]
    );
}

#[tokio::test]
async fn decisions_need_the_csrf_header_and_the_matching_user_code() {
    let mut server = start().await;
    let (login, other) = (server.start_login().await, server.start_login().await);

    let decision = server.decision(&login, server.browser_cookie()).await;
    let request = server
        .browser(Method::POST, "/api/v1/auth/cli/approve")
        .json(&decision);
    server
        .send(request)
        .await
        .expect_status(StatusCode::FORBIDDEN);

    let mixed = Login {
        id: login.id.clone(),
        code: other.code.clone(),
    };
    for verb in ["approve", "deny"] {
        assert_eq!(
            server.decide_login(verb, &mixed).await.status,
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
    let server = start().await;
    let login = server.start_login().await;
    let decision = server.decision(&login, server.browser_cookie()).await;
    let anonymous = server.post_as("/auth/cli/deny", decision, None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    // Denying is always safe, so it needs no step-up.
    server.set_step_up_age(3_600_000).await;
    assert_eq!(
        server.decide_login("deny", &login).await.status,
        StatusCode::OK
    );
    server.set_step_up_age(0).await;
    assert_eq!(
        server.decide_login("approve", &login).await.status,
        StatusCode::CONFLICT
    );
    let poll = server.poll(&login, VERIFIER).await;
    assert_eq!(poll.status, StatusCode::FORBIDDEN);
    assert!(poll.cookie().is_none());
    assert_eq!(server.audit_events("cli_login_denied").await.len(), 1);
    assert!(server.audit_events("cli_login_approved").await.is_empty());
}

#[tokio::test]
async fn an_expired_login_can_be_neither_approved_nor_collected() {
    let server = start_with(|c| c.cli_login_ttl = Duration::ZERO).await;
    let login = server.start_login().await;
    assert_eq!(
        server.decide_login("approve", &login).await.status,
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
    let server = start().await;
    let login = server.start_login().await;
    assert_eq!(
        server.decide_login("approve", &login).await.status,
        StatusCode::OK
    );
    let changed = server
        .post_as(
            "/auth/change-password",
            json!({ "current_password": PASSWORD, "new_password": "another very strong passphrase" }),
            Some(server.browser_cookie()),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK);
    let poll = server.poll(&login, VERIFIER).await;
    assert_eq!(poll.status, StatusCode::GONE);
    assert!(poll.cookie().is_none());
}

#[tokio::test]
async fn malformed_starts_are_refused_and_starts_are_rate_limited() {
    let server = start().await;
    let challenge = code_challenge(VERIFIER);
    for body in [
        json!({ "code_challenge": "short" }),
        json!({ "code_challenge": challenge, "label": "x".repeat(65) }),
        json!({ "code_challenge": challenge, "label": "evil\u{202e}label" }),
        json!({ "code_challenge": challenge, "padding": "x".repeat(5000) }),
    ] {
        let reply = server.post_as("/auth/cli/start", body, None).await;
        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let mut statuses = Vec::new();
    for _ in 0..17 {
        let body = json!({ "code_challenge": challenge });
        statuses.push(server.post_as("/auth/cli/start", body, None).await.status);
    }
    assert_eq!(statuses[..16], [StatusCode::OK; 16]);
    assert_eq!(statuses[16], StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn polling_is_rate_limited() {
    let server = start().await;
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
    let server = start().await;
    let login = server.start_login().await;
    assert_eq!(
        server.inspect(&login, None).await.status,
        StatusCode::UNAUTHORIZED
    );
    let shown = server.inspect(&login, Some(server.browser_cookie())).await;
    assert_eq!(shown.status, StatusCode::OK);
    assert_eq!(shown.body["status"], "pending");
    assert_eq!(shown.body["label"], "test laptop");
    assert_eq!(shown.body["user"]["username"], "alice");
    assert!(shown.body["expires_in"].as_u64().unwrap() <= 300);

    let guessed = Login {
        id: login.id.clone(),
        code: "AAAA-AAAA".into(),
    };
    let guess = server
        .inspect(&guessed, Some(server.browser_cookie()))
        .await;
    assert_eq!(guess.status, StatusCode::NOT_FOUND);

    let decision = json!({
        "login_id": login.id,
        "user_code": login.code,
        "consent_token": shown.body["consent_token"],
    });
    let approved = server
        .post_as("/auth/cli/approve", decision, Some(server.browser_cookie()))
        .await;
    assert_eq!(approved.status, StatusCode::OK);
    let decided = server.inspect(&login, Some(server.browser_cookie())).await;
    assert_eq!(decided.status, StatusCode::CONFLICT);

    let mut last = StatusCode::OK;
    for _ in 0..20 {
        last = server
            .inspect(&login, Some(server.browser_cookie()))
            .await
            .status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_decision_counts_only_for_the_user_and_session_it_was_shown_to() {
    let server = start().await;
    let login = server.start_login().await;
    let bob = server.sign_in_another_user("bob").await;
    for verb in ["approve", "deny"] {
        let switched = server
            .decide_login_as(verb, &login, server.browser_cookie(), &bob)
            .await;
        assert_eq!(switched.status, StatusCode::CONFLICT);
        assert_eq!(switched.body["error"]["details"]["consent_changed"], true);
    }

    // The same User, signed in again: also a page that shows an outdated state.
    let credentials = json!({ "username": "alice", "password": PASSWORD });
    let again = server.post_as("/auth/login", credentials, None).await;
    let again = again.cookie().unwrap();
    let switched = server
        .decide_login_as("approve", &login, server.browser_cookie(), &again)
        .await;
    assert_eq!(switched.status, StatusCode::CONFLICT);

    // Switching while the step-up dialog is open: the retry is refused even though Bob's
    // session is freshly stepped up.
    server.set_step_up_age(90_000).await;
    let challenged = server.decide_login("approve", &login).await;
    assert_eq!(challenged.body["error"]["code"], "step_up_required");
    let retried = server
        .decide_login_as("approve", &login, server.browser_cookie(), &bob)
        .await;
    assert_eq!(retried.status, StatusCode::CONFLICT);

    let missing = json!({ "login_id": login.id, "user_code": login.code });
    let missing = server
        .post_as("/auth/cli/approve", missing, Some(server.browser_cookie()))
        .await;
    assert_eq!(missing.status, StatusCode::UNPROCESSABLE_ENTITY);

    assert_eq!(
        server.poll(&login, VERIFIER).await.body["status"],
        "pending"
    );
    // Stepping up in the same session does not invalidate what was shown.
    server.set_step_up_age(0).await;
    assert_eq!(
        server.decide_login("approve", &login).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_late_pickup_does_not_extend_the_session() {
    const TTL_MS: i64 = 3_600_000;
    let server = start_with(|c| c.session_ttl_ms = TTL_MS).await;
    let login = server.start_login().await;
    let before = now_ms();
    assert_eq!(
        server.decide_login("approve", &login).await.status,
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
    let session = server.session(&collected.cookie().unwrap()).await;
    assert_eq!(session.expires_at, expires_at);
}

#[tokio::test]
async fn malformed_verifiers_are_refused_without_disturbing_the_login() {
    let server = start().await;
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
        let server = start().await;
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
async fn disconnect_during_login(server: &Harness, polls: usize) -> bool {
    use axum::extract::State;
    use mast_server::routes::ApiJson;
    use mast_server::routes::cli_login;

    let login = server.start_login().await;
    let auth = server.auth_user().await;
    let body = server.decision(&login, server.browser_cookie()).await;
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
            assert!(next.cookie().is_none());
            let cookie = response.headers()[SET_COOKIE].to_str().unwrap();
            cookie.split(';').next().unwrap().to_owned()
        }
        None => {
            assert_eq!(next.body["status"], "approved");
            next.cookie().unwrap()
        }
    };
    let me = server.get_as("/auth/me", &cookie).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["user"]["username"], "alice");
    interrupted
}

#[tokio::test]
async fn storage_faults_keep_a_denial_final_and_a_session_collectable() {
    use axum::extract::State;
    use mast_server::routes::ApiJson;
    use mast_server::routes::cli_login;

    let server = start().await;
    let (denied, approved) = (server.start_login().await, server.start_login().await);
    assert_eq!(
        server.decide_login("approve", &approved).await.status,
        StatusCode::OK
    );
    let auth = server.auth_user().await;
    let body = server.decision(&denied, server.browser_cookie()).await;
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
    let server = start_with(|c| c.cli_login_ttl = ttl).await;
    let login = server.start_login().await;
    let user = server.session(server.browser_cookie()).await.user_id;
    assert_eq!(
        server.decide_login("approve", &login).await.status,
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
    let keep = server.session(server.browser_cookie()).await.id;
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
    let server = start().await;
    let token = "very-secret".into();
    let cookie = mast_server::auth::session_cookie_value(&server.state, &token, now_ms() + 5_000);
    let cookie = cookie.unwrap();
    assert!(cookie.is_sensitive());
    assert!(!format!("{cookie:?}").contains("very-secret"));
}

#[tokio::test]
async fn retrying_a_denial_records_who_made_it_not_who_retried() {
    let server = start().await;
    let login = server.start_login().await;
    let bob = server.sign_in_another_user("bob").await;
    // Both have the page open.
    for browser in [server.browser_cookie(), bob.as_str()] {
        let shown = server.inspect(&login, Some(browser)).await;
        assert_eq!(shown.status, StatusCode::OK);
    }
    // Alice denies, but her event cannot be saved.
    let alice = server.session(server.browser_cookie()).await.user_id;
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
        agent_token_id: None,
        agent_token_prefix: None,
        agent_token_label: None,
    };
    drop(logins.begin_denial(&login.id, &login.code, event).unwrap());

    let retried = server.decide_login_as("deny", &login, &bob, &bob).await;
    assert_eq!(retried.status, StatusCode::OK);
    let events = server.audit_events("cli_login_denied").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["actor_id"], alice.to_string());
    assert_eq!(events[0]["occurred_at"], 1);
    let again = server.decide_login_as("deny", &login, &bob, &bob).await;
    assert_eq!(again.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn approving_late_does_not_extend_the_login() {
    let ttl = Duration::from_millis(900);
    let server = start_with(|c| c.cli_login_ttl = ttl).await;
    let begun = std::time::Instant::now();
    let login = server.start_login().await;
    tokio::time::sleep(ttl / 2).await;
    assert_eq!(
        server.decide_login("approve", &login).await.status,
        StatusCode::OK
    );
    tokio::time::sleep((ttl + Duration::from_millis(50)).saturating_sub(begun.elapsed())).await;
    let poll = server.poll(&login, VERIFIER).await;
    assert_eq!(poll.status, StatusCode::GONE);
    assert!(poll.cookie().is_none());
}

#[tokio::test]
async fn revoking_an_uncollected_session_is_retried_by_its_hash() {
    let ttl = Duration::from_millis(500);
    let server = start_with(|c| c.cli_login_ttl = ttl).await;
    let login = server.start_login().await;
    assert_eq!(
        server.decide_login("approve", &login).await.status,
        StatusCode::OK
    );
    tokio::time::sleep(ttl).await;
    server.state.store.close().await;
    for _ in 0..2 {
        server.state.sweep().await;
        let remembered = server.state.cli_logins.purge_expired();
        assert_eq!(remembered.len(), 1);
        assert!(remembered[0].0 == login.id, "another login was remembered");
        // A SHA-512 digest, not a bearer token.
        assert_eq!(remembered[0].1.len(), 64);
    }
}
