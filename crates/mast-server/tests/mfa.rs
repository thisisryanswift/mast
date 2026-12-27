//! End-to-end integration tests for 2FA / MFA (RFC 6238 TOTP, single-use recovery codes,
//! enforced second factor on password login, replay protection, challenge invalidation,
//! TOTP step-up, and audit verification).

use std::sync::Arc;
use std::time::Duration;

use mast_core::now_ms;
use mast_crypto::{Key256, totp_code_for_step};
use mast_server::{AppState, ServerConfig};
use mast_store::SqliteStore;
use reqwest::header::{COOKIE, SET_COOKIE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "another very strong passphrase 99";

struct Harness {
    base: String,
    client: reqwest::Client,
    cookie: Option<String>,
    _server: tokio::task::JoinHandle<()>,
}

struct Reply {
    status: StatusCode,
    headers: reqwest::header::HeaderMap,
    body: Value,
}

impl Harness {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
        let mut config = ServerConfig::new(base.clone());
        config.jit_hold = Duration::from_secs(5);
        let state = AppState::new(store, Key256::generate(), config).unwrap();
        let server = tokio::spawn(async move {
            mast_server::serve(listener, state).await.unwrap();
        });
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        Self {
            base,
            client,
            cookie: None,
            _server: server,
        }
    }

    async fn req(&mut self, method: Method, path: &str, body: Option<Value>) -> Reply {
        let mut req = self
            .client
            .request(method.clone(), format!("{}/api/v1{path}", self.base));
        if let Some(cookie) = &self.cookie {
            req = req.header(COOKIE, cookie);
        }
        if method != Method::GET {
            req = req.header("X-MAST-CSRF", "1");
            req = req.json(&body.unwrap_or_else(|| json!({})));
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        if let Some(cookie) = extract_session_cookie(&headers) {
            self.cookie = Some(cookie);
        }
        let text = resp.text().await.unwrap_or_default();
        let body = serde_json::from_str(&text).unwrap_or(Value::Null);
        Reply {
            status,
            headers,
            body,
        }
    }

    async fn setup_admin(&mut self) {
        let r = self
            .req(
                Method::POST,
                "/auth/setup",
                Some(json!({
                    "username": "alice",
                    "display_name": "Alice",
                    "password": PASSWORD,
                })),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED);
    }
}

fn extract_session_cookie(headers: &reqwest::header::HeaderMap) -> Option<String> {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("mast_session="))
        .and_then(|v| v.split(';').next())
        .filter(|v| *v != "mast_session=")
        .map(str::to_owned)
}

fn base32_decode(input: &str) -> Vec<u8> {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    for ch in input.bytes() {
        let val = ALPHA.iter().position(|&b| b == ch).expect("valid base32") as u32;
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}

#[tokio::test]
async fn totp_enrollment_enforced_login_replay_guard_recovery_and_disable() {
    let mut h = Harness::start().await;
    h.setup_admin().await;

    // 1. Before enrollment, /auth/me reports totp_enabled = false
    let me = h.req(Method::GET, "/auth/me", None).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["mfa"]["totp_enabled"], false);
    assert_eq!(me.body["mfa"]["recovery_codes_remaining"], 0);

    // 2. Setup TOTP -> returns secret_base32 & otpauth_uri
    let setup = h.req(Method::POST, "/auth/mfa/totp/setup", None).await;
    assert_eq!(setup.status, StatusCode::OK);
    let secret_b32 = setup.body["secret_base32"].as_str().unwrap().to_owned();
    let uri = setup.body["otpauth_uri"].as_str().unwrap().to_owned();
    assert!(uri.starts_with("otpauth://totp/MAST:alice?secret="));
    assert!(uri.contains(&secret_b32));
    let secret = base32_decode(&secret_b32);

    // 3. Invalid code cannot confirm enrollment
    let bad_confirm = h
        .req(
            Method::POST,
            "/auth/mfa/totp/confirm",
            Some(json!({ "code": "000000" })),
        )
        .await;
    assert_eq!(bad_confirm.status, StatusCode::UNPROCESSABLE_ENTITY);

    // 4. Confirm with step - 1 so current step stays free for login test (and step - 1 is burned!)
    let step = now_ms().div_euclid(30_000);
    let code_prev = totp_code_for_step(&secret, step - 1);
    let confirm = h
        .req(
            Method::POST,
            "/auth/mfa/totp/confirm",
            Some(json!({ "code": code_prev })),
        )
        .await;
    assert_eq!(confirm.status, StatusCode::OK);
    assert_eq!(confirm.body["totp_enabled"], true);
    let recovery_codes: Vec<String> = confirm.body["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(recovery_codes.len(), 10);

    // Duplicate setup while enabled -> 409 Conflict
    let dup = h.req(Method::POST, "/auth/mfa/totp/setup", None).await;
    assert_eq!(dup.status, StatusCode::CONFLICT);

    // Admin /users list exposes mfa_enabled = true
    let users = h.req(Method::GET, "/users", None).await;
    assert_eq!(users.status, StatusCode::OK);
    assert_eq!(users.body["users"][0]["mfa_enabled"], true);

    // 5. Logout and sign in with password -> MUST require MFA, NO session cookie set
    let _ = h.req(Method::POST, "/auth/logout", None).await;
    h.cookie = None;
    let login = h
        .req(
            Method::POST,
            "/auth/login",
            Some(json!({ "username": "alice", "password": PASSWORD })),
        )
        .await;
    assert_eq!(login.status, StatusCode::OK);
    assert_eq!(login.body["mfa_required"], true);
    assert!(extract_session_cookie(&login.headers).is_none());
    assert!(h.cookie.is_none());
    let challenge_id = login.body["mfa_challenge_id"].as_str().unwrap().to_owned();

    // Unauthenticated access still rejected
    let unauth = h.req(Method::GET, "/auth/me", None).await;
    assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);

    // 6. Replaying the exact same step - 1 TOTP code used during confirm MUST fail closed
    let replay = h
        .req(
            Method::POST,
            "/auth/mfa/verify",
            Some(json!({ "challenge_id": challenge_id, "code": code_prev })),
        )
        .await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
    assert!(h.cookie.is_none());

    // 7. Valid current-step TOTP code completes login and sets session cookie
    let code_cur = totp_code_for_step(&secret, step);
    let verify = h
        .req(
            Method::POST,
            "/auth/mfa/verify",
            Some(json!({ "challenge_id": challenge_id, "code": code_cur })),
        )
        .await;
    assert_eq!(verify.status, StatusCode::OK);
    assert_eq!(verify.body["user"]["username"], "alice");
    assert!(h.cookie.is_some());

    // Reusing the same challenge ID fails closed
    let reuse_challenge = h
        .req(
            Method::POST,
            "/auth/mfa/verify",
            Some(json!({ "challenge_id": challenge_id, "code": totp_code_for_step(&secret, step + 1) })),
        )
        .await;
    assert_eq!(reuse_challenge.status, StatusCode::UNAUTHORIZED);

    // 8. Step-up with next-step TOTP code succeeds (and cannot be replayed)
    let code_next = totp_code_for_step(&secret, step + 1);
    let step_up = h
        .req(
            Method::POST,
            "/auth/step-up/totp",
            Some(json!({ "code": code_next })),
        )
        .await;
    assert_eq!(step_up.status, StatusCode::OK);
    assert!(step_up.body["step_up_valid_until"].as_i64().is_some());

    let step_up_replay = h
        .req(
            Method::POST,
            "/auth/step-up/totp",
            Some(json!({ "code": code_next })),
        )
        .await;
    assert_eq!(step_up_replay.status, StatusCode::UNAUTHORIZED);

    // 9. Recovery code login works once and fails on reuse
    let _ = h.req(Method::POST, "/auth/logout", None).await;
    h.cookie = None;
    let login2 = h
        .req(
            Method::POST,
            "/auth/login",
            Some(json!({ "username": "alice", "password": PASSWORD })),
        )
        .await;
    let ch2 = login2.body["mfa_challenge_id"].as_str().unwrap().to_owned();
    let verify_rec = h
        .req(
            Method::POST,
            "/auth/mfa/verify",
            Some(json!({ "challenge_id": ch2, "code": recovery_codes[0] })),
        )
        .await;
    assert_eq!(verify_rec.status, StatusCode::OK);
    assert_eq!(verify_rec.body["recovery_codes_remaining"], 9);

    // Reusing recovery_codes[0] fails closed
    let _ = h.req(Method::POST, "/auth/logout", None).await;
    h.cookie = None;
    let login3 = h
        .req(
            Method::POST,
            "/auth/login",
            Some(json!({ "username": "alice", "password": PASSWORD })),
        )
        .await;
    let ch3 = login3.body["mfa_challenge_id"].as_str().unwrap().to_owned();
    let reuse_rec = h
        .req(
            Method::POST,
            "/auth/mfa/verify",
            Some(json!({ "challenge_id": ch3, "code": recovery_codes[0] })),
        )
        .await;
    assert_eq!(reuse_rec.status, StatusCode::UNAUTHORIZED);

    // Fresh recovery_codes[1] logs in cleanly
    let ok_rec = h
        .req(
            Method::POST,
            "/auth/mfa/verify",
            Some(json!({ "challenge_id": ch3, "code": recovery_codes[1] })),
        )
        .await;
    assert_eq!(ok_rec.status, StatusCode::OK);
    assert_eq!(ok_rec.body["recovery_codes_remaining"], 8);

    // 10. Regenerate recovery codes invalidates old ones and returns 10 fresh ones
    let regen = h
        .req(Method::POST, "/auth/mfa/recovery-codes/regenerate", None)
        .await;
    assert_eq!(regen.status, StatusCode::OK);
    let new_codes: Vec<String> = regen.body["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(new_codes.len(), 10);

    // Disable 2FA fails with old invalidated recovery code, succeeds with a new one
    let bad_disable = h
        .req(
            Method::POST,
            "/auth/mfa/totp/disable",
            Some(json!({ "code": recovery_codes[2] })),
        )
        .await;
    assert_eq!(bad_disable.status, StatusCode::UNAUTHORIZED);

    let disable = h
        .req(
            Method::POST,
            "/auth/mfa/totp/disable",
            Some(json!({ "code": new_codes[0] })),
        )
        .await;
    assert_eq!(disable.status, StatusCode::OK);
    assert_eq!(disable.body["totp_enabled"], false);

    // 11. Audit chain verifies cleanly and never leaks TOTP secret or recovery codes
    let audit_verify = h.req(Method::POST, "/audit/verify", None).await;
    assert_eq!(audit_verify.status, StatusCode::OK);
    assert_eq!(audit_verify.body["valid"], true);
    let audit_list = h.req(Method::GET, "/audit?limit=100", None).await;
    let raw_audit = audit_list.body.to_string();
    assert!(!raw_audit.contains(&secret_b32));
    assert!(!raw_audit.contains(&recovery_codes[0]));
    assert!(!raw_audit.contains(&new_codes[0]));
    assert!(raw_audit.contains("mfa.enrolled"));
    assert!(raw_audit.contains("mfa.verified"));
    assert!(raw_audit.contains("mfa.recovery_code_used"));
    assert!(raw_audit.contains("mfa.disabled"));

    // 12. After disabling, password login works directly again
    let _ = h.req(Method::POST, "/auth/logout", None).await;
    h.cookie = None;
    let direct = h
        .req(
            Method::POST,
            "/auth/login",
            Some(json!({ "username": "alice", "password": PASSWORD })),
        )
        .await;
    assert_eq!(direct.status, StatusCode::OK);
    assert!(direct.body.get("mfa_required").is_none());
    assert!(h.cookie.is_some());
}

#[tokio::test]
async fn mfa_challenge_burns_after_five_failures_and_invalidates_on_password_change() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let setup = h.req(Method::POST, "/auth/mfa/totp/setup", None).await;
    let secret = base32_decode(setup.body["secret_base32"].as_str().unwrap());
    let step = now_ms().div_euclid(30_000);
    let confirm = h
        .req(
            Method::POST,
            "/auth/mfa/totp/confirm",
            Some(json!({ "code": totp_code_for_step(&secret, step - 1) })),
        )
        .await;
    let codes: Vec<String> = confirm.body["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();

    // Start an unauthenticated login challenge (separate client state)
    let saved_cookie = h.cookie.take();
    let login = h
        .req(
            Method::POST,
            "/auth/login",
            Some(json!({ "username": "alice", "password": PASSWORD })),
        )
        .await;
    let ch_burn = login.body["mfa_challenge_id"].as_str().unwrap().to_owned();
    for _ in 0..5 {
        let r = h
            .req(
                Method::POST,
                "/auth/mfa/verify",
                Some(json!({ "challenge_id": ch_burn, "code": "999999" })),
            )
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    // Even a valid recovery code is rejected now that the challenge is burned
    let after_burn = h
        .req(
            Method::POST,
            "/auth/mfa/verify",
            Some(json!({ "challenge_id": ch_burn, "code": codes[0] })),
        )
        .await;
    assert_eq!(after_burn.status, StatusCode::UNAUTHORIZED);

    // Issue a fresh MFA challenge under old password, then change password on the existing session
    let login2 = h
        .req(
            Method::POST,
            "/auth/login",
            Some(json!({ "username": "alice", "password": PASSWORD })),
        )
        .await;
    let ch_stale = login2.body["mfa_challenge_id"].as_str().unwrap().to_owned();

    h.cookie = saved_cookie;
    let chg = h
        .req(
            Method::POST,
            "/auth/change-password",
            Some(json!({ "current_password": PASSWORD, "new_password": NEW_PASSWORD })),
        )
        .await;
    assert_eq!(chg.status, StatusCode::OK);

    // Completing the old-password MFA challenge MUST fail closed
    h.cookie = None;
    let stale_verify = h
        .req(
            Method::POST,
            "/auth/mfa/verify",
            Some(json!({ "challenge_id": ch_stale, "code": codes[1] })),
        )
        .await;
    assert_eq!(stale_verify.status, StatusCode::UNAUTHORIZED);
    assert!(h.cookie.is_none());
}
