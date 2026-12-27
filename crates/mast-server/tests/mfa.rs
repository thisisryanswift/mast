//! End-to-end integration tests for 2FA / MFA (RFC 6238 TOTP, single-use recovery codes,
//! enforced second factor on password login, replay protection, challenge invalidation,
//! progressive lockout, session revocation on enrollment, seed-swap protection, strong-auth
//! login policy, TOTP step-up, OAuth client PATCH safety, and audit verification).

use std::sync::Arc;
use std::time::Duration;

use mast_core::{OAuthPendingFlow, ServiceId, UserId, now_ms};
use mast_crypto::{Key256, totp_code_for_step};
use mast_server::{AppState, ServerConfig};
use mast_store::{MfaRepo, OAuthFlowRepo, SqliteStore, UserRepo};
use reqwest::header::{CACHE_CONTROL, COOKIE, SET_COOKIE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "another very strong passphrase 99";

struct Harness {
    base: String,
    state: AppState,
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
        let server_state = state.clone();
        let server = tokio::spawn(async move {
            mast_server::serve(listener, server_state).await.unwrap();
        });
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        Self {
            base,
            state,
            client,
            cookie: None,
            _server: server,
        }
    }

    async fn req(&mut self, method: Method, path: &str, body: Option<Value>) -> Reply {
        let cookie = self.cookie.clone();
        let reply = self
            .req_with_cookie(method, path, body, cookie.as_deref())
            .await;
        if let Some(new_cookie) = extract_session_cookie(&reply.headers) {
            self.cookie = Some(new_cookie);
        }
        reply
    }

    async fn req_with_cookie(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        cookie: Option<&str>,
    ) -> Reply {
        let mut req = self
            .client
            .request(method.clone(), format!("{}/api/v1{path}", self.base));
        if let Some(cookie) = cookie {
            req = req.header(COOKIE, cookie);
        }
        if method != Method::GET {
            req = req.header("X-MAST-CSRF", "1");
            req = req.json(&body.unwrap_or_else(|| json!({})));
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let text = resp.text().await.unwrap_or_default();
        let body = serde_json::from_str(&text).unwrap_or(Value::Null);
        Reply {
            status,
            headers,
            body,
        }
    }

    async fn setup_admin(&mut self) -> (UserId, String) {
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
        (
            UserId::from(r.body["user"]["id"].as_str().unwrap()),
            r.body["default_vault"]["id"].as_str().unwrap().to_owned(),
        )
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
    assert_eq!(me.body["mfa"]["require_strong_auth"], false);

    // 2. Setup TOTP -> returns secret_base32 & otpauth_uri with Cache-Control: no-store
    let setup = h.req(Method::POST, "/auth/mfa/totp/setup", None).await;
    assert_eq!(setup.status, StatusCode::OK);
    assert_eq!(
        setup
            .headers
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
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
    assert_eq!(
        confirm
            .headers
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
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

    // Password-only step-up MUST be rejected once 2FA is enabled
    let pw_step_up = h
        .req(
            Method::POST,
            "/auth/step-up/password",
            Some(json!({ "password": PASSWORD })),
        )
        .await;
    assert_eq!(pw_step_up.status, StatusCode::FORBIDDEN);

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

    // 8. Step-up with next-step TOTP code succeeds (and replay returns 403, not 401!)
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
    assert_eq!(step_up_replay.status, StatusCode::FORBIDDEN);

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

    // 10. Regenerate recovery codes requires a valid current code (wrong code -> 403),
    // invalidates old ones, and returns 10 fresh ones with Cache-Control: no-store
    let bad_regen = h
        .req(
            Method::POST,
            "/auth/mfa/recovery-codes/regenerate",
            Some(json!({ "code": "000000" })),
        )
        .await;
    assert_eq!(bad_regen.status, StatusCode::FORBIDDEN);

    let regen = h
        .req(
            Method::POST,
            "/auth/mfa/recovery-codes/regenerate",
            Some(json!({ "code": recovery_codes[2] })),
        )
        .await;
    assert_eq!(regen.status, StatusCode::OK);
    assert_eq!(
        regen
            .headers
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let new_codes: Vec<String> = regen.body["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(new_codes.len(), 10);

    // Disable 2FA fails with 403 (NOT 401!) for old invalidated recovery code; session stays valid
    let bad_disable = h
        .req(
            Method::POST,
            "/auth/mfa/totp/disable",
            Some(json!({ "code": recovery_codes[3] })),
        )
        .await;
    assert_eq!(bad_disable.status, StatusCode::FORBIDDEN);
    assert_eq!(
        h.req(Method::GET, "/auth/me", None).await.status,
        StatusCode::OK
    );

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

    // 5 consecutive failures also triggered progressive lockout on a fresh login challenge!
    let login2 = h
        .req(
            Method::POST,
            "/auth/login",
            Some(json!({ "username": "alice", "password": PASSWORD })),
        )
        .await;
    let ch_locked = login2.body["mfa_challenge_id"].as_str().unwrap().to_owned();
    let locked_resp = h
        .req(
            Method::POST,
            "/auth/mfa/verify",
            Some(json!({ "challenge_id": ch_locked, "code": codes[0] })),
        )
        .await;
    assert_eq!(locked_resp.status, StatusCode::TOO_MANY_REQUESTS);

    // Change password on the existing TOTP-confirmed session, then verify old-password challenge fails
    h.cookie = saved_cookie;
    let chg = h
        .req(
            Method::POST,
            "/auth/change-password",
            Some(json!({ "current_password": PASSWORD, "new_password": NEW_PASSWORD })),
        )
        .await;
    assert_eq!(chg.status, StatusCode::OK);

    // Completing the old-password MFA challenge MUST fail closed with 401 (password mismatch checked before factor)
    h.cookie = None;
    let stale_verify = h
        .req(
            Method::POST,
            "/auth/mfa/verify",
            Some(json!({ "challenge_id": ch_locked, "code": codes[1] })),
        )
        .await;
    assert_eq!(stale_verify.status, StatusCode::UNAUTHORIZED);
    assert!(h.cookie.is_none());
}

#[tokio::test]
async fn totp_enrollment_revokes_other_sessions_and_blocks_seed_swap() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let session_a = h.cookie.clone().unwrap();

    // Create a second independent password-only session B before enrollment
    let login_b = h
        .req_with_cookie(
            Method::POST,
            "/auth/login",
            Some(json!({ "username": "alice", "password": PASSWORD })),
            None,
        )
        .await;
    assert_eq!(login_b.status, StatusCode::OK);
    let session_b = extract_session_cookie(&login_b.headers).unwrap();

    // Session A starts setup (seed A), then Session B starts setup (overwriting with seed B)
    let setup_a = h
        .req_with_cookie(Method::POST, "/auth/mfa/totp/setup", None, Some(&session_a))
        .await;
    assert_eq!(setup_a.status, StatusCode::OK);
    let secret_a = base32_decode(setup_a.body["secret_base32"].as_str().unwrap());

    let setup_b = h
        .req_with_cookie(Method::POST, "/auth/mfa/totp/setup", None, Some(&session_b))
        .await;
    assert_eq!(setup_b.status, StatusCode::OK);
    let secret_b = base32_decode(setup_b.body["secret_base32"].as_str().unwrap());

    let step = now_ms().div_euclid(30_000);
    // Session A trying to confirm seed A MUST fail with 409 Conflict (seed & session mismatch)
    let confirm_a = h
        .req_with_cookie(
            Method::POST,
            "/auth/mfa/totp/confirm",
            Some(json!({ "code": totp_code_for_step(&secret_a, step) })),
            Some(&session_a),
        )
        .await;
    assert_eq!(confirm_a.status, StatusCode::CONFLICT);

    // Session B confirms seed B -> succeeds and immediately revokes Session A!
    let confirm_b = h
        .req_with_cookie(
            Method::POST,
            "/auth/mfa/totp/confirm",
            Some(json!({ "code": totp_code_for_step(&secret_b, step) })),
            Some(&session_b),
        )
        .await;
    assert_eq!(confirm_b.status, StatusCode::OK);

    // Pre-existing password-only Session A is now dead (401)
    let check_a = h
        .req_with_cookie(Method::GET, "/auth/me", None, Some(&session_a))
        .await;
    assert_eq!(check_a.status, StatusCode::UNAUTHORIZED);

    // Session B stays authenticated and stepped up via TOTP
    let check_b = h
        .req_with_cookie(Method::GET, "/auth/me", None, Some(&session_b))
        .await;
    assert_eq!(check_b.status, StatusCode::OK);
    assert_eq!(check_b.body["mfa"]["totp_enabled"], true);
}

#[tokio::test]
async fn require_strong_auth_policy_and_offline_mfa_disable_recovery() {
    let mut h = Harness::start().await;
    let (user_id, _) = h.setup_admin().await;

    // Cannot enable require_strong_auth without a Passkey or enabled TOTP
    let no_factor = h
        .req(
            Method::POST,
            "/auth/mfa/policy",
            Some(json!({ "require_strong_auth": true })),
        )
        .await;
    assert_eq!(no_factor.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Enroll TOTP, then enable require_strong_auth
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
    assert_eq!(confirm.status, StatusCode::OK);
    let code0 = confirm.body["recovery_codes"][0]
        .as_str()
        .unwrap()
        .to_owned();

    let enable_policy = h
        .req(
            Method::POST,
            "/auth/mfa/policy",
            Some(json!({ "require_strong_auth": true })),
        )
        .await;
    assert_eq!(enable_policy.status, StatusCode::OK);
    assert_eq!(enable_policy.body["require_strong_auth"], true);

    // Disabling TOTP while require_strong_auth is true and no Passkey exists MUST fail (409)
    let blocked_disable = h
        .req(
            Method::POST,
            "/auth/mfa/totp/disable",
            Some(json!({ "code": code0 })),
        )
        .await;
    assert_eq!(blocked_disable.status, StatusCode::CONFLICT);

    // Offline break-glass disable (`enforce_strong_auth_policy = false`) clears BOTH TOTP and policy
    let cleared = h
        .state
        .store
        .disable_user_mfa(&user_id, None, false)
        .await
        .unwrap();
    assert!(cleared);
    let user = h
        .state
        .store
        .get_user_by_id(&user_id)
        .await
        .unwrap()
        .unwrap();
    assert!(!user.require_strong_auth);
    assert!(
        h.state
            .store
            .get_user_totp(&user_id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn concurrent_mfa_verify_serializes_and_bogus_challenge_ids_fail_closed() {
    let mut h = Harness::start().await;
    let (user_id, _) = h.setup_admin().await;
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
    let c0 = confirm.body["recovery_codes"][0]
        .as_str()
        .unwrap()
        .to_owned();
    let c1 = confirm.body["recovery_codes"][1]
        .as_str()
        .unwrap()
        .to_owned();

    // Oversized / malformed challenge IDs fail cleanly without touching a real challenge
    let bogus = h
        .req_with_cookie(
            Method::POST,
            "/auth/mfa/verify",
            Some(json!({ "challenge_id": "x".repeat(500), "code": "123456" })),
            None,
        )
        .await;
    assert_eq!(bogus.status, StatusCode::UNAUTHORIZED);

    // Issue one challenge and race two valid distinct recovery codes concurrently
    let login = h
        .req_with_cookie(
            Method::POST,
            "/auth/login",
            Some(json!({ "username": "alice", "password": PASSWORD })),
            None,
        )
        .await;
    let ch = login.body["mfa_challenge_id"].as_str().unwrap().to_owned();
    let (r0, r1) = tokio::join!(
        h.req_with_cookie(
            Method::POST,
            "/auth/mfa/verify",
            Some(json!({ "challenge_id": ch, "code": c0 })),
            None,
        ),
        h.req_with_cookie(
            Method::POST,
            "/auth/mfa/verify",
            Some(json!({ "challenge_id": ch, "code": c1 })),
            None,
        ),
    );
    let statuses = [r0.status, r1.status];
    assert_eq!(
        statuses.iter().filter(|s| **s == StatusCode::OK).count(),
        1,
        "exactly one concurrent verify must succeed; got {statuses:?}"
    );
    // Critically: only ONE recovery code was consumed (9 remaining, not 8!)
    let remaining = h
        .state
        .store
        .count_unused_recovery_codes(&user_id)
        .await
        .unwrap();
    assert_eq!(remaining, 9);
}

#[tokio::test]
async fn service_patch_exposes_safe_oauth_metadata_preserves_secret_and_clears_pending_flows() {
    let mut h = Harness::start().await;
    let (user_id, vault_id) = h.setup_admin().await;

    let created = h
        .req(
            Method::POST,
            &format!("/vaults/{vault_id}/services"),
            Some(json!({
                "slug": "todoist",
                "display_name": "Todoist",
                "service_kind": "http_upstream",
                "upstream_url": "https://api.todoist.com/",
                "auth_mode": "oauth21",
                "audit_redaction_mode": "keys_only",
                "oauth_client": {
                    "client_id": "cid-todoist",
                    "client_secret": "super-secret-value-never-returned",
                    "scopes": ["data:read"],
                    "authorize_url": "https://app.todoist.com/oauth/authorize",
                    "token_url": "https://api.todoist.com/oauth/access_token",
                    "token_auth_method": "post"
                }
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let svc = &created.body["service"];
    let service_id = svc["id"].as_str().unwrap().to_owned();
    assert_eq!(svc["has_oauth_client"], true);
    assert_eq!(svc["oauth_client"]["client_id"], "cid-todoist");
    assert_eq!(svc["oauth_client"]["has_client_secret"], true);
    assert_eq!(svc["oauth_client"]["scopes"], json!(["data:read"]));
    assert!(
        !created
            .body
            .to_string()
            .contains("super-secret-value-never-returned")
    );

    // Seed a pending OAuth flow for this Service
    h.state
        .store
        .create_oauth_flow(&OAuthPendingFlow {
            state: "pending-state-123".into(),
            service_id: ServiceId::from(service_id.as_str()),
            initiated_by_user: user_id.clone(),
            pkce_verifier_enc: vec![1, 2, 3],
            redirect_uri: "https://mast.example/oauth/callback".into(),
            issuer: None,
            token_endpoint: "https://api.todoist.com/oauth/access_token".into(),
            client_id: "cid-todoist".into(),
            client_secret_enc: None,
            expires_at: now_ms() + 60_000,
            created_at: now_ms(),
        })
        .await
        .unwrap();

    // Widening allowed_hosts clears pending OAuth flows while PRESERVING static oauth_client
    let widen = h
        .req(
            Method::PATCH,
            &format!("/services/{service_id}"),
            Some(json!({
                "proxy_config": { "allowed_hosts": ["api.todoist.com", "sync.todoist.com"] }
            })),
        )
        .await;
    assert_eq!(widen.status, StatusCode::OK);
    assert_eq!(widen.body["service"]["has_oauth_client"], true);
    assert_eq!(
        widen.body["service"]["oauth_client"]["client_id"],
        "cid-todoist"
    );
    assert!(
        h.state
            .store
            .get_oauth_flow("pending-state-123")
            .await
            .unwrap()
            .is_none(),
        "pending OAuth flow must be invalidated when allowed_hosts widens"
    );

    // Updating scopes with preserve_client_secret=true keeps the existing secret intact
    let update_scopes = h
        .req(
            Method::PATCH,
            &format!("/services/{service_id}"),
            Some(json!({
                "oauth_client": {
                    "client_id": "cid-todoist",
                    "preserve_client_secret": true,
                    "scopes": ["data:read", "task:add"],
                    "authorize_url": "https://app.todoist.com/oauth/authorize",
                    "token_url": "https://api.todoist.com/oauth/access_token",
                    "token_auth_method": "basic"
                }
            })),
        )
        .await;
    assert_eq!(update_scopes.status, StatusCode::OK);
    assert_eq!(
        update_scopes.body["service"]["oauth_client"]["has_client_secret"],
        true
    );
    assert_eq!(
        update_scopes.body["service"]["oauth_client"]["token_auth_method"],
        "basic"
    );
    assert_eq!(
        update_scopes.body["service"]["oauth_client"]["scopes"],
        json!(["data:read", "task:add"])
    );
    assert!(
        !update_scopes
            .body
            .to_string()
            .contains("super-secret-value-never-returned")
    );

    // Changing upstream_url deletes the static OAuth client atomically
    let move_url = h
        .req(
            Method::PATCH,
            &format!("/services/{service_id}"),
            Some(json!({ "upstream_url": "https://api.example.com/" })),
        )
        .await;
    assert_eq!(move_url.status, StatusCode::OK);
    assert_eq!(move_url.body["service"]["has_oauth_client"], false);
    assert!(move_url.body["service"].get("oauth_client").is_none());
}
