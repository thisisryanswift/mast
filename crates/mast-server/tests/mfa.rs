//! End-to-end integration tests for 2FA / MFA (RFC 6238 TOTP, single-use recovery codes,
//! enforced second factor on password login, replay protection, challenge invalidation,
//! progressive lockout, session revocation on enrollment, seed-swap protection, strong-auth
//! login policy, TOTP step-up, OAuth client PATCH safety, and audit verification).

use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use mast_core::{
    CredentialKind, OAuthPendingFlow, ServiceId, SessionId, UserId, UserSession, now_ms,
};
use mast_crypto::totp_code_for_step;
use mast_mcp::{OAuth21ClientSecretPayload, OAuth21TokenPayload};
use mast_server::error::ApiError;
use mast_server::mfa_login::{LoginAttempt, SecondFactor};
use mast_store::{
    AuditRepo, LoginProof, MfaRepo, MfaTestSupport, OAuthFlowRepo, PasskeyUse, ServiceRepo,
    UserRepo, VerifiedCode,
};
use reqwest::header::CACHE_CONTROL;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

mod common;
use common::{Harness, PASSWORD, base32_decode, extract_session_cookie};

const NEW_PASSWORD: &str = "another very strong passphrase 99";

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
    // WITHOUT consuming the supplied recovery code.
    let blocked_disable = h
        .req(
            Method::POST,
            "/auth/mfa/totp/disable",
            Some(json!({ "code": code0 })),
        )
        .await;
    assert_eq!(blocked_disable.status, StatusCode::CONFLICT);
    assert!(
        blocked_disable.body["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("Require 2FA or Passkey")
    );
    let me_after = h.req(Method::GET, "/auth/me", None).await;
    assert_eq!(me_after.status, StatusCode::OK);
    assert_eq!(me_after.body["mfa"]["recovery_codes_remaining"], 10);
    assert_eq!(
        h.state
            .store
            .count_unused_recovery_codes(&user_id)
            .await
            .unwrap(),
        10
    );

    // Offline break-glass disable (`enforce_strong_auth_policy = false`) clears BOTH TOTP and policy
    let cleared = h
        .state
        .store
        .disable_user_mfa_offline(&user_id, now_ms())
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

    // Reject preserve_client_secret when token_url OR client_id changes (never leak old secret to new endpoint)
    let bad_token_url = h
        .req(
            Method::PATCH,
            &format!("/services/{service_id}"),
            Some(json!({
                "oauth_client": {
                    "client_id": "cid-todoist",
                    "preserve_client_secret": true,
                    "scopes": ["data:read"],
                    "authorize_url": "https://app.todoist.com/oauth/authorize",
                    "token_url": "https://evil.example.com/oauth/token",
                    "token_auth_method": "post"
                }
            })),
        )
        .await;
    assert_eq!(bad_token_url.status, StatusCode::UNPROCESSABLE_ENTITY);

    let bad_client_id = h
        .req(
            Method::PATCH,
            &format!("/services/{service_id}"),
            Some(json!({
                "oauth_client": {
                    "client_id": "cid-different",
                    "preserve_client_secret": true,
                    "scopes": ["data:read"],
                    "authorize_url": "https://app.todoist.com/oauth/authorize",
                    "token_url": "https://api.todoist.com/oauth/access_token",
                    "token_auth_method": "post"
                }
            })),
        )
        .await;
    assert_eq!(bad_client_id.status, StatusCode::UNPROCESSABLE_ENTITY);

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

/// Minimal real ES256 (P-256) software WebAuthn authenticator for end-to-end Passkey tests.
struct SoftEs256Passkey {
    key_pair: EcdsaKeyPair,
    cred_id: Vec<u8>,
    rp_id: String,
    origin: String,
    sign_count: u32,
}

impl SoftEs256Passkey {
    fn new(rp_id: &str, origin: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
        Self {
            key_pair,
            cred_id: b"mast-soft-es256-cred-id-01".to_vec(),
            rp_id: rp_id.to_owned(),
            origin: origin.to_owned(),
            sign_count: 1,
        }
    }

    fn cose_es256_public_key(&self) -> Vec<u8> {
        let pub_bytes = self.key_pair.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04);
        let x = &pub_bytes[1..33];
        let y = &pub_bytes[33..65];
        // CBOR map(5): {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: bstr(32) x, -3: bstr(32) y}
        let mut out = Vec::with_capacity(80);
        out.push(0xa5);
        out.extend_from_slice(&[0x01, 0x02]); // 1: 2
        out.extend_from_slice(&[0x03, 0x26]); // 3: -7
        out.extend_from_slice(&[0x20, 0x01]); // -1: 1
        out.extend_from_slice(&[0x21, 0x58, 0x20]); // -2: bytes(32)
        out.extend_from_slice(x);
        out.extend_from_slice(&[0x22, 0x58, 0x20]); // -3: bytes(32)
        out.extend_from_slice(y);
        out
    }

    fn register_response(&self, challenge_b64: &str) -> Value {
        let client_data = json!({
            "type": "webauthn.create",
            "challenge": challenge_b64,
            "origin": self.origin,
            "crossOrigin": false,
        })
        .to_string();
        let rp_hash = Sha256::digest(self.rp_id.as_bytes());
        let cose_key = self.cose_es256_public_key();
        // authData: rpIdHash(32) || flags(UP|UV|AT = 0x45) || signCount(4) || aaguid(16) || credIdLen(2) || credId || coseKey
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(0x45);
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]);
        auth_data.extend_from_slice(&(self.cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.cred_id);
        auth_data.extend_from_slice(&cose_key);

        // CBOR attestationObject: {"fmt": "none", "attStmt": {}, "authData": bstr(auth_data)}
        let mut att = Vec::new();
        att.push(0xa3);
        att.extend_from_slice(&[0x63]);
        att.extend_from_slice(b"fmt");
        att.extend_from_slice(&[0x64]);
        att.extend_from_slice(b"none");
        att.extend_from_slice(&[0x67]);
        att.extend_from_slice(b"attStmt");
        att.push(0xa0);
        att.extend_from_slice(&[0x68]);
        att.extend_from_slice(b"authData");
        assert!(auth_data.len() < 256);
        att.extend_from_slice(&[0x58, auth_data.len() as u8]);
        att.extend_from_slice(&auth_data);

        let id_b64 = URL_SAFE_NO_PAD.encode(&self.cred_id);
        json!({
            "id": id_b64,
            "rawId": id_b64,
            "type": "public-key",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data.as_bytes()),
                "attestationObject": URL_SAFE_NO_PAD.encode(&att),
            }
        })
    }

    fn assert_response(&mut self, challenge_b64: &str, corrupt_signature: bool) -> Value {
        let client_data = json!({
            "type": "webauthn.get",
            "challenge": challenge_b64,
            "origin": self.origin,
            "crossOrigin": false,
        })
        .to_string();
        let rp_hash = Sha256::digest(self.rp_id.as_bytes());
        let client_hash = Sha256::digest(client_data.as_bytes());
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(0x05); // UP | UV
        self.sign_count += 1;
        auth_data.extend_from_slice(&self.sign_count.to_be_bytes());

        let mut signed = Vec::with_capacity(auth_data.len() + client_hash.len());
        signed.extend_from_slice(&auth_data);
        signed.extend_from_slice(&client_hash);
        let rng = SystemRandom::new();
        let mut sig = self.key_pair.sign(&rng, &signed).unwrap().as_ref().to_vec();
        if corrupt_signature {
            let last = sig.len() - 1;
            sig[last] ^= 0xff;
        }
        let id_b64 = URL_SAFE_NO_PAD.encode(&self.cred_id);
        json!({
            "id": id_b64,
            "rawId": id_b64,
            "type": "public-key",
            "response": {
                "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data.as_bytes()),
                "signature": URL_SAFE_NO_PAD.encode(&sig),
            }
        })
    }
}

#[tokio::test]
async fn passkey_as_second_factor_after_password_login_and_binding_checks() {
    let mut h = Harness::start().await;
    let (_, _) = h.setup_admin().await;
    let port = h.base.rsplit(':').next().unwrap();
    let mut soft = SoftEs256Passkey::new("localhost", &format!("http://localhost:{port}"));

    // 1. Register a real ES256 Passkey (no TOTP enrolled)
    let reg_start = h
        .req(
            Method::POST,
            "/auth/passkeys/register/start",
            Some(json!({ "label": "Security Key" })),
        )
        .await;
    assert_eq!(reg_start.status, StatusCode::OK);
    let reg_ch = reg_start.body["challenge_id"].as_str().unwrap().to_owned();
    let webauthn_ch = reg_start.body["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let reg_finish = h
        .req(
            Method::POST,
            "/auth/passkeys/register/finish",
            Some(json!({
                "challenge_id": reg_ch,
                "label": "Security Key",
                "credential": soft.register_response(&webauthn_ch),
            })),
        )
        .await;
    assert_eq!(
        reg_finish.status,
        StatusCode::CREATED,
        "{:?}",
        reg_finish.body
    );

    // 2. Enable require_strong_auth (with Passkey only, no TOTP)
    let policy = h
        .req(
            Method::POST,
            "/auth/mfa/policy",
            Some(json!({ "require_strong_auth": true })),
        )
        .await;
    assert_eq!(policy.status, StatusCode::OK);
    assert_eq!(policy.body["require_strong_auth"], true);

    // 3. Logout and sign in with password -> MUST issue a passkey-only MFA challenge, no cookie
    let _ = h.req(Method::POST, "/auth/logout", None).await;
    h.cookie = None;
    let login_a = h
        .req(
            Method::POST,
            "/auth/login",
            Some(json!({ "username": "alice", "password": PASSWORD })),
        )
        .await;
    assert_eq!(login_a.status, StatusCode::OK);
    assert_eq!(login_a.body["mfa_required"], true);
    assert_eq!(login_a.body["methods"], json!(["passkey"]));
    assert!(extract_session_cookie(&login_a.headers).is_none());
    let mfa_ch_a = login_a.body["mfa_challenge_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // TOTP verify MUST fail closed on a Passkey-only MFA challenge
    let bad_totp = h
        .req(
            Method::POST,
            "/auth/mfa/verify",
            Some(json!({ "challenge_id": mfa_ch_a, "code": "123456" })),
        )
        .await;
    assert_eq!(bad_totp.status, StatusCode::UNAUTHORIZED);

    // Bogus / malformed challenge_id fails cleanly on passkey/start
    let bogus_start = h
        .req(
            Method::POST,
            "/auth/mfa/passkey/start",
            Some(json!({ "challenge_id": "not-valid" })),
        )
        .await;
    assert_eq!(bogus_start.status, StatusCode::UNAUTHORIZED);

    // 4. Start Passkey second-factor assertion on challenge A, and cross-binding check against B
    let login_b = h
        .req(
            Method::POST,
            "/auth/login",
            Some(json!({ "username": "alice", "password": PASSWORD })),
        )
        .await;
    let mfa_ch_b = login_b.body["mfa_challenge_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let pk_start_a = h
        .req(
            Method::POST,
            "/auth/mfa/passkey/start",
            Some(json!({ "challenge_id": mfa_ch_a })),
        )
        .await;
    assert_eq!(pk_start_a.status, StatusCode::OK);
    let wa_id_a = pk_start_a.body["webauthn_challenge_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let wa_ch_a = pk_start_a.body["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();

    // Using challenge A's WebAuthn assertion against MFA challenge B MUST fail closed
    let cross_bind = h
        .req(
            Method::POST,
            "/auth/mfa/passkey/finish",
            Some(json!({
                "challenge_id": mfa_ch_b,
                "webauthn_challenge_id": wa_id_a,
                "credential": soft.assert_response(&wa_ch_a, false),
            })),
        )
        .await;
    assert_eq!(cross_bind.status, StatusCode::UNAUTHORIZED);
    assert!(h.cookie.is_none());

    // 5. Corrupted Passkey signature fails closed without issuing a session
    let pk_start_retry = h
        .req(
            Method::POST,
            "/auth/mfa/passkey/start",
            Some(json!({ "challenge_id": mfa_ch_a })),
        )
        .await;
    assert_eq!(pk_start_retry.status, StatusCode::OK);
    let bad_wa_id = pk_start_retry.body["webauthn_challenge_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let bad_wa_ch = pk_start_retry.body["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let bad_sig = h
        .req(
            Method::POST,
            "/auth/mfa/passkey/finish",
            Some(json!({
                "challenge_id": mfa_ch_a,
                "webauthn_challenge_id": bad_wa_id,
                "credential": soft.assert_response(&bad_wa_ch, true),
            })),
        )
        .await;
    assert_eq!(bad_sig.status, StatusCode::UNAUTHORIZED);
    assert!(h.cookie.is_none());

    // 6. Valid Passkey assertion completes the two-step password + Passkey login
    let pk_start_ok = h
        .req(
            Method::POST,
            "/auth/mfa/passkey/start",
            Some(json!({ "challenge_id": mfa_ch_a })),
        )
        .await;
    assert_eq!(pk_start_ok.status, StatusCode::OK);
    let ok_wa_id = pk_start_ok.body["webauthn_challenge_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let ok_wa_ch = pk_start_ok.body["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let ok_finish = h
        .req(
            Method::POST,
            "/auth/mfa/passkey/finish",
            Some(json!({
                "challenge_id": mfa_ch_a,
                "webauthn_challenge_id": ok_wa_id,
                "credential": soft.assert_response(&ok_wa_ch, false),
            })),
        )
        .await;
    assert_eq!(ok_finish.status, StatusCode::OK, "{:?}", ok_finish.body);
    assert_eq!(ok_finish.body["user"]["username"], "alice");
    assert!(h.cookie.is_some());

    // Reusing the consumed MFA challenge MUST fail closed with structured challenge_expired detail
    let reuse_start = h
        .req_with_cookie(
            Method::POST,
            "/auth/mfa/passkey/start",
            Some(json!({ "challenge_id": mfa_ch_a })),
            None,
        )
        .await;
    assert_eq!(reuse_start.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        reuse_start.body["error"]["details"]["challenge_expired"],
        true
    );

    // The session genuinely satisfies require_strong_local_step_up (Passkey registration start
    // under require_strong_auth requires step_up_method in {totp, recovery_code, passkey}).
    let strong_action = h
        .req(
            Method::POST,
            "/auth/passkeys/register/start",
            Some(json!({ "label": "Backup Key" })),
        )
        .await;
    assert_eq!(
        strong_action.status,
        StatusCode::OK,
        "{:?}",
        strong_action.body
    );

    let audit = h.req(Method::GET, "/audit", None).await;
    assert_eq!(audit.status, StatusCode::OK);
    let events = audit.body["events"].as_array().unwrap();
    assert!(events.iter().any(|e| {
        e["event_type"] == "mfa.verified" && e["sanitized_meta"]["factor"] == "passkey"
    }));
    assert!(events.iter().any(|e| {
        e["event_type"] == "auth.login" && e["sanitized_meta"]["method"] == "password+passkey"
    }));

    // Verify atomic Passkey deletion guard at the store boundary: deleting a Passkey before
    // commit prevents session creation even with valid user_id and password_hash.
    let user = h
        .state
        .store
        .get_user_by_username("alice")
        .await
        .unwrap()
        .unwrap();
    let passkeys = h
        .state
        .store
        .list_passkeys_for_user(&user.id)
        .await
        .unwrap();
    assert_eq!(passkeys.len(), 1);
    let pk_row = &passkeys[0];
    // Turn off require_strong_auth temporarily so we can delete the Passkey
    let off = h
        .req(
            Method::POST,
            "/auth/mfa/policy",
            Some(json!({ "require_strong_auth": false })),
        )
        .await;
    assert_eq!(off.status, StatusCode::OK);
    let del = h
        .req(
            Method::DELETE,
            &format!("/auth/passkeys/{}", pk_row.id),
            None,
        )
        .await;
    assert_eq!(del.status, StatusCode::NO_CONTENT);

    let race_session = UserSession {
        id: SessionId::new(),
        user_id: user.id.clone(),
        token_hash: vec![7u8; 64],
        step_up_at: Some(now_ms()),
        step_up_method: Some("passkey".into()),
        expires_at: now_ms() + 60_000,
        created_at: now_ms(),
    };
    let committed = h
        .state
        .store
        .create_session_with_proof(
            &race_session,
            &LoginProof::Passkey {
                used: &PasskeyUse {
                    id: pk_row.id.clone(),
                    previous_json: pk_row.passkey_json.clone(),
                    next_json: pk_row.passkey_json.clone(),
                },
                password_hash: user.password_hash.as_deref(),
            },
            vec![],
        )
        .await
        .unwrap();
    assert!(!committed, "deleted Passkey must not commit a session row");
    assert!(
        h.state
            .store
            .get_session_by_hash(&race_session.token_hash, now_ms())
            .await
            .unwrap()
            .is_none()
    );

    // Verify audit chain integrity
    let verify_audit = h.req(Method::POST, "/audit/verify", None).await;
    assert_eq!(verify_audit.status, StatusCode::OK);
    assert_eq!(verify_audit.body["valid"], true);
}

#[tokio::test]
async fn service_dto_reports_has_refresh_token_without_exposing_tokens_or_extending_idle_lock() {
    let mut h = Harness::start().await;
    h.setup_admin().await;

    // Create a ram_locked Vault with a 1-second idle auto-lock so we also verify that
    // listing Services never extends the Vault's idle auto-lock timer.
    let v_resp = h
        .req(
            Method::POST,
            "/vaults",
            Some(json!({
                "slug": "oauth-idle-check",
                "display_name": "OAuth Idle Check",
                "lock_policy": "ram_locked",
                "auto_lock_seconds": 1,
                "master_password": PASSWORD
            })),
        )
        .await;
    assert_eq!(v_resp.status, StatusCode::CREATED);
    let vault_id = v_resp.body["vault"]["id"].as_str().unwrap().to_owned();

    let created = h
        .req(
            Method::POST,
            &format!("/vaults/{vault_id}/services"),
            Some(json!({
                "slug": "todoist-refresh",
                "display_name": "Todoist",
                "service_kind": "http_upstream",
                "upstream_url": "https://api.todoist.com/",
                "auth_mode": "oauth21",
                "audit_redaction_mode": "keys_only"
            })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let service_id = ServiceId::from(created.body["service"]["id"].as_str().unwrap());
    let svc = h
        .state
        .store
        .get_service_by_id(&service_id)
        .await
        .unwrap()
        .unwrap();

    // 1. Expired access token WITH refresh_token but NO static/dynamic client -> has_refresh_token = false
    let expired_at = now_ms() - 60_000;
    h.state
        .credentials
        .store(
            &h.state.credentials.lock(&svc.id).await,
            &svc,
            CredentialKind::Oauth21Tokens,
            &OAuth21TokenPayload {
                access_token: "secret-access-token".into(),
                refresh_token: Some("secret-refresh-token".into()),
                token_type: "Bearer".into(),
                scope: Some("data:read".into()),
                expires_at_ms: Some(expired_at),
            },
            Some(expired_at),
            now_ms(),
        )
        .await
        .unwrap();

    let got_no_client = h
        .req(Method::GET, &format!("/services/{service_id}"), None)
        .await;
    assert_eq!(got_no_client.status, StatusCode::OK);
    assert_eq!(got_no_client.body["service"]["has_credential"], true);
    assert_eq!(got_no_client.body["service"]["has_refresh_token"], false);

    // 2. Store static Oauth21Client alongside refresh_token -> has_refresh_token = true (never leaks tokens)
    h.state
        .credentials
        .store(
            &h.state.credentials.lock(&svc.id).await,
            &svc,
            CredentialKind::Oauth21Client,
            &OAuth21ClientSecretPayload {
                client_id: "cid-todoist".into(),
                client_secret: Some("secret-client-secret".into()),
                authorization_endpoint: "https://app.todoist.com/oauth/authorize".into(),
                token_endpoint: "https://api.todoist.com/oauth/access_token".into(),
                issuer: None,
                scopes: vec!["data:read".into()],
                basic_auth: false,
            },
            None,
            now_ms(),
        )
        .await
        .unwrap();

    let got = h
        .req(Method::GET, &format!("/services/{service_id}"), None)
        .await;
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(got.body["service"]["has_credential"], true);
    assert_eq!(got.body["service"]["has_refresh_token"], true);
    assert!(!got.body.to_string().contains("secret-access-token"));
    assert!(!got.body.to_string().contains("secret-refresh-token"));
    assert!(!got.body.to_string().contains("secret-client-secret"));

    // 3. Repeatedly listing Services across the 1s idle timeout MUST NOT keep the Vault unlocked
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(450)).await;
        let list = h
            .req(Method::GET, &format!("/vaults/{vault_id}/services"), None)
            .await;
        assert_eq!(list.status, StatusCode::OK);
    }
    let after_idle = h
        .req(Method::GET, &format!("/services/{service_id}"), None)
        .await;
    assert_eq!(after_idle.status, StatusCode::OK);
    assert!(
        after_idle.body["service"]
            .get("has_refresh_token")
            .is_none(),
        "ram_locked Vault with 1s auto-lock must auto-lock despite Service metadata listings"
    );
}

#[tokio::test]
async fn service_dto_reports_ram_only_static_token_hint_and_updated_at() {
    let mut h = Harness::start().await;
    h.setup_admin().await;

    let v_resp = h
        .req(
            Method::POST,
            "/vaults",
            Some(json!({
                "slug": "hint-check",
                "display_name": "Hint Check",
                "lock_policy": "ram_locked",
                "auto_lock_seconds": 1,
                "master_password": PASSWORD
            })),
        )
        .await;
    assert_eq!(v_resp.status, StatusCode::CREATED);
    let vault_id = v_resp.body["vault"]["id"].as_str().unwrap().to_owned();

    // 1. Long static bearer token -> emits ••••last4 when unlocked, never full secret, sets updated_at
    let long_secret = "tok_test_0123456789abcd9f2a";
    let long_svc = h
        .req(
            Method::POST,
            &format!("/vaults/{vault_id}/services"),
            Some(json!({
                "slug": "long-bearer",
                "display_name": "Long Bearer",
                "service_kind": "http_upstream",
                "upstream_url": "https://api.example.test/",
                "auth_mode": "static_bearer",
                "static_secret": { "value": long_secret }
            })),
        )
        .await;
    assert_eq!(long_svc.status, StatusCode::CREATED);
    assert_eq!(long_svc.body["service"]["credential_hint"], "••••9f2a");
    assert!(long_svc.body["service"]["credential_updated_at"].is_i64());
    assert!(!long_svc.body.to_string().contains("0123456789"));
    assert!(!long_svc.body.to_string().contains(long_secret));
    let long_id = long_svc.body["service"]["id"].as_str().unwrap().to_owned();

    // 2. Short static bearer token (< 16 chars) -> omits hint, keeps updated_at
    let short_svc = h
        .req(
            Method::POST,
            &format!("/vaults/{vault_id}/services"),
            Some(json!({
                "slug": "short-bearer",
                "display_name": "Short Bearer",
                "service_kind": "http_upstream",
                "upstream_url": "https://api.example.test/",
                "auth_mode": "static_bearer",
                "static_secret": { "value": "short-token" }
            })),
        )
        .await;
    assert_eq!(short_svc.status, StatusCode::CREATED);
    assert!(short_svc.body["service"].get("credential_hint").is_none());
    assert!(short_svc.body["service"]["credential_updated_at"].is_i64());

    // 3. Generic login password (even >= 16 chars) -> NEVER emits hint
    let login_svc = h
        .req(
            Method::POST,
            &format!("/vaults/{vault_id}/services"),
            Some(json!({
                "slug": "login-item",
                "display_name": "Login Item",
                "service_kind": "generic_secret",
                "auth_mode": "http_basic",
                "generic_login": {
                    "username": "alice",
                    "password": "super-long-password-9f2a"
                }
            })),
        )
        .await;
    assert_eq!(login_svc.status, StatusCode::CREATED);
    assert!(login_svc.body["service"].get("credential_hint").is_none());
    assert!(login_svc.body["service"]["credential_updated_at"].is_i64());

    // 4. Static header carrying Authorization: Basic (inline scheme or inject_prefix) -> NEVER emits hint
    let basic_inline = h
        .req(
            Method::POST,
            &format!("/vaults/{vault_id}/services"),
            Some(json!({
                "slug": "basic-inline",
                "display_name": "Basic Inline",
                "service_kind": "mcp_remote",
                "upstream_url": "https://mcp.example.test/mcp",
                "auth_mode": "static_header",
                "static_secret": {
                    "header_name": "Authorization",
                    "value": "Basic YWxpY2U6aHVudGVyMmh1bnRlcjJ4"
                }
            })),
        )
        .await;
    assert_eq!(basic_inline.status, StatusCode::CREATED);
    assert!(
        basic_inline.body["service"]
            .get("credential_hint")
            .is_none(),
        "static_header with Basic scheme in value must not emit credential_hint"
    );

    let basic_prefix = h
        .req(
            Method::POST,
            &format!("/vaults/{vault_id}/services"),
            Some(json!({
                "slug": "basic-prefix",
                "display_name": "Basic Prefix",
                "service_kind": "http_upstream",
                "upstream_url": "https://api.example.test/",
                "auth_mode": "static_header",
                "proxy_config": { "inject_header": "authorization", "inject_prefix": "Basic " },
                "static_secret": { "value": "YWxpY2U6aHVudGVyMmh1bnRlcjJ4" }
            })),
        )
        .await;
    assert_eq!(basic_prefix.status, StatusCode::CREATED);
    assert!(
        basic_prefix.body["service"]
            .get("credential_hint")
            .is_none(),
        "static_header with Basic inject_prefix must not emit credential_hint"
    );

    // 5. Updating an unrelated generic_login slot on a static_header Service must NOT advance credential_updated_at
    let mixed = h
        .req(
            Method::POST,
            &format!("/vaults/{vault_id}/services"),
            Some(json!({
                "slug": "mixed-cred",
                "display_name": "Mixed Cred",
                "service_kind": "http_upstream",
                "upstream_url": "https://api.example.test/",
                "auth_mode": "static_header",
                "static_secret": { "header_name": "X-API-Key", "value": "tok_test_mixed_0123456789ab" }
            })),
        )
        .await;
    assert_eq!(mixed.status, StatusCode::CREATED);
    let mixed_id = mixed.body["service"]["id"].as_str().unwrap().to_owned();
    let initial_updated_at = mixed.body["service"]["credential_updated_at"]
        .as_i64()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;
    let step_up = h
        .req(
            Method::POST,
            "/auth/step-up/password",
            Some(json!({ "password": PASSWORD })),
        )
        .await;
    assert_eq!(step_up.status, StatusCode::OK);
    let put_login = h
        .req(
            Method::PUT,
            &format!("/services/{mixed_id}/credential"),
            Some(json!({
                "generic_login": { "username": "alice", "password": "separate-login-password" }
            })),
        )
        .await;
    assert_eq!(put_login.status, StatusCode::OK);
    assert_eq!(
        put_login.body["service"]["credential_updated_at"].as_i64(),
        Some(initial_updated_at),
        "updating an unrelated generic_login slot must not change static_header credential_updated_at"
    );

    // 6. Listing Services across the 1s idle timeout must NOT keep the Vault unlocked;
    // once locked, credential_hint disappears while credential_updated_at remains.
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(450)).await;
        let list = h
            .req(Method::GET, &format!("/vaults/{vault_id}/services"), None)
            .await;
        assert_eq!(list.status, StatusCode::OK);
    }
    let after_idle = h
        .req(Method::GET, &format!("/services/{long_id}"), None)
        .await;
    assert_eq!(after_idle.status, StatusCode::OK);
    assert!(
        after_idle.body["service"].get("credential_hint").is_none(),
        "credential_hint must be omitted once Vault auto-locks"
    );
    assert!(after_idle.body["service"]["credential_updated_at"].is_i64());
}

/// Registers `passkey` for the signed-in User, enables TOTP and signs out.
/// Returns the recovery codes.
async fn enroll_both_factors(h: &mut Harness, passkey: &SoftEs256Passkey) -> Vec<String> {
    let start = h
        .req(
            Method::POST,
            "/auth/passkeys/register/start",
            Some(json!({ "label": "Security Key" })),
        )
        .await;
    let challenge = start.body["publicKey"]["challenge"].as_str().unwrap();
    let registered = h
        .req(
            Method::POST,
            "/auth/passkeys/register/finish",
            Some(json!({
                "challenge_id": start.body["challenge_id"],
                "credential": passkey.register_response(challenge),
            })),
        )
        .await;
    assert_eq!(registered.status, StatusCode::CREATED);
    let setup = h.req(Method::POST, "/auth/mfa/totp/setup", None).await;
    let secret = base32_decode(setup.body["secret_base32"].as_str().unwrap());
    let code = totp_code_for_step(&secret, now_ms().div_euclid(30_000));
    let confirmed = h
        .req(
            Method::POST,
            "/auth/mfa/totp/confirm",
            Some(json!({ "code": code })),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK);
    let codes = confirmed.body["recovery_codes"].as_array().unwrap();
    let codes = codes.iter().map(|code| code.as_str().unwrap().to_owned());
    codes.collect()
}

async fn password_login_challenge(h: &mut Harness) -> String {
    let login = h
        .req(
            Method::POST,
            "/auth/login",
            Some(json!({ "username": "alice", "password": PASSWORD })),
        )
        .await;
    assert_eq!(login.body["mfa_required"], true, "{:?}", login.body);
    login.body["mfa_challenge_id"].as_str().unwrap().to_owned()
}

/// Both ways to redeem a login challenge, each with a proof that cannot be right.
fn wrong_proofs(challenge_id: &str, passkey: &mut SoftEs256Passkey) -> [(&'static str, Value); 2] {
    [
        (
            "/auth/mfa/verify",
            json!({ "challenge_id": challenge_id, "code": "not-a-code" }),
        ),
        (
            "/auth/mfa/passkey/finish",
            json!({
                "challenge_id": challenge_id,
                "webauthn_challenge_id": "unknown",
                "credential": passkey.assert_response("AAAA", false),
            }),
        ),
    ]
}

#[tokio::test]
async fn codes_and_passkeys_spend_the_same_attempts_on_a_login_challenge() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let mut passkey = SoftEs256Passkey::new("localhost", &h.base.replace("127.0.0.1", "localhost"));
    enroll_both_factors(&mut h, &passkey).await;
    let signed_in = h.cookie.take();

    let challenge_id = password_login_challenge(&mut h).await;
    let [code, assertion] = wrong_proofs(&challenge_id, &mut passkey);
    let messages = [
        "Invalid authentication code",
        "Unknown or expired passkey challenge",
        "Invalid authentication code",
        "Unknown or expired passkey challenge",
        "Too many failed verification attempts; please sign in again",
        "MFA challenge expired or invalid; please sign in again",
    ];
    for (n, message) in messages.into_iter().enumerate() {
        let (path, body) = [&code, &assertion][n % 2];
        let refused = h.req(Method::POST, path, Some(body.clone())).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
        assert_eq!(refused.body["error"]["message"], message, "attempt {n}");
        // Only a challenge that is over sends the User back to the sign-in form.
        let expired = &refused.body["error"]["details"]["challenge_expired"];
        assert_eq!(expired == &json!(true), n >= 4, "attempt {n}");
    }
    assert!(h.cookie.is_none());

    h.cookie = signed_in;
    let audit = h.req(Method::GET, "/audit", None).await;
    let mut failures: Vec<_> = audit.body["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["event_type"] == "mfa.failed")
        .map(|event| {
            assert_eq!(event["decision"], "deny");
            assert_eq!(event["sanitized_meta"]["flow"], "login");
            (
                event["sanitized_meta"]["challenge_attempts_remaining"].as_u64(),
                event["sanitized_meta"]["method"].as_str(),
            )
        })
        .collect();
    failures.sort_unstable();
    assert_eq!(
        failures,
        [
            (Some(0), None),
            (Some(1), Some("passkey")),
            (Some(2), None),
            (Some(3), Some("passkey")),
            (Some(4), None),
        ]
    );
}

#[tokio::test]
async fn a_password_change_ends_login_challenges_for_every_factor() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let mut passkey = SoftEs256Passkey::new("localhost", &h.base.replace("127.0.0.1", "localhost"));
    enroll_both_factors(&mut h, &passkey).await;
    let signed_in = h.cookie.take();
    let mut challenges = Vec::new();
    for _ in 0..3 {
        challenges.push(password_login_challenge(&mut h).await);
    }
    h.cookie = signed_in;
    let changed = h
        .req(
            Method::POST,
            "/auth/change-password",
            Some(json!({ "current_password": PASSWORD, "new_password": NEW_PASSWORD })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK);
    h.cookie = None;

    let [code, _] = wrong_proofs(&challenges[0], &mut passkey);
    let [_, assertion] = wrong_proofs(&challenges[1], &mut passkey);
    let start = (
        "/auth/mfa/passkey/start",
        json!({ "challenge_id": challenges[2] }),
    );
    for (path, body) in [code, assertion, start] {
        for message in [
            "Credentials changed; please sign in again",
            // The first refusal used the challenge up.
            "MFA challenge expired or invalid; please sign in again",
        ] {
            let refused = h.req(Method::POST, path, Some(body.clone())).await;
            assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
            assert_eq!(refused.body["error"]["message"], message, "{path}");
            assert_eq!(refused.body["error"]["details"]["challenge_expired"], true);
        }
    }
    assert!(h.cookie.is_none());
}

/// Whether TOTP is enabled decides which step-up is enough, so a policy change must not go
/// ahead without knowing. That includes turning the policy off, which always needs a strong one.
#[tokio::test]
async fn the_login_policy_does_not_change_while_the_totp_row_is_unreadable() {
    let mut h = Harness::start().await;
    let (user_id, _) = h.setup_admin().await;
    let passkey = SoftEs256Passkey::new("localhost", &h.base.replace("127.0.0.1", "localhost"));
    enroll_both_factors(&mut h, &passkey).await;
    let policy = |on: bool| Some(json!({ "require_strong_auth": on }));
    let enabled = h.req(Method::POST, "/auth/mfa/policy", policy(true)).await;
    assert_eq!(enabled.status, StatusCode::OK);

    let store = h.state.store.clone();
    let set_suite = async |suite: &str| {
        store
            .overwrite_totp_suite_id(&user_id, suite)
            .await
            .unwrap();
    };
    let token = h.cookie.as_deref().unwrap().split_once('=').unwrap().1;
    let hash = mast_server::auth::hash_token(token);
    let session = h.state.store.get_session_by_hash(&hash, now_ms()).await;
    let session = session.unwrap().unwrap();

    set_suite("unknown-suite-v9").await;
    // The last one is what the working request below relies on.
    for step_up in ["password", "totp"] {
        h.state
            .store
            .update_session_step_up(&session.id, now_ms(), step_up)
            .await
            .unwrap();
        let refused = h.req(Method::POST, "/auth/mfa/policy", policy(false)).await;
        assert_eq!(
            refused.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{step_up}"
        );
        assert_eq!(refused.body["error"]["code"], "internal_error");
        let user = h.state.store.get_user_by_id(&user_id).await.unwrap();
        assert!(user.unwrap().require_strong_auth, "{step_up}");
    }
    let updates = async |h: &mut Harness| -> Vec<Value> {
        let audit = h.req(Method::GET, "/audit", None).await;
        let events = audit.body["events"].as_array().unwrap();
        events
            .iter()
            .filter(|event| event["event_type"] == "mfa.policy_updated")
            .map(|event| event["sanitized_meta"]["require_strong_auth"].clone())
            .collect()
    };
    assert_eq!(updates(&mut h).await, [json!(true)]);

    set_suite("xchacha20poly1305-v1").await;
    let disabled = h.req(Method::POST, "/auth/mfa/policy", policy(false)).await;
    assert_eq!(disabled.status, StatusCode::OK);
    assert_eq!(updates(&mut h).await, [json!(false), json!(true)]);
}

/// Begins one attempt per kind of second factor, each on its own challenge, and has `change`
/// happen before they complete. `recovery_code` has to be unused. Returns what each ended with, by the factor it used.
async fn complete_after(
    h: &mut Harness,
    user_id: &UserId,
    recovery_code: &str,
    change: impl AsyncFnOnce(&mut Harness),
) -> Vec<(&'static str, Result<(), ApiError>)> {
    let state = h.state.clone();
    let user = state.store.get_user_by_id(user_id).await.unwrap().unwrap();
    let hash = user.password_hash.unwrap();
    let passkeys = state.store.list_passkeys_for_user(user_id).await.unwrap();
    let used = PasskeyUse {
        id: passkeys[0].id.clone(),
        previous_json: passkeys[0].passkey_json.clone(),
        next_json: passkeys[0].passkey_json.clone(),
    };
    let totp = state.store.get_user_totp(user_id).await.unwrap().unwrap();
    let code = |code| SecondFactor::Code {
        totp_secret_enc: &totp.secret_enc,
        code,
    };
    let totp_code = VerifiedCode::Totp {
        step: totp.last_used_step.unwrap() + 1,
    };
    let recovery_code = VerifiedCode::RecoveryCode {
        hash: mast_crypto::hash_recovery_code(user_id, recovery_code).unwrap(),
    };
    let factors = [
        ("totp", code(&totp_code)),
        ("recovery_code", code(&recovery_code)),
        ("passkey", SecondFactor::Passkey(&used)),
    ];
    let mut attempts = Vec::new();
    for (name, factor) in factors {
        let id = state
            .insert_mfa_challenge(user_id.clone(), hash.clone())
            .unwrap();
        let attempt = LoginAttempt::begin(&state, &id, now_ms()).await.unwrap();
        attempts.push((name, id, attempt, factor));
    }
    change(h).await;
    let mut results = Vec::new();
    for (name, id, attempt, factor) in attempts {
        results.push((name, attempt.complete(factor, vec![]).await.map(|_| ())));
        assert!(state.peek_mfa_challenge(&id).is_none(), "{name} is used up");
    }
    results
}

fn assert_sign_in_again(name: &str, result: Result<(), ApiError>, message: &str) {
    let error = result.expect_err(name);
    assert_eq!(error.status, StatusCode::UNAUTHORIZED, "{name}");
    assert_eq!(error.code, "unauthorized", "{name}");
    assert_eq!(error.message, message, "{name}");
    assert_eq!(
        error.details,
        json!({ "challenge_expired": true }),
        "{name}"
    );
}

#[tokio::test]
async fn a_password_change_during_an_attempt_refuses_every_verified_factor() {
    let mut h = Harness::start().await;
    let (user_id, _) = h.setup_admin().await;
    let passkey = SoftEs256Passkey::new("localhost", &h.base.replace("127.0.0.1", "localhost"));
    let codes = enroll_both_factors(&mut h, &passkey).await;

    let unchanged = complete_after(&mut h, &user_id, &codes[0], async |_| {}).await;
    for (name, result) in unchanged {
        assert!(result.is_ok(), "{name}: {result:?}");
    }

    let refused = complete_after(&mut h, &user_id, &codes[1], async |h| {
        let body = json!({ "current_password": PASSWORD, "new_password": NEW_PASSWORD });
        let changed = h
            .req(Method::POST, "/auth/change-password", Some(body))
            .await;
        assert_eq!(changed.status, StatusCode::OK);
    })
    .await;
    for (name, result) in refused {
        let message = match name {
            "passkey" => "Credentials or Passkey changed; please sign in again",
            _ => "Credentials changed; please sign in again",
        };
        assert_sign_in_again(name, result, message);
    }
}

/// As when an administrator resets the second factor of a User under attack.
#[tokio::test]
async fn removing_totp_during_an_attempt_refuses_its_codes_but_not_a_passkey() {
    let mut h = Harness::start().await;
    let (user_id, _) = h.setup_admin().await;
    let passkey = SoftEs256Passkey::new("localhost", &h.base.replace("127.0.0.1", "localhost"));
    let codes = enroll_both_factors(&mut h, &passkey).await;

    let results = complete_after(&mut h, &user_id, &codes[0], async |h| {
        let removed = h
            .state
            .store
            .disable_user_mfa_offline(&user_id, now_ms())
            .await;
        assert!(removed.unwrap());
    })
    .await;
    for (name, result) in results {
        if name == "passkey" {
            assert!(result.is_ok(), "{result:?}");
        } else {
            assert_sign_in_again(name, result, "Credentials changed; please sign in again");
        }
    }
}

/// A Passkey prompt that was started and not answered yet.
struct PasskeyPrompt {
    finish: &'static str,
    /// Of the request to `finish`, without the `credential`.
    body: Value,
    webauthn_challenge: String,
}

impl PasskeyPrompt {
    /// Of a login with the Passkey alone.
    async fn direct(h: &mut Harness) -> Self {
        let body = json!({ "username": "alice" });
        let start = h.req(Method::POST, "/auth/passkeys/login/start", Some(body));
        let start = start.await;
        assert_eq!(start.status, StatusCode::OK, "{:?}", start.body);
        Self {
            finish: "/auth/passkeys/login/finish",
            body: json!({ "challenge_id": start.body["challenge_id"] }),
            webauthn_challenge: webauthn_challenge(&start.body),
        }
    }

    /// Of a login with the password first.
    async fn second_factor(h: &mut Harness) -> Self {
        let challenge_id = password_login_challenge(h).await;
        let body = json!({ "challenge_id": challenge_id });
        let start = h.req(Method::POST, "/auth/mfa/passkey/start", Some(body));
        let start = start.await;
        assert_eq!(start.status, StatusCode::OK, "{:?}", start.body);
        Self {
            finish: "/auth/mfa/passkey/finish",
            body: json!({
                "challenge_id": challenge_id,
                "webauthn_challenge_id": start.body["webauthn_challenge_id"],
            }),
            webauthn_challenge: webauthn_challenge(&start.body),
        }
    }

    fn sign(&self, passkey: &mut SoftEs256Passkey) -> Value {
        passkey.assert_response(&self.webauthn_challenge, false)
    }

    async fn finish(mut self, h: &mut Harness, credential: Value) -> common::Reply {
        self.body["credential"] = credential;
        h.req(Method::POST, self.finish, Some(self.body)).await
    }
}

fn webauthn_challenge(start: &Value) -> String {
    let challenge = &start["publicKey"]["challenge"];
    challenge.as_str().unwrap().to_owned()
}

/// Signs the User out everywhere, and returns how many sessions that ended.
async fn end_sessions(h: &mut Harness, user_id: &UserId) -> u64 {
    h.cookie = None;
    let none = SessionId::new();
    let ended = h.state.store.delete_other_sessions_for_user(user_id, &none);
    ended.await.unwrap()
}

/// The stored state and last use of the User's only Passkey.
async fn stored_passkey(h: &Harness, user_id: &UserId) -> (String, Option<i64>) {
    let rows = h.state.store.list_passkeys_for_user(user_id).await;
    let [row] = <[_; 1]>::try_from(rows.unwrap()).unwrap();
    (row.passkey_json, row.last_used_at)
}

/// The assertion is verified against the Passkey as it was when the prompt started, so it
/// proves nothing about a counter that has moved since, whichever of the two is higher.
#[tokio::test]
async fn a_passkey_used_since_the_prompt_started_does_not_finish_that_login() {
    let mut h = Harness::start().await;
    let (user_id, _) = h.setup_admin().await;
    let mut passkey = SoftEs256Passkey::new("localhost", &h.base.replace("127.0.0.1", "localhost"));
    enroll_both_factors(&mut h, &passkey).await;
    end_sessions(&mut h, &user_id).await;

    for (second_factor, signed_first) in
        [(false, true), (false, false), (true, true), (true, false)]
    {
        let case = format!("second factor: {second_factor}, signed first: {signed_first}");
        let prompt = if second_factor {
            PasskeyPrompt::second_factor(&mut h).await
        } else {
            PasskeyPrompt::direct(&mut h).await
        };
        let other = PasskeyPrompt::direct(&mut h).await;
        // Every signature has a higher counter than the one before.
        let mut credential = prompt.sign(&mut passkey);
        let other_credential = other.sign(&mut passkey);
        if !signed_first {
            credential = prompt.sign(&mut passkey);
        }

        let other = other.finish(&mut h, other_credential).await;
        assert_eq!(other.status, StatusCode::OK, "{case}");
        assert_eq!(end_sessions(&mut h, &user_id).await, 1, "{case}");
        let newer = stored_passkey(&h, &user_id).await;

        let refused = prompt.finish(&mut h, credential).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{case}");
        let (message, details) = if second_factor {
            (
                "Credentials or Passkey changed; please sign in again",
                json!({ "challenge_expired": true }),
            )
        } else {
            ("Passkey verification failed", json!({}))
        };
        let error = json!({ "code": "unauthorized", "message": message, "details": details });
        assert_eq!(refused.body["error"], error, "{case}");
        assert!(extract_session_cookie(&refused.headers).is_none(), "{case}");
        assert_eq!(end_sessions(&mut h, &user_id).await, 0, "{case}");
        assert_eq!(stored_passkey(&h, &user_id).await, newer, "{case}");
    }
}

#[tokio::test]
async fn a_passkey_deleted_since_the_prompt_started_does_not_finish_that_login() {
    let mut h = Harness::start().await;
    let (user_id, _) = h.setup_admin().await;
    let mut passkey = SoftEs256Passkey::new("localhost", &h.base.replace("127.0.0.1", "localhost"));
    enroll_both_factors(&mut h, &passkey).await;
    end_sessions(&mut h, &user_id).await;

    let prompts = [
        PasskeyPrompt::direct(&mut h).await,
        PasskeyPrompt::second_factor(&mut h).await,
    ];
    let store = h.state.store.clone();
    let rows = store.list_passkeys_for_user(&user_id).await.unwrap();
    assert!(
        store
            .delete_passkey(&user_id, &rows[0].id, now_ms())
            .await
            .unwrap()
    );
    for prompt in prompts {
        let case = prompt.finish;
        let credential = prompt.sign(&mut passkey);
        let refused = prompt.finish(&mut h, credential).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{case}");
        // The password challenge survives, because the User may have another factor.
        let error = json!({
            "code": "unauthorized",
            "message": "Passkey verification failed",
            "details": {},
        });
        assert_eq!(refused.body["error"], error, "{case}");
        assert!(extract_session_cookie(&refused.headers).is_none(), "{case}");
        assert_eq!(end_sessions(&mut h, &user_id).await, 0, "{case}");
    }
    let events = store.list_all_audit_events_ordered().await.unwrap();
    let failed: Vec<_> = events
        .iter()
        .filter(|event| event.event_type == "mfa.failed")
        .map(|event| event.reason.as_str())
        .collect();
    assert_eq!(failed, ["passkey no longer registered during MFA login"]);
}
