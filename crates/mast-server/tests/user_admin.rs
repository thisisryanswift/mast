//! `PATCH /api/v1/users/{id}` and `POST /api/v1/users/{id}/reset-mfa`: what an admin changes about
//! another User, what that ends, and whom it refuses.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use mast_core::*;
use mast_crypto::totp_code_for_step;
use mast_store::{
    AdminUserPatch, AgentPatch, AgentRepo, ApprovalRepo, AuditRepo, InboundOAuthRepo, MfaRepo,
    UserRepo,
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

mod common;
use common::agents::rpc;
use common::upstreams::{demo_servers, serve};
use common::{Cookie, Harness, base32_decode, id_of, spawn};

const BOB_PASSWORD: &str = "bob-password-123456";
const SSH_PUBKEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFnVQvqpFyyoQOmbsFI4Oym0wkeuL70/J2ECo90BRdVL agent@example.test";

/// The metadata of every event of `event_type`, oldest first.
async fn events(h: &mut Harness, event_type: &str) -> Vec<Value> {
    let audit = h.get("/audit?limit=1000").await;
    let audit = audit.expect_status(StatusCode::OK);
    let events = audit["events"].as_array().unwrap().iter().rev();
    events
        .filter(|event| event["event_type"] == event_type)
        .map(|event| event["sanitized_meta"].clone())
        .collect()
}

/// The User's DTO in `GET /users`.
async fn listed(h: &mut Harness, id: &str) -> Value {
    let users = h.get("/users").await.expect_status(StatusCode::OK);
    let users = users["users"].as_array().unwrap();
    users.iter().find(|user| user["id"] == id).unwrap().clone()
}

async fn me(h: &Harness, cookie: &Cookie) -> StatusCode {
    let reply = h.req_with_cookie(Method::GET, "/auth/me", None, cookie.as_deref());
    reply.await.status
}

async fn log_in_as_bob(h: &Harness) -> common::Reply {
    let login = json!({ "username": "bob", "password": BOB_PASSWORD });
    h.req_with_cookie(Method::POST, "/auth/login", Some(login), None)
        .await
}

/// Enables TOTP for the User of `cookie`.
async fn enroll_totp(h: &Harness, cookie: &Cookie) {
    let post = |path, body| h.req_with_cookie(Method::POST, path, body, cookie.as_deref());
    let setup = post("/auth/mfa/totp/setup", None).await;
    let setup = setup.expect_status(StatusCode::OK);
    let secret = base32_decode(setup["secret_base32"].as_str().unwrap());
    let code = totp_code_for_step(&secret, now_ms().div_euclid(30_000));
    post("/auth/mfa/totp/confirm", Some(json!({ "code": code })))
        .await
        .expect_status(StatusCode::OK);
}

#[tokio::test]
async fn an_admin_changes_the_role_of_another_user() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let (bob, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let path = format!("/users/{bob_id}");
    let list_as_bob = async |h: &Harness| {
        h.req_with_cookie(Method::GET, "/users", None, bob.as_deref())
            .await
            .status
    };
    assert_eq!(list_as_bob(&h).await, StatusCode::FORBIDDEN);

    let promoted = h.patch(&path, json!({ "role": "admin" })).await;
    let promoted = promoted.expect_status(StatusCode::OK);
    let user = &promoted["user"];
    assert_eq!(user["role"], "admin");
    assert_eq!(user["disabled_at"], Value::Null);
    assert_eq!(user["mfa_enabled"], false);
    assert_eq!(user["totp_enabled"], false);
    assert_eq!(user["require_strong_auth"], false);
    assert_eq!(user, &listed(&mut h, &bob_id).await);
    // It applies to the session Bob already has.
    assert_eq!(list_as_bob(&h).await, StatusCode::OK);

    let demoted = h.patch(&path, json!({ "role": "member" })).await;
    let demoted = demoted.expect_status(StatusCode::OK);
    assert_eq!(demoted["user"]["role"], "member");
    assert_eq!(list_as_bob(&h).await, StatusCode::FORBIDDEN);
    h.patch(&path, json!({ "role": "member" }))
        .await
        .expect_status(StatusCode::OK);

    let update = |role: &str, role_changed: bool| {
        json!({ "user_id": bob_id, "username": "bob", "profile_changed": false,
                "role": role, "role_changed": role_changed,
                "disabled": false, "disabled_changed": false })
    };
    assert_eq!(
        events(&mut h, "user.updated").await,
        [
            update("admin", true),
            update("member", true),
            update("member", false)
        ]
    );
    h.assert_audit_valid().await;
}

#[tokio::test]
async fn a_disabled_user_is_signed_out_and_stays_out_until_enabled_again() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let (bob, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let path = format!("/users/{bob_id}");
    assert_eq!(me(&h, &bob).await, StatusCode::OK);

    let disabled = h.patch(&path, json!({ "disabled": true })).await;
    let disabled = disabled.expect_status(StatusCode::OK);
    let since = &disabled["user"]["disabled_at"];
    assert!(since.is_i64());
    assert_eq!(disabled["user"], listed(&mut h, &bob_id).await);
    assert_eq!(me(&h, &bob).await, StatusCode::UNAUTHORIZED);
    log_in_as_bob(&h)
        .await
        .expect_status(StatusCode::UNAUTHORIZED);

    // Again, later: the first time counts.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let again = h.patch(&path, json!({ "disabled": true })).await;
    let again = again.expect_status(StatusCode::OK);
    assert_eq!(&again["user"]["disabled_at"], since);

    // A login that raced the update may still add a session, as an identity provider's does.
    let raced = UserSession {
        id: SessionId::new(),
        user_id: bob_id.as_str().into(),
        token_hash: mast_server::auth::hash_token("raced"),
        step_up_at: None,
        step_up_method: None,
        expires_at: now_ms() + 60_000,
        created_at: now_ms(),
    };
    h.state.store.create_session(&raced).await.unwrap();
    let raced = Some("mast_session=raced".to_owned());

    let enabled = h.patch(&path, json!({ "disabled": false })).await;
    let enabled = enabled.expect_status(StatusCode::OK);
    assert_eq!(enabled["user"]["disabled_at"], Value::Null);
    assert_eq!(enabled["user"], listed(&mut h, &bob_id).await);
    // Bob can sign in again, but no earlier session comes back.
    assert_eq!(me(&h, &bob).await, StatusCode::UNAUTHORIZED);
    assert_eq!(me(&h, &raced).await, StatusCode::UNAUTHORIZED);
    log_in_as_bob(&h).await.expect_status(StatusCode::OK);

    let changes = events(&mut h, "user.updated").await;
    let changes: Vec<_> = changes
        .iter()
        .map(|meta| [&meta["disabled"], &meta["disabled_changed"]].map(|flag| flag == true))
        .collect();
    assert_eq!(changes, [[true, true], [true, false], [false, true]]);
    h.assert_audit_valid().await;
}

#[tokio::test]
async fn the_agents_of_a_disabled_user_are_refused_on_every_route_until_enabled_again() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let upstream = serve(axum::Router::new().fallback(|| async { "hello" })).await;
    h.setup_admin().await;
    // An admin, whose Services may be on loopback addresses.
    let (bob, bob_id, vault) = h.invite_user_with_role("bob", BOB_PASSWORD, "admin").await;
    let alice = std::mem::replace(&mut h.cookie, bob);
    let (agent, token) = h.agent_with_token("laptop").await;
    let dns = h.connect_dns(&demo, &vault, "dns").await;
    let mut services = vec![(dns, "create_dns_record", "allow")];
    for (service, capability, effect) in [
        (
            json!({ "slug": "api", "display_name": "API", "service_kind": "http_upstream",
                    "upstream_url": upstream, "auth_mode": "none" }),
            "GET /*",
            "allow",
        ),
        (
            json!({ "slug": "bastion", "display_name": "Bastion", "service_kind": "ssh_target",
                    "auth_mode": "ssh_ca", "upstream_url": "ssh://bastion.example.test:22",
                    "generate_ssh_ca": true }),
            "ssh:sign",
            "allow",
        ),
        (
            json!({ "slug": "db", "display_name": "DB", "service_kind": "generic_secret",
                    "auth_mode": "http_basic",
                    "generic_login": { "username": "root", "password": "db-pa55word",
                                       "allow_break_glass_checkout": true } }),
            "secret:checkout",
            "ask",
        ),
    ] {
        let id = id_of(&h.create_service(&vault, service).await);
        services.push((id, capability, effect));
    }
    let mut grants = Vec::new();
    for (service, capability, effect) in &services {
        let rules = json!([{ "capability": capability, "effect": effect }]);
        grants.push(id_of(&h.grant(&agent, service, rules).await));
    }
    let [_, _, ssh, secret] = services
        .iter()
        .map(|(id, ..)| format!("/api/v1/services/{id}"))
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let checkout_path = format!("{secret}/secret/checkout");
    let checkout_body = json!({ "reason": "incident" });

    // Leaves a Lease, which lets the checkout go through, and another request that still waits.
    let request = h.agent_request(Method::POST, &checkout_path, &token);
    let held = spawn(request.json(&checkout_body));
    let approval = h.wait_for_pending("db").await;
    let lease = json!({ "decision": "approve_lease", "lease_ttl_seconds": 900 });
    h.decide(&id_of(&approval), lease)
        .await
        .expect_status(StatusCode::OK);
    held.await.unwrap().expect_status(StatusCode::OK);
    let store = h.state.store.clone();
    let grant = GrantId::from(grants[3].as_str());
    let decided = store
        .get_approval_request(&id_of(&approval).as_str().into())
        .await
        .unwrap()
        .unwrap();
    let pending = ApprovalRequest {
        id: ApprovalRequestId::new(),
        status: ApprovalStatus::Pending,
        decision_scope: None,
        decided_by_user_id: None,
        decided_at: None,
        ..decided
    };
    assert!(pending.full_args_enc.is_some());
    store.create_approval_request(&pending, None).await.unwrap();
    let left = async || {
        let leases = store.list_active_leases(&grant, "secret:checkout", now_ms());
        let request = store.get_approval_request(&pending.id).await;
        let request = request.unwrap().unwrap();
        (
            leases.await.unwrap().len(),
            request.status,
            request.full_args_enc.is_some(),
        )
    };
    assert_eq!(left().await, (1, ApprovalStatus::Pending, true));

    let sign = json!({ "public_key": SSH_PUBKEY, "principals": ["deploy"], "ttl_seconds": 60 });
    let mcp = "/mcp/personal/dns";
    let session = h.mcp_session(mcp, &token).await;
    let calls = async |h: &Harness| {
        let list = rpc(2, "tools/list", json!({}));
        let as_agent = |method, path: String, body| {
            let token = &token;
            async move { h.as_agent(method, &path, token, body).await }
        };
        [
            h.mcp(mcp, &token, list, Some(&session)).await,
            as_agent(Method::GET, "/proxy/personal/api/x".into(), None).await,
            as_agent(Method::GET, format!("{ssh}/ssh/ca-pubkey"), None).await,
            as_agent(Method::POST, format!("{ssh}/ssh/sign"), Some(sign.clone())).await,
        ]
    };
    let checkout = async |h: &Harness| {
        let body = Some(checkout_body.clone());
        h.as_agent(Method::POST, &checkout_path, &token, body).await
    };
    for (n, reply) in calls(&h).await.into_iter().enumerate() {
        assert_eq!(reply.status, StatusCode::OK, "call {n}");
    }
    checkout(&h).await.expect_status(StatusCode::OK);

    let bob = std::mem::replace(&mut h.cookie, alice);
    let path = format!("/users/{bob_id}");
    h.patch(&path, json!({ "disabled": true }))
        .await
        .expect_status(StatusCode::OK);
    for (n, reply) in calls(&h).await.into_iter().enumerate() {
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "call {n}");
    }
    checkout(&h).await.expect_status(StatusCode::UNAUTHORIZED);
    assert_eq!(left().await, (0, ApprovalStatus::Expired, false));
    let denied = store.list_all_audit_events_ordered().await.unwrap();
    let denied = denied
        .iter()
        .filter(|event| event.reason == "agent owner disabled or missing");
    assert_eq!(denied.count(), 5);

    // A call that raced the update may still have added a request.
    let raced = ApprovalRequest {
        id: ApprovalRequestId::new(),
        ..pending.clone()
    };
    store.create_approval_request(&raced, None).await.unwrap();
    h.patch(&path, json!({ "disabled": false }))
        .await
        .expect_status(StatusCode::OK);
    let raced = store.get_approval_request(&raced.id).await.unwrap();
    assert_eq!(raced.unwrap().status, ApprovalStatus::Expired);
    for (n, reply) in calls(&h).await.into_iter().enumerate() {
        assert_eq!(reply.status, StatusCode::OK, "call {n}");
    }
    // The Lease stays revoked, so the checkout has to ask again.
    assert_eq!(left().await, (0, ApprovalStatus::Expired, false));
    let request = h.agent_request(Method::POST, &checkout_path, &token);
    let again = spawn(request.json(&checkout_body));
    h.cookie = bob;
    assert_eq!(h.get("/auth/me").await.status, StatusCode::UNAUTHORIZED);
    let login = json!({ "username": "bob", "password": BOB_PASSWORD });
    h.post("/auth/login", login)
        .await
        .expect_status(StatusCode::OK);
    let asked = h.wait_for_pending("db").await;
    assert_ne!(id_of(&asked), id_of(&approval));
    again.abort();
    h.assert_audit_valid().await;
}

#[tokio::test]
async fn an_oauth_client_gets_no_token_for_a_disabled_agent_or_the_agent_of_a_disabled_user() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let (bob, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let alice = std::mem::replace(&mut h.cookie, bob);
    let agent = h.create_agent("laptop").await;
    h.cookie = alice;
    let store = h.state.store.clone();
    let redirect_uri = "http://127.0.0.1/callback";
    let client = InboundOAuthClient {
        id: InboundOAuthClientId::new(),
        client_id: "client".into(),
        client_name: "Client".into(),
        redirect_uris_json: json!([redirect_uri]).to_string(),
        client_kind: InboundOAuthClientKind::Dcr,
        cached_until: None,
        created_at: now_ms(),
    };
    store.create_inbound_oauth_client(&client).await.unwrap();
    let verifier = "v".repeat(43);
    let user_path = format!("/users/{bob_id}");
    for (code, user_disabled, agent_disabled) in [
        ("first", true, false),
        ("second", false, true),
        ("third", false, false),
    ] {
        // Bob consented just before, when he and his Agent were enabled.
        h.patch(&user_path, json!({ "disabled": false }))
            .await
            .expect_status(StatusCode::OK);
        let agent_id = AgentId::from(agent.as_str());
        let owner = UserId::from(bob_id.as_str());
        let disabled = |disabled| AgentPatch {
            disabled: Some(disabled),
            ..Default::default()
        };
        let enabled = store.update_agent(&agent_id, &owner, disabled(false), now_ms());
        enabled.await.unwrap();
        let consent = InboundOAuthCode {
            code_hash: Sha256::digest(code).to_vec(),
            client_id: client.client_id.clone(),
            client_name: client.client_name.clone(),
            agent_id: agent.as_str().into(),
            user_id: bob_id.as_str().into(),
            redirect_uri: redirect_uri.into(),
            code_challenge: URL_SAFE_NO_PAD.encode(Sha256::digest(&verifier)),
            expires_at: now_ms() + 60_000,
            created_at: now_ms(),
        };
        store.create_inbound_oauth_code(&consent).await.unwrap();
        let updated = store.update_agent(&agent_id, &owner, disabled(agent_disabled), now_ms());
        updated.await.unwrap();
        h.patch(&user_path, json!({ "disabled": user_disabled }))
            .await
            .expect_status(StatusCode::OK);
        let refused = user_disabled || agent_disabled;
        let status = if refused {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::OK
        };
        let exchange = json!({
            "grant_type": "authorization_code", "code": code, "client_id": client.client_id,
            "redirect_uri": redirect_uri, "code_verifier": verifier,
        });
        let issued = h.anonymous(Method::POST, "/oauth2/token", Some(exchange));
        let issued = issued.await.expect_status(status);
        let tokens = store.list_tokens_for_agent(&agent_id).await.unwrap();
        assert_eq!(tokens.is_empty(), refused);
        let issuances = events(&mut h, "oauth.inbound_token_issued").await;
        assert_eq!(issuances.len(), tokens.len());
        if refused {
            assert_eq!(issued["error"], "invalid_grant");
            assert_eq!(issued.get("access_token"), None);
        }
    }
    h.assert_audit_valid().await;
}

#[tokio::test]
async fn an_mfa_reset_leaves_the_password_and_passkeys_and_ends_every_session() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let (bob, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let user_id = UserId::from(bob_id.as_str());
    enroll_totp(&h, &bob).await;
    let store = h.state.store.clone();
    let passkey = UserPasskey {
        id: PasskeyId::new(),
        user_id: user_id.clone(),
        label: "key".into(),
        credential_id: vec![1; 16],
        cose_alg: -7,
        passkey_json: "{}".into(),
        last_used_at: None,
        created_at: now_ms(),
    };
    store.create_passkey(&passkey).await.unwrap();
    store
        .set_user_require_strong_auth(&user_id, true, None, now_ms())
        .await
        .unwrap();
    let before = listed(&mut h, &bob_id).await;
    for flag in ["mfa_enabled", "totp_enabled", "require_strong_auth"] {
        assert_eq!(before[flag], true, "{flag}");
    }
    assert_eq!(me(&h, &bob).await, StatusCode::OK);
    let asked = log_in_as_bob(&h).await.expect_status(StatusCode::OK);
    assert_eq!(asked["mfa_required"], true);
    // Another change to the User says so, too.
    let same = json!({ "role": "member" });
    let patched = h.patch(&format!("/users/{bob_id}"), same).await;
    let patched = patched.expect_status(StatusCode::OK);
    assert_eq!(patched["user"], before);

    let path = format!("/users/{bob_id}/reset-mfa");
    let reset = h.post(&path, json!({})).await;
    let reset = reset.expect_status(StatusCode::OK);
    assert_eq!(reset["changed"], true);
    for flag in ["mfa_enabled", "totp_enabled", "require_strong_auth"] {
        assert_eq!(reset["user"][flag], false, "{flag}");
    }
    assert_eq!(reset["user"], listed(&mut h, &bob_id).await);
    assert_eq!(me(&h, &bob).await, StatusCode::UNAUTHORIZED);
    assert!(store.get_user_totp(&user_id).await.unwrap().is_none());
    let codes = store.count_unused_recovery_codes(&user_id).await.unwrap();
    assert_eq!(codes, 0);
    let passkeys = store.list_passkeys_for_user(&user_id).await.unwrap();
    assert_eq!(passkeys.len(), 1);
    assert_eq!(passkeys[0].id, passkey.id);

    let login = log_in_as_bob(&h).await;
    let session = common::extract_session_cookie(&login.headers);
    login.expect_status(StatusCode::OK);
    assert_eq!(me(&h, &session).await, StatusCode::OK);

    // There is nothing left to reset, but the sessions still end.
    let again = h.post(&path, json!({})).await;
    assert_eq!(again.expect_status(StatusCode::OK)["changed"], false);
    assert_eq!(me(&h, &session).await, StatusCode::UNAUTHORIZED);

    let event = |changed: bool| json!({ "user_id": bob_id, "username": "bob", "changed": changed });
    assert_eq!(
        events(&mut h, "mfa.reset_by_admin").await,
        [event(true), event(false)]
    );
    h.assert_audit_valid().await;
}

#[tokio::test]
async fn refusals_change_and_audit_nothing() {
    let mut h = Harness::start().await;
    let (alice_id, _) = h.setup_admin().await;
    let (bob, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let (path, reset) = (
        format!("/users/{bob_id}"),
        format!("/users/{bob_id}/reset-mfa"),
    );
    let before = h.get("/users").await.body;

    for invalid in [
        json!({}),
        json!({ "username": "robert" }),
        json!({ "display_name": null }),
        json!({ "role": "owner" }),
        json!({ "role": "Admin" }),
        json!({ "role": "" }),
        // One bad field stops the other.
        json!({ "disabled": true, "role": "root" }),
        json!({ "role": null, "disabled": true }),
        json!({ "role": "admin", "disabled": null }),
        json!({ "role": null }),
        json!({ "role": 1, "disabled": true }),
        json!({ "role": "admin", "disabled": "true" }),
        json!({ "role": "admin", "disabled": 1 }),
        json!({ "role": "admin", "enabled": true }),
        // Only an object names its fields.
        json!(["admin", false]),
        json!(["admin", null]),
        json!([]),
        json!(null),
        json!("admin"),
    ] {
        let refused = h.patch(&path, invalid.clone()).await;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{invalid}"
        );
        assert_eq!(refused.body["error"]["code"], "validation_error");
    }
    // Which of the two would count depends on the parser.
    let repeated = h.api(Method::PATCH, &path);
    let repeated = repeated.body(r#"{"disabled":true,"disabled":false}"#);
    h.send(repeated)
        .await
        .expect_status(StatusCode::UNPROCESSABLE_ENTITY);

    let own = format!("/users/{alice_id}");
    for change in [
        json!({ "role": "member" }),
        json!({ "role": "admin" }),
        json!({ "disabled": true }),
    ] {
        let refused = h.patch(&own, change).await;
        let refused = refused.expect_status(StatusCode::CONFLICT);
        assert_eq!(refused["error"]["code"], "conflict");
    }
    let refused = h.post(&format!("{own}/reset-mfa"), json!({})).await;
    let refused = refused.expect_status(StatusCode::CONFLICT);
    assert_eq!(
        refused["error"]["message"],
        "Use your Account page to manage your own 2FA"
    );

    h.patch("/users/missing", json!({ "disabled": true }))
        .await
        .expect_status(StatusCode::NOT_FOUND);
    h.post("/users/missing/reset-mfa", json!({}))
        .await
        .expect_status(StatusCode::NOT_FOUND);

    // Bob is no admin, for himself or for others.
    let alice = std::mem::replace(&mut h.cookie, bob.clone());
    for id in [alice_id.as_str(), &bob_id] {
        let promote = json!({ "role": "admin" });
        let refused = [
            h.patch(&format!("/users/{id}"), promote).await,
            h.post(&format!("/users/{id}/reset-mfa"), json!({})).await,
        ];
        for refused in refused {
            let refused = refused.expect_status(StatusCode::FORBIDDEN);
            assert_eq!(refused["error"]["code"], "forbidden");
        }
    }
    h.cookie = None;
    h.patch(&path, json!({ "disabled": true }))
        .await
        .expect_status(StatusCode::UNAUTHORIZED);
    h.post(&reset, json!({}))
        .await
        .expect_status(StatusCode::UNAUTHORIZED);
    h.cookie = alice;

    h.set_step_up_age(24 * 60 * 60 * 1000).await;
    for stale in [
        h.patch(&path, json!({ "disabled": true })).await,
        h.post(&reset, json!({})).await,
    ] {
        let stale = stale.expect_status(StatusCode::FORBIDDEN);
        assert_eq!(stale["error"]["code"], "step_up_required");
    }

    assert_eq!(h.get("/users").await.body, before);
    assert_eq!(me(&h, &bob).await, StatusCode::OK);
    assert!(events(&mut h, "user.updated").await.is_empty());
    assert!(events(&mut h, "mfa.reset_by_admin").await.is_empty());
}

#[tokio::test]
async fn the_last_enabled_admin_stays_one() {
    let mut h = Harness::start().await;
    let (alice_id, _) = h.setup_admin().await;
    let (_, bob_id, _) = h.invite_user_with_role("bob", BOB_PASSWORD, "admin").await;
    let bob_id = UserId::from(bob_id.as_str());
    let demote = AdminUserPatch {
        role: Some(UserRole::Member),
        ..Default::default()
    };
    let disable = AdminUserPatch {
        disabled: Some(true),
        ..Default::default()
    };

    // A disabled admin does not count.
    h.patch(&format!("/users/{bob_id}"), json!({ "disabled": true }))
        .await
        .expect_status(StatusCode::OK);
    let store = h.state.store.clone();
    // Self-protection hides this from the admin themselves. The store has to hold without it.
    for patch in [demote.clone(), disable.clone()] {
        let refused = store.admin_update_user(&alice_id, &alice_id, patch, now_ms());
        let refused = refused.await.unwrap_err();
        assert!(
            matches!(&refused, MastError::Conflict(m)
                if m == "Cannot demote or disable the last enabled admin"),
            "{refused:?}"
        );
    }
    let alice = store.get_user_by_id(&alice_id).await.unwrap().unwrap();
    assert_eq!(alice.role, UserRole::Admin);
    assert_eq!(alice.disabled_at, None);
    // Her session is still there, and only disabling Bob was audited.
    assert_eq!(events(&mut h, "user.updated").await.len(), 1);
    // A disabled admin can lose the role: that takes away no enabled one.
    h.patch(&format!("/users/{bob_id}"), json!({ "role": "member" }))
        .await
        .expect_status(StatusCode::OK);

    h.patch(
        &format!("/users/{bob_id}"),
        json!({ "role": "admin", "disabled": false }),
    )
    .await
    .expect_status(StatusCode::OK);
    let (one, other) = tokio::join!(
        store.admin_update_user(&alice_id, &bob_id, demote, now_ms()),
        store.admin_update_user(&bob_id, &alice_id, disable, now_ms()),
    );
    // Whoever comes second is no admin anymore.
    let (won, lost) = if one.is_ok() {
        (one, other)
    } else {
        (other, one)
    };
    assert!(won.is_ok());
    assert!(matches!(lost, Err(MastError::Forbidden(_))), "{lost:?}");
    let users = store.list_users().await.unwrap();
    let admins = users
        .iter()
        .filter(|user| user.role == UserRole::Admin && user.disabled_at.is_none());
    assert_eq!(admins.count(), 1);
}

#[tokio::test]
async fn admin_can_edit_own_and_others_profile_without_bypassing_self_role_or_disable_guards() {
    let mut h = Harness::start().await;
    let (alice_id, _) = h.setup_admin().await;
    let (_, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;

    // Self profile edit succeeds for display_name and email (including clearing email).
    let res = h
        .patch(
            &format!("/users/{alice_id}"),
            json!({ "display_name": "Alice Captain", "email": "alice.new@example.com" }),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(res["user"]["display_name"], "Alice Captain");
    assert_eq!(res["user"]["email"], "alice.new@example.com");

    let cleared = h
        .patch(&format!("/users/{alice_id}"), json!({ "email": null }))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(cleared["user"]["email"], Value::Null);

    // Self role/disabled edits remain refused even when paired with display_name.
    h.patch(
        &format!("/users/{alice_id}"),
        json!({ "display_name": "Nope", "role": "member" }),
    )
    .await
    .expect_status(StatusCode::CONFLICT);
    h.patch(
        &format!("/users/{alice_id}"),
        json!({ "display_name": "Nope", "disabled": true }),
    )
    .await
    .expect_status(StatusCode::CONFLICT);

    // Invalid display_name / explicit null display_name / invalid email -> 422.
    for bad in [
        json!({ "display_name": null }),
        json!({ "display_name": "   " }),
        json!({ "email": "not-an-email" }),
    ] {
        h.patch(&format!("/users/{bob_id}"), bad)
            .await
            .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
    }

    // Editing another user's profile works and enforces email uniqueness (409).
    let updated_bob = h
        .patch(
            &format!("/users/{bob_id}"),
            json!({ "display_name": "Bob Navigator", "email": "bob@example.com" }),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(updated_bob["user"]["display_name"], "Bob Navigator");
    assert_eq!(updated_bob["user"]["email"], "bob@example.com");

    h.patch(
        &format!("/users/{alice_id}"),
        json!({ "email": "bob@example.com" }),
    )
    .await
    .expect_status(StatusCode::CONFLICT);

    let audit = events(&mut h, "user.updated").await;
    assert_eq!(audit.len(), 3);
    assert_eq!(audit[0]["profile_changed"], true);
}

#[tokio::test]
async fn a_member_can_edit_only_their_own_profile_with_fresh_step_up() {
    let mut h = Harness::start().await;
    let (alice_id, _) = h.setup_admin().await;
    let (bob, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let alice = std::mem::replace(&mut h.cookie, bob);
    let own = format!("/users/{bob_id}");
    let profile = json!({"display_name": "Bob Navigator", "email": "bob@example.test"});
    let updated = h
        .patch(&own, profile.clone())
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(updated["user"]["display_name"], profile["display_name"]);
    assert_eq!(updated["user"]["email"], profile["email"]);
    assert_eq!(updated["user"]["totp_enabled"], false);

    for change in [json!({"role": "admin"}), json!({"disabled": true})] {
        h.patch(&own, change)
            .await
            .expect_status(StatusCode::FORBIDDEN);
    }
    h.patch(
        &format!("/users/{alice_id}"),
        json!({"display_name": "Other"}),
    )
    .await
    .expect_status(StatusCode::FORBIDDEN);

    h.set_step_up_age(24 * 60 * 60 * 1000).await;
    let stale = h
        .patch(&own, json!({"email": null}))
        .await
        .expect_status(StatusCode::FORBIDDEN);
    assert_eq!(stale["error"]["code"], "step_up_required");

    h.cookie = alice;
    assert_eq!(listed(&mut h, &bob_id).await, updated["user"]);
    let audit = events(&mut h, "user.updated").await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0]["user_id"], bob_id);
    assert_eq!(audit[0]["profile_changed"], true);
}
