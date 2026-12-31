//! `PATCH /api/v1/users/{id}` and `POST /api/v1/users/{id}/reset-mfa`: what an admin changes about
//! another User, what that ends, and whom it refuses.

use mast_core::*;
use mast_crypto::totp_code_for_step;
use mast_store::{AdminUserPatch, MfaRepo, UserRepo};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

mod common;
use common::{Cookie, Harness, base32_decode};

const BOB_PASSWORD: &str = "bob-password-123456";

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
        json!({ "user_id": bob_id, "username": "bob", "role": role, "role_changed": role_changed,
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
        json!({ "display_name": "Robert" }),
        json!({ "role": "owner" }),
        json!({ "role": "Admin" }),
        json!({ "role": "" }),
        // One bad field stops the other.
        json!({ "disabled": true, "role": "root" }),
    ] {
        let refused = h.patch(&path, invalid.clone()).await;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{invalid}"
        );
        assert_eq!(refused.body["error"]["code"], "validation_error");
    }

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
        disabled: None,
    };
    let disable = AdminUserPatch {
        role: None,
        disabled: Some(true),
    };

    // A disabled admin does not count.
    h.patch(&format!("/users/{bob_id}"), json!({ "disabled": true }))
        .await
        .expect_status(StatusCode::OK);
    let store = h.state.store.clone();
    // Self-protection hides this from a single admin. The store has to hold against two at once.
    for patch in [demote, disable] {
        let refused = store.admin_update_user(&alice_id, &bob_id, patch, now_ms());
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
    assert_ne!(one.is_ok(), other.is_ok());
    let users = store.list_users().await.unwrap();
    let admins = users
        .iter()
        .filter(|user| user.role == UserRole::Admin && user.disabled_at.is_none());
    assert_eq!(admins.count(), 1);
}
