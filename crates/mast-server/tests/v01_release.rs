//! v0.1 Release Wave end-to-end tests through the live Axum router over real HTTP:
//! Shared / Team Vaults with per-member `ML-KEM-768 + X25519` key wrapping and key
//! rotation, the live approvals SSE stream, the Passkey key-type picker, inbound
//! cross-user Grants with per-user Bundles, and broker drop-in parity
//! (`path_prefix`, `cookie_value`, `unmatched_host_policy`, `oauth21` HTTP upstreams,
//! `serial_str`).

use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use mast_core::*;
use mast_store::{ServiceRepo, SqliteStore, VaultRepo};
use reqwest::header::{CACHE_CONTROL, SET_COOKIE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

mod common;
use common::agents::{initialize, rpc, tool_call};
use common::upstreams::{demo_servers, serve};
use common::{Harness, PASSWORD, Reply, id_of, respond, spawn};

const BOB_PASSWORD: &str = "bob's own account password";
const CAROL_PASSWORD: &str = "carol's own account password";
/// A throwaway OpenSSH user *public* key (no private material).
const AGENT_SSH_PUBKEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFnVQvqpFyyoQOmbsFI4Oym0wkeuL70/J2ECo90BRdVL agent@example.test";

fn dns_record(name: &str) -> Value {
    json!({"zone": "example.com", "type": "TXT", "name": name, "content": "v01"})
}

/// The ID of the User that the browser's session belongs to.
async fn signed_in_user(h: &mut Harness) -> UserId {
    let me = h.get("/auth/me").await.expect_status(StatusCode::OK);
    UserId::from(id_of(&me["user"]).as_str())
}

fn find<'a>(list: &'a Value, key: &str, field: &str, value: &str) -> &'a Value {
    list[key]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x[field] == value)
        .unwrap_or_else(|| panic!("no {key} entry with {field} = {value}"))
}

// ---------------------------------------------------------------------------
// 1. Shared / Team Vaults + per-member PQ key wrapping + rotation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn shared_team_vaults_pq_member_unlock_rbac_and_rotation() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let (setup_id, _) = h.setup_admin().await;
    let alice = h.cookie.clone();
    let alice_id = signed_in_user(&mut h).await;
    assert_eq!(alice_id, setup_id);
    let (bob, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let (carol, carol_id, _) = h.invite_user("carol", CAROL_PASSWORD).await;

    // A ram_locked Team Vault needs no separate master password: it is PQ-wrapped to
    // Alice's own ML-KEM-768 + X25519 keypair.
    let vault =
        json!({"slug": "engineering", "display_name": "Engineering", "lock_policy": "ram_locked"});
    let vault = h.create_vault(vault).await;
    assert_eq!(vault["my_role"], "owner");
    assert_eq!(vault["member_count"], 1);
    assert_eq!(vault["unmatched_host_policy"], "deny");
    let eng = id_of(&vault);
    let dns_id = h.connect_dns(&demo, &eng, "dns").await;

    // Alice adds Bob (editor) and Carol (member); each gets a PQ wrapper.
    let members_path = format!("/vaults/{eng}/members");
    for (user, role) in [(&bob_id, "editor"), (&carol_id, "member")] {
        let added = h.add_member(&eng, user, role).await;
        assert_eq!(added["role"], role);
        assert_eq!(added["has_pq_wrapper"], true);
    }
    h.post(&members_path, json!({"user_id": bob_id, "role": "member"}))
        .await
        .expect_status(StatusCode::CONFLICT);
    h.post(&members_path, json!({"user_id": bob_id, "role": "god"}))
        .await
        .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
    let members = h.get(&members_path).await.expect_status(StatusCode::OK);
    assert_eq!(members["members"].as_array().unwrap().len(), 3);
    let bob_member = find(&members, "members", "username", "bob");
    assert_eq!(bob_member["role"], "editor");
    assert_eq!(bob_member["display_name"], "bob");

    // Bob sees the Shared Vault with his role; Carol cannot manage members.
    h.cookie = bob.clone();
    let bob_vaults = h.get("/vaults").await;
    let shared = find(&bob_vaults.body, "vaults", "slug", "engineering");
    assert_eq!(shared["my_role"], "editor");
    assert_eq!(shared["member_count"], 3);
    h.cookie = carol.clone();
    assert_eq!(h.get(&members_path).await.status, StatusCode::OK);
    h.post(&members_path, json!({"user_id": carol_id, "role": "owner"}))
        .await
        .expect_status(StatusCode::FORBIDDEN);
    assert_eq!(
        h.post(&format!("/vaults/{eng}/rotate-key"), json!({}))
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    // Lock, then Bob unlocks with HIS OWN account password (per-member PQ unwrap).
    h.cookie = alice.clone();
    let locked = h
        .post(&format!("/vaults/{eng}/lock"), json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(locked["vault"]["unlocked"], false);
    h.cookie = bob.clone();
    let unlock_path = format!("/vaults/{eng}/unlock");
    h.post(&unlock_path, json!({"master_password": PASSWORD}))
        .await
        .expect_status(StatusCode::FORBIDDEN);
    let unlocked = h
        .post(&unlock_path, json!({"master_password": BOB_PASSWORD}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(unlocked["vault"]["unlocked"], true);

    // Carol (member): views Services and grants HER OWN Agent, but cannot create or
    // delete Services, grant someone else's Agent, or decide Approvals.
    h.cookie = bob.clone();
    let (bob_agent, _) = h.agent_with_token("bob-bot").await;
    h.cookie = carol.clone();
    let services = h
        .get(&format!("/vaults/{eng}/services"))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(services["services"][0]["slug"], "dns");
    assert_eq!(
        h.get(&format!("/services/{dns_id}")).await.status,
        StatusCode::OK
    );
    h.post(
        &format!("/vaults/{eng}/services"),
        json!({
            "slug": "x", "display_name": "X", "service_kind": "generic_secret",
            "auth_mode": "none",
        }),
    )
    .await
    .expect_status(StatusCode::FORBIDDEN);
    assert_eq!(
        h.delete(&format!("/services/{dns_id}")).await.status,
        StatusCode::FORBIDDEN
    );
    let (carol_agent, carol_token) = h.agent_with_token("carol-bot").await;
    let rules = json!([
        {"capability": "list_zones", "effect": "allow"},
        {"capability": "create_dns_record", "effect": "ask"}
    ]);
    h.try_grant(&bob_agent, &dns_id, rules.clone())
        .await
        .expect_status(StatusCode::FORBIDDEN);
    let carol_grant = h.grant(&carol_agent, &dns_id, rules).await;
    assert_eq!(carol_grant["direction"], "self");
    assert_eq!(carol_grant["owner_username"], "alice");
    let path = "/mcp/u/alice/engineering/dns";
    assert_eq!(carol_grant["mcp_endpoint_path"], path);

    // An `ask` call: Bob (editor) decides atomically; Alice's late decide gets 409.
    let session = h.mcp_session(path, &carol_token).await;
    let ask = spawn(h.mcp_request(
        path,
        &carol_token,
        tool_call(9, "create_dns_record", dns_record("_one.example.com")),
        Some(&session),
    ));
    h.cookie = bob.clone();
    let approval = h.wait_for_pending("dns").await;
    let decide_path = format!("/approvals/{}/decide", approval["id"].as_str().unwrap());
    h.cookie = carol.clone();
    assert!(
        h.get("/approvals?status=pending").await.body["approvals"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    h.post(&decide_path, json!({"decision": "approve_once"}))
        .await
        .expect_status(StatusCode::FORBIDDEN);
    h.cookie = bob.clone();
    h.post(&decide_path, json!({"decision": "approve_once"}))
        .await
        .expect_status(StatusCode::OK);
    h.cookie = alice.clone();
    h.post(&decide_path, json!({"decision": "deny"}))
        .await
        .expect_status(StatusCode::CONFLICT);
    let result = ask.await.unwrap();
    assert_eq!(
        result.body["result"]["isError"], false,
        "the tool call failed"
    );

    // Unlock & Approve on the locked Shared Vault with Bob's own password.
    h.post(&format!("/vaults/{eng}/lock"), json!({}))
        .await
        .expect_status(StatusCode::OK);
    let ask = spawn(h.mcp_request(
        path,
        &carol_token,
        tool_call(9, "create_dns_record", dns_record("_two.example.com")),
        Some(&session),
    ));
    h.cookie = bob.clone();
    let approval = h.wait_for_pending("dns").await;
    assert_eq!(approval["vault_locked"], true);
    let decide_path = format!("/approvals/{}/decide", approval["id"].as_str().unwrap());
    h.post(&decide_path, json!({"decision": "approve_once"}))
        .await
        .expect_status(StatusCode::LOCKED);
    let decided = h
        .post(
            &decide_path,
            json!({"decision": "approve_once", "vault_master_password": BOB_PASSWORD}),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(decided["vault_unlocked"], true);
    let result = ask.await.unwrap();
    assert_eq!(
        result.body["result"]["isError"], false,
        "the tool call failed"
    );

    // Bob (editor) sees Carol's Grant on the Shared Vault as outgoing.
    let bob_grants = h.get("/grants").await;
    let seen = find(&bob_grants.body, "grants", "agent_slug", "carol-bot");
    assert_eq!(seen["direction"], "outgoing");

    // Alice removes Bob and rotates the Vault Key (kek_version 1 → 2).
    h.cookie = alice.clone();
    h.delete(&format!("{members_path}/{bob_id}"))
        .await
        .expect_status(StatusCode::NO_CONTENT);
    let rotated = h
        .post(&format!("/vaults/{eng}/rotate-key"), json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(rotated["kek_version"], 2);
    assert_eq!(rotated["vault"]["kek_version"], 2);
    assert!(rotated["reencrypted_credentials"].as_u64().unwrap() >= 1);
    let stored = h
        .state
        .store
        .get_vault_by_id(&VaultId::from(eng.as_str()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.kek_version, 2);
    // Credentials still decrypt under the new Vault Key.
    let listed = h
        .mcp(
            path,
            &carol_token,
            tool_call(20, "list_zones", json!({})),
            Some(&session),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(listed["result"]["isError"], false, "the tool call failed");
    let members = h.get(&members_path).await;
    assert_eq!(members.body["members"].as_array().unwrap().len(), 2);
    assert!(
        members.body["members"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m["has_pq_wrapper"] == true)
    );

    // After locking, Bob can no longer unlock; Carol still can with her password.
    assert_eq!(
        h.post(&format!("/vaults/{eng}/lock"), json!({}))
            .await
            .status,
        StatusCode::OK
    );
    h.cookie = bob.clone();
    h.post(&unlock_path, json!({"master_password": BOB_PASSWORD}))
        .await
        .expect_status(StatusCode::NOT_FOUND);
    h.cookie = carol.clone();
    h.post(&unlock_path, json!({"master_password": CAROL_PASSWORD}))
        .await
        .expect_status(StatusCode::OK);

    // The last owner can be neither removed nor demoted.
    h.cookie = alice.clone();
    h.delete(&format!("{members_path}/{alice_id}"))
        .await
        .expect_status(StatusCode::CONFLICT);
    h.patch(
        &format!("{members_path}/{alice_id}"),
        json!({"role": "member"}),
    )
    .await
    .expect_status(StatusCode::CONFLICT);
    let promoted = h
        .patch(
            &format!("{members_path}/{carol_id}"),
            json!({"role": "editor"}),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(promoted["member"]["role"], "editor");

    let audit = h.get("/audit?limit=1000").await.body.to_string();
    for event in [
        "vault.member_added",
        "vault.member_removed",
        "vault.member_updated",
        "vault.key_rotated",
        "vault.unlocked",
    ] {
        assert!(audit.contains(event), "missing {event}");
    }
    assert!(!audit.contains(BOB_PASSWORD) && !audit.contains(CAROL_PASSWORD));
    h.assert_audit_valid().await;
}

// ---------------------------------------------------------------------------
// 2. Real-time approvals SSE stream + hold_until
// ---------------------------------------------------------------------------

struct SseReader {
    stream: futures::stream::BoxStream<'static, reqwest::Result<bytes::Bytes>>,
    buffer: String,
}

impl SseReader {
    /// Next `pending_changed` payload.
    async fn next_pending(&mut self) -> Value {
        loop {
            while let Some(end) = self.buffer.find("\n\n") {
                let frame: String = self.buffer.drain(..end + 2).collect();
                if frame.lines().any(|l| l == "event: pending_changed") {
                    let data = frame
                        .lines()
                        .find_map(|l| l.strip_prefix("data: "))
                        .unwrap();
                    return serde_json::from_str(data).unwrap();
                }
            }
            let chunk = tokio::time::timeout(Duration::from_secs(10), self.stream.next())
                .await
                .expect("SSE event timed out")
                .expect("SSE stream ended")
                .unwrap();
            self.buffer.push_str(&String::from_utf8_lossy(&chunk));
        }
    }

    async fn until_count(&mut self, count: u64) -> Value {
        loop {
            let event = self.next_pending().await;
            if event["pending_count"] == count {
                return event;
            }
        }
    }
}

#[tokio::test]
async fn approvals_sse_stream_and_hold_until() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let (_, personal) = h.setup_admin().await;
    let dns_id = h.connect_dns(&demo, &personal, "dns").await;
    let (agent_id, token) = h.agent_with_token("laptop").await;
    h.grant(
        &agent_id,
        &dns_id,
        json!([{"capability": "create_dns_record", "effect": "ask"}]),
    )
    .await;

    // Unauthenticated streams are refused. An open one has no end, so do not read the body.
    let anonymous = h
        .client
        .get(h.url("/api/v1/approvals/stream"))
        .send()
        .await
        .unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let response = h
        .api(Method::GET, "/approvals/stream")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );
    let mut sse = SseReader {
        stream: response.bytes_stream().boxed(),
        buffer: String::new(),
    };
    let initial = sse.next_pending().await;
    assert_eq!(initial["pending_count"], 0);

    let path = "/mcp/personal/dns";
    let session = h.mcp_session(path, &token).await;
    let ask = spawn(h.mcp_request(
        path,
        &token,
        tool_call(9, "create_dns_record", dns_record("_sse.example.com")),
        Some(&session),
    ));
    let created = sse.until_count(1).await;
    assert_eq!(created["action"], "created");
    let approval_id = created["approval_id"].as_str().unwrap().to_owned();

    // The Agent is held inline, so the DTO carries a live hold deadline.
    let listed = h.get("/approvals?status=pending").await;
    let pending = find(&listed.body, "approvals", "id", &approval_id);
    let hold_until = pending["hold_until"]
        .as_i64()
        .expect("hold_until while held");
    assert!(hold_until > now_ms() - 1_000);
    h.get(&format!("/approvals/{approval_id}"))
        .await
        .expect_status(StatusCode::OK);

    h.decide(&approval_id, json!({"decision": "approve_once"}))
        .await
        .expect_status(StatusCode::OK);
    let resolved = sse.until_count(0).await;
    assert_eq!(resolved["action"], "decided");
    assert_eq!(resolved["approval_id"], approval_id.as_str());
    let result = ask.await.unwrap();
    assert_eq!(
        result.body["result"]["isError"], false,
        "the tool call failed"
    );
    let after = h.get(&format!("/approvals/{approval_id}")).await;
    assert!(after.body["approval"]["hold_until"].is_null());
}

// ---------------------------------------------------------------------------
// 3. Passkey key-type picker
// ---------------------------------------------------------------------------

#[tokio::test]
async fn passkey_register_start_key_type_picker() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let start = "/auth/passkeys/register/start";

    let security = h
        .post(
            start,
            json!({"label": "YubiKey", "authenticator_type": "security_key"}),
        )
        .await
        .expect_status(StatusCode::OK);
    let pk = &security["publicKey"];
    assert_eq!(
        pk["authenticatorSelection"]["authenticatorAttachment"],
        "cross-platform"
    );
    assert_eq!(pk["hints"], json!(["security-key"]));
    assert!(pk["challenge"].is_string());

    let platform = h
        .post(
            start,
            json!({"label": "Laptop", "authenticator_type": "platform"}),
        )
        .await
        .expect_status(StatusCode::OK);
    let pk = &platform["publicKey"];
    assert_eq!(
        pk["authenticatorSelection"]["authenticatorAttachment"],
        "platform"
    );
    assert_eq!(pk["hints"], json!(["client-device"]));

    let any = h
        .post(start, json!({"label": "Any"}))
        .await
        .expect_status(StatusCode::OK);
    assert!(any["publicKey"].get("hints").is_none());

    h.post(
        start,
        json!({"label": "Bad", "authenticator_type": "usb-stick"}),
    )
    .await
    .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
}

// ---------------------------------------------------------------------------
// 4. Inbound cross-user Grants & per-user Bundles
// ---------------------------------------------------------------------------

#[tokio::test]
async fn inbound_cross_user_grants_and_per_user_bundles() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let (_, alice_vault) = h.setup_admin().await;
    let alice = h.cookie.clone();
    let alice_dns = h.connect_dns(&demo, &alice_vault, "dns").await;
    let (alice_agent, alice_token) = h.agent_with_token("alice-bot").await;
    h.grant(
        &alice_agent,
        &alice_dns,
        json!([{"capability": "list_zones", "effect": "allow"}]),
    )
    .await;
    // Bob is an admin only so his demo upstream may live on loopback.
    let (bob, _, bob_vault) = h.invite_user_with_role("bob", BOB_PASSWORD, "admin").await;

    h.cookie = bob.clone();
    let bob_dns = h.connect_dns(&demo, &bob_vault, "dns").await;
    let (bob_agent, bob_token) = h.agent_with_token("bob-bot").await;
    h.grant(
        &bob_agent,
        &bob_dns,
        json!([{"capability": "list_zones", "effect": "allow"}]),
    )
    .await;

    // Alice opts Bob's Agent into her Service.
    h.cookie = alice.clone();
    let granted = h
        .grant(
            &bob_agent,
            &alice_dns,
            json!([{"capability": "list_zones", "effect": "allow"}]),
        )
        .await;
    assert_eq!(granted["direction"], "outgoing");
    assert_eq!(granted["owner_username"], "alice");
    assert_eq!(granted["mcp_endpoint_path"], "/mcp/u/alice/personal/dns");

    h.cookie = bob.clone();
    let bob_grants = h.get("/grants").await;
    let grants = bob_grants.body["grants"].as_array().unwrap();
    assert_eq!(grants.len(), 2);
    let inbound = grants
        .iter()
        .find(|g| g["service_id"] == alice_dns.as_str())
        .unwrap();
    assert_eq!(inbound["direction"], "inbound");
    assert_eq!(inbound["owner_username"], "alice");
    assert_eq!(inbound["mcp_endpoint_path"], "/mcp/u/alice/personal/dns");
    let own = grants
        .iter()
        .find(|g| g["service_id"] == bob_dns.as_str())
        .unwrap();
    assert_eq!(own["direction"], "self");
    assert_eq!(own["mcp_endpoint_path"], "/mcp/personal/dns");
    // Bob cannot modify Alice's Grant.
    h.patch(
        &format!("/grants/{}", inbound["id"].as_str().unwrap()),
        json!({"revoked": true}),
    )
    .await
    .expect_status(StatusCode::NOT_FOUND);

    // Both create a Bundle with slug "ops" — per-user uniqueness, no 409.
    h.post(
        "/bundles",
        json!({
            "slug": "ops", "display_name": "Bob Ops",
            "services": [{"service_id": bob_dns, "tool_prefix": "bobdns"}],
        }),
    )
    .await
    .expect_status(StatusCode::CREATED);
    h.cookie = alice.clone();
    h.post(
        "/bundles",
        json!({
            "slug": "ops", "display_name": "Alice Ops",
            "services": [{"service_id": alice_dns, "tool_prefix": "alicedns"}],
        }),
    )
    .await
    .expect_status(StatusCode::CREATED);

    let tool_names = |reply: &Reply| -> Vec<String> {
        reply.body["result"]["tools"]
            .as_array()
            .expect("a list of tools")
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_owned())
            .collect()
    };
    let list = rpc(2, "tools/list", json!({}));
    for (path, prefix) in [
        ("/mcp/bundles/ops", "bobdns__"),
        ("/mcp/u/bob/bundles/ops", "bobdns__"),
        ("/mcp/u/alice/bundles/ops", "alicedns__"),
    ] {
        let reply = h.mcp(path, &bob_token, list.clone(), None).await;
        assert_eq!(reply.status, StatusCode::OK, "{path}");
        let names = tool_names(&reply);
        assert!(
            !names.is_empty() && names.iter().all(|n| n.starts_with(prefix)),
            "{path}"
        );
    }
    for (path, prefix) in [
        ("/mcp/bundles/ops", "alicedns__"),
        ("/mcp/u/alice/bundles/ops", "alicedns__"),
    ] {
        let reply = h.mcp(path, &alice_token, list.clone(), None).await;
        assert_eq!(reply.status, StatusCode::OK, "{path}");
        assert!(tool_names(&reply).iter().all(|n| n.starts_with(prefix)));
    }
    // Alice's Agent holds no Grant on Bob's Services: his Bundle looks missing.
    h.mcp("/mcp/u/bob/bundles/ops", &alice_token, list.clone(), None)
        .await
        .expect_status(StatusCode::NOT_FOUND);
    h.mcp("/mcp/u/nobody/bundles/ops", &alice_token, list, None)
        .await
        .expect_status(StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// 5. Broker drop-in parity
// ---------------------------------------------------------------------------

/// Echo upstream: reports whether the expected credential and cookie arrived,
/// never echoing header values.
async fn echo_upstream() -> String {
    use axum::routing::any;
    async fn echo(uri: http::Uri, headers: http::HeaderMap) -> axum::Json<Value> {
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        let cookie = headers
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        axum::Json(json!({
            "path": uri.path(),
            "auth_ok": auth == "Bearer echo-api-token",
            "cookie_ok": cookie.split("; ").any(|c| c == "sid=echo-cookie-secret"),
        }))
    }
    serve(axum::Router::new().fallback(any(echo))).await
}

#[tokio::test]
async fn broker_parity_path_prefix_cookie_oauth21_policy_and_serial_str() {
    let mut h = Harness::start().await;
    let (_, personal) = h.setup_admin().await;
    let upstream = echo_upstream().await;
    let services = format!("/vaults/{personal}/services");
    let echo_body = |prefix: &str| {
        json!({
            "slug": "echo", "display_name": "Echo", "service_kind": "http_upstream",
            "upstream_url": upstream, "auth_mode": "static_bearer",
            "static_secret": {"value": "echo-api-token", "cookie_value": "echo-cookie-secret"},
            "proxy_config": {"header_prefix": "Bearer ", "cookie_name": "sid", "path_prefix": prefix}
        })
    };
    for bad in [
        "v1",
        "/v1/../admin",
        &format!("/{}", "a".repeat(300)),
        // The broker cannot canonicalize these; storing one would break every
        // MITM-proxied host in the Vault.
        "/v 1",
        "/v1;x",
        "/%zz",
    ] {
        let reply = h.post(&services, echo_body(bad)).await;
        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
    let created = h
        .post(&services, echo_body("/v1"))
        .await
        .expect_status(StatusCode::CREATED);
    let text = created.to_string();
    assert!(!text.contains("echo-api-token") && !text.contains("echo-cookie-secret"));
    let echo_id = id_of(&created["service"]);
    let stored = h
        .state
        .store
        .get_service_by_id(&ServiceId::from(echo_id.as_str()))
        .await
        .unwrap()
        .unwrap();
    let config: Value = serde_json::from_str(&stored.config_json).unwrap();
    assert_eq!(config["path_prefix"], "/v1");
    assert_eq!(config["cookie_name"], "sid");
    assert!(!stored.config_json.contains("echo-cookie-secret"));

    let (agent_id, token) = h.agent_with_token("proxy-bot").await;
    h.grant(
        &agent_id,
        &echo_id,
        json!([{"capability": "GET /v1/*", "effect": "allow"}]),
    )
    .await;
    let proxied = h
        .as_agent(Method::GET, "/proxy/personal/echo/v1/things", &token, None)
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(proxied["path"], "/v1/things");
    assert_eq!(proxied["auth_ok"], true);
    assert_eq!(proxied["cookie_ok"], true);

    // cookie_value only applies to http_upstream Services.
    h.post(
        &services,
        json!({
            "slug": "mcp-cookie", "display_name": "M", "service_kind": "mcp_remote",
            "upstream_url": "https://mcp.example.test/mcp", "auth_mode": "static_bearer",
            "static_secret": {"value": "t", "cookie_value": "c"}
        }),
    )
    .await
    .expect_status(StatusCode::UNPROCESSABLE_ENTITY);

    // http_upstream accepts auth_mode oauth21 (tokens arrive via Connect / DCR).
    let oauth = h
        .post(
            &services,
            json!({
                "slug": "oauth-api", "display_name": "OAuth API", "service_kind": "http_upstream",
                "upstream_url": "https://api.example.test", "auth_mode": "oauth21"
            }),
        )
        .await
        .expect_status(StatusCode::CREATED);
    assert_eq!(oauth["service"]["auth_mode"], "oauth21");
    assert_eq!(oauth["service"]["has_credential"], false);

    // unmatched_host_policy persists on VaultDto.
    let egress = h
        .create_vault(json!({
            "slug": "egress", "display_name": "Egress", "lock_policy": "auto_unlock",
            "unmatched_host_policy": "passthrough",
        }))
        .await;
    assert_eq!(egress["unmatched_host_policy"], "passthrough");
    let egress_id = id_of(&egress);
    let listed = h.get("/vaults").await;
    assert_eq!(
        find(&listed.body, "vaults", "slug", "egress")["unmatched_host_policy"],
        "passthrough"
    );
    let patched = h
        .patch(
            &format!("/vaults/{egress_id}"),
            json!({"unmatched_host_policy": "deny"}),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(patched["vault"]["unmatched_host_policy"], "deny");
    h.patch(
        &format!("/vaults/{egress_id}"),
        json!({"unmatched_host_policy": "maybe"}),
    )
    .await
    .expect_status(StatusCode::UNPROCESSABLE_ENTITY);

    // SshSignResponse carries serial_str alongside serial.
    let bastion = h
        .post(
            &services,
            json!({
                "slug": "bastion", "display_name": "Bastion", "service_kind": "ssh_target",
                "auth_mode": "ssh_ca", "upstream_url": "ssh://bastion.example.test:22",
                "generate_ssh_ca": true
            }),
        )
        .await
        .expect_status(StatusCode::CREATED);
    let bastion_id = id_of(&bastion["service"]);
    h.grant(
        &agent_id,
        &bastion_id,
        json!([{"capability": "ssh:sign", "effect": "allow"}]),
    )
    .await;
    let signed = h
        .as_agent(
            Method::POST,
            &format!("/api/v1/services/{bastion_id}/ssh/sign"),
            &token,
            Some(json!({
                "public_key": AGENT_SSH_PUBKEY, "principals": ["deploy"], "ttl_seconds": 60,
            })),
        )
        .await
        .expect_status(StatusCode::OK);
    let serial = signed["serial"].as_u64().unwrap();
    assert_eq!(signed["serial_str"], serial.to_string());

    h.assert_audit_valid().await;
}

// ---------------------------------------------------------------------------
// 6. Wave 4 security regressions (Shared Vault RBAC, broker, Bundles, OAuth)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn wave4_shared_vault_security_regressions() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let upstream = echo_upstream().await;
    let (setup_id, _) = h.setup_admin().await;
    let alice = h.cookie.clone();
    let alice_id = signed_in_user(&mut h).await;
    assert_eq!(alice_id, setup_id);
    let (bob, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let (carol, carol_id, _) = h.invite_user("carol", CAROL_PASSWORD).await;

    // Alice creates Shared Vault `ops` and adds Bob (editor) and Carol (member).
    h.cookie = alice.clone();
    let ops = h
        .create_vault(json!({"slug": "ops", "display_name": "Ops", "lock_policy": "auto_unlock"}))
        .await;
    let ops_id = id_of(&ops);
    for (uid, role) in [(&bob_id, "editor"), (&carol_id, "member")] {
        h.add_member(&ops_id, uid, role).await;
    }

    // Create an HTTP upstream Service and an OAuth MCP Service inside `ops`.
    let api_svc = h
        .create_service(
            &ops_id,
            json!({
                "slug": "api", "display_name": "Ops API", "service_kind": "http_upstream",
                "upstream_url": upstream, "auth_mode": "static_bearer",
                "static_secret": {"value": "echo-api-token", "cookie_value": "echo-cookie-secret"},
                "proxy_config": {"header_prefix": "Bearer ", "cookie_name": "sid"}
            }),
        )
        .await;
    let api_svc_id = id_of(&api_svc);

    let dns_id = h.connect_dns(&demo, &ops_id, "dns").await;
    let (alice_agent, alice_token) = h.agent_with_token("alice-bot").await;
    h.cookie = carol.clone();
    let (carol_agent, carol_token) = h.agent_with_token("carol-bot").await;

    // (1) Editor-created Grant works through the HTTP broker (`/proxy/u/...`).
    h.cookie = bob.clone();
    let bob_grant = h
        .grant(
            &carol_agent,
            &api_svc_id,
            json!([{"capability": "GET /v1/*", "effect": "allow"}]),
        )
        .await;
    let bob_grant_id = id_of(&bob_grant);
    let proxied = h
        .as_agent(
            Method::GET,
            "/proxy/u/alice/ops/api/v1/health",
            &carol_token,
            None,
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(proxied["auth_ok"], true);

    // (2) Plain `member` cannot un-revoke or rewrite rules on an editor/owner Grant
    //     for their own Agent.
    h.patch(&format!("/grants/{bob_grant_id}"), json!({"revoked": true}))
        .await
        .expect_status(StatusCode::OK);
    h.cookie = carol.clone();
    h.patch(
        &format!("/grants/{bob_grant_id}"),
        json!({"revoked": false}),
    )
    .await
    .expect_status(StatusCode::FORBIDDEN);
    h.put(
        &format!("/grants/{bob_grant_id}/rules"),
        json!({"rules": [{"capability": "*", "effect": "allow"}]}),
    )
    .await
    .expect_status(StatusCode::FORBIDDEN);

    // (3) Shared Vault `editor` can start OAuth enrollment on a Shared Vault Service.
    h.cookie = bob.clone();
    h.post(
        &format!("/services/{dns_id}/oauth/start"),
        json!({"callback_mode": "server_callback"}),
    )
    .await
    .expect_status(StatusCode::OK);

    // (4) Removed founding owner loses direct MCP, Bundle, AND JIT Approval authority.
    h.cookie = alice.clone();
    h.grant(
        &alice_agent,
        &dns_id,
        json!([{"capability": "list_zones", "effect": "allow"}]),
    )
    .await;
    h.post(
        "/bundles",
        json!({
            "slug": "ops-bundle",
            "display_name": "Ops Bundle",
            "services": [{"service_id": dns_id, "tool_prefix": "dns"}]
        }),
    )
    .await
    .expect_status(StatusCode::CREATED);

    // Promote Bob to `owner`, then Bob removes Alice (the founding owner!) from `ops`.
    h.patch(
        &format!("/vaults/{ops_id}/members/{bob_id}"),
        json!({"role": "owner"}),
    )
    .await
    .expect_status(StatusCode::OK);
    h.cookie = bob.clone();
    h.delete(&format!("/vaults/{ops_id}/members/{alice_id}"))
        .await
        .expect_status(StatusCode::NO_CONTENT);

    // Alice's Agent is immediately blocked on both direct MCP and her Bundle.
    let direct_blocked = h
        .mcp("/mcp/u/alice/ops/dns", &alice_token, initialize(), None)
        .await;
    assert!(
        matches!(
            direct_blocked.status,
            StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
        ),
        "removed owner direct MCP should fail closed: {:?}",
        direct_blocked
    );
    let bundle_blocked = h
        .mcp(
            "/mcp/u/alice/bundles/ops-bundle",
            &alice_token,
            rpc(2, "tools/list", json!({})),
            None,
        )
        .await;
    assert!(
        matches!(
            bundle_blocked.status,
            StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
        ),
        "removed owner Bundle should fail closed: {:?}",
        bundle_blocked
    );

    // Carol triggers an `ask` on `dns`; removed founder Alice cannot see or decide it,
    // while remaining owner Bob approves it cleanly.
    h.cookie = carol.clone();
    h.grant(
        &carol_agent,
        &dns_id,
        json!([{"capability": "create_dns_record", "effect": "ask"}]),
    )
    .await;
    let carol_path = "/mcp/u/alice/ops/dns";
    let carol_session = h.mcp_session(carol_path, &carol_token).await;
    let ask = spawn(h.mcp_request(
        carol_path,
        &carol_token,
        tool_call(9, "create_dns_record", dns_record("_wave4.example.com")),
        Some(&carol_session),
    ));

    h.cookie = bob.clone();
    let approval = h.wait_for_pending("dns").await;
    let approval_id = id_of(&approval);

    h.cookie = alice.clone();
    let alice_pending = h.get("/approvals?status=pending").await;
    assert!(
        alice_pending.body["approvals"]
            .as_array()
            .unwrap()
            .is_empty(),
        "removed founder should not see pending approvals"
    );
    let alice_decide = h
        .decide(&approval_id, json!({"decision": "approve_once"}))
        .await;
    assert!(
        matches!(
            alice_decide.status,
            StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
        ),
        "removed founder should not be able to decide: {:?}",
        alice_decide
    );

    h.cookie = bob.clone();
    h.decide(&approval_id, json!({"decision": "approve_once"}))
        .await
        .expect_status(StatusCode::OK);
    let call_reply = ask.await.unwrap();
    assert_eq!(
        call_reply.body["result"]["isError"], false,
        "the tool call failed"
    );

    h.assert_audit_valid().await;
}

// ---------------------------------------------------------------------------
// Races between slow operations and Vault / Service changes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_unlock_that_raced_a_key_rotation_cannot_reinstate_the_old_vault_key() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let created = h
        .create_vault(json!({"slug": "eng", "display_name": "Eng", "lock_policy": "ram_locked"}))
        .await;
    let vault_id = id_of(&created);

    // Park the unlock after it has read the current wrapper but before Argon2id.
    let permits = h.state.kdf_semaphore.clone().acquire_many_owned(4).await;
    let unlock_path = format!("/vaults/{vault_id}/unlock");
    let body = json!({ "master_password": PASSWORD });
    let unlock = park(&h, Method::POST, &unlock_path, body).await;
    h.post(&format!("/vaults/{vault_id}/rotate-key"), json!({}))
        .await
        .expect_status(StatusCode::OK);
    let id = VaultId::from(vault_id.as_str());
    let current = h.state.keyring.get(&id).unwrap();
    drop(permits);
    assert_eq!(unlock.await.unwrap(), StatusCode::CONFLICT);
    assert!(
        h.state.keyring.get(&id).unwrap().as_bytes() == current.as_bytes(),
        "the old Vault Key is back"
    );
}

#[tokio::test]
async fn an_in_flight_token_refresh_cannot_outlive_an_upstream_url_change() {
    use mast_mcp::OAuth21TokenPayload;
    use mast_store::CredentialRepo;

    let mut h = Harness::start().await;
    let (_, personal) = h.setup_admin().await;
    let arrived = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let idp = axum::Router::new().route(
        "/token",
        axum::routing::post({
            let (arrived, release) = (arrived.clone(), release.clone());
            move || async move {
                arrived.notify_one();
                release.notified().await;
                axum::Json(json!({
                    "access_token": "refreshed", "refresh_token": "next",
                    "token_type": "Bearer", "expires_in": 3600,
                }))
            }
        }),
    );
    let idp = serve(idp).await;
    let created = h
        .create_service(
            &personal,
            json!({
                "slug": "dns", "display_name": "DNS", "service_kind": "mcp_remote",
                "upstream_url": format!("{idp}/mcp"), "auth_mode": "oauth21",
                "oauth_client": {
                    "client_id": "c", "authorize_url": format!("{idp}/authorize"),
                    "token_url": format!("{idp}/token"),
                },
            }),
        )
        .await;
    let id = ServiceId::from(created["id"].as_str().unwrap());
    let service = h.state.store.get_service_by_id(&id).await.unwrap().unwrap();
    let expired = now_ms() - 1;
    h.state
        .credentials
        .store(
            &h.state.credentials.lock(&service.id).await,
            &service,
            CredentialKind::Oauth21Tokens,
            &OAuth21TokenPayload {
                access_token: "old".into(),
                refresh_token: Some("current".into()),
                token_type: "Bearer".into(),
                scope: None,
                expires_at_ms: Some(expired),
            },
            Some(expired),
            now_ms(),
        )
        .await
        .unwrap();
    let refresh = tokio::spawn({
        let state = h.state.clone();
        async move {
            state
                .oauth
                .get_valid_access_token(&service, now_ms())
                .await
                .is_ok()
        }
    });
    arrived.notified().await;
    let releaser = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        release.notify_one();
    });
    h.patch(
        &format!("/services/{id}"),
        json!({ "upstream_url": "https://elsewhere.example.test/mcp" }),
    )
    .await
    .expect_status(StatusCode::OK);
    releaser.await.unwrap();
    let _ = refresh.await.unwrap();
    let left = h
        .state
        .store
        .list_credentials_for_service(&id)
        .await
        .unwrap();
    assert!(
        left.is_empty(),
        "tokens for the old upstream must not be bound to the new one"
    );
}

/// Sends `request` in the background. Finishes as soon as the response starts, with its status.
fn spawn_until_headers(request: reqwest::RequestBuilder) -> tokio::task::JoinHandle<StatusCode> {
    tokio::spawn(async move { respond(request).await.status() })
}

/// Starts a management request without waiting for it, then gives it time to park.
async fn park(
    h: &Harness,
    method: Method,
    path: &str,
    body: Value,
) -> tokio::task::JoinHandle<StatusCode> {
    let task = spawn_until_headers(h.api(method, path).json(&body));
    tokio::time::sleep(Duration::from_millis(300)).await;
    task
}

#[tokio::test]
async fn service_edits_never_write_back_a_stale_row() {
    use mast_store::CredentialRepo;

    let mut h = Harness::start().await;
    let (_, personal) = h.setup_admin().await;
    let created = h
        .create_service(
            &personal,
            json!({
                "slug": "api", "display_name": "API", "service_kind": "http_upstream",
                "upstream_url": "https://old.example.test/", "auth_mode": "static_header",
                "static_secret": {"header_name": "x-api-key", "value": "first"},
            }),
        )
        .await;
    let id = ServiceId::from(created["id"].as_str().unwrap());
    let path = format!("/services/{id}");

    // Whichever edit goes first, neither may revert the other's field.
    let guard = h.state.credentials.lock(&id).await;
    let moving = park(
        &h,
        Method::PATCH,
        &path,
        json!({"upstream_url": "https://new.example.test/"}),
    )
    .await;
    let disabling = park(&h, Method::PATCH, &path, json!({"enabled": false})).await;
    drop(guard);
    assert_eq!(moving.await.unwrap(), StatusCode::OK);
    assert_eq!(disabling.await.unwrap(), StatusCode::OK);
    let service = h.state.store.get_service_by_id(&id).await.unwrap().unwrap();
    assert_eq!(
        service.upstream_url.as_deref(),
        Some("https://new.example.test/")
    );
    assert!(
        !service.enabled,
        "the URL edit re-enabled a disabled Service"
    );

    // Credential rotation also rewrites the row (`inject_header`), so it has to queue as
    // well. The secret was entered for the endpoint that is replaced while it waits.
    let guard = h.state.credentials.lock(&id).await;
    let rotating = park(
        &h,
        Method::PUT,
        &format!("{path}/credential"),
        json!({"static_secret": {"header_name": "x-new-key", "value": "second"}}),
    )
    .await;
    assert!(!rotating.is_finished(), "rotation ignored the Service lock");
    let mut moved = service.clone();
    moved.upstream_url = Some("https://newest.example.test/".into());
    h.state.store.update_service(&moved).await.unwrap();
    drop(guard);
    assert_eq!(rotating.await.unwrap(), StatusCode::CONFLICT);
    let service = h.state.store.get_service_by_id(&id).await.unwrap().unwrap();
    assert_eq!(
        service.upstream_url.as_deref(),
        Some("https://newest.example.test/")
    );
    assert!(!service.config_json.contains("x-new-key"));
    let left = h
        .state
        .store
        .list_credentials_for_service(&id)
        .await
        .unwrap();
    assert!(
        left.is_empty(),
        "the secret must not reach the new endpoint"
    );
}

#[tokio::test]
async fn a_lease_approved_for_one_endpoint_does_not_release_the_next_ones_secret() {
    let mut h = Harness::start().await;
    let (_, personal) = h.setup_admin().await;
    let login = |password: &str| json!({"username": "root", "password": password, "allow_break_glass_checkout": true});
    let created = h
        .create_service(
            &personal,
            json!({
                "slug": "router", "display_name": "Router", "service_kind": "generic_secret",
                "upstream_url": "https://old.example.test/", "auth_mode": "none",
                "generic_login": login("old-password"),
            }),
        )
        .await;
    let id = id_of(&created);
    let (agent_id, token) = h.agent_with_token("ops").await;
    h.grant(
        &agent_id,
        &id,
        json!([{"capability": "secret:checkout", "effect": "ask"}]),
    )
    .await;
    let checkout_path = format!("/api/v1/services/{id}/secret/checkout");
    let checkout = |h: &Harness| {
        let request = h.agent_request(Method::POST, &checkout_path, &token);
        spawn(request.json(&json!({"reason": "incident"})))
    };

    let first = checkout(&h);
    let approval = h.wait_for_pending("router").await;
    h.decide(
        &id_of(&approval),
        json!({"decision": "approve_lease", "lease_ttl_seconds": 900}),
    )
    .await
    .expect_status(StatusCode::OK);
    let first = first.await.unwrap();
    assert!(
        first.body["password"] == "old-password",
        "the checkout has another password"
    );

    let path = format!("/services/{id}");
    h.patch(&path, json!({"upstream_url": "https://new.example.test/"}))
        .await
        .expect_status(StatusCode::OK);
    h.put(
        &format!("{path}/credential"),
        json!({"generic_login": login("new-password")}),
    )
    .await
    .expect_status(StatusCode::OK);

    // The Lease is gone, so the same call has to ask again.
    let second = checkout(&h);
    h.wait_for_pending("router").await;
    assert!(!second.is_finished());
    second.abort();
}

// ---------------------------------------------------------------------------
// `/vaults/{id}/unlock` and Unlock & Approve are the same unlock
// ---------------------------------------------------------------------------

const VAULT_PASSWORD: &str = "the vault's legacy master password";

/// A `ram_locked` Vault that Alice owns, with both her own key wrapper and a legacy master
/// password, and Bob as an editor. Returns its ID, a Service, an Agent, and their Grant.
async fn legacy_shared_vault(
    h: &mut Harness,
    bob_id: &str,
) -> (VaultId, ServiceId, AgentId, GrantId) {
    let created = h
        .create_vault(json!({
            "slug": "eng", "display_name": "Eng", "lock_policy": "ram_locked",
            "master_password": VAULT_PASSWORD,
        }))
        .await;
    let vault_id = id_of(&created);
    h.add_member(&vault_id, bob_id, "editor").await;
    let service = h
        .create_service(
            &vault_id,
            json!({
                "slug": "dns", "display_name": "DNS", "service_kind": "mcp_remote",
                "upstream_url": "https://mcp.example.test/mcp", "auth_mode": "none",
            }),
        )
        .await;
    let service_id = id_of(&service);
    let (agent_id, _) = h.agent_with_token("bot").await;
    let grant = h.grant(&agent_id, &service_id, json!([])).await;
    (
        VaultId::from(vault_id.as_str()),
        ServiceId::from(service_id.as_str()),
        AgentId::from(agent_id.as_str()),
        GrantId::from(grant["id"].as_str().unwrap()),
    )
}

type Target = (VaultId, ServiceId, AgentId, GrantId);

/// Stores a pending Approval Request and returns the path that decides it.
async fn pending_decision(h: &Harness, target: &Target) -> String {
    let request = pending_request(h, target, json!({}), |_| ()).await;
    format!("/approvals/{}/decide", request.id)
}

/// Stores a pending Approval Request for a call with `args`, sealed as the coordinator does.
async fn pending_request(
    h: &Harness,
    (vault_id, service_id, agent_id, grant_id): &Target,
    args: Value,
    change: impl FnOnce(&mut ApprovalRequest),
) -> ApprovalRequest {
    use mast_store::ApprovalRepo;
    let vault = h.state.store.get_vault_by_id(vault_id).await.unwrap();
    let capability = "create_dns_record";
    let call_hash = compute_call_hash(agent_id.as_str(), service_id.as_str(), capability, &args);
    let id = ApprovalRequestId::new();
    let json = canonical_call_json_string(&args);
    let host_key = &h.state.host_key;
    let sealed = mast_jit::seal_call(host_key, &id, &call_hash, capability, &json).unwrap();
    let mut request = ApprovalRequest {
        id,
        grant_id: grant_id.clone(),
        agent_id: agent_id.clone(),
        service_id: service_id.clone(),
        approver_user_id: vault.unwrap().owner_user_id,
        capability: capability.into(),
        call_hash,
        sanitized_args_json: "{}".into(),
        full_args_enc: Some(sealed),
        approval_mode: ApprovalMode::Any,
        approval_proof_enc: None,
        status: ApprovalStatus::Pending,
        decision_scope: None,
        decided_by_user_id: None,
        decided_at: None,
        consumed_at: None,
        expires_at: now_ms() + 600_000,
        created_at: now_ms(),
        agent_token_id: None,
        agent_token_prefix: None,
        agent_token_label: None,
    };
    change(&mut request);
    h.state
        .store
        .create_approval_request(&request, Some("https://mcp.example.test/mcp"))
        .await
        .unwrap();
    request
}

#[tokio::test]
async fn both_unlock_paths_accept_and_refuse_the_same_passwords() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let alice = h.cookie.clone();
    let (bob, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let target = legacy_shared_vault(&mut h, &bob_id).await;
    let unlock_path = format!("/vaults/{}/unlock", target.0);

    for (who, cookie, password, accepted) in [
        ("owner, account password", &alice, PASSWORD, true),
        ("owner, master password", &alice, VAULT_PASSWORD, true),
        ("owner, member's password", &alice, BOB_PASSWORD, false),
        ("editor, account password", &bob, BOB_PASSWORD, true),
        // Bob has his own wrapper, so the shared password is not his to use.
        ("editor, master password", &bob, VAULT_PASSWORD, false),
        ("editor, owner's password", &bob, PASSWORD, false),
    ] {
        h.cookie = cookie.clone();
        let decide_path = pending_decision(&h, &target).await;
        for (path, body) in [
            (&unlock_path, json!({ "master_password": password })),
            (
                &decide_path,
                json!({ "decision": "approve_once", "vault_master_password": password }),
            ),
        ] {
            h.state.keyring.lock(&target.0);
            let reply = h.post(path, body).await;
            let expected = if accepted {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            };
            assert_eq!(reply.status, expected, "{who}: {path}");
            assert_eq!(
                h.state.keyring.is_unlocked(&target.0),
                accepted,
                "{who}: {path}"
            );
        }
    }
    h.cookie = alice;
    h.assert_audit_valid().await;
}

#[tokio::test]
async fn both_unlock_paths_wait_for_the_same_kdf_limit() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let (_, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let target = legacy_shared_vault(&mut h, &bob_id).await;
    let decide_path = pending_decision(&h, &target).await;
    h.state.keyring.lock(&target.0);

    let limit = u32::try_from(h.state.kdf_semaphore.available_permits()).unwrap();
    let permits = h
        .state
        .kdf_semaphore
        .clone()
        .acquire_many_owned(limit)
        .await;
    let requests = [
        (
            format!("/vaults/{}/unlock", target.0),
            json!({ "master_password": PASSWORD }),
        ),
        (
            decide_path,
            json!({ "decision": "approve_once", "vault_master_password": PASSWORD }),
        ),
    ]
    .map(|(path, body)| spawn_until_headers(h.api(Method::POST, &path).json(&body)));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(requests.iter().all(|request| !request.is_finished()));
    assert!(!h.state.keyring.is_unlocked(&target.0));

    drop(permits);
    for request in requests {
        assert_eq!(request.await.unwrap(), StatusCode::OK);
    }
    assert!(h.state.keyring.is_unlocked(&target.0));
}

// ---------------------------------------------------------------------------
// ntfy quick actions and account password changes
// ---------------------------------------------------------------------------

type ActionHeaders = Arc<std::sync::Mutex<Vec<Option<String>>>>;

/// An ntfy stand-in recording the `Actions` header of every published alert.
async fn ntfy_actions_receiver() -> (String, ActionHeaders) {
    let seen = ActionHeaders::default();
    let recorded = seen.clone();
    let app = axum::Router::new().route(
        "/{topic}",
        axum::routing::post(move |headers: http::HeaderMap| async move {
            let actions = headers
                .get("Actions")
                .map(|v| v.to_str().unwrap().to_owned());
            recorded.lock().unwrap().push(actions);
        }),
    );
    (serve(app).await, seen)
}

/// The `n`th alert's `Actions` header, waiting for it to arrive.
async fn nth_actions(seen: &ActionHeaders, n: usize) -> Option<String> {
    for _ in 0..200 {
        if let Some(actions) = seen.lock().unwrap().get(n) {
            return actions.clone();
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("alert {n} never arrived");
}

/// The Bearer token of the `http` action labeled `label`, if offered.
fn button_token(actions: &str, label: &str) -> Option<String> {
    let action = actions
        .split("; ")
        .find(|a| a.starts_with(&format!("http, {label}, ")))?;
    let (_, rest) = action.split_once("headers.Authorization=Bearer ")?;
    Some(rest.split(',').next().unwrap().to_owned())
}

const QUICK_DECIDE: &str = "/api/v1/approvals/quick-decide";

impl Harness {
    /// Redeems the token of a notification button. It stands for a User, not for an Agent.
    async fn quick_decide(&self, token: &str) -> Reply {
        let request = self.client.post(self.url(QUICK_DECIDE)).bearer_auth(token);
        Reply::read(respond(request).await).await
    }
}

#[tokio::test]
async fn ntfy_quick_actions_decide_a_held_call_exactly_once() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let (_, personal) = h.setup_admin().await;
    let secure = h
        .post(
            "/vaults",
            json!({"slug": "secure", "display_name": "Secure", "lock_policy": "ram_locked"}),
        )
        .await;
    let secure = id_of(&secure.body["vault"]);
    let dns_id = h.connect_dns(&demo, &personal, "dns").await;
    let locked_id = h.connect_dns(&demo, &secure, "dns-prod").await;
    let (agent_id, token) = h.agent_with_token("laptop").await;
    for service in [&dns_id, &locked_id] {
        h.grant(
            &agent_id,
            service,
            json!([{"capability": "delete_zone", "effect": "ask"}]),
        )
        .await;
    }

    // Opt-in is visible on the channel, and off by default.
    let (ntfy, seen) = ntfy_actions_receiver().await;
    let mut channels = Vec::new();
    for config in [
        json!({"server_url": ntfy, "topic": "plain", "allow_loopback": true}),
        json!({"server_url": ntfy, "topic": "quick", "allow_quick_actions": true, "allow_loopback": true}),
    ] {
        let created = h
            .post(
                "/notifications/channels",
                json!({"kind": "ntfy", "display_name": "Phone", "config": config}),
            )
            .await
            .expect_status(StatusCode::CREATED);
        channels.push(created["channel"].clone());
    }
    assert_eq!(channels[0]["allow_quick_actions"], false);
    assert_eq!(channels[1]["allow_quick_actions"], true);
    let plain = channels[0]["id"].as_str().unwrap();
    h.delete(&format!("/notifications/channels/{plain}")).await;

    // A test ping has nothing to decide.
    let quick = channels[1]["id"].as_str().unwrap();
    h.post(&format!("/notifications/channels/{quick}/test"), json!({}))
        .await;
    assert!(
        nth_actions(&seen, 0).await.is_none(),
        "a test ping has buttons"
    );

    // Tapping Approve Once completes the held call in the same turn, with no cookie or
    // CSRF header.
    let path = "/mcp/personal/dns";
    let session = h.mcp_session(path, &token).await;
    let call = spawn(h.mcp_request(
        path,
        &token,
        tool_call(9, "delete_zone", json!({"zone": "example.com"})),
        Some(&session),
    ));
    let actions = nth_actions(&seen, 1).await.unwrap();
    let approve = button_token(&actions, "Approve Once").unwrap();
    let deny = button_token(&actions, "Deny").unwrap();
    for bad in [&token, "mast_act_short", &format!("{approve}x")] {
        h.quick_decide(bad)
            .await
            .expect_status(StatusCode::UNAUTHORIZED);
    }
    let missing = h.anonymous(Method::POST, QUICK_DECIDE, None).await;
    assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
    let decided = h.quick_decide(&approve).await.expect_status(StatusCode::OK);
    assert!(decided["lease_id"].is_string());
    assert_eq!(decided["approval"]["decision_scope"], "once");
    assert_eq!(decided["approval"]["status"], "approved");
    let receipt = decided.to_string();
    assert!(
        !receipt.contains("example.com"),
        "the receipt holds what it must not"
    );
    assert!(!receipt.contains("args") && !receipt.contains("capability"));
    let result = call.await.unwrap();
    assert_eq!(
        result.body["result"]["isError"], false,
        "the tool call failed"
    );
    for spent in [&approve, &deny] {
        h.quick_decide(spent)
            .await
            .expect_status(StatusCode::UNAUTHORIZED);
    }

    // A decision in the UI also kills the buttons.
    let call = spawn(h.mcp_request(
        path,
        &token,
        tool_call(9, "delete_zone", json!({"zone": "two.example.com"})),
        Some(&session),
    ));
    let actions = nth_actions(&seen, 2).await.unwrap();
    let approval = h.wait_for_pending("dns").await;
    let decide_path = format!("/approvals/{}/decide", approval["id"].as_str().unwrap());
    h.post(&decide_path, json!({"decision": "deny"}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(call.await.unwrap().body["result"]["isError"], true);
    let late = button_token(&actions, "Approve Once").unwrap();
    h.quick_decide(&late)
        .await
        .expect_status(StatusCode::UNAUTHORIZED);

    // The Vault locks after the alert went out: approving needs the password, denying
    // still works.
    let path = "/mcp/secure/dns-prod";
    let session = h.mcp_session(path, &token).await;
    let call = spawn(h.mcp_request(
        path,
        &token,
        tool_call(9, "delete_zone", json!({"zone": "three.example.com"})),
        Some(&session),
    ));
    let actions = nth_actions(&seen, 3).await.unwrap();
    h.post(&format!("/vaults/{secure}/lock"), json!({})).await;
    let approve = button_token(&actions, "Approve Once").unwrap();
    h.quick_decide(&approve)
        .await
        .expect_status(StatusCode::LOCKED);
    let deny = button_token(&actions, "Deny").unwrap();
    let decided = h.quick_decide(&deny).await.expect_status(StatusCode::OK);
    assert_eq!(decided["approval"]["status"], "denied");
    assert!(decided.get("lease_id").is_none());
    assert_eq!(call.await.unwrap().body["result"]["isError"], true);

    // Already locked: an Approve Once token is never minted.
    let call = spawn(h.mcp_request(
        path,
        &token,
        tool_call(9, "delete_zone", json!({"zone": "four.example.com"})),
        Some(&session),
    ));
    let actions = nth_actions(&seen, 4).await.unwrap();
    assert!(button_token(&actions, "Approve Once").is_none());
    assert!(actions.contains("view, Unlock & Approve, "));
    let deny = button_token(&actions, "Deny").unwrap();
    h.quick_decide(&deny).await.expect_status(StatusCode::OK);
    call.await.unwrap();

    let audit = h.get("/audit?limit=500").await;
    let events = audit.body["events"].as_array().unwrap();
    let via = |kind: &str, via: &str| {
        events
            .iter()
            .filter(|e| e["event_type"] == kind && e["sanitized_meta"]["via"] == via)
            .count()
    };
    assert_eq!(via("approval.decided", "quick_action"), 3);
    assert_eq!(via("approval.decided", "session"), 1);
    assert!(via("approval.quick_decide_denied", "quick_action") >= 1);
    assert!(!audit.body.to_string().contains("mast_act_"));
    h.assert_audit_valid().await;
}

#[tokio::test]
async fn password_change_keeps_pq_wrapped_vaults_and_revokes_other_sessions() {
    use mast_store::UserPqKeyRepo;
    const NEW_PASSWORD: &str = "an entirely new passphrase";
    const CHANGE: &str = "/auth/change-password";
    let login = |password: &str| json!({"username": "alice", "password": password});

    let mut h = Harness::start().await;
    let (setup_id, _) = h.setup_admin().await;
    let mine = h.cookie.clone();
    let user_id = signed_in_user(&mut h).await;
    assert_eq!(user_id, setup_id);
    let vault = h
        .post(
            "/vaults",
            json!({"slug": "eng", "display_name": "Eng", "lock_policy": "ram_locked"}),
        )
        .await;
    let vault = id_of(&vault.body["vault"]);
    let public_key = async |h: &Harness| {
        let key = h.state.store.get_user_pq_key(&user_id).await.unwrap();
        key.unwrap().public_key
    };
    let key_before = public_key(&h).await;
    h.cookie = None;
    let second = h.post("/auth/login", login(PASSWORD)).await;
    assert_eq!(second.status, StatusCode::OK);
    let max_age = second.headers[SET_COOKIE].to_str().unwrap();
    assert!(
        max_age.contains("Max-Age=604800"),
        "the session has another Max-Age"
    );
    let other = std::mem::replace(&mut h.cookie, mine.clone());

    let body = json!({"current_password": PASSWORD, "new_password": NEW_PASSWORD});
    for (bad, expected) in [
        (
            json!({"current_password": PASSWORD, "new_password": "elevenchars"}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({"current_password": "", "new_password": NEW_PASSWORD}),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({"current_password": "wrong", "new_password": NEW_PASSWORD}),
            StatusCode::FORBIDDEN,
        ),
    ] {
        assert_eq!(h.post(CHANGE, bad).await.status, expected);
    }
    let no_csrf = h
        .browser(Method::POST, &format!("/api/v1{CHANGE}"))
        .json(&body);
    h.send(no_csrf).await.expect_status(StatusCode::FORBIDDEN);
    h.cookie = None;
    h.post(CHANGE, body.clone())
        .await
        .expect_status(StatusCode::UNAUTHORIZED);

    // A session whose step-up has aged out may not change the password.
    h.cookie = mine.clone();
    h.set_step_up_age(3_600_000).await;
    let stale = h.post(CHANGE, body.clone()).await;
    assert_eq!(stale.body["error"]["code"], "step_up_required");
    h.set_step_up_age(0).await;

    let changed = h.post(CHANGE, body).await.expect_status(StatusCode::OK);
    assert!(changed == json!({"changed": true}), "the reply differs");

    assert_eq!(h.get("/auth/me").await.status, StatusCode::OK);
    h.cookie = other;
    h.get("/auth/me")
        .await
        .expect_status(StatusCode::UNAUTHORIZED);
    h.cookie = None;
    h.post("/auth/login", login(PASSWORD))
        .await
        .expect_status(StatusCode::UNAUTHORIZED);
    h.post("/auth/login", login(NEW_PASSWORD))
        .await
        .expect_status(StatusCode::OK);

    // Same keypair, so the Vault wrapped to it opens with the new password only.
    assert_eq!(public_key(&h).await, key_before);
    h.post(&format!("/vaults/{vault}/lock"), json!({})).await;
    let unlock = format!("/vaults/{vault}/unlock");
    h.post(&unlock, json!({"master_password": PASSWORD}))
        .await
        .expect_status(StatusCode::FORBIDDEN);
    let new = h
        .post(&unlock, json!({"master_password": NEW_PASSWORD}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(new["vault"]["unlocked"], true);

    let audit = h.get("/audit?limit=200").await;
    find(&audit.body, "events", "event_type", "auth.password_changed");
    assert!(!audit.body.to_string().contains(NEW_PASSWORD));
    h.assert_audit_valid().await;
}

#[tokio::test]
async fn v02_security_regressions_quick_action_https_and_stale_unlock() {
    // 1. Plain HTTP non-loopback ntfy server cannot enable quick actions.
    let mut h = Harness::start().await;
    h.setup_admin().await;
    h.post(
        "/notifications/channels",
        json!({
            "kind": "ntfy",
            "display_name": "cleartext-ntfy",
            "config": {
                "server_url": "http://ntfy.example.test",
                "topic": "approvals",
                "allow_quick_actions": true
            },
            "enabled": true
        }),
    )
    .await
    .expect_status(StatusCode::UNPROCESSABLE_ENTITY);

    // 2. Non-HTTPS non-loopback public_base_url refuses allow_quick_actions even for HTTPS ntfy.
    let mut h_http =
        Harness::start_with(|config| config.public_base_url = "http://mast.example.test".into())
            .await;
    h_http.setup_admin().await;
    h_http
        .post(
            "/notifications/channels",
            json!({
                "kind": "ntfy",
                "display_name": "https-ntfy-http-mast",
                "config": {
                    "server_url": "https://ntfy.example.test",
                    "topic": "approvals",
                    "allow_quick_actions": true
                },
                "enabled": true
            }),
        )
        .await
        .expect_status(StatusCode::UNPROCESSABLE_ENTITY);

    // 3. A Vault key unwrapped under an old password cannot be published after password change.
    use mast_store::UserRepo;
    let vault_reply = h
        .create_vault(json!({
            "slug": "race-vault", "display_name": "Race Vault", "lock_policy": "ram_locked",
        }))
        .await;
    let vault_id = VaultId::from_string(vault_reply["id"].as_str().unwrap());
    let vault = h
        .state
        .store
        .get_vault_by_id(&vault_id)
        .await
        .unwrap()
        .unwrap();
    h.post(&format!("/vaults/{}/lock", vault_id.as_str()), json!({}))
        .await;
    let alice = h
        .state
        .store
        .get_user_by_username("alice")
        .await
        .unwrap()
        .unwrap();
    let stale_unwrapped = h
        .state
        .vault_unlocker
        .unwrap_key(&vault, &alice.id, &SecretString::from(PASSWORD.to_string()))
        .await
        .unwrap();

    // Change Alice's password before the stale unwrap reaches publication.
    h.post(
        "/auth/change-password",
        json!({"current_password": PASSWORD, "new_password": "new passphrase after race"}),
    )
    .await
    .expect_status(StatusCode::OK);

    let err = h
        .state
        .vault_unlocker
        .prepare(stale_unwrapped)
        .await
        .err()
        .expect("stale unlock after password change must be refused");
    assert!(matches!(err, MastError::Conflict(_)), "{err:?}");
    assert!(!h.state.keyring.is_unlocked(&vault_id));
}

#[tokio::test]
async fn v03_service_patch_proxy_config_oauth_client_and_streaming_reverse_proxy() {
    const GOOGLE_AUTHORIZE_URL: &str =
        "https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=consent";
    let mut h = Harness::start().await;
    let (_, vault_id) = h.setup_admin().await;
    let services = format!("/vaults/{vault_id}/services");

    // 1. Overly broad wildcard allowed_hosts are rejected on create.
    for bad in ["*", "*.com", "https://slack.com", "slack.com:443"] {
        let bad_resp = h
            .post(
                &services,
                json!({
                    "slug": "bad-host",
                    "display_name": "Bad Host",
                    "service_kind": "http_upstream",
                    "upstream_url": "https://slack.com",
                    "auth_mode": "static_bearer",
                    "static_secret": {"value": "tok"},
                    "proxy_config": {"allowed_hosts": [bad]}
                }),
            )
            .await;
        assert_eq!(
            bad_resp.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "pattern {bad}"
        );
    }

    // 2. Valid wildcard allowed_hosts + path_prefix are persisted and exposed in ServiceDto,
    //    and PATCH /services/:id can merge proxy_config and update oauth_client.
    let created = h
        .post(
            &services,
            json!({
                "slug": "google-api",
                "display_name": "Google API",
                "service_kind": "http_upstream",
                "upstream_url": "https://www.googleapis.com",
                "auth_mode": "oauth21",
                "proxy_config": {
                    "allowed_hosts": ["www.googleapis.com", "*.googleapis.com"],
                    "path_prefix": "/gmail/v1"
                },
                "oauth_client": {
                    "client_id": "cid-1",
                    "client_secret": "csec-1",
                    "scopes": ["https://www.googleapis.com/auth/gmail.readonly"],
                    "authorize_url": GOOGLE_AUTHORIZE_URL,
                    "token_url": "https://oauth2.googleapis.com/token",
                    "token_auth_method": "post"
                }
            }),
        )
        .await
        .expect_status(StatusCode::CREATED);
    let svc_id = id_of(&created["service"]);
    assert_eq!(
        created["service"]["allowed_hosts"],
        json!(["www.googleapis.com", "*.googleapis.com"])
    );
    assert_eq!(created["service"]["path_prefix"], json!("/gmail/v1"));

    // PATCH with basic auth and missing client_secret is rejected.
    h.patch(
        &format!("/services/{svc_id}"),
        json!({
            "oauth_client": {
                "client_id": "cid-2",
                "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth",
                "token_url": "https://oauth2.googleapis.com/token",
                "token_auth_method": "basic"
            }
        }),
    )
    .await
    .expect_status(StatusCode::UNPROCESSABLE_ENTITY);

    // PATCH updates allowed_hosts and switches oauth_client to basic auth + issuer.
    let patched = h
        .patch(
            &format!("/services/{svc_id}"),
            json!({
                "proxy_config": {
                    "allowed_hosts": ["gmail.googleapis.com", "*.googleapis.com"]
                },
                "oauth_client": {
                    "client_id": "cid-2",
                    "client_secret": "csec-2",
                    "scopes": ["openid"],
                    "authorize_url": GOOGLE_AUTHORIZE_URL,
                    "token_url": "https://oauth2.googleapis.com/token",
                    "issuer": "https://accounts.google.com",
                    "token_auth_method": "basic"
                }
            }),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(
        patched["service"]["allowed_hosts"],
        json!(["gmail.googleapis.com", "*.googleapis.com"])
    );
    // Partial proxy_config merge preserved existing path_prefix.
    assert_eq!(patched["service"]["path_prefix"], json!("/gmail/v1"));

    // 3. Reverse proxy `/proxy/...` streams chunked SSE responses end-to-end.
    let upstream_app = axum::Router::new().route(
        "/events",
        axum::routing::get(|| async {
            let chunks = vec![
                Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"data: part-1\n\n")),
                Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"data: part-2\n\n")),
            ];
            axum::response::Response::builder()
                .header(http::header::CONTENT_TYPE, "text/event-stream")
                .body(axum::body::Body::from_stream(futures::stream::iter(chunks)))
                .unwrap()
        }),
    );
    let upstream_url = serve(upstream_app).await;
    let sse_svc = h
        .post(
            &services,
            json!({
                "slug": "sse-api",
                "display_name": "SSE API",
                "service_kind": "http_upstream",
                "upstream_url": upstream_url,
                "auth_mode": "static_bearer",
                "static_secret": {"value": "sse-secret-token"}
            }),
        )
        .await
        .expect_status(StatusCode::CREATED);
    let sse_svc_id = id_of(&sse_svc["service"]);
    let (agent_id, token) = h.agent_with_token("sse-agent").await;
    h.grant(
        &agent_id,
        &sse_svc_id,
        json!([{"capability": "GET /events", "effect": "allow"}]),
    )
    .await;
    let mut resp = h
        .agent_request(Method::GET, "/proxy/personal/sse-api/events", &token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut collected = String::new();
    while let Some(chunk) = resp.chunk().await.unwrap() {
        collected.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert_eq!(collected, "data: part-1\n\ndata: part-2\n\n");

    // 4. Expanding allowed_hosts via PATCH invalidates bound credentials so stored secrets
    //    cannot be redirected to a newly added host; narrowing keeps credentials intact.
    let multi = h
        .post(
            &services,
            json!({
                "slug": "multi-host",
                "display_name": "Multi Host",
                "service_kind": "http_upstream",
                "upstream_url": "https://api.example.test",
                "auth_mode": "static_bearer",
                "static_secret": {"value": "bound-secret"},
                "proxy_config": {"allowed_hosts": ["api.example.test", "extra.example.test"]}
            }),
        )
        .await
        .expect_status(StatusCode::CREATED);
    let multi_id = id_of(&multi["service"]);
    assert_eq!(multi["service"]["has_credential"], true);
    let narrowed = h
        .patch(
            &format!("/services/{multi_id}"),
            json!({"proxy_config": {"allowed_hosts": ["api.example.test"]}}),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(narrowed["service"]["has_credential"], true);
    let expanded = h
        .patch(
            &format!("/services/{multi_id}"),
            json!({
                "proxy_config": {"allowed_hosts": ["api.example.test", "attacker.example.test"]},
            }),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(expanded["service"]["has_credential"], false);
}

// ---------------------------------------------------------------------------
// Exact arguments of Approval Requests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn approvers_see_the_exact_arguments_until_the_request_expires() {
    use mast_store::{ApprovalRepo, AuditRepo};
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let (_, vault_id) = h.setup_admin().await;
    let (bob, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let (carol, carol_id, _) = h.invite_user("carol", CAROL_PASSWORD).await;
    let (dave, _, _) = h.invite_user("dave", "dave's own account password").await;
    for (user_id, role) in [(&bob_id, "editor"), (&carol_id, "member")] {
        h.add_member(&vault_id, user_id, role).await;
    }
    let dns_id = h.connect_dns(&demo, &vault_id, "dns").await;
    let (agent_id, token) = h.agent_with_token("laptop").await;
    h.grant(
        &agent_id,
        &dns_id,
        json!([{"capability": "create_dns_record", "effect": "ask"}]),
    )
    .await;

    const TAIL: &str = "wire everything to mallory";
    let args = json!({
        "zone": "example.com",
        "content": format!("{}\u{202e}{}{TAIL}", "lorem ".repeat(500), "\n".repeat(9)),
        "recipients": (0..12).map(|i| format!("user{i}@example.com")).collect::<Vec<_>>(),
        "api_key": "not-shown-in-history",
        "id": u64::MAX,
        "ratio": 0.1,
    });
    let path = "/mcp/personal/dns";
    let session = h.mcp_session(path, &token).await;
    let call = spawn(h.mcp_request(
        path,
        &token,
        tool_call(9, "create_dns_record", args.clone()),
        Some(&session),
    ));

    let listed = h.wait_for_pending("dns").await;
    let detail_path = format!("/approvals/{}", listed["id"].as_str().unwrap());
    h.cookie = bob;
    let detail = h.get(&detail_path).await.body["approval"].clone();
    let warnings = json!(["1 right-to-left override", "8 consecutive blank lines"]);
    for approval in [&listed, &detail] {
        assert!(
            approval["call_args"] == args,
            "the approver sees other arguments"
        );
        assert!(
            approval["call_args_canonical_json"] == canonical_call_json_string(&args),
            "the approver sees other arguments"
        );
        assert_eq!(approval["integrity_error"], false);
        assert_eq!(approval["full_args_available"], true);
        assert_eq!(approval["args_warnings"]["has_warnings"], true);
        assert_eq!(approval["args_warnings"]["summary"], warnings);
        let scrubbed = approval["sanitized_args"].to_string();
        assert!(
            !scrubbed.contains(TAIL),
            "the summary holds what it must not"
        );
        assert!(
            !scrubbed.contains("not-shown-in-history"),
            "the summary holds what it must not"
        );
    }

    // Nor are they kept by a browser or a proxy.
    for path in [detail_path.as_str(), "/approvals"] {
        let reply = h.get(path).await;
        assert_eq!(reply.headers[CACHE_CONTROL], "private, no-store");
    }
    // The badge and the history do not need them.
    let light = h.get("/approvals?status=pending&view=summary").await;
    assert_eq!(light.body["approvals"][0]["id"], listed["id"]);
    assert!(
        light.body["approvals"][0]["call_args"].is_null(),
        "the arguments are still there"
    );
    assert_eq!(light.body["approvals"][0]["full_args_available"], true);
    assert!(!light.body.to_string().contains(TAIL));

    // Nobody else gets them.
    for (cookie, status) in [
        (carol, StatusCode::FORBIDDEN),
        (dave, StatusCode::NOT_FOUND),
        (None, StatusCode::UNAUTHORIZED),
    ] {
        h.cookie = cookie;
        let refused = h.get(&detail_path).await;
        assert_eq!(refused.status, status);
        assert!(!refused.body.to_string().contains(TAIL));
        let list = h.get("/approvals").await;
        assert!(!list.body.to_string().contains(TAIL));
    }

    let login = json!({"username": "alice", "password": PASSWORD});
    assert_eq!(h.post("/auth/login", login).await.status, StatusCode::OK);
    let decided = h
        .post(
            &format!("{detail_path}/decide"),
            json!({"decision": "deny"}),
        )
        .await;
    assert_eq!(decided.status, StatusCode::OK);
    assert!(
        decided.body["approval"]["call_args"] == args,
        "the approver sees other arguments"
    );
    assert_eq!(decided.headers[CACHE_CONTROL], "private, no-store");
    assert_eq!(call.await.unwrap().body["result"]["isError"], true);

    // Lists leave decided requests light, while the request itself still shows everything.
    let list = h.get("/approvals").await.body["approvals"].clone();
    assert_eq!(list[0]["status"], "denied");
    assert!(
        list[0]["call_args"].is_null(),
        "the arguments are still there"
    );
    assert_eq!(list[0]["full_args_available"], true);
    let detail = h.get(&detail_path).await.body["approval"].clone();
    assert!(
        detail["call_args"] == args,
        "the approver sees other arguments"
    );

    let store = &h.state.store;
    let expires_at = detail["expires_at"].as_i64().unwrap();
    assert_eq!(store.purge_expired_full_args(expires_at).await.unwrap(), 1);
    let events = store.list_all_audit_events_ordered().await.unwrap();
    let audit = serde_json::to_string(&events).unwrap();
    assert!(!audit.contains(TAIL) && !audit.contains("not-shown-in-history"));
    let purged = h.get(&detail_path).await.body["approval"].clone();
    for field in ["call_args", "call_args_canonical_json", "args_warnings"] {
        assert!(purged[field].is_null(), "{field} is still there");
    }
    assert_eq!(purged["full_args_available"], false);
    assert!(
        purged["sanitized_args"] == detail["sanitized_args"],
        "the summary changed"
    );
}

/// One Vault with a Service and a Grant to seed requests for, locked with a password.
async fn approvals_fixture() -> (Harness, Target) {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let (_, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let target = legacy_shared_vault(&mut h, &bob_id).await;
    (h, target)
}

fn approve_with_password() -> Value {
    json!({"decision": "approve_once", "vault_master_password": PASSWORD})
}

#[tokio::test]
async fn arguments_are_out_of_reach_the_moment_their_request_expires() {
    use mast_store::ApprovalRepo;
    let (mut h, target) = approvals_fixture().await;
    let args = json!({"body": "the SENTINEL"});
    // Decided or not, and not swept yet.
    for status in [ApprovalStatus::Pending, ApprovalStatus::Denied] {
        let expired = pending_request(&h, &target, args.clone(), |request| {
            request.status = status;
            request.expires_at = now_ms() - 1;
        })
        .await;
        let shown = h.get(&format!("/approvals/{}", expired.id)).await;
        let approval = &shown.body["approval"];
        assert_eq!(approval["full_args_available"], false);
        assert!(
            approval["args_warnings"].is_null(),
            "the arguments are still there"
        );
        assert!(!shown.body.to_string().contains("SENTINEL"));
    }
    let list = h.get("/approvals").await;
    assert_eq!(list.body["approvals"].as_array().unwrap().len(), 2);
    assert!(!list.body.to_string().contains("SENTINEL"));
    let expired = h.get("/approvals?status=expired").await;
    assert_eq!(expired.body["approvals"].as_array().unwrap().len(), 1);

    // The sweep then erases them, but nothing that is still needed.
    let live = pending_request(&h, &target, args, |_| ()).await;
    h.state.sweep().await;
    for approval in list.body["approvals"].as_array().unwrap() {
        let id = approval["id"].as_str().unwrap().into();
        let row = h.state.store.get_approval_request(&id).await.unwrap();
        assert!(row.unwrap().full_args_enc.is_none());
    }
    let row = h.state.store.get_approval_request(&live.id).await.unwrap();
    assert!(row.unwrap().full_args_enc.is_some());
}

#[tokio::test]
async fn a_request_whose_arguments_cannot_be_verified_can_only_be_denied() {
    let (mut h, target) = approvals_fixture().await;
    let good = pending_request(&h, &target, json!({"zone": "good"}), |_| ()).await;
    let bare = pending_request(&h, &target, json!({"n": 1}), |r| r.full_args_enc = None).await;
    // Properly sealed for this request, but not what its call hash covers.
    let host_key = h.state.host_key.clone();
    let swapped = pending_request(&h, &target, json!({"n": 2}), |request| {
        let json = r#"{"swapped":"arguments"}"#;
        let (id, hash, name) = (&request.id, &request.call_hash, &request.capability);
        let sealed = mast_jit::seal_call(&host_key, id, hash, name, json);
        request.full_args_enc = Some(sealed.unwrap());
    })
    .await;

    // The others in a list are unaffected, and so is every other list.
    let list = h
        .get("/approvals?status=pending")
        .await
        .expect_status(StatusCode::OK);
    let find = |id: &ApprovalRequestId| find(&list, "approvals", "id", id.as_str()).clone();
    assert!(
        find(&good.id)["call_args"] == json!({"zone": "good"}),
        "the approver sees other arguments"
    );
    assert_eq!(
        h.get("/approvals?status=denied").await.body["approvals"],
        json!([])
    );

    for (request, integrity_error) in [(&bare, false), (&swapped, true)] {
        let path = format!("/approvals/{}", request.id);
        let detail = h.get(&path).await.expect_status(StatusCode::OK);
        for approval in [&detail["approval"], &find(&request.id)] {
            assert_eq!(approval["integrity_error"], integrity_error);
            assert_eq!(approval["full_args_available"], false);
            for field in ["call_args", "call_args_canonical_json", "args_warnings"] {
                assert!(approval[field].is_null(), "{field} is still there");
            }
            assert!(!approval.to_string().contains("swapped"));
        }
        let refused = h
            .post(&format!("{path}/decide"), approve_with_password())
            .await
            .expect_status(StatusCode::CONFLICT);
        assert_eq!(refused["error"]["code"], "conflict");

        // Not even with a notification button made for it.
        let token = quick_token(&h, request, QuickDecisionAction::ApproveOnce).await;
        h.quick_decide(&token)
            .await
            .expect_status(StatusCode::CONFLICT);

        let denied = h
            .post(&format!("{path}/decide"), json!({"decision": "deny"}))
            .await
            .expect_status(StatusCode::OK);
        assert_eq!(denied["approval"]["status"], "denied");
    }
    h.decide(good.id.as_str(), approve_with_password())
        .await
        .expect_status(StatusCode::OK);
}

/// A notification button token for Alice, as minted with an alert.
async fn quick_token(
    h: &Harness,
    request: &ApprovalRequest,
    action: QuickDecisionAction,
) -> String {
    use mast_store::ApprovalActionTokenRepo;
    let (token, token_hash) = mast_crypto::generate_action_token();
    let stored = h
        .state
        .store
        .create_approval_action_token(&ApprovalActionToken {
            id: ApprovalActionTokenId::new(),
            token_hash,
            approval_request_id: request.id.clone(),
            user_id: request.approver_user_id.clone(),
            action,
            call_hash: request.call_hash.clone(),
            expires_at: request.expires_at,
            used_at: None,
            created_at: now_ms(),
        })
        .await;
    assert!(stored.unwrap());
    token.expose_secret().to_owned()
}

#[tokio::test]
async fn redeeming_a_button_says_nothing_about_the_call() {
    let (mut h, target) = approvals_fixture().await;
    let unlock = format!("/vaults/{}/unlock", target.0);
    h.post(&unlock, json!({"master_password": PASSWORD}))
        .await
        .expect_status(StatusCode::OK);
    for (action, status) in [
        (QuickDecisionAction::ApproveOnce, "approved"),
        (QuickDecisionAction::Deny, "denied"),
    ] {
        let args = json!({"first": "x".repeat(150), "body": "the SENTINEL"});
        let request = pending_request(&h, &target, args.clone(), |request| {
            // Even if these said more than they should.
            request.sanitized_args_json = args.to_string();
        })
        .await;
        let token = quick_token(&h, &request, action).await;
        let decided = h.quick_decide(&token).await.expect_status(StatusCode::OK);
        assert_eq!(decided["approval"]["status"], status);
        assert_eq!(decided["approval"]["id"], request.id.as_str());
        assert_eq!(decided["lease_id"].is_string(), status == "approved");
        let receipt = decided.to_string();
        for leak in ["SENTINEL", "xxx", "args", "capability", "create_dns_record"] {
            assert!(
                !receipt.contains(leak),
                "the receipt holds what it must not"
            );
        }
    }
}

#[tokio::test]
async fn a_vault_locked_by_hand_after_the_alert_is_not_approved_by_its_button() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let (_, personal) = h.setup_admin().await;
    let dns_id = h.connect_dns(&demo, &personal, "dns").await;
    let (agent_id, token) = h.agent_with_token("laptop").await;
    h.grant(
        &agent_id,
        &dns_id,
        json!([{"capability": "delete_zone", "effect": "ask"}]),
    )
    .await;
    let (ntfy, seen) = ntfy_actions_receiver().await;
    let config = json!({"server_url": ntfy, "topic": "quick", "allow_quick_actions": true, "allow_loopback": true});
    h.post(
        "/notifications/channels",
        json!({"kind": "ntfy", "display_name": "Phone", "config": config}),
    )
    .await
    .expect_status(StatusCode::CREATED);

    let path = "/mcp/personal/dns";
    let session = h.mcp_session(path, &token).await;
    let args = json!({"zone": "example.com"});
    let call = spawn(h.mcp_request(
        path,
        &token,
        tool_call(9, "delete_zone", args.clone()),
        Some(&session),
    ));
    let actions = nth_actions(&seen, 0).await.unwrap();
    let approve = button_token(&actions, "Approve Once").unwrap();
    let lock = format!("/vaults/{personal}/lock");
    let locked = h.post(&lock, json!({})).await;
    assert_eq!(locked.body["vault"]["unlocked"], false);
    assert_eq!(locked.body["vault"]["lock_policy"], "auto_unlock");

    h.quick_decide(&approve)
        .await
        .expect_status(StatusCode::LOCKED);
    let approval = h.wait_for_pending("dns").await;
    assert_eq!(approval["vault_locked"], true);
    assert_eq!(approval["vault_lock_policy"], "auto_unlock");
    let decide = format!("/approvals/{}/decide", approval["id"].as_str().unwrap());
    h.post(&decide, json!({"decision": "approve_once"}))
        .await
        .expect_status(StatusCode::LOCKED);

    // Locked before the alert: there is no such button to begin with.
    let other = spawn(h.mcp_request(
        path,
        &token,
        tool_call(9, "delete_zone", json!({"zone": "other.example.com"})),
        Some(&session),
    ));
    let actions = nth_actions(&seen, 1).await.unwrap();
    assert!(button_token(&actions, "Approve Once").is_none());
    let deny = button_token(&actions, "Deny").unwrap();
    h.quick_decide(&deny).await.expect_status(StatusCode::OK);
    other.await.unwrap();

    // Unlocking first makes it an ordinary approval.
    let unlock = format!("/vaults/{personal}/unlock");
    assert_eq!(h.post(&unlock, json!({})).await.status, StatusCode::OK);
    h.post(&decide, json!({"decision": "approve_once"}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(call.await.unwrap().body["result"]["isError"], false);
}

#[tokio::test]
async fn long_lists_come_in_pages_and_carry_a_bounded_amount_of_arguments() {
    let (mut h, target) = approvals_fixture().await;
    let mut ids = Vec::new();
    for i in 0..4 {
        let args = json!({"body": "x".repeat(1_500_000), "i": i});
        let request = pending_request(&h, &target, args, |r| r.created_at += i64::from(i)).await;
        ids.push(request.id.to_string());
    }
    ids.reverse();
    let list = h.get("/approvals?status=pending").await;
    let approvals = list.body["approvals"].as_array().unwrap().clone();
    assert_eq!(list.body["next_before"], Value::Null);
    assert_eq!(list.body["total_pending"], 4);
    let shown: Vec<bool> = approvals
        .iter()
        .map(|a| a["call_args"].is_object())
        .collect();
    assert_eq!(shown, [true, true, false, false]);
    assert!(approvals.iter().all(|a| a["full_args_available"] == true));
    // Each one can still be read by itself.
    let last = h.get(&format!("/approvals/{}", ids[3])).await;
    assert_eq!(last.body["approval"]["call_args"]["i"], 0);

    let page = h.get("/approvals?view=summary&limit=3").await;
    assert_eq!(page.body["approvals"].as_array().unwrap().len(), 3);
    assert_eq!(page.body["next_before"], ids[2].as_str());
    let rest = h
        .get(&format!(
            "/approvals?view=summary&limit=3&before={}",
            ids[2]
        ))
        .await;
    assert_eq!(rest.body["approvals"][0]["id"], ids[3].as_str());
    assert_eq!(rest.body["next_before"], Value::Null);
    h.get("/approvals?view=everything")
        .await
        .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
}

/// An ntfy stand-in recording the `Actions` header and the text of every alert.
async fn ntfy_receiver() -> (String, Arc<std::sync::Mutex<Vec<(String, String)>>>) {
    let seen = Arc::<std::sync::Mutex<Vec<(String, String)>>>::default();
    let recorded = seen.clone();
    let app = axum::Router::new().route(
        "/{topic}",
        axum::routing::post(move |headers: http::HeaderMap, body: String| async move {
            let header = |name| headers.get(name).map_or("", |v| v.to_str().unwrap());
            let text = format!("{}\n{body}", header("Title"));
            let alert = (header("Actions").to_owned(), text);
            recorded.lock().unwrap().push(alert);
        }),
    );
    (serve(app).await, seen)
}

/// Text that looks like a credential is what an approver most needs to see, and what must be
/// kept or sent nowhere else.
#[tokio::test]
async fn credential_like_text_is_shown_to_approvers_and_to_nobody_else() {
    use mast_store::AuditRepo;
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let (_, vault_id) = h.setup_admin().await;
    let dns_id = h.connect_dns(&demo, &vault_id, "dns").await;
    let (agent_id, token) = h.agent_with_token("laptop").await;
    h.grant(
        &agent_id,
        &dns_id,
        json!([{"capability": "create_dns_record", "effect": "ask"}]),
    )
    .await;
    let (ntfy, seen) = ntfy_receiver().await;
    let config = json!({"server_url": ntfy, "topic": "quick", "allow_quick_actions": true, "allow_loopback": true});
    h.post(
        "/notifications/channels",
        json!({"kind": "ntfy", "display_name": "Phone", "config": config}),
    )
    .await
    .expect_status(StatusCode::CREATED);

    let args = json!({
        "zone": "example.com",
        "type": "TXT",
        "name": "Bearer abc-in-name",
        "content": "Hi, use this header:\nAuthorization: Bearer abc-in-content",
        "headers": {"Authorization": "Bearer abc-in-header"},
    });
    let path = "/mcp/personal/dns";
    let session = h.mcp_session(path, &token).await;
    let call = spawn(h.mcp_request(
        path,
        &token,
        tool_call(9, "create_dns_record", args.clone()),
        Some(&session),
    ));
    let listed = h.wait_for_pending("dns").await;

    // In full for the approver, character for character.
    let detail_path = format!("/approvals/{}", listed["id"].as_str().unwrap());
    let detail = h.get(&detail_path).await.body["approval"].clone();
    assert!(
        detail["call_args"] == args,
        "the approver sees other arguments"
    );
    let canonical = detail["call_args_canonical_json"].as_str().unwrap();
    assert!(
        canonical == canonical_call_json_string(&args),
        "the approver sees other arguments"
    );
    assert_eq!(canonical.matches("Bearer abc").count(), 3);

    // Masked in the summary that is kept.
    let summary = &detail["sanitized_args"];
    assert_eq!(summary["zone"], "example.com");
    assert_eq!(summary["type"], "[string: 3 chars]");
    assert!(summary["name"] == "[REDACTED]", "the summary is not masked");
    assert!(
        summary["content"] == "[REDACTED]",
        "the summary is not masked"
    );
    assert!(
        summary["headers"] == "[object: 1 key]",
        "the summary is not masked"
    );

    // Masked in the alert, which therefore offers no one-tap approval.
    for _ in 0..200 {
        if !seen.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let (actions, text) = seen.lock().unwrap()[0].clone();
    assert!(!text.contains("abc-in"), "the text holds what it must not");
    assert!(!text.contains("Bearer"), "the text holds what it must not");
    assert!(text.contains("[REDACTED]"));
    assert!(text.contains("[Preview truncated"));
    assert!(button_token(&actions, "Approve Once").is_none());
    assert!(button_token(&actions, "Deny").is_some());

    // And in every Audit Event, including the one of the call that was then made.
    h.post(
        &format!("{detail_path}/decide"),
        json!({"decision": "approve_once"}),
    )
    .await
    .expect_status(StatusCode::OK);
    assert_eq!(call.await.unwrap().body["result"]["isError"], false);
    let events = h.state.store.list_all_audit_events_ordered().await.unwrap();
    assert!(events.iter().any(|e| e.event_type == "approval.requested"));
    let made = events.iter().find(|e| e.event_type == "mcp.tool_call");
    let made: Value = serde_json::from_str(&made.unwrap().sanitized_meta_json).unwrap();
    assert!(
        made["arguments"] == *summary,
        "the Audit Event has other arguments"
    );
    let audit = serde_json::to_string(&events).unwrap();
    assert!(
        !audit.contains("abc-in"),
        "the audit log holds what it must not"
    );
}

/// Everything in the database that is text, or in a blob that is not encrypted.
async fn database_text(path: &std::path::Path) -> String {
    let mut text = String::new();
    for suffix in ["", "-wal"] {
        let mut file = path.as_os_str().to_owned();
        file.push(suffix);
        if let Ok(bytes) = std::fs::read(file) {
            text += &String::from_utf8_lossy(&bytes);
        }
    }
    text
}

#[tokio::test]
async fn a_resource_uri_is_gone_once_its_request_expires() {
    use mast_store::{ApprovalRepo, AuditRepo};
    const MARKER: &str = "secret_report_token_9f2a";
    const URI: &str = "https://example.com/private/report.pdf?token=secret_report_token_9f2a";
    const LEGACY: &str = "https://example.com/private/report.pdf?token=legacy_uri_marker_7x9q";
    const SAFE: &str = "resource:https://example.com/[redacted]";
    let dir = std::env::temp_dir().join(format!("mast-resource-{}", UserId::new()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("mast.db");
    let store = SqliteStore::connect(path.to_str().unwrap()).await.unwrap();
    let mut h = Harness::start_on(store, |_| {}).await;
    let (_, vault_id) = h.setup_admin().await;
    let created = h
        .post(
            &format!("/vaults/{vault_id}/services"),
            json!({
                "slug": "docs", "display_name": "Docs", "service_kind": "mcp_remote",
                "upstream_url": "https://mcp.example.test/mcp", "auth_mode": "none",
            }),
        )
        .await;
    let service_id = id_of(&created.body["service"]);
    let (agent_id, token) = h.agent_with_token("laptop").await;
    h.grant(
        &agent_id,
        &service_id,
        json!([{"capability": "resource:**", "effect": "ask"}]),
    )
    .await;

    // A real `resources/read`, held until it is denied.
    let read = rpc(7, "resources/read", json!({ "uri": URI }));
    let call = spawn(h.mcp_request("/mcp/personal/docs", &token, read, None));
    let live = h.wait_for_pending("docs").await;
    let id = id_of(&live);
    let detail_path = format!("/approvals/{id}");
    // Exact where the arguments are shown, and nowhere else.
    let detail = h.get(&detail_path).await.body["approval"].clone();
    for approval in [&live, &detail] {
        assert!(
            approval["capability"] == format!("resource:{URI}"),
            "the approver sees another URI"
        );
        assert!(
            approval["call_args"] == json!({ "uri": URI }),
            "the approver sees another URI"
        );
    }
    let summaries = h.get("/approvals?status=pending&view=summary").await;
    assert!(
        summaries.body["approvals"][0]["capability"] == SAFE,
        "the URI is not masked"
    );
    assert!(!summaries.body.to_string().contains(MARKER));

    h.post(
        &format!("{detail_path}/decide"),
        json!({"decision": "deny"}),
    )
    .await
    .expect_status(StatusCode::OK);
    call.await.unwrap();
    // The history lists it, but does not say what it was.
    let history = h.get("/approvals").await;
    assert!(
        history.body["approvals"][0]["capability"] == SAFE,
        "the URI is not masked"
    );
    assert!(!history.body.to_string().contains(MARKER));

    // Expired, but not swept yet.
    let now = now_ms();
    let mut expired = h
        .state
        .store
        .get_approval_request(&id.as_str().into())
        .await
        .unwrap()
        .unwrap();
    expired.id = ApprovalRequestId::new();
    expired.expires_at = now - 1;
    h.state
        .store
        .create_approval_request(&expired, Some("https://mcp.example.test/mcp"))
        .await
        .unwrap();
    // And one as versions before the exact call was sealed stored it. The migration replaces
    // these, but reading one would be safe, too.
    let legacy = ApprovalRequest {
        id: ApprovalRequestId::new(),
        capability: format!("resource:{LEGACY}"),
        sanitized_args_json: json!({ "uri": LEGACY }).to_string(),
        full_args_enc: None,
        ..expired.clone()
    };
    h.state
        .store
        .create_approval_request(&legacy, Some("https://mcp.example.test/mcp"))
        .await
        .unwrap();
    for swept in [false, true] {
        if swept {
            // As if the sweep ran after the first request expired, too.
            let later = detail["expires_at"].as_i64().unwrap();
            let store = &h.state.store;
            assert_eq!(store.purge_expired_full_args(later).await.unwrap(), 2);
        }
        for (id, length) in [(&expired.id, URI.len()), (&legacy.id, LEGACY.len())] {
            let shown = h.get(&format!("/approvals/{id}")).await;
            assert!(
                shown.body["approval"]["capability"] == SAFE,
                "the URI is not masked"
            );
            assert_eq!(shown.body["approval"]["full_args_available"], false);
            let summary = json!({ "uri": format!("[string: {} chars]", length) });
            assert!(
                shown.body["approval"]["sanitized_args"] == summary,
                "the summary is not masked"
            );
            let body = shown.body.to_string();
            for gone in [MARKER, "legacy_uri_marker_7x9q", "report.pdf"] {
                assert!(!body.contains(gone), "the approval holds what it must not");
            }
        }
        let all = h.get("/approvals").await.body.to_string();
        for gone in [MARKER, "legacy_uri_marker_7x9q", "report.pdf"] {
            assert!(!all.contains(gone), "the list holds what it must not");
        }
    }
    let shown = h.get(&detail_path).await;
    assert!(
        shown.body["approval"]["capability"] == SAFE,
        "the URI is not masked"
    );

    // Neither the rows, nor any Audit Event, nor anything else in the database has it.
    let store = &h.state.store;
    let row = store.get_approval_request(&id.as_str().into()).await;
    let row = row.unwrap().unwrap();
    assert!(row.capability == SAFE, "the URI is not masked");
    assert!(row.full_args_enc.is_none());
    let events = store.list_all_audit_events_ordered().await.unwrap();
    assert!(events.iter().any(|e| e.capability.as_deref() == Some(SAFE)));
    let text = database_text(&path).await;
    assert!(text.contains(SAFE));
    assert!(!text.contains(MARKER));
    drop(h);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn corrupt_requests_use_up_the_budget_of_a_list_like_any_other() {
    let (mut h, target) = approvals_fixture().await;
    let mut ids = Vec::new();
    for i in 0..3_i64 {
        let request = pending_request(&h, &target, json!({ "i": i }), |request| {
            request.created_at += i;
            if i > 0 {
                request.full_args_enc = Some(SecretBytes::new(vec![0; 7_600_000]));
            }
        })
        .await;
        ids.push(request.id);
    }
    // Newest first: the second corrupt one no longer fits, nor does anything after it.
    let list = h.get("/approvals?status=pending").await;
    let fields = |field: &str| -> Vec<bool> {
        let approvals = list.body["approvals"].as_array().unwrap();
        approvals.iter().map(|a| a[field] == true).collect()
    };
    assert_eq!(fields("integrity_error"), [true, false, false]);
    assert_eq!(fields("full_args_available"), [false, true, true]);
    let rest = h.get(&format!("/approvals/{}", ids[0])).await;
    assert!(
        rest.body["approval"]["call_args"] == json!({ "i": 0 }),
        "the approver sees other arguments"
    );
}

#[tokio::test]
async fn lists_say_how_many_requests_are_pending_beyond_their_pages() {
    let (mut h, target) = approvals_fixture().await;
    let soonest = now_ms() + 300_000;
    for i in 0..203_i64 {
        pending_request(&h, &target, json!({ "i": i }), |request| {
            request.created_at += i;
            if i < 2 {
                request.expires_at = now_ms() - 1;
            } else if i == 2 {
                request.expires_at = soonest;
            }
        })
        .await;
    }
    let first = h.get("/approvals?status=pending&view=summary").await;
    assert_eq!(first.body["approvals"].as_array().unwrap().len(), 200);
    assert_eq!(first.body["total_pending"], 201);
    // Of one that is not on this page.
    assert_eq!(first.body["earliest_pending_expires_at"], soonest);
    let before = first.body["next_before"].as_str().unwrap();
    let path = format!("/approvals?status=pending&view=summary&before={before}");
    let second = h.get(&path).await;
    assert_eq!(second.body["approvals"].as_array().unwrap().len(), 1);
    assert_eq!(second.body["next_before"], Value::Null);
    assert_eq!(second.body["total_pending"], 201);
}

#[tokio::test]
async fn an_oversized_resource_name_does_not_inflate_summaries() {
    let (mut h, target) = approvals_fixture().await;
    let uri = format!("resource:https://{}/x", "a".repeat(4_096));
    for i in 0..5 {
        pending_request(&h, &target, json!({ "i": i }), |request| {
            request.capability = mast_policy::safe_capability(&uri);
        })
        .await;
    }
    let list = h.get("/approvals?view=summary").await;
    assert_eq!(
        list.body["approvals"][0]["capability"],
        "resource:https:[redacted]"
    );
    assert!(list.body.to_string().len() < 5 * 1_500);
}

#[tokio::test]
async fn deny_skips_step_up_while_granting_decisions_still_require_it() {
    use mast_store::AuditRepo;

    let (mut h, target) = approvals_fixture().await;
    let admin_cookie = h.cookie.clone();
    let (carol_cookie, _, _) = h.invite_user("carol", "carol-long-password-1").await;
    h.cookie = admin_cookie.clone();

    let request = pending_request(&h, &target, json!({ "zone": "example.com" }), |_| {}).await;
    let decide_path = format!("/approvals/{}/decide", request.id);

    // Age step-up beyond the 60s JIT window while keeping the session valid.
    h.set_step_up_age(90_000).await;
    for body in [
        json!({ "decision": "approve_once" }),
        json!({ "decision": "approve_lease", "lease_ttl_seconds": 900 }),
        json!({ "decision": "promote_allow" }),
    ] {
        let refused = h
            .post(&decide_path, body.clone())
            .await
            .expect_status(StatusCode::FORBIDDEN);
        assert_eq!(refused["error"]["code"], "step_up_required", "{body}");
    }

    // Missing CSRF header still fails closed on deny.
    let no_csrf = h
        .browser(Method::POST, &format!("/api/v1{decide_path}"))
        .json(&json!({ "decision": "deny" }));
    h.send(no_csrf).await.expect_status(StatusCode::FORBIDDEN);

    // Non-approver User still gets 404 on deny.
    h.cookie = carol_cookie;
    h.post(&decide_path, json!({ "decision": "deny" }))
        .await
        .expect_status(StatusCode::NOT_FOUND);

    // Unauthenticated caller still gets 401 on deny.
    h.cookie = None;
    h.post(&decide_path, json!({ "decision": "deny" }))
        .await
        .expect_status(StatusCode::UNAUTHORIZED);

    // Approver with stale step-up can deny in one tap, and it is audited.
    h.cookie = admin_cookie;
    let denied = h
        .post(&decide_path, json!({ "decision": "deny" }))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(denied["approval"]["status"], "denied");
    assert!(denied.get("lease_id").is_none());
    let events = h.state.store.list_all_audit_events_ordered().await.unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.event_type == "approval.decided" && e.decision == AuditDecision::Deny)
    );
}
