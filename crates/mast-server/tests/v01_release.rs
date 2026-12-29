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
use mast_crypto::Key256;
use mast_server::demo::DemoServers;
use mast_server::{AppState, ServerConfig};
use mast_store::{ServiceRepo, SqliteStore, VaultRepo};
use reqwest::header::{CACHE_CONTROL, COOKIE, LOCATION, SET_COOKIE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery staple";
const BOB_PASSWORD: &str = "bob's own account password";
const CAROL_PASSWORD: &str = "carol's own account password";
/// A throwaway OpenSSH user *public* key (no private material).
const AGENT_SSH_PUBKEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFnVQvqpFyyoQOmbsFI4Oym0wkeuL70/J2ECo90BRdVL agent@example.test";

type Cookie = Option<String>;

struct Harness {
    base: String,
    client: reqwest::Client,
    cookie: Cookie,
    state: AppState,
    _server: tokio::task::JoinHandle<()>,
}

#[derive(Debug)]
struct Reply {
    status: StatusCode,
    headers: reqwest::header::HeaderMap,
    body: Value,
}

impl Harness {
    async fn start() -> Self {
        Self::with_store(SqliteStore::connect_in_memory().await.unwrap()).await
    }

    async fn with_store(store: SqliteStore) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut config = ServerConfig::new(base.clone());
        config.jit_hold = Duration::from_secs(20);
        let state = AppState::new(Arc::new(store), Key256::generate(), config).unwrap();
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
            client,
            cookie: None,
            state,
            _server: server,
        }
    }

    async fn send(&mut self, method: Method, path: &str, body: Option<Value>, csrf: bool) -> Reply {
        let mut request = self.client.request(method, format!("{}{path}", self.base));
        if csrf {
            request = request.header("X-MAST-CSRF", "1");
        }
        if let Some(cookie) = &self.cookie {
            request = request.header(COOKIE, cookie);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        if let Some(cookie) = session_cookie(response.headers()) {
            self.cookie = (cookie != "mast_session=").then_some(cookie);
        }
        to_reply(response).await
    }

    async fn get(&mut self, path: &str) -> Reply {
        self.send(Method::GET, path, None, false).await
    }

    async fn post(&mut self, path: &str, body: Value) -> Reply {
        self.send(Method::POST, path, Some(body), true).await
    }

    async fn patch(&mut self, path: &str, body: Value) -> Reply {
        self.send(Method::PATCH, path, Some(body), true).await
    }

    async fn delete(&mut self, path: &str) -> Reply {
        self.send(Method::DELETE, path, None, true).await
    }

    /// Admin `alice` + default `personal` Vault. Returns the Vault ID.
    async fn setup_alice(&mut self) -> String {
        let reply = self
            .post(
                "/api/v1/auth/setup",
                json!({"username": "alice", "display_name": "Alice", "email": "alice@example.test", "password": PASSWORD}),
            )
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.body);
        reply.body["default_vault"]["id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// Admin (current session) invites `username`, who registers and is logged in.
    /// Restores the admin session; returns `(cookie, user_id, default_vault_id)`.
    async fn invite_user(&mut self, username: &str, password: &str) -> (Cookie, String, String) {
        self.invite_user_with_role(username, password, "member")
            .await
    }

    async fn invite_user_with_role(
        &mut self,
        username: &str,
        password: &str,
        role: &str,
    ) -> (Cookie, String, String) {
        let admin = self.cookie.clone();
        let invite = self
            .post("/api/v1/users/invites", json!({ "role": role }))
            .await;
        assert_eq!(invite.status, StatusCode::CREATED, "{:?}", invite.body);
        let token = invite.body["invite_token"].as_str().unwrap().to_owned();
        self.cookie = None;
        let registered = self
            .post(
                "/api/v1/auth/register",
                json!({"invite_token": token, "username": username, "display_name": username, "password": password}),
            )
            .await;
        assert_eq!(
            registered.status,
            StatusCode::CREATED,
            "{:?}",
            registered.body
        );
        let cookie = self.cookie.clone();
        self.cookie = admin;
        (
            cookie,
            registered.body["user"]["id"].as_str().unwrap().to_owned(),
            registered.body["default_vault"]["id"]
                .as_str()
                .unwrap()
                .to_owned(),
        )
    }

    async fn agent_with_token(&mut self, slug: &str) -> (String, String) {
        let agent = self
            .post(
                "/api/v1/agents",
                json!({"slug": slug, "display_name": slug}),
            )
            .await;
        assert_eq!(agent.status, StatusCode::CREATED, "{:?}", agent.body);
        let agent_id = agent.body["agent"]["id"].as_str().unwrap().to_owned();
        let minted = self
            .post(
                &format!("/api/v1/agents/{agent_id}/tokens"),
                json!({"label": "test"}),
            )
            .await;
        assert_eq!(minted.status, StatusCode::CREATED, "{:?}", minted.body);
        (
            agent_id,
            minted.body["plaintext_token"].as_str().unwrap().to_owned(),
        )
    }

    async fn try_grant(&mut self, agent_id: &str, service_id: &str, rules: Value) -> Reply {
        self.post(
            "/api/v1/grants",
            json!({"agent_id": agent_id, "service_id": service_id, "unknown_tool_action": "deny", "rules": rules}),
        )
        .await
    }

    async fn grant(&mut self, agent_id: &str, service_id: &str, rules: Value) -> Value {
        let grant = self.try_grant(agent_id, service_id, rules).await;
        assert_eq!(grant.status, StatusCode::CREATED, "{:?}", grant.body);
        grant.body["grant"].clone()
    }

    /// Agent-plane request (Bearer, no cookies, no CSRF header).
    async fn agent(&self, method: Method, path: &str, token: &str, body: Option<Value>) -> Reply {
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        to_reply(request.send().await.unwrap()).await
    }

    async fn mcp(&self, path: &str, token: &str, body: Value, session: Option<&str>) -> Reply {
        let mut request = self
            .client
            .post(format!("{}{path}", self.base))
            .header("Accept", "application/json, text/event-stream")
            .bearer_auth(token)
            .json(&body);
        if let Some(session) = session {
            request = request.header("mcp-session-id", session);
        }
        to_reply(request.send().await.unwrap()).await
    }

    /// `initialize` and return the MCP session ID.
    async fn mcp_session(&self, path: &str, token: &str) -> String {
        let init = self
            .mcp(
                path,
                token,
                rpc(
                    1,
                    "initialize",
                    json!({"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}),
                ),
                None,
            )
            .await;
        assert_eq!(init.status, StatusCode::OK, "{path}: {:?}", init.body);
        init.headers["mcp-session-id"].to_str().unwrap().to_owned()
    }

    /// Fires a (possibly held) `tools/call` in the background.
    fn spawn_call(
        &self,
        path: &str,
        token: &str,
        session: &str,
        name: &str,
        args: Value,
    ) -> tokio::task::JoinHandle<Reply> {
        let client = self.client.clone();
        let url = format!("{}{path}", self.base);
        let (token, session, body) = (
            token.to_owned(),
            session.to_owned(),
            tool_call(9, name, args),
        );
        tokio::spawn(async move {
            to_reply(
                client
                    .post(url)
                    .header("Accept", "application/json, text/event-stream")
                    .header("mcp-session-id", session)
                    .bearer_auth(token)
                    .json(&body)
                    .send()
                    .await
                    .unwrap(),
            )
            .await
        })
    }

    /// `mcp_remote` Service against the demo upstream with OAuth 2.1 (DCR + PKCE).
    async fn connect_dns(&mut self, demo: &DemoServers, vault_id: &str, slug: &str) -> String {
        let dns = self
            .post(
                &format!("/api/v1/vaults/{vault_id}/services"),
                json!({
                    "slug": slug, "display_name": "Demo DNS", "service_kind": "mcp_remote",
                    "upstream_url": demo.upstream.mcp_url(), "mcp_transport": "streamable_http",
                    "auth_mode": "oauth21", "audit_redaction_mode": "truncated_scrubbed"
                }),
            )
            .await;
        assert_eq!(dns.status, StatusCode::CREATED, "{:?}", dns.body);
        let dns_id = dns.body["service"]["id"].as_str().unwrap().to_owned();
        let start = self
            .post(
                &format!("/api/v1/services/{dns_id}/oauth/start"),
                json!({"callback_mode": "server_callback"}),
            )
            .await;
        assert_eq!(start.status, StatusCode::OK, "{:?}", start.body);
        let response = self
            .client
            .get(format!(
                "{}&auto_approve=1",
                start.body["authorize_url"].as_str().unwrap()
            ))
            .send()
            .await
            .unwrap();
        let callback = response.headers()[LOCATION].to_str().unwrap().to_owned();
        let done = self.client.get(&callback).send().await.unwrap();
        assert_eq!(done.status(), StatusCode::SEE_OTHER);
        dns_id
    }
}

fn session_cookie(headers: &reqwest::header::HeaderMap) -> Option<String> {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("mast_session="))
        .map(|cookie| cookie.split(';').next().unwrap().to_owned())
}

async fn to_reply(response: reqwest::Response) -> Reply {
    let status = response.status();
    let headers = response.headers().clone();
    let text = response.text().await.unwrap();
    let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
    Reply {
        status,
        headers,
        body,
    }
}

async fn demo_servers() -> DemoServers {
    DemoServers::start(
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
    )
    .await
    .unwrap()
}

fn rpc(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn tool_call(id: u64, name: &str, arguments: Value) -> Value {
    rpc(
        id,
        "tools/call",
        json!({"name": name, "arguments": arguments}),
    )
}

fn dns_record(name: &str) -> Value {
    json!({"zone": "example.com", "type": "TXT", "name": name, "content": "v01"})
}

async fn wait_for_pending(h: &mut Harness, service_slug: &str) -> Value {
    for _ in 0..200 {
        let list = h.get("/api/v1/approvals?status=pending").await;
        if let Some(approval) = list.body["approvals"]
            .as_array()
            .and_then(|a| a.iter().find(|x| x["service_slug"] == service_slug))
        {
            return approval.clone();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no pending approval for {service_slug}");
}

async fn assert_audit_valid(h: &mut Harness) {
    let verify = h.post("/api/v1/audit/verify", json!({})).await;
    assert_eq!(verify.status, StatusCode::OK, "{:?}", verify.body);
    assert_eq!(verify.body["valid"], true, "{:?}", verify.body);
}

fn find<'a>(list: &'a Value, key: &str, field: &str, value: &str) -> &'a Value {
    list[key]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x[field] == value)
        .unwrap_or_else(|| panic!("no {key} entry with {field} = {value}: {list}"))
}

// ---------------------------------------------------------------------------
// 1. Shared / Team Vaults + per-member PQ key wrapping + rotation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn shared_team_vaults_pq_member_unlock_rbac_and_rotation() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    h.setup_alice().await;
    let alice = h.cookie.clone();
    let alice_id = h.get("/api/v1/auth/me").await.body["user"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (bob, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let (carol, carol_id, _) = h.invite_user("carol", CAROL_PASSWORD).await;

    // A ram_locked Team Vault needs no separate master password: it is PQ-wrapped to
    // Alice's own ML-KEM-768 + X25519 keypair.
    let created = h
        .post(
            "/api/v1/vaults",
            json!({"slug": "engineering", "display_name": "Engineering", "lock_policy": "ram_locked"}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let vault = created.body["vault"].clone();
    assert_eq!(vault["my_role"], "owner");
    assert_eq!(vault["member_count"], 1);
    assert_eq!(vault["unmatched_host_policy"], "deny");
    let eng = vault["id"].as_str().unwrap().to_owned();
    let dns_id = h.connect_dns(&demo, &eng, "dns").await;

    // Alice adds Bob (editor) and Carol (member); each gets a PQ wrapper.
    let members_path = format!("/api/v1/vaults/{eng}/members");
    for (user, role) in [(&bob_id, "editor"), (&carol_id, "member")] {
        let added = h
            .post(&members_path, json!({"user_id": user, "role": role}))
            .await;
        assert_eq!(added.status, StatusCode::CREATED, "{:?}", added.body);
        assert_eq!(added.body["member"]["role"], role);
        assert_eq!(added.body["member"]["has_pq_wrapper"], true);
    }
    let again = h
        .post(&members_path, json!({"user_id": bob_id, "role": "member"}))
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    let bad_role = h
        .post(&members_path, json!({"user_id": bob_id, "role": "god"}))
        .await;
    assert_eq!(bad_role.status, StatusCode::UNPROCESSABLE_ENTITY);
    let members = h.get(&members_path).await;
    assert_eq!(members.status, StatusCode::OK);
    assert_eq!(members.body["members"].as_array().unwrap().len(), 3);
    let bob_member = find(&members.body, "members", "username", "bob");
    assert_eq!(bob_member["role"], "editor");
    assert_eq!(bob_member["display_name"], "bob");

    // Bob sees the Shared Vault with his role; Carol cannot manage members.
    h.cookie = bob.clone();
    let bob_vaults = h.get("/api/v1/vaults").await;
    let shared = find(&bob_vaults.body, "vaults", "slug", "engineering");
    assert_eq!(shared["my_role"], "editor");
    assert_eq!(shared["member_count"], 3);
    h.cookie = carol.clone();
    assert_eq!(h.get(&members_path).await.status, StatusCode::OK);
    let carol_adds = h
        .post(&members_path, json!({"user_id": carol_id, "role": "owner"}))
        .await;
    assert_eq!(carol_adds.status, StatusCode::FORBIDDEN);
    assert_eq!(
        h.post(&format!("/api/v1/vaults/{eng}/rotate-key"), json!({}))
            .await
            .status,
        StatusCode::FORBIDDEN
    );

    // Lock, then Bob unlocks with HIS OWN account password (per-member PQ unwrap).
    h.cookie = alice.clone();
    let locked = h
        .post(&format!("/api/v1/vaults/{eng}/lock"), json!({}))
        .await;
    assert_eq!(locked.status, StatusCode::OK, "{:?}", locked.body);
    assert_eq!(locked.body["vault"]["unlocked"], false);
    h.cookie = bob.clone();
    let unlock_path = format!("/api/v1/vaults/{eng}/unlock");
    let wrong = h
        .post(&unlock_path, json!({"master_password": PASSWORD}))
        .await;
    assert_eq!(wrong.status, StatusCode::FORBIDDEN, "{:?}", wrong.body);
    let unlocked = h
        .post(&unlock_path, json!({"master_password": BOB_PASSWORD}))
        .await;
    assert_eq!(unlocked.status, StatusCode::OK, "{:?}", unlocked.body);
    assert_eq!(unlocked.body["vault"]["unlocked"], true);

    // Carol (member): views Services and grants HER OWN Agent, but cannot create or
    // delete Services, grant someone else's Agent, or decide Approvals.
    h.cookie = bob.clone();
    let (bob_agent, _) = h.agent_with_token("bob-bot").await;
    h.cookie = carol.clone();
    let services = h.get(&format!("/api/v1/vaults/{eng}/services")).await;
    assert_eq!(services.status, StatusCode::OK, "{:?}", services.body);
    assert_eq!(services.body["services"][0]["slug"], "dns");
    assert_eq!(
        h.get(&format!("/api/v1/services/{dns_id}")).await.status,
        StatusCode::OK
    );
    let carol_creates = h
        .post(
            &format!("/api/v1/vaults/{eng}/services"),
            json!({"slug": "x", "display_name": "X", "service_kind": "generic_secret", "auth_mode": "none"}),
        )
        .await;
    assert_eq!(carol_creates.status, StatusCode::FORBIDDEN);
    assert_eq!(
        h.delete(&format!("/api/v1/services/{dns_id}")).await.status,
        StatusCode::FORBIDDEN
    );
    let (carol_agent, carol_token) = h.agent_with_token("carol-bot").await;
    let rules = json!([
        {"capability": "list_zones", "effect": "allow"},
        {"capability": "create_dns_record", "effect": "ask"}
    ]);
    let foreign = h.try_grant(&bob_agent, &dns_id, rules.clone()).await;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN, "{:?}", foreign.body);
    let carol_grant = h.grant(&carol_agent, &dns_id, rules).await;
    assert_eq!(carol_grant["direction"], "self");
    assert_eq!(carol_grant["owner_username"], "alice");
    let path = "/mcp/u/alice/engineering/dns";
    assert_eq!(carol_grant["mcp_endpoint_path"], path);

    // An `ask` call: Bob (editor) decides atomically; Alice's late decide gets 409.
    let session = h.mcp_session(path, &carol_token).await;
    let ask = h.spawn_call(
        path,
        &carol_token,
        &session,
        "create_dns_record",
        dns_record("_one.example.com"),
    );
    h.cookie = bob.clone();
    let approval = wait_for_pending(&mut h, "dns").await;
    let decide_path = format!(
        "/api/v1/approvals/{}/decide",
        approval["id"].as_str().unwrap()
    );
    h.cookie = carol.clone();
    assert!(
        h.get("/api/v1/approvals?status=pending").await.body["approvals"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let carol_decides = h
        .post(&decide_path, json!({"decision": "approve_once"}))
        .await;
    assert_eq!(
        carol_decides.status,
        StatusCode::FORBIDDEN,
        "{:?}",
        carol_decides.body
    );
    h.cookie = bob.clone();
    let decided = h
        .post(&decide_path, json!({"decision": "approve_once"}))
        .await;
    assert_eq!(decided.status, StatusCode::OK, "{:?}", decided.body);
    h.cookie = alice.clone();
    let late = h.post(&decide_path, json!({"decision": "deny"})).await;
    assert_eq!(late.status, StatusCode::CONFLICT, "{:?}", late.body);
    let result = ask.await.unwrap();
    assert_eq!(result.body["result"]["isError"], false, "{:?}", result.body);

    // Unlock & Approve on the locked Shared Vault with Bob's own password.
    let locked = h
        .post(&format!("/api/v1/vaults/{eng}/lock"), json!({}))
        .await;
    assert_eq!(locked.status, StatusCode::OK);
    let ask = h.spawn_call(
        path,
        &carol_token,
        &session,
        "create_dns_record",
        dns_record("_two.example.com"),
    );
    h.cookie = bob.clone();
    let approval = wait_for_pending(&mut h, "dns").await;
    assert_eq!(approval["vault_locked"], true);
    let decide_path = format!(
        "/api/v1/approvals/{}/decide",
        approval["id"].as_str().unwrap()
    );
    let needs_password = h
        .post(&decide_path, json!({"decision": "approve_once"}))
        .await;
    assert_eq!(
        needs_password.status,
        StatusCode::LOCKED,
        "{:?}",
        needs_password.body
    );
    let decided = h
        .post(
            &decide_path,
            json!({"decision": "approve_once", "vault_master_password": BOB_PASSWORD}),
        )
        .await;
    assert_eq!(decided.status, StatusCode::OK, "{:?}", decided.body);
    assert_eq!(decided.body["vault_unlocked"], true);
    let result = ask.await.unwrap();
    assert_eq!(result.body["result"]["isError"], false, "{:?}", result.body);

    // Bob (editor) sees Carol's Grant on the Shared Vault as outgoing.
    let bob_grants = h.get("/api/v1/grants").await;
    let seen = find(&bob_grants.body, "grants", "agent_slug", "carol-bot");
    assert_eq!(seen["direction"], "outgoing");

    // Alice removes Bob and rotates the Vault Key (kek_version 1 → 2).
    h.cookie = alice.clone();
    let removed = h.delete(&format!("{members_path}/{bob_id}")).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{:?}", removed.body);
    let rotated = h
        .post(&format!("/api/v1/vaults/{eng}/rotate-key"), json!({}))
        .await;
    assert_eq!(rotated.status, StatusCode::OK, "{:?}", rotated.body);
    assert_eq!(rotated.body["kek_version"], 2);
    assert_eq!(rotated.body["vault"]["kek_version"], 2);
    assert!(rotated.body["reencrypted_credentials"].as_u64().unwrap() >= 1);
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
        .await;
    assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.body);
    assert_eq!(listed.body["result"]["isError"], false, "{:?}", listed.body);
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
        h.post(&format!("/api/v1/vaults/{eng}/lock"), json!({}))
            .await
            .status,
        StatusCode::OK
    );
    h.cookie = bob.clone();
    let bob_unlock = h
        .post(&unlock_path, json!({"master_password": BOB_PASSWORD}))
        .await;
    assert_eq!(
        bob_unlock.status,
        StatusCode::NOT_FOUND,
        "{:?}",
        bob_unlock.body
    );
    h.cookie = carol.clone();
    let carol_unlock = h
        .post(&unlock_path, json!({"master_password": CAROL_PASSWORD}))
        .await;
    assert_eq!(
        carol_unlock.status,
        StatusCode::OK,
        "{:?}",
        carol_unlock.body
    );

    // The last owner can be neither removed nor demoted.
    h.cookie = alice.clone();
    let last = h.delete(&format!("{members_path}/{alice_id}")).await;
    assert_eq!(last.status, StatusCode::CONFLICT, "{:?}", last.body);
    let demote = h
        .patch(
            &format!("{members_path}/{alice_id}"),
            json!({"role": "member"}),
        )
        .await;
    assert_eq!(demote.status, StatusCode::CONFLICT, "{:?}", demote.body);
    let promoted = h
        .patch(
            &format!("{members_path}/{carol_id}"),
            json!({"role": "editor"}),
        )
        .await;
    assert_eq!(promoted.status, StatusCode::OK, "{:?}", promoted.body);
    assert_eq!(promoted.body["member"]["role"], "editor");

    let audit = h.get("/api/v1/audit?limit=1000").await.body.to_string();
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
    assert_audit_valid(&mut h).await;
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
    let personal = h.setup_alice().await;
    let dns_id = h.connect_dns(&demo, &personal, "dns").await;
    let (agent_id, token) = h.agent_with_token("laptop").await;
    h.grant(
        &agent_id,
        &dns_id,
        json!([{"capability": "create_dns_record", "effect": "ask"}]),
    )
    .await;

    // Unauthenticated streams are refused.
    let anonymous = h
        .client
        .get(format!("{}/api/v1/approvals/stream", h.base))
        .send()
        .await
        .unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let response = h
        .client
        .get(format!("{}/api/v1/approvals/stream", h.base))
        .header(COOKIE, h.cookie.clone().unwrap())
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
    assert_eq!(initial["pending_count"], 0, "{initial}");

    let path = "/mcp/personal/dns";
    let session = h.mcp_session(path, &token).await;
    let ask = h.spawn_call(
        path,
        &token,
        &session,
        "create_dns_record",
        dns_record("_sse.example.com"),
    );
    let created = sse.until_count(1).await;
    assert_eq!(created["action"], "created", "{created}");
    let approval_id = created["approval_id"].as_str().unwrap().to_owned();

    // The Agent is held inline, so the DTO carries a live hold deadline.
    let listed = h.get("/api/v1/approvals?status=pending").await;
    let pending = find(&listed.body, "approvals", "id", &approval_id);
    let hold_until = pending["hold_until"]
        .as_i64()
        .expect("hold_until while held");
    assert!(hold_until > now_ms() - 1_000, "{pending}");
    let single = h.get(&format!("/api/v1/approvals/{approval_id}")).await;
    assert_eq!(single.status, StatusCode::OK);

    let decided = h
        .post(
            &format!("/api/v1/approvals/{approval_id}/decide"),
            json!({"decision": "approve_once"}),
        )
        .await;
    assert_eq!(decided.status, StatusCode::OK, "{:?}", decided.body);
    let resolved = sse.until_count(0).await;
    assert_eq!(resolved["action"], "decided", "{resolved}");
    assert_eq!(resolved["approval_id"], approval_id.as_str());
    let result = ask.await.unwrap();
    assert_eq!(result.body["result"]["isError"], false, "{:?}", result.body);
    let after = h.get(&format!("/api/v1/approvals/{approval_id}")).await;
    assert!(
        after.body["approval"]["hold_until"].is_null(),
        "{:?}",
        after.body
    );
}

// ---------------------------------------------------------------------------
// 3. Passkey key-type picker
// ---------------------------------------------------------------------------

#[tokio::test]
async fn passkey_register_start_key_type_picker() {
    let mut h = Harness::start().await;
    h.setup_alice().await;
    let start = "/api/v1/auth/passkeys/register/start";

    let security = h
        .post(
            start,
            json!({"label": "YubiKey", "authenticator_type": "security_key"}),
        )
        .await;
    assert_eq!(security.status, StatusCode::OK, "{:?}", security.body);
    let pk = &security.body["publicKey"];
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
        .await;
    assert_eq!(platform.status, StatusCode::OK, "{:?}", platform.body);
    let pk = &platform.body["publicKey"];
    assert_eq!(
        pk["authenticatorSelection"]["authenticatorAttachment"],
        "platform"
    );
    assert_eq!(pk["hints"], json!(["client-device"]));

    let any = h.post(start, json!({"label": "Any"})).await;
    assert_eq!(any.status, StatusCode::OK, "{:?}", any.body);
    assert!(any.body["publicKey"].get("hints").is_none());

    let invalid = h
        .post(
            start,
            json!({"label": "Bad", "authenticator_type": "usb-stick"}),
        )
        .await;
    assert_eq!(invalid.status, StatusCode::UNPROCESSABLE_ENTITY);
}

// ---------------------------------------------------------------------------
// 4. Inbound cross-user Grants & per-user Bundles
// ---------------------------------------------------------------------------

#[tokio::test]
async fn inbound_cross_user_grants_and_per_user_bundles() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let alice_vault = h.setup_alice().await;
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
    let bob_grants = h.get("/api/v1/grants").await;
    let grants = bob_grants.body["grants"].as_array().unwrap();
    assert_eq!(grants.len(), 2, "{grants:?}");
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
    let tamper = h
        .patch(
            &format!("/api/v1/grants/{}", inbound["id"].as_str().unwrap()),
            json!({"revoked": true}),
        )
        .await;
    assert_eq!(tamper.status, StatusCode::NOT_FOUND);

    // Both create a Bundle with slug "ops" — per-user uniqueness, no 409.
    let bob_bundle = h
        .post(
            "/api/v1/bundles",
            json!({"slug": "ops", "display_name": "Bob Ops", "services": [{"service_id": bob_dns, "tool_prefix": "bobdns"}]}),
        )
        .await;
    assert_eq!(
        bob_bundle.status,
        StatusCode::CREATED,
        "{:?}",
        bob_bundle.body
    );
    h.cookie = alice.clone();
    let alice_bundle = h
        .post(
            "/api/v1/bundles",
            json!({"slug": "ops", "display_name": "Alice Ops", "services": [{"service_id": alice_dns, "tool_prefix": "alicedns"}]}),
        )
        .await;
    assert_eq!(
        alice_bundle.status,
        StatusCode::CREATED,
        "{:?}",
        alice_bundle.body
    );

    let tool_names = |reply: &Reply| -> Vec<String> {
        reply.body["result"]["tools"]
            .as_array()
            .unwrap_or_else(|| panic!("{:?}", reply.body))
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
        assert_eq!(reply.status, StatusCode::OK, "{path}: {:?}", reply.body);
        let names = tool_names(&reply);
        assert!(
            !names.is_empty() && names.iter().all(|n| n.starts_with(prefix)),
            "{path}: {names:?}"
        );
    }
    for (path, prefix) in [
        ("/mcp/bundles/ops", "alicedns__"),
        ("/mcp/u/alice/bundles/ops", "alicedns__"),
    ] {
        let reply = h.mcp(path, &alice_token, list.clone(), None).await;
        assert_eq!(reply.status, StatusCode::OK, "{path}: {:?}", reply.body);
        assert!(tool_names(&reply).iter().all(|n| n.starts_with(prefix)));
    }
    // Alice's Agent holds no Grant on Bob's Services: his Bundle looks missing.
    let hidden = h
        .mcp("/mcp/u/bob/bundles/ops", &alice_token, list.clone(), None)
        .await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    let unknown = h
        .mcp("/mcp/u/nobody/bundles/ops", &alice_token, list, None)
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new().fallback(any(echo));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

#[tokio::test]
async fn broker_parity_path_prefix_cookie_oauth21_policy_and_serial_str() {
    let mut h = Harness::start().await;
    let personal = h.setup_alice().await;
    let upstream = echo_upstream().await;
    let services = format!("/api/v1/vaults/{personal}/services");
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
        assert_eq!(
            reply.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{bad}: {:?}",
            reply.body
        );
    }
    let created = h.post(&services, echo_body("/v1")).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let text = created.body.to_string();
    assert!(!text.contains("echo-api-token") && !text.contains("echo-cookie-secret"));
    let echo_id = created.body["service"]["id"].as_str().unwrap().to_owned();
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
        .agent(Method::GET, "/proxy/personal/echo/v1/things", &token, None)
        .await;
    assert_eq!(proxied.status, StatusCode::OK, "{:?}", proxied.body);
    assert_eq!(proxied.body["path"], "/v1/things");
    assert_eq!(proxied.body["auth_ok"], true, "{:?}", proxied.body);
    assert_eq!(proxied.body["cookie_ok"], true, "{:?}", proxied.body);

    // cookie_value only applies to http_upstream Services.
    let mcp_cookie = h
        .post(
            &services,
            json!({
                "slug": "mcp-cookie", "display_name": "M", "service_kind": "mcp_remote",
                "upstream_url": "https://mcp.example.test/mcp", "auth_mode": "static_bearer",
                "static_secret": {"value": "t", "cookie_value": "c"}
            }),
        )
        .await;
    assert_eq!(mcp_cookie.status, StatusCode::UNPROCESSABLE_ENTITY);

    // http_upstream accepts auth_mode oauth21 (tokens arrive via Connect / DCR).
    let oauth = h
        .post(
            &services,
            json!({
                "slug": "oauth-api", "display_name": "OAuth API", "service_kind": "http_upstream",
                "upstream_url": "https://api.example.test", "auth_mode": "oauth21"
            }),
        )
        .await;
    assert_eq!(oauth.status, StatusCode::CREATED, "{:?}", oauth.body);
    assert_eq!(oauth.body["service"]["auth_mode"], "oauth21");
    assert_eq!(oauth.body["service"]["has_credential"], false);

    // unmatched_host_policy persists on VaultDto.
    let egress = h
        .post(
            "/api/v1/vaults",
            json!({"slug": "egress", "display_name": "Egress", "lock_policy": "auto_unlock", "unmatched_host_policy": "passthrough"}),
        )
        .await;
    assert_eq!(egress.status, StatusCode::CREATED, "{:?}", egress.body);
    assert_eq!(egress.body["vault"]["unmatched_host_policy"], "passthrough");
    let egress_id = egress.body["vault"]["id"].as_str().unwrap().to_owned();
    let listed = h.get("/api/v1/vaults").await;
    assert_eq!(
        find(&listed.body, "vaults", "slug", "egress")["unmatched_host_policy"],
        "passthrough"
    );
    let patched = h
        .patch(
            &format!("/api/v1/vaults/{egress_id}"),
            json!({"unmatched_host_policy": "deny"}),
        )
        .await;
    assert_eq!(patched.status, StatusCode::OK, "{:?}", patched.body);
    assert_eq!(patched.body["vault"]["unmatched_host_policy"], "deny");
    let invalid = h
        .patch(
            &format!("/api/v1/vaults/{egress_id}"),
            json!({"unmatched_host_policy": "maybe"}),
        )
        .await;
    assert_eq!(invalid.status, StatusCode::UNPROCESSABLE_ENTITY);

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
        .await;
    assert_eq!(bastion.status, StatusCode::CREATED, "{:?}", bastion.body);
    let bastion_id = bastion.body["service"]["id"].as_str().unwrap().to_owned();
    h.grant(
        &agent_id,
        &bastion_id,
        json!([{"capability": "ssh:sign", "effect": "allow"}]),
    )
    .await;
    let signed = h
        .agent(
            Method::POST,
            &format!("/api/v1/services/{bastion_id}/ssh/sign"),
            &token,
            Some(json!({"public_key": AGENT_SSH_PUBKEY, "principals": ["deploy"], "ttl_seconds": 60})),
        )
        .await;
    assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.body);
    let serial = signed.body["serial"].as_u64().unwrap();
    assert_eq!(signed.body["serial_str"], serial.to_string());

    assert_audit_valid(&mut h).await;
}

// ---------------------------------------------------------------------------
// 6. Wave 4 security regressions (Shared Vault RBAC, broker, Bundles, OAuth)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn wave4_shared_vault_security_regressions() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let upstream = echo_upstream().await;
    let _personal = h.setup_alice().await;
    let alice = h.cookie.clone();
    let alice_id = h.get("/api/v1/auth/me").await.body["user"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (bob, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let (carol, carol_id, _) = h.invite_user("carol", CAROL_PASSWORD).await;

    // Alice creates Shared Vault `ops` and adds Bob (editor) and Carol (member).
    h.cookie = alice.clone();
    let ops = h
        .post(
            "/api/v1/vaults",
            json!({"slug": "ops", "display_name": "Ops", "lock_policy": "auto_unlock"}),
        )
        .await;
    assert_eq!(ops.status, StatusCode::CREATED, "{:?}", ops.body);
    let ops_id = ops.body["vault"]["id"].as_str().unwrap().to_owned();
    for (uid, role) in [(&bob_id, "editor"), (&carol_id, "member")] {
        let added = h
            .post(
                &format!("/api/v1/vaults/{ops_id}/members"),
                json!({"user_id": uid, "role": role}),
            )
            .await;
        assert_eq!(added.status, StatusCode::CREATED, "{:?}", added.body);
    }

    // Create an HTTP upstream Service and an OAuth MCP Service inside `ops`.
    let api_svc = h
        .post(
            &format!("/api/v1/vaults/{ops_id}/services"),
            json!({
                "slug": "api", "display_name": "Ops API", "service_kind": "http_upstream",
                "upstream_url": upstream, "auth_mode": "static_bearer",
                "static_secret": {"value": "echo-api-token", "cookie_value": "echo-cookie-secret"},
                "proxy_config": {"header_prefix": "Bearer ", "cookie_name": "sid"}
            }),
        )
        .await;
    assert_eq!(api_svc.status, StatusCode::CREATED, "{:?}", api_svc.body);
    let api_svc_id = api_svc.body["service"]["id"].as_str().unwrap().to_owned();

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
    let bob_grant_id = bob_grant["id"].as_str().unwrap().to_owned();
    let proxied = h
        .agent(
            Method::GET,
            "/proxy/u/alice/ops/api/v1/health",
            &carol_token,
            None,
        )
        .await;
    assert_eq!(proxied.status, StatusCode::OK, "{:?}", proxied.body);
    assert_eq!(proxied.body["auth_ok"], true);

    // (2) Plain `member` cannot un-revoke or rewrite rules on an editor/owner Grant
    //     for their own Agent.
    let revoked = h
        .patch(
            &format!("/api/v1/grants/{bob_grant_id}"),
            json!({"revoked": true}),
        )
        .await;
    assert_eq!(revoked.status, StatusCode::OK, "{:?}", revoked.body);
    h.cookie = carol.clone();
    let unrevoke = h
        .patch(
            &format!("/api/v1/grants/{bob_grant_id}"),
            json!({"revoked": false}),
        )
        .await;
    assert_eq!(
        unrevoke.status,
        StatusCode::FORBIDDEN,
        "{:?}",
        unrevoke.body
    );
    let rewrite = h
        .send(
            Method::PUT,
            &format!("/api/v1/grants/{bob_grant_id}/rules"),
            Some(json!({"rules": [{"capability": "*", "effect": "allow"}]})),
            true,
        )
        .await;
    assert_eq!(rewrite.status, StatusCode::FORBIDDEN, "{:?}", rewrite.body);

    // (3) Shared Vault `editor` can start OAuth enrollment on a Shared Vault Service.
    h.cookie = bob.clone();
    let oauth_start = h
        .post(
            &format!("/api/v1/services/{dns_id}/oauth/start"),
            json!({"callback_mode": "server_callback"}),
        )
        .await;
    assert_eq!(oauth_start.status, StatusCode::OK, "{:?}", oauth_start.body);

    // (4) Removed founding owner loses direct MCP, Bundle, AND JIT Approval authority.
    h.cookie = alice.clone();
    h.grant(
        &alice_agent,
        &dns_id,
        json!([{"capability": "list_zones", "effect": "allow"}]),
    )
    .await;
    let bundle = h
        .post(
            "/api/v1/bundles",
            json!({
                "slug": "ops-bundle",
                "display_name": "Ops Bundle",
                "services": [{"service_id": dns_id, "tool_prefix": "dns"}]
            }),
        )
        .await;
    assert_eq!(bundle.status, StatusCode::CREATED, "{:?}", bundle.body);

    // Promote Bob to `owner`, then Bob removes Alice (the founding owner!) from `ops`.
    let promoted = h
        .patch(
            &format!("/api/v1/vaults/{ops_id}/members/{bob_id}"),
            json!({"role": "owner"}),
        )
        .await;
    assert_eq!(promoted.status, StatusCode::OK, "{:?}", promoted.body);
    h.cookie = bob.clone();
    let removed = h
        .delete(&format!("/api/v1/vaults/{ops_id}/members/{alice_id}"))
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{:?}", removed.body);

    // Alice's Agent is immediately blocked on both direct MCP and her Bundle.
    let direct_blocked = h
        .mcp(
            "/mcp/u/alice/ops/dns",
            &alice_token,
            rpc(
                1,
                "initialize",
                json!({"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "a", "version": "1"}}),
            ),
            None,
        )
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
    let ask = h.spawn_call(
        carol_path,
        &carol_token,
        &carol_session,
        "create_dns_record",
        dns_record("_wave4.example.com"),
    );

    h.cookie = bob.clone();
    let approval = wait_for_pending(&mut h, "dns").await;
    let approval_id = approval["id"].as_str().unwrap().to_owned();

    h.cookie = alice.clone();
    let alice_pending = h.get("/api/v1/approvals?status=pending").await;
    assert!(
        alice_pending.body["approvals"]
            .as_array()
            .unwrap()
            .is_empty(),
        "removed founder should not see pending approvals: {:?}",
        alice_pending.body
    );
    let alice_decide = h
        .post(
            &format!("/api/v1/approvals/{approval_id}/decide"),
            json!({"decision": "approve_once"}),
        )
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
    let bob_decide = h
        .post(
            &format!("/api/v1/approvals/{approval_id}/decide"),
            json!({"decision": "approve_once"}),
        )
        .await;
    assert_eq!(bob_decide.status, StatusCode::OK, "{:?}", bob_decide.body);
    let call_reply = ask.await.unwrap();
    assert_eq!(
        call_reply.body["result"]["isError"], false,
        "{:?}",
        call_reply.body
    );

    assert_audit_valid(&mut h).await;
}

// ---------------------------------------------------------------------------
// Races between slow operations and Vault / Service changes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_unlock_that_raced_a_key_rotation_cannot_reinstate_the_old_vault_key() {
    let mut h = Harness::start().await;
    h.setup_alice().await;
    let created = h
        .post(
            "/api/v1/vaults",
            json!({"slug": "eng", "display_name": "Eng", "lock_policy": "ram_locked"}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let vault_id = created.body["vault"]["id"].as_str().unwrap().to_owned();

    // Park the unlock after it has read the current wrapper but before Argon2id.
    let permits = h.state.kdf_semaphore.clone().acquire_many_owned(4).await;
    let unlock = tokio::spawn(
        h.client
            .post(format!("{}/api/v1/vaults/{vault_id}/unlock", h.base))
            .header("X-MAST-CSRF", "1")
            .header(COOKIE, h.cookie.clone().unwrap())
            .json(&json!({ "master_password": PASSWORD }))
            .send(),
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    let rotated = h
        .post(&format!("/api/v1/vaults/{vault_id}/rotate-key"), json!({}))
        .await;
    assert_eq!(rotated.status, StatusCode::OK, "{:?}", rotated.body);
    let id = VaultId::from(vault_id.as_str());
    let current = h.state.keyring.get(&id).unwrap();
    drop(permits);
    assert_eq!(
        unlock.await.unwrap().unwrap().status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        h.state.keyring.get(&id).unwrap().as_bytes(),
        current.as_bytes()
    );
}

#[tokio::test]
async fn an_in_flight_token_refresh_cannot_outlive_an_upstream_url_change() {
    use mast_mcp::OAuth21TokenPayload;
    use mast_store::CredentialRepo;

    let mut h = Harness::start().await;
    let personal = h.setup_alice().await;
    let arrived = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn({
        let (arrived, release) = (arrived.clone(), release.clone());
        async move {
            let app = axum::Router::new().route(
                "/token",
                axum::routing::post(move || async move {
                    arrived.notify_one();
                    release.notified().await;
                    axum::Json(json!({
                        "access_token": "refreshed", "refresh_token": "next",
                        "token_type": "Bearer", "expires_in": 3600,
                    }))
                }),
            );
            axum::serve(listener, app).await.unwrap();
        }
    });
    let created = h
        .post(
            &format!("/api/v1/vaults/{personal}/services"),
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
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let id = ServiceId::from(created.body["service"]["id"].as_str().unwrap());
    let service = h.state.store.get_service_by_id(&id).await.unwrap().unwrap();
    let expired = now_ms() - 1;
    h.state
        .oauth
        .store_credential(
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
    let patched = h
        .patch(
            &format!("/api/v1/services/{id}"),
            json!({ "upstream_url": "https://elsewhere.example.test/mcp" }),
        )
        .await;
    assert_eq!(patched.status, StatusCode::OK, "{:?}", patched.body);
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

/// Starts a management request without waiting for it, then gives it time to park.
async fn park(
    h: &Harness,
    method: Method,
    path: &str,
    body: Value,
) -> tokio::task::JoinHandle<StatusCode> {
    let request = h
        .client
        .request(method, format!("{}{path}", h.base))
        .header("X-MAST-CSRF", "1")
        .header(COOKIE, h.cookie.clone().unwrap())
        .json(&body)
        .send();
    let task = tokio::spawn(async move { request.await.unwrap().status() });
    tokio::time::sleep(Duration::from_millis(300)).await;
    task
}

#[tokio::test]
async fn service_edits_never_write_back_a_stale_row() {
    use mast_store::CredentialRepo;

    let mut h = Harness::start().await;
    let personal = h.setup_alice().await;
    let created = h
        .post(
            &format!("/api/v1/vaults/{personal}/services"),
            json!({
                "slug": "api", "display_name": "API", "service_kind": "http_upstream",
                "upstream_url": "https://old.example.test/", "auth_mode": "static_header",
                "static_secret": {"header_name": "x-api-key", "value": "first"},
            }),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let id = ServiceId::from(created.body["service"]["id"].as_str().unwrap());
    let path = format!("/api/v1/services/{id}");

    // Whichever edit goes first, neither may revert the other's field.
    let guard = h.state.oauth.lock_service_credentials(&id).await;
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
    let guard = h.state.oauth.lock_service_credentials(&id).await;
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
    let personal = h.setup_alice().await;
    let login = |password: &str| json!({"username": "root", "password": password, "allow_break_glass_checkout": true});
    let created = h
        .post(
            &format!("/api/v1/vaults/{personal}/services"),
            json!({
                "slug": "router", "display_name": "Router", "service_kind": "generic_secret",
                "upstream_url": "https://old.example.test/", "auth_mode": "none",
                "generic_login": login("old-password"),
            }),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let id = created.body["service"]["id"].as_str().unwrap().to_owned();
    let (agent_id, token) = h.agent_with_token("ops").await;
    h.grant(
        &agent_id,
        &id,
        json!([{"capability": "secret:checkout", "effect": "ask"}]),
    )
    .await;
    let checkout = |h: &Harness| {
        let request = h
            .client
            .post(format!("{}/api/v1/services/{id}/secret/checkout", h.base))
            .bearer_auth(&token)
            .json(&json!({"reason": "incident"}))
            .send();
        tokio::spawn(async move { to_reply(request.await.unwrap()).await })
    };

    let first = checkout(&h);
    let approval = wait_for_pending(&mut h, "router").await;
    let decided = h
        .post(
            &format!(
                "/api/v1/approvals/{}/decide",
                approval["id"].as_str().unwrap()
            ),
            json!({"decision": "approve_lease", "lease_ttl_seconds": 900}),
        )
        .await;
    assert_eq!(decided.status, StatusCode::OK, "{:?}", decided.body);
    assert_eq!(first.await.unwrap().body["password"], "old-password");

    let path = format!("/api/v1/services/{id}");
    let moved = h
        .patch(&path, json!({"upstream_url": "https://new.example.test/"}))
        .await;
    assert_eq!(moved.status, StatusCode::OK, "{:?}", moved.body);
    let rotated = h
        .send(
            Method::PUT,
            &format!("{path}/credential"),
            Some(json!({"generic_login": login("new-password")})),
            true,
        )
        .await;
    assert_eq!(rotated.status, StatusCode::OK, "{:?}", rotated.body);

    // The Lease is gone, so the same call has to ask again.
    let second = checkout(&h);
    wait_for_pending(&mut h, "router").await;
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
        .post(
            "/api/v1/vaults",
            json!({"slug": "eng", "display_name": "Eng", "lock_policy": "ram_locked", "master_password": VAULT_PASSWORD}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let vault_id = created.body["vault"]["id"].as_str().unwrap().to_owned();
    let added = h
        .post(
            &format!("/api/v1/vaults/{vault_id}/members"),
            json!({"user_id": bob_id, "role": "editor"}),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{:?}", added.body);
    let service = h
        .post(
            &format!("/api/v1/vaults/{vault_id}/services"),
            json!({
                "slug": "dns", "display_name": "DNS", "service_kind": "mcp_remote",
                "upstream_url": "https://mcp.example.test/mcp", "auth_mode": "none",
            }),
        )
        .await;
    assert_eq!(service.status, StatusCode::CREATED, "{:?}", service.body);
    let service_id = service.body["service"]["id"].as_str().unwrap().to_owned();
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
    format!("/api/v1/approvals/{}/decide", request.id)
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
        status: ApprovalStatus::Pending,
        decision_scope: None,
        decided_by_user_id: None,
        decided_at: None,
        consumed_at: None,
        expires_at: now_ms() + 600_000,
        created_at: now_ms(),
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
    h.setup_alice().await;
    let alice = h.cookie.clone();
    let (bob, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let target = legacy_shared_vault(&mut h, &bob_id).await;
    let unlock_path = format!("/api/v1/vaults/{}/unlock", target.0);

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
            assert_eq!(reply.status, expected, "{who}: {path}: {:?}", reply.body);
            assert_eq!(
                h.state.keyring.is_unlocked(&target.0),
                accepted,
                "{who}: {path}"
            );
        }
    }
    h.cookie = alice;
    assert_audit_valid(&mut h).await;
}

#[tokio::test]
async fn both_unlock_paths_wait_for_the_same_kdf_limit() {
    let mut h = Harness::start().await;
    h.setup_alice().await;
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
            format!("/api/v1/vaults/{}/unlock", target.0),
            json!({ "master_password": PASSWORD }),
        ),
        (
            decide_path,
            json!({ "decision": "approve_once", "vault_master_password": PASSWORD }),
        ),
    ]
    .map(|(path, body)| {
        tokio::spawn(
            h.client
                .post(format!("{}{path}", h.base))
                .header("X-MAST-CSRF", "1")
                .header(COOKIE, h.cookie.clone().unwrap())
                .json(&body)
                .send(),
        )
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(requests.iter().all(|request| !request.is_finished()));
    assert!(!h.state.keyring.is_unlocked(&target.0));

    drop(permits);
    for request in requests {
        assert_eq!(request.await.unwrap().unwrap().status(), StatusCode::OK);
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, seen)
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

#[tokio::test]
async fn ntfy_quick_actions_decide_a_held_call_exactly_once() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let personal = h.setup_alice().await;
    let secure = h
        .post(
            "/api/v1/vaults",
            json!({"slug": "secure", "display_name": "Secure", "lock_policy": "ram_locked"}),
        )
        .await;
    let secure = secure.body["vault"]["id"].as_str().unwrap().to_owned();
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
                "/api/v1/notifications/channels",
                json!({"kind": "ntfy", "display_name": "Phone", "config": config}),
            )
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
        channels.push(created.body["channel"].clone());
    }
    assert_eq!(channels[0]["allow_quick_actions"], false);
    assert_eq!(channels[1]["allow_quick_actions"], true);
    let plain = channels[0]["id"].as_str().unwrap();
    h.delete(&format!("/api/v1/notifications/channels/{plain}"))
        .await;

    // A test ping has nothing to decide.
    let quick = channels[1]["id"].as_str().unwrap();
    h.post(
        &format!("/api/v1/notifications/channels/{quick}/test"),
        json!({}),
    )
    .await;
    assert_eq!(nth_actions(&seen, 0).await, None);

    // Tapping Approve Once completes the held call in the same turn, with no cookie or
    // CSRF header.
    let path = "/mcp/personal/dns";
    let session = h.mcp_session(path, &token).await;
    let call = h.spawn_call(
        path,
        &token,
        &session,
        "delete_zone",
        json!({"zone": "example.com"}),
    );
    let actions = nth_actions(&seen, 1).await.unwrap();
    let approve = button_token(&actions, "Approve Once").unwrap();
    let deny = button_token(&actions, "Deny").unwrap();
    for bad in [&token, "mast_act_short", &format!("{approve}x")] {
        let refused = h.agent(Method::POST, QUICK_DECIDE, bad, None).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    }
    let missing = h
        .client
        .post(format!("{}{QUICK_DECIDE}", h.base))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
    let decided = h.agent(Method::POST, QUICK_DECIDE, &approve, None).await;
    assert_eq!(decided.status, StatusCode::OK, "{:?}", decided.body);
    assert!(decided.body["lease_id"].is_string());
    assert_eq!(decided.body["approval"]["decision_scope"], "once");
    assert_eq!(decided.body["approval"]["status"], "approved");
    let receipt = decided.body.to_string();
    assert!(!receipt.contains("example.com"), "{receipt}");
    assert!(!receipt.contains("args") && !receipt.contains("capability"));
    let result = call.await.unwrap();
    assert_eq!(result.body["result"]["isError"], false, "{:?}", result.body);
    for spent in [&approve, &deny] {
        let replay = h.agent(Method::POST, QUICK_DECIDE, spent, None).await;
        assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
    }

    // A decision in the UI also kills the buttons.
    let call = h.spawn_call(
        path,
        &token,
        &session,
        "delete_zone",
        json!({"zone": "two.example.com"}),
    );
    let actions = nth_actions(&seen, 2).await.unwrap();
    let approval = wait_for_pending(&mut h, "dns").await;
    let decide_path = format!(
        "/api/v1/approvals/{}/decide",
        approval["id"].as_str().unwrap()
    );
    let denied = h.post(&decide_path, json!({"decision": "deny"})).await;
    assert_eq!(denied.status, StatusCode::OK, "{:?}", denied.body);
    assert_eq!(call.await.unwrap().body["result"]["isError"], true);
    let late = button_token(&actions, "Approve Once").unwrap();
    let late = h.agent(Method::POST, QUICK_DECIDE, &late, None).await;
    assert_eq!(late.status, StatusCode::UNAUTHORIZED);

    // The Vault locks after the alert went out: approving needs the password, denying
    // still works.
    let path = "/mcp/secure/dns-prod";
    let session = h.mcp_session(path, &token).await;
    let call = h.spawn_call(
        path,
        &token,
        &session,
        "delete_zone",
        json!({"zone": "three.example.com"}),
    );
    let actions = nth_actions(&seen, 3).await.unwrap();
    h.post(&format!("/api/v1/vaults/{secure}/lock"), json!({}))
        .await;
    let approve = button_token(&actions, "Approve Once").unwrap();
    let refused = h.agent(Method::POST, QUICK_DECIDE, &approve, None).await;
    assert_eq!(refused.status, StatusCode::LOCKED, "{:?}", refused.body);
    let deny = button_token(&actions, "Deny").unwrap();
    let decided = h.agent(Method::POST, QUICK_DECIDE, &deny, None).await;
    assert_eq!(decided.status, StatusCode::OK, "{:?}", decided.body);
    assert_eq!(decided.body["approval"]["status"], "denied");
    assert!(decided.body.get("lease_id").is_none());
    assert_eq!(call.await.unwrap().body["result"]["isError"], true);

    // Already locked: an Approve Once token is never minted.
    let call = h.spawn_call(
        path,
        &token,
        &session,
        "delete_zone",
        json!({"zone": "four.example.com"}),
    );
    let actions = nth_actions(&seen, 4).await.unwrap();
    assert_eq!(button_token(&actions, "Approve Once"), None);
    assert!(actions.contains("view, Unlock & Approve, "), "{actions}");
    let deny = button_token(&actions, "Deny").unwrap();
    let decided = h.agent(Method::POST, QUICK_DECIDE, &deny, None).await;
    assert_eq!(decided.status, StatusCode::OK, "{:?}", decided.body);
    call.await.unwrap();

    let audit = h.get("/api/v1/audit?limit=500").await;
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
    assert_audit_valid(&mut h).await;
}

#[tokio::test]
async fn password_change_keeps_pq_wrapped_vaults_and_revokes_other_sessions() {
    use mast_store::UserPqKeyRepo;
    const NEW_PASSWORD: &str = "an entirely new passphrase";
    const CHANGE: &str = "/api/v1/auth/change-password";
    let login = |password: &str| json!({"username": "alice", "password": password});

    let mut h = Harness::start().await;
    h.setup_alice().await;
    let mine = h.cookie.clone();
    let user_id = h.get("/api/v1/auth/me").await.body["user"]["id"]
        .as_str()
        .map(UserId::from)
        .unwrap();
    let vault = h
        .post(
            "/api/v1/vaults",
            json!({"slug": "eng", "display_name": "Eng", "lock_policy": "ram_locked"}),
        )
        .await;
    let vault = vault.body["vault"]["id"].as_str().unwrap().to_owned();
    let public_key = async |h: &Harness| {
        let key = h.state.store.get_user_pq_key(&user_id).await.unwrap();
        key.unwrap().public_key
    };
    let key_before = public_key(&h).await;
    h.cookie = None;
    let second = h.post("/api/v1/auth/login", login(PASSWORD)).await;
    assert_eq!(second.status, StatusCode::OK);
    let max_age = second.headers[SET_COOKIE].to_str().unwrap();
    assert!(max_age.contains("Max-Age=604800"), "{max_age}");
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
        .send(Method::POST, CHANGE, Some(body.clone()), false)
        .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
    h.cookie = None;
    let anonymous = h.post(CHANGE, body.clone()).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    // A session whose step-up has aged out may not change the password.
    h.cookie = mine.clone();
    set_step_up(&h, now_ms() - 3_600_000).await;
    let stale = h.post(CHANGE, body.clone()).await;
    assert_eq!(stale.body["error"]["code"], "step_up_required");
    set_step_up(&h, now_ms()).await;

    let changed = h.post(CHANGE, body).await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.body);
    assert_eq!(changed.body, json!({"changed": true}));

    assert_eq!(h.get("/api/v1/auth/me").await.status, StatusCode::OK);
    h.cookie = other;
    let revoked = h.get("/api/v1/auth/me").await;
    assert_eq!(revoked.status, StatusCode::UNAUTHORIZED);
    h.cookie = None;
    let old = h.post("/api/v1/auth/login", login(PASSWORD)).await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED);
    let new = h.post("/api/v1/auth/login", login(NEW_PASSWORD)).await;
    assert_eq!(new.status, StatusCode::OK, "{:?}", new.body);

    // Same keypair, so the Vault wrapped to it opens with the new password only.
    assert_eq!(public_key(&h).await, key_before);
    h.post(&format!("/api/v1/vaults/{vault}/lock"), json!({}))
        .await;
    let unlock = format!("/api/v1/vaults/{vault}/unlock");
    let old = h.post(&unlock, json!({"master_password": PASSWORD})).await;
    assert_eq!(old.status, StatusCode::FORBIDDEN);
    let new = h
        .post(&unlock, json!({"master_password": NEW_PASSWORD}))
        .await;
    assert_eq!(new.status, StatusCode::OK, "{:?}", new.body);
    assert_eq!(new.body["vault"]["unlocked"], true);

    let audit = h.get("/api/v1/audit?limit=200").await;
    find(&audit.body, "events", "event_type", "auth.password_changed");
    assert!(!audit.body.to_string().contains(NEW_PASSWORD));
    assert_audit_valid(&mut h).await;
}

/// Sets when the current session last stepped up.
async fn set_step_up(h: &Harness, at: i64) {
    use mast_store::UserRepo;
    let cookie = h.cookie.as_deref().unwrap();
    let hash = mast_server::auth::hash_token(cookie.trim_start_matches("mast_session="));
    let session = h.state.store.get_session_by_hash(&hash, now_ms()).await;
    let id = session.unwrap().unwrap().id;
    h.state
        .store
        .update_session_step_up(&id, at, "password")
        .await
        .unwrap();
}

#[tokio::test]
async fn v02_security_regressions_quick_action_https_and_stale_unlock() {
    // 1. Plain HTTP non-loopback ntfy server cannot enable quick actions.
    let mut h = Harness::start().await;
    let _personal = h.setup_alice().await;
    let bad_ntfy = h
        .post(
            "/api/v1/notifications/channels",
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
        .await;
    assert_eq!(
        bad_ntfy.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{:?}",
        bad_ntfy.body
    );

    // 2. Non-HTTPS non-loopback public_base_url refuses allow_quick_actions even for HTTPS ntfy.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
    let config = ServerConfig::new("http://mast.example.test".to_string());
    let state = AppState::new(store, Key256::generate(), config).unwrap();
    let server_state = state.clone();
    let server = tokio::spawn(async move {
        mast_server::serve(listener, server_state).await.unwrap();
    });
    let mut h_http = Harness {
        base,
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        cookie: None,
        state,
        _server: server,
    };
    let _ = h_http.setup_alice().await;
    let bad_public = h_http
        .post(
            "/api/v1/notifications/channels",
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
        .await;
    assert_eq!(
        bad_public.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{:?}",
        bad_public.body
    );

    // 3. A Vault key unwrapped under an old password cannot be published after password change.
    use mast_store::UserRepo;
    let vault_reply = h
        .post(
            "/api/v1/vaults",
            json!({"slug": "race-vault", "display_name": "Race Vault", "lock_policy": "ram_locked"}),
        )
        .await;
    assert_eq!(vault_reply.status, StatusCode::CREATED);
    let vault_id = VaultId::from_string(vault_reply.body["vault"]["id"].as_str().unwrap());
    let vault = h
        .state
        .store
        .get_vault_by_id(&vault_id)
        .await
        .unwrap()
        .unwrap();
    h.post(
        &format!("/api/v1/vaults/{}/lock", vault_id.as_str()),
        json!({}),
    )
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
    let changed = h
        .post(
            "/api/v1/auth/change-password",
            json!({"current_password": PASSWORD, "new_password": "new passphrase after race"}),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.body);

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
    let mut h = Harness::start().await;
    let vault_id = h.setup_alice().await;
    let services = format!("/api/v1/vaults/{vault_id}/services");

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
            "pattern {bad}: {:?}",
            bad_resp.body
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
                    "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=consent",
                    "token_url": "https://oauth2.googleapis.com/token",
                    "token_auth_method": "post"
                }
            }),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let svc_id = created.body["service"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        created.body["service"]["allowed_hosts"],
        json!(["www.googleapis.com", "*.googleapis.com"])
    );
    assert_eq!(created.body["service"]["path_prefix"], json!("/gmail/v1"));

    // PATCH with basic auth and missing client_secret is rejected.
    let bad_basic = h
        .patch(
            &format!("/api/v1/services/{svc_id}"),
            json!({
                "oauth_client": {
                    "client_id": "cid-2",
                    "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth",
                    "token_url": "https://oauth2.googleapis.com/token",
                    "token_auth_method": "basic"
                }
            }),
        )
        .await;
    assert_eq!(bad_basic.status, StatusCode::UNPROCESSABLE_ENTITY);

    // PATCH updates allowed_hosts and switches oauth_client to basic auth + issuer.
    let patched = h
        .patch(
            &format!("/api/v1/services/{svc_id}"),
            json!({
                "proxy_config": {
                    "allowed_hosts": ["gmail.googleapis.com", "*.googleapis.com"]
                },
                "oauth_client": {
                    "client_id": "cid-2",
                    "client_secret": "csec-2",
                    "scopes": ["openid"],
                    "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth?access_type=offline&prompt=consent",
                    "token_url": "https://oauth2.googleapis.com/token",
                    "issuer": "https://accounts.google.com",
                    "token_auth_method": "basic"
                }
            }),
        )
        .await;
    assert_eq!(patched.status, StatusCode::OK, "{:?}", patched.body);
    assert_eq!(
        patched.body["service"]["allowed_hosts"],
        json!(["gmail.googleapis.com", "*.googleapis.com"])
    );
    // Partial proxy_config merge preserved existing path_prefix.
    assert_eq!(patched.body["service"]["path_prefix"], json!("/gmail/v1"));

    // 3. Reverse proxy `/proxy/...` streams chunked SSE responses end-to-end.
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_url = format!("http://{}", upstream_listener.local_addr().unwrap());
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
    let upstream_task =
        tokio::spawn(async move { axum::serve(upstream_listener, upstream_app).await.unwrap() });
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
        .await;
    assert_eq!(sse_svc.status, StatusCode::CREATED, "{:?}", sse_svc.body);
    let sse_svc_id = sse_svc.body["service"]["id"].as_str().unwrap().to_owned();
    let (agent_id, token) = h.agent_with_token("sse-agent").await;
    h.grant(
        &agent_id,
        &sse_svc_id,
        json!([{"capability": "GET /events", "effect": "allow"}]),
    )
    .await;
    let mut resp = h
        .client
        .get(format!("{}/proxy/personal/sse-api/events", h.base))
        .bearer_auth(&token)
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
        .await;
    assert_eq!(multi.status, StatusCode::CREATED);
    let multi_id = multi.body["service"]["id"].as_str().unwrap().to_owned();
    assert_eq!(multi.body["service"]["has_credential"], true);
    let narrowed = h
        .patch(
            &format!("/api/v1/services/{multi_id}"),
            json!({"proxy_config": {"allowed_hosts": ["api.example.test"]}}),
        )
        .await;
    assert_eq!(narrowed.status, StatusCode::OK);
    assert_eq!(narrowed.body["service"]["has_credential"], true);
    let expanded = h
        .patch(
            &format!("/api/v1/services/{multi_id}"),
            json!({"proxy_config": {"allowed_hosts": ["api.example.test", "attacker.example.test"]}}),
        )
        .await;
    assert_eq!(expanded.status, StatusCode::OK);
    assert_eq!(expanded.body["service"]["has_credential"], false);

    upstream_task.abort();
}

// ---------------------------------------------------------------------------
// Exact arguments of Approval Requests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn approvers_see_the_exact_arguments_until_the_request_expires() {
    use mast_store::{ApprovalRepo, AuditRepo};
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let vault_id = h.setup_alice().await;
    let (bob, bob_id, _) = h.invite_user("bob", BOB_PASSWORD).await;
    let (carol, carol_id, _) = h.invite_user("carol", CAROL_PASSWORD).await;
    let (dave, _, _) = h.invite_user("dave", "dave's own account password").await;
    for (user_id, role) in [(&bob_id, "editor"), (&carol_id, "member")] {
        let added = h
            .post(
                &format!("/api/v1/vaults/{vault_id}/members"),
                json!({"user_id": user_id, "role": role}),
            )
            .await;
        assert_eq!(added.status, StatusCode::CREATED, "{:?}", added.body);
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
    let call = h.spawn_call(path, &token, &session, "create_dns_record", args.clone());

    let listed = wait_for_pending(&mut h, "dns").await;
    let detail_path = format!("/api/v1/approvals/{}", listed["id"].as_str().unwrap());
    h.cookie = bob;
    let detail = h.get(&detail_path).await.body["approval"].clone();
    let warnings = json!(["1 right-to-left override", "8 consecutive blank lines"]);
    for approval in [&listed, &detail] {
        assert_eq!(approval["call_args"], args);
        assert_eq!(
            approval["call_args_canonical_json"],
            canonical_call_json_string(&args)
        );
        assert_eq!(approval["integrity_error"], false);
        assert_eq!(approval["full_args_available"], true);
        assert_eq!(approval["args_warnings"]["has_warnings"], true);
        assert_eq!(approval["args_warnings"]["summary"], warnings);
        let scrubbed = approval["sanitized_args"].to_string();
        assert!(!scrubbed.contains(TAIL), "{scrubbed}");
        assert!(!scrubbed.contains("not-shown-in-history"), "{scrubbed}");
    }

    // Nor are they kept by a browser or a proxy.
    for path in [detail_path.as_str(), "/api/v1/approvals"] {
        let reply = h.get(path).await;
        assert_eq!(reply.headers[CACHE_CONTROL], "private, no-store");
    }
    // The badge and the history do not need them.
    let light = h.get("/api/v1/approvals?status=pending&view=summary").await;
    assert_eq!(light.body["approvals"][0]["id"], listed["id"]);
    assert_eq!(light.body["approvals"][0]["call_args"], Value::Null);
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
        let list = h.get("/api/v1/approvals").await;
        assert!(!list.body.to_string().contains(TAIL));
    }

    let login = json!({"username": "alice", "password": PASSWORD});
    assert_eq!(
        h.post("/api/v1/auth/login", login).await.status,
        StatusCode::OK
    );
    let decided = h
        .post(
            &format!("{detail_path}/decide"),
            json!({"decision": "deny"}),
        )
        .await;
    assert_eq!(decided.status, StatusCode::OK, "{:?}", decided.body);
    assert_eq!(decided.body["approval"]["call_args"], args);
    assert_eq!(decided.headers[CACHE_CONTROL], "private, no-store");
    assert_eq!(call.await.unwrap().body["result"]["isError"], true);

    // Lists leave decided requests light, while the request itself still shows everything.
    let list = h.get("/api/v1/approvals").await.body["approvals"].clone();
    assert_eq!(list[0]["status"], "denied");
    assert_eq!(list[0]["call_args"], Value::Null);
    assert_eq!(list[0]["full_args_available"], true);
    let detail = h.get(&detail_path).await.body["approval"].clone();
    assert_eq!(detail["call_args"], args);

    let store = &h.state.store;
    let expires_at = detail["expires_at"].as_i64().unwrap();
    assert_eq!(store.purge_expired_full_args(expires_at).await.unwrap(), 1);
    let events = store.list_all_audit_events_ordered().await.unwrap();
    let audit = serde_json::to_string(&events).unwrap();
    assert!(!audit.contains(TAIL) && !audit.contains("not-shown-in-history"));
    let purged = h.get(&detail_path).await.body["approval"].clone();
    for field in ["call_args", "call_args_canonical_json", "args_warnings"] {
        assert_eq!(purged[field], Value::Null, "{field}");
    }
    assert_eq!(purged["full_args_available"], false);
    assert_eq!(purged["sanitized_args"], detail["sanitized_args"]);
}

/// One Vault with a Service and a Grant to seed requests for, locked with a password.
async fn approvals_fixture() -> (Harness, Target) {
    let mut h = Harness::start().await;
    h.setup_alice().await;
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
        let shown = h.get(&format!("/api/v1/approvals/{}", expired.id)).await;
        let approval = &shown.body["approval"];
        assert_eq!(approval["full_args_available"], false);
        assert_eq!(approval["args_warnings"], Value::Null);
        assert!(!shown.body.to_string().contains("SENTINEL"));
    }
    let list = h.get("/api/v1/approvals").await;
    assert_eq!(list.body["approvals"].as_array().unwrap().len(), 2);
    assert!(!list.body.to_string().contains("SENTINEL"));
    let expired = h.get("/api/v1/approvals?status=expired").await;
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
    let list = h.get("/api/v1/approvals?status=pending").await;
    assert_eq!(list.status, StatusCode::OK);
    let find = |id: &ApprovalRequestId| find(&list.body, "approvals", "id", id.as_str()).clone();
    assert_eq!(find(&good.id)["call_args"], json!({"zone": "good"}));
    assert_eq!(
        h.get("/api/v1/approvals?status=denied").await.body["approvals"],
        json!([])
    );

    for (request, integrity_error) in [(&bare, false), (&swapped, true)] {
        let path = format!("/api/v1/approvals/{}", request.id);
        let detail = h.get(&path).await;
        assert_eq!(detail.status, StatusCode::OK);
        for approval in [&detail.body["approval"], &find(&request.id)] {
            assert_eq!(approval["integrity_error"], integrity_error);
            assert_eq!(approval["full_args_available"], false);
            for field in ["call_args", "call_args_canonical_json", "args_warnings"] {
                assert_eq!(approval[field], Value::Null, "{field}");
            }
            assert!(!approval.to_string().contains("swapped"));
        }
        let refused = h
            .post(&format!("{path}/decide"), approve_with_password())
            .await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{:?}", refused.body);
        assert_eq!(refused.body["error"]["code"], "conflict");

        // Not even with a notification button made for it.
        let token = quick_token(&h, request, QuickDecisionAction::ApproveOnce).await;
        let refused = h.agent(Method::POST, QUICK_DECIDE, &token, None).await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{:?}", refused.body);

        let denied = h
            .post(&format!("{path}/decide"), json!({"decision": "deny"}))
            .await;
        assert_eq!(denied.status, StatusCode::OK, "{:?}", denied.body);
        assert_eq!(denied.body["approval"]["status"], "denied");
    }
    let approved = h
        .post(
            &format!("/api/v1/approvals/{}/decide", good.id),
            approve_with_password(),
        )
        .await;
    assert_eq!(approved.status, StatusCode::OK, "{:?}", approved.body);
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
    let unlock = format!("/api/v1/vaults/{}/unlock", target.0);
    let unlocked = h.post(&unlock, json!({"master_password": PASSWORD})).await;
    assert_eq!(unlocked.status, StatusCode::OK, "{:?}", unlocked.body);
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
        let decided = h.agent(Method::POST, QUICK_DECIDE, &token, None).await;
        assert_eq!(decided.status, StatusCode::OK, "{:?}", decided.body);
        assert_eq!(decided.body["approval"]["status"], status);
        assert_eq!(decided.body["approval"]["id"], request.id.as_str());
        assert_eq!(decided.body["lease_id"].is_string(), status == "approved");
        let receipt = decided.body.to_string();
        for leak in ["SENTINEL", "xxx", "args", "capability", "create_dns_record"] {
            assert!(!receipt.contains(leak), "{receipt}");
        }
    }
}

#[tokio::test]
async fn a_vault_locked_by_hand_after_the_alert_is_not_approved_by_its_button() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let personal = h.setup_alice().await;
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
    let created = h
        .post(
            "/api/v1/notifications/channels",
            json!({"kind": "ntfy", "display_name": "Phone", "config": config}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);

    let path = "/mcp/personal/dns";
    let session = h.mcp_session(path, &token).await;
    let args = json!({"zone": "example.com"});
    let call = h.spawn_call(path, &token, &session, "delete_zone", args.clone());
    let actions = nth_actions(&seen, 0).await.unwrap();
    let approve = button_token(&actions, "Approve Once").unwrap();
    let lock = format!("/api/v1/vaults/{personal}/lock");
    let locked = h.post(&lock, json!({})).await;
    assert_eq!(locked.body["vault"]["unlocked"], false);
    assert_eq!(locked.body["vault"]["lock_policy"], "auto_unlock");

    let refused = h.agent(Method::POST, QUICK_DECIDE, &approve, None).await;
    assert_eq!(refused.status, StatusCode::LOCKED, "{:?}", refused.body);
    let approval = wait_for_pending(&mut h, "dns").await;
    assert_eq!(approval["vault_locked"], true);
    assert_eq!(approval["vault_lock_policy"], "auto_unlock");
    let decide = format!(
        "/api/v1/approvals/{}/decide",
        approval["id"].as_str().unwrap()
    );
    let refused = h.post(&decide, json!({"decision": "approve_once"})).await;
    assert_eq!(refused.status, StatusCode::LOCKED, "{:?}", refused.body);

    // Locked before the alert: there is no such button to begin with.
    let other = h.spawn_call(
        path,
        &token,
        &session,
        "delete_zone",
        json!({"zone": "other.example.com"}),
    );
    let actions = nth_actions(&seen, 1).await.unwrap();
    assert_eq!(button_token(&actions, "Approve Once"), None);
    let deny = button_token(&actions, "Deny").unwrap();
    let denied = h.agent(Method::POST, QUICK_DECIDE, &deny, None).await;
    assert_eq!(denied.status, StatusCode::OK, "{:?}", denied.body);
    other.await.unwrap();

    // Unlocking first makes it an ordinary approval.
    let unlock = format!("/api/v1/vaults/{personal}/unlock");
    assert_eq!(h.post(&unlock, json!({})).await.status, StatusCode::OK);
    let approved = h.post(&decide, json!({"decision": "approve_once"})).await;
    assert_eq!(approved.status, StatusCode::OK, "{:?}", approved.body);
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
    let list = h.get("/api/v1/approvals?status=pending").await;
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
    let last = h.get(&format!("/api/v1/approvals/{}", ids[3])).await;
    assert_eq!(last.body["approval"]["call_args"]["i"], 0);

    let page = h.get("/api/v1/approvals?view=summary&limit=3").await;
    assert_eq!(page.body["approvals"].as_array().unwrap().len(), 3);
    assert_eq!(page.body["next_before"], ids[2].as_str());
    let rest = h
        .get(&format!(
            "/api/v1/approvals?view=summary&limit=3&before={}",
            ids[2]
        ))
        .await;
    assert_eq!(rest.body["approvals"][0]["id"], ids[3].as_str());
    assert_eq!(rest.body["next_before"], Value::Null);
    let unknown = h.get("/api/v1/approvals?view=everything").await;
    assert_eq!(unknown.status, StatusCode::UNPROCESSABLE_ENTITY);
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, seen)
}

/// Text that looks like a credential is what an approver most needs to see, and what must be
/// kept or sent nowhere else.
#[tokio::test]
async fn credential_like_text_is_shown_to_approvers_and_to_nobody_else() {
    use mast_store::AuditRepo;
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let vault_id = h.setup_alice().await;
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
    let created = h
        .post(
            "/api/v1/notifications/channels",
            json!({"kind": "ntfy", "display_name": "Phone", "config": config}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);

    let args = json!({
        "zone": "example.com",
        "type": "TXT",
        "name": "Bearer abc-in-name",
        "content": "Hi, use this header:\nAuthorization: Bearer abc-in-content",
        "headers": {"Authorization": "Bearer abc-in-header"},
    });
    let path = "/mcp/personal/dns";
    let session = h.mcp_session(path, &token).await;
    let call = h.spawn_call(path, &token, &session, "create_dns_record", args.clone());
    let listed = wait_for_pending(&mut h, "dns").await;

    // In full for the approver, character for character.
    let detail_path = format!("/api/v1/approvals/{}", listed["id"].as_str().unwrap());
    let detail = h.get(&detail_path).await.body["approval"].clone();
    assert_eq!(detail["call_args"], args);
    let canonical = detail["call_args_canonical_json"].as_str().unwrap();
    assert_eq!(canonical, canonical_call_json_string(&args));
    assert_eq!(canonical.matches("Bearer abc").count(), 3);

    // Masked in the summary that is kept.
    let summary = &detail["sanitized_args"];
    assert_eq!(summary["zone"], "example.com");
    assert_eq!(summary["type"], "[string: 3 chars]");
    assert_eq!(summary["name"], "[REDACTED]");
    assert_eq!(summary["content"], "[REDACTED]");
    assert_eq!(summary["headers"], "[object: 1 key]");

    // Masked in the alert, which therefore offers no one-tap approval.
    for _ in 0..200 {
        if !seen.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let (actions, text) = seen.lock().unwrap()[0].clone();
    assert!(!text.contains("abc-in"), "{text}");
    assert!(!text.contains("Bearer"), "{text}");
    assert!(text.contains("[REDACTED]"), "{text}");
    assert!(text.contains("[Preview truncated"), "{text}");
    assert_eq!(button_token(&actions, "Approve Once"), None);
    assert!(button_token(&actions, "Deny").is_some());

    // And in every Audit Event, including the one of the call that was then made.
    let decided = h
        .post(
            &format!("{detail_path}/decide"),
            json!({"decision": "approve_once"}),
        )
        .await;
    assert_eq!(decided.status, StatusCode::OK, "{:?}", decided.body);
    assert_eq!(call.await.unwrap().body["result"]["isError"], false);
    let events = h.state.store.list_all_audit_events_ordered().await.unwrap();
    assert!(events.iter().any(|e| e.event_type == "approval.requested"));
    let made = events.iter().find(|e| e.event_type == "mcp.tool_call");
    let made: Value = serde_json::from_str(&made.unwrap().sanitized_meta_json).unwrap();
    assert_eq!(made["arguments"], *summary);
    let audit = serde_json::to_string(&events).unwrap();
    assert!(!audit.contains("abc-in"), "{audit}");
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
    let mut h = Harness::with_store(store).await;
    let vault_id = h.setup_alice().await;
    let created = h
        .post(
            &format!("/api/v1/vaults/{vault_id}/services"),
            json!({
                "slug": "docs", "display_name": "Docs", "service_kind": "mcp_remote",
                "upstream_url": "https://mcp.example.test/mcp", "auth_mode": "none",
            }),
        )
        .await;
    let service_id = created.body["service"]["id"].as_str().unwrap().to_owned();
    let (agent_id, token) = h.agent_with_token("laptop").await;
    h.grant(
        &agent_id,
        &service_id,
        json!([{"capability": "resource:**", "effect": "ask"}]),
    )
    .await;

    // A real `resources/read`, held until it is denied.
    let call = {
        let (client, url) = (h.client.clone(), format!("{}/mcp/personal/docs", h.base));
        tokio::spawn(async move {
            let request = client
                .post(url)
                .header("Accept", "application/json, text/event-stream")
                .bearer_auth(token)
                .json(&rpc(7, "resources/read", json!({ "uri": URI })));
            to_reply(request.send().await.unwrap()).await
        })
    };
    let live = wait_for_pending(&mut h, "docs").await;
    let id = live["id"].as_str().unwrap().to_owned();
    let detail_path = format!("/api/v1/approvals/{id}");
    // Exact where the arguments are shown, and nowhere else.
    let detail = h.get(&detail_path).await.body["approval"].clone();
    for approval in [&live, &detail] {
        assert_eq!(approval["capability"], format!("resource:{URI}"));
        assert_eq!(approval["call_args"], json!({ "uri": URI }));
    }
    let summaries = h.get("/api/v1/approvals?status=pending&view=summary").await;
    assert_eq!(summaries.body["approvals"][0]["capability"], SAFE);
    assert!(!summaries.body.to_string().contains(MARKER));

    let denied = h
        .post(
            &format!("{detail_path}/decide"),
            json!({"decision": "deny"}),
        )
        .await;
    assert_eq!(denied.status, StatusCode::OK, "{:?}", denied.body);
    call.await.unwrap();
    // The history lists it, but does not say what it was.
    let history = h.get("/api/v1/approvals").await;
    assert_eq!(history.body["approvals"][0]["capability"], SAFE);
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
            let shown = h.get(&format!("/api/v1/approvals/{id}")).await;
            assert_eq!(shown.body["approval"]["capability"], SAFE);
            assert_eq!(shown.body["approval"]["full_args_available"], false);
            let summary = json!({ "uri": format!("[string: {} chars]", length) });
            assert_eq!(shown.body["approval"]["sanitized_args"], summary);
            let body = shown.body.to_string();
            for gone in [MARKER, "legacy_uri_marker_7x9q", "report.pdf"] {
                assert!(!body.contains(gone), "{body}");
            }
        }
        let all = h.get("/api/v1/approvals").await.body.to_string();
        for gone in [MARKER, "legacy_uri_marker_7x9q", "report.pdf"] {
            assert!(!all.contains(gone), "{all}");
        }
    }
    let shown = h.get(&detail_path).await;
    assert_eq!(shown.body["approval"]["capability"], SAFE);

    // Neither the rows, nor any Audit Event, nor anything else in the database has it.
    let store = &h.state.store;
    let row = store.get_approval_request(&id.as_str().into()).await;
    let row = row.unwrap().unwrap();
    assert_eq!(row.capability, SAFE);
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
    let list = h.get("/api/v1/approvals?status=pending").await;
    let fields = |field: &str| -> Vec<bool> {
        let approvals = list.body["approvals"].as_array().unwrap();
        approvals.iter().map(|a| a[field] == true).collect()
    };
    assert_eq!(fields("integrity_error"), [true, false, false]);
    assert_eq!(fields("full_args_available"), [false, true, true]);
    let rest = h.get(&format!("/api/v1/approvals/{}", ids[0])).await;
    assert_eq!(rest.body["approval"]["call_args"], json!({ "i": 0 }));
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
    let first = h.get("/api/v1/approvals?status=pending&view=summary").await;
    assert_eq!(first.body["approvals"].as_array().unwrap().len(), 200);
    assert_eq!(first.body["total_pending"], 201);
    // Of one that is not on this page.
    assert_eq!(first.body["earliest_pending_expires_at"], soonest);
    let before = first.body["next_before"].as_str().unwrap();
    let path = format!("/api/v1/approvals?status=pending&view=summary&before={before}");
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
    let list = h.get("/api/v1/approvals?view=summary").await;
    assert_eq!(
        list.body["approvals"][0]["capability"],
        "resource:https:[redacted]"
    );
    assert!(list.body.to_string().len() < 5 * 1_500);
}
