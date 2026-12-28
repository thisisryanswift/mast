//! End-to-end tests through the live Axum router over real HTTP: management API,
//! WebAuthn start, vault lock lifecycle, PQ Recovery Kits, upstream OAuth 2.1
//! (DCR + PKCE via callback and paste-redirect), MCP gateway policy enforcement,
//! hybrid JIT approvals with ntfy alerts, Unlock + Approve, audit verification,
//! and embedded SPA serving.

use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use mast_core::{SecretString, now_ms};
use mast_crypto::{Key256, PqRecoveryKeypair, unseal_recovery_kit};
use mast_server::demo::DemoServers;
use mast_server::{AppState, ServerConfig};
use mast_store::{SqliteStore, UserRepo};
use reqwest::header::{COOKIE, LOCATION, SET_COOKIE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery staple";
const VAULT_PASSWORD: &str = "vault master password 42";

struct Harness {
    base: String,
    client: reqwest::Client,
    cookie: Option<String>,
    state: AppState,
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
        config.jit_hold = Duration::from_secs(20);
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
        let status = response.status();
        let headers = response.headers().clone();
        if let Some(cookie) = headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with("mast_session="))
        {
            let pair = cookie.split(';').next().unwrap().to_owned();
            self.cookie = (pair != "mast_session=").then_some(pair);
        }
        let text = response.text().await.unwrap();
        let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
        Reply {
            status,
            headers,
            body,
        }
    }

    async fn get(&mut self, path: &str) -> Reply {
        self.send(Method::GET, path, None, false).await
    }

    async fn post(&mut self, path: &str, body: Value) -> Reply {
        self.send(Method::POST, path, Some(body), true).await
    }

    async fn setup(&mut self) -> Value {
        let reply = self
            .post(
                "/api/v1/auth/setup",
                json!({"username": "admin", "display_name": "Admin", "password": PASSWORD}),
            )
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.body);
        reply.body
    }

    async fn step_up(&mut self) {
        let reply = self
            .post(
                "/api/v1/auth/step-up/password",
                json!({"password": PASSWORD}),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    }

    /// Ages the current session's step-up so step-up enforcement can be observed.
    async fn expire_step_up(&self) {
        let token = self
            .cookie
            .as_ref()
            .unwrap()
            .trim_start_matches("mast_session=");
        let hash = mast_server::auth::hash_token(token);
        let session = self
            .state
            .store
            .get_session_by_hash(&hash, now_ms())
            .await
            .unwrap()
            .unwrap();
        self.state
            .store
            .update_session_step_up(&session.id, now_ms() - 3_600_000, "password")
            .await
            .unwrap();
    }

    async fn mcp(
        &self,
        path: &str,
        token: Option<&str>,
        body: Value,
        session: Option<&str>,
    ) -> Reply {
        let mut request = self
            .client
            .post(format!("{}{path}", self.base))
            .header("Accept", "application/json, text/event-stream")
            .json(&body);
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        if let Some(session) = session {
            request = request.header("mcp-session-id", session);
        }
        let response = request.send().await.unwrap();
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

/// Follows the demo authorize URL with auto-approve and returns the redirect target.
async fn authorize(client: &reqwest::Client, authorize_url: &str) -> String {
    let response = client
        .get(format!("{authorize_url}&auto_approve=1"))
        .send()
        .await
        .unwrap();
    assert!(
        response.status().is_redirection(),
        "authorize returned {}",
        response.status()
    );
    response.headers()[LOCATION].to_str().unwrap().to_owned()
}

#[tokio::test]
async fn http_api_lifecycle_auth_csrf_step_up_vaults_and_recovery() {
    let mut h = Harness::start().await;

    let health = h.get("/api/v1/health").await;
    assert_eq!(health.status, StatusCode::OK);
    assert_eq!(health.body["status"], "ok");
    assert_eq!(health.body["pq_tls_enabled"], true);

    let status = h.get("/api/v1/auth/status").await;
    assert_eq!(status.body["initialized"], false);
    assert_eq!(status.body["authenticated"], false);

    // CSRF: mutating requests need X-MAST-CSRF, and a same-origin Origin when present.
    let no_csrf = h
        .send(
            Method::POST,
            "/api/v1/auth/setup",
            Some(json!({"username": "admin", "display_name": "Admin", "password": PASSWORD})),
            false,
        )
        .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(no_csrf.body["error"]["code"], "forbidden");
    let cross_origin = h
        .client
        .post(format!("{}/api/v1/auth/setup", h.base))
        .header("X-MAST-CSRF", "1")
        .header("Origin", "https://evil.example")
        .json(&json!({"username": "admin", "display_name": "Admin", "password": PASSWORD}))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_origin.status(), StatusCode::FORBIDDEN);

    let setup = h.setup().await;
    assert_eq!(setup["user"]["role"], "admin");
    assert_eq!(setup["default_vault"]["slug"], "personal");
    assert_eq!(setup["default_vault"]["lock_policy"], "auto_unlock");
    assert_eq!(setup["default_vault"]["unlocked"], true);
    let again = h
        .post(
            "/api/v1/auth/setup",
            json!({"username": "other", "display_name": "Other", "password": PASSWORD}),
        )
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);

    // Sessions: logout clears the cookie; bad passwords fail closed.
    assert_eq!(
        h.post("/api/v1/auth/logout", json!({})).await.status,
        StatusCode::NO_CONTENT
    );
    assert!(h.cookie.is_none());
    let me = h.get("/api/v1/auth/me").await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
    assert_eq!(me.body["error"]["code"], "unauthorized");
    let bad = h
        .post(
            "/api/v1/auth/login",
            json!({"username": "admin", "password": "wrong password"}),
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    let login = h
        .post(
            "/api/v1/auth/login",
            json!({"username": "admin", "password": PASSWORD}),
        )
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
    assert!(login.body["step_up_valid_until"].as_i64().unwrap() > now_ms());
    let me = h.get("/api/v1/auth/me").await;
    assert_eq!(me.body["user"]["username"], "admin");

    // Step-up enforcement on sensitive operations.
    h.expire_step_up().await;
    let create = json!({"slug": "work", "display_name": "Work", "lock_policy": "auto_unlock"});
    let denied = h.post("/api/v1/vaults", create.clone()).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert_eq!(denied.body["error"]["code"], "step_up_required");
    let wrong = h
        .post(
            "/api/v1/auth/step-up/password",
            json!({"password": "nope nope"}),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::FORBIDDEN);
    h.step_up().await;

    // Passkey registration start returns WebAuthn creation options for this RP.
    let passkey = h
        .post(
            "/api/v1/auth/passkeys/register/start",
            json!({"label": "Laptop"}),
        )
        .await;
    assert_eq!(passkey.status, StatusCode::OK, "{:?}", passkey.body);
    assert!(passkey.body["challenge_id"].as_str().unwrap().len() >= 32);
    assert!(passkey.body["publicKey"]["challenge"].is_string());
    assert_eq!(passkey.body["publicKey"]["rp"]["id"], "localhost");
    let bogus = h
        .post(
            "/api/v1/auth/passkeys/register/finish",
            json!({"challenge_id": "unknown", "label": "x", "credential": {"id": "AAAA", "rawId": "AAAA", "type": "public-key", "response": {"clientDataJSON": "", "attestationObject": ""}, "extensions": {}}}),
        )
        .await;
    assert_eq!(bogus.status, StatusCode::UNAUTHORIZED);

    // Vault creation for both lock policies.
    let work = h.post("/api/v1/vaults", create).await;
    assert_eq!(work.status, StatusCode::CREATED, "{:?}", work.body);
    assert_eq!(work.body["vault"]["unlocked"], true);
    let missing_pw = h
        .post(
            "/api/v1/vaults",
            json!({"slug": "secure", "display_name": "Secure", "lock_policy": "ram_locked", "master_password": "short"}),
        )
        .await;
    // A too-short master password is rejected. (Omitting it entirely is allowed once
    // the creator has a per-User PQ key: the Vault is PQ-wrapped to them, ADR-0006.)
    assert_eq!(missing_pw.status, StatusCode::UNPROCESSABLE_ENTITY);
    let secure = h
        .post(
            "/api/v1/vaults",
            json!({"slug": "secure", "display_name": "Secure", "lock_policy": "ram_locked", "master_password": VAULT_PASSWORD}),
        )
        .await;
    assert_eq!(secure.status, StatusCode::CREATED, "{:?}", secure.body);
    let secure_id = secure.body["vault"]["id"].as_str().unwrap().to_owned();
    let work_id = work.body["vault"]["id"].as_str().unwrap().to_owned();
    let listed = h.get("/api/v1/vaults").await;
    assert_eq!(listed.body["vaults"].as_array().unwrap().len(), 3);

    // Lock / Unlock / Panic Lock.
    let locked = h
        .post(&format!("/api/v1/vaults/{secure_id}/lock"), json!({}))
        .await;
    assert_eq!(locked.body["vault"]["unlocked"], false);
    let kit_locked = h
        .post(
            &format!("/api/v1/vaults/{secure_id}/recovery-kit"),
            json!({}),
        )
        .await;
    assert_eq!(kit_locked.status, StatusCode::LOCKED);
    assert_eq!(kit_locked.body["error"]["code"], "vault_locked");
    let bad_unlock = h
        .post(
            &format!("/api/v1/vaults/{secure_id}/unlock"),
            json!({"master_password": "not the password"}),
        )
        .await;
    assert_eq!(bad_unlock.status, StatusCode::FORBIDDEN);
    let unlocked = h
        .post(
            &format!("/api/v1/vaults/{secure_id}/unlock"),
            json!({"master_password": VAULT_PASSWORD}),
        )
        .await;
    assert_eq!(
        unlocked.body["vault"]["unlocked"], true,
        "{:?}",
        unlocked.body
    );
    let panic = h.post("/api/v1/vaults/panic-lock", json!({})).await;
    assert_eq!(panic.body["locked_vault_ids"], json!([secure_id]));
    let listed = h.get("/api/v1/vaults").await;
    for vault in listed.body["vaults"].as_array().unwrap() {
        assert_eq!(
            vault["unlocked"],
            vault["lock_policy"] == "auto_unlock",
            "{vault}"
        );
    }
    h.post(&format!("/api/v1/vaults/{work_id}/lock"), json!({}))
        .await;
    let host_unlock = h
        .post(&format!("/api/v1/vaults/{work_id}/unlock"), json!({}))
        .await;
    assert_eq!(host_unlock.body["vault"]["unlocked"], true);
    h.post(
        &format!("/api/v1/vaults/{secure_id}/unlock"),
        json!({"master_password": VAULT_PASSWORD}),
    )
    .await;

    // Hybrid ML-KEM-768 + X25519 Recovery Kit: generated keypair, then offline unseal.
    let kit = h
        .post(
            &format!("/api/v1/vaults/{secure_id}/recovery-kit"),
            json!({}),
        )
        .await;
    assert_eq!(kit.status, StatusCode::OK, "{:?}", kit.body);
    assert_eq!(kit.body["suite_id"], "mlkem768-x25519-xchacha20poly1305-v1");
    let secret = SecretString::new(kit.body["recovery_secret_key"].as_str().unwrap());
    let recovered =
        unseal_recovery_kit(kit.body["armored_kit"].as_str().unwrap(), &secret).unwrap();
    assert_eq!(recovered.vault_id.as_str(), secure_id);
    let live = h.state.keyring.get(&recovered.vault_id).unwrap();
    assert_eq!(live.as_bytes(), recovered.vault_key.as_bytes());
    // Caller-supplied recipient: no secret key is ever returned.
    let keypair = PqRecoveryKeypair::generate();
    let kit = h
        .post(
            &format!("/api/v1/vaults/{work_id}/recovery-kit"),
            json!({"recipient_public_key": keypair.public_key}),
        )
        .await;
    assert!(kit.body.get("recovery_secret_key").is_none());
    let recovered = unseal_recovery_kit(
        kit.body["armored_kit"].as_str().unwrap(),
        &keypair.secret_key,
    )
    .unwrap();
    assert_eq!(recovered.vault_id.as_str(), work_id);

    let verify = h.post("/api/v1/audit/verify", json!({})).await;
    assert_eq!(verify.body["valid"], true, "{:?}", verify.body);
    let audit = h.get("/api/v1/audit?limit=200").await;
    let types: Vec<&str> = audit.body["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["event_type"].as_str())
        .collect();
    for expected in [
        "auth.setup",
        "auth.denied",
        "vault.created",
        "vault.locked",
        "vault.unlock_failed",
        "vault.panic_lock",
        "vault.recovery_kit_exported",
    ] {
        assert!(types.contains(&expected), "missing {expected} in {types:?}");
    }
}

#[tokio::test]
async fn mcp_oauth_policy_jit_and_unlock_approve_end_to_end() {
    let mut h = Harness::start().await;
    let demo = DemoServers::start(
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
    )
    .await
    .unwrap();
    let setup = h.setup().await;
    let personal_id = setup["default_vault"]["id"].as_str().unwrap().to_owned();

    // 1. Streamable HTTP service enrolled with OAuth 2.1 DCR + PKCE via /oauth/callback.
    let dns = h
        .post(
            &format!("/api/v1/vaults/{personal_id}/services"),
            json!({
                "slug": "dns", "display_name": "Demo DNS", "service_kind": "mcp_remote",
                "upstream_url": demo.upstream.mcp_url(), "mcp_transport": "streamable_http",
                "auth_mode": "oauth21", "audit_redaction_mode": "truncated_scrubbed"
            }),
        )
        .await;
    assert_eq!(dns.status, StatusCode::CREATED, "{:?}", dns.body);
    assert_eq!(dns.body["service"]["has_credential"], false);
    assert_eq!(
        dns.body["service"]["mcp_endpoint_path"],
        "/mcp/personal/dns"
    );
    let dns_id = dns.body["service"]["id"].as_str().unwrap().to_owned();
    let start = h
        .post(
            &format!("/api/v1/services/{dns_id}/oauth/start"),
            json!({"callback_mode": "server_callback"}),
        )
        .await;
    assert_eq!(start.status, StatusCode::OK, "{:?}", start.body);
    assert_eq!(start.body["callback_mode"], "server_callback");
    assert_eq!(
        start.body["redirect_uri"],
        format!("{}/oauth/callback", h.base)
    );
    let callback = authorize(&h.client, start.body["authorize_url"].as_str().unwrap()).await;
    assert!(
        callback.starts_with(&format!("{}/oauth/callback?", h.base)),
        "{callback}"
    );
    let done = h.client.get(&callback).send().await.unwrap();
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        done.headers()[LOCATION].to_str().unwrap(),
        "/vaults/personal/services?oauth=connected&service=dns"
    );
    let service = h.get(&format!("/api/v1/services/{dns_id}")).await;
    assert_eq!(service.body["service"]["has_credential"], true);
    assert_eq!(
        service.body["service"]["discovered_tools"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    let sync = h
        .post(&format!("/api/v1/services/{dns_id}/tools/sync"), json!({}))
        .await;
    assert_eq!(sync.status, StatusCode::OK, "{:?}", sync.body);
    assert_eq!(sync.body["tools"].as_array().unwrap().len(), 4);
    assert!(
        !sync.body.to_string().contains("demo_at_"),
        "raw upstream token leaked"
    );

    // 2. RAM-Locked vault service enrolled via paste-redirect.
    let secure = h
        .post(
            "/api/v1/vaults",
            json!({"slug": "secure", "display_name": "Secure", "lock_policy": "ram_locked", "master_password": VAULT_PASSWORD}),
        )
        .await;
    let secure_id = secure.body["vault"]["id"].as_str().unwrap().to_owned();
    let locked_dns = h
        .post(
            &format!("/api/v1/vaults/{secure_id}/services"),
            json!({
                "slug": "dns-prod", "display_name": "Prod DNS", "service_kind": "mcp_remote",
                "upstream_url": demo.upstream.mcp_url(), "mcp_transport": "streamable_http", "auth_mode": "oauth21"
            }),
        )
        .await;
    let locked_dns_id = locked_dns.body["service"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let start = h
        .post(
            &format!("/api/v1/services/{locked_dns_id}/oauth/start"),
            json!({"callback_mode": "paste_redirect", "custom_redirect_uri": "http://127.0.0.1:4545/callback"}),
        )
        .await;
    assert_eq!(start.status, StatusCode::OK, "{:?}", start.body);
    let redirect = authorize(&h.client, start.body["authorize_url"].as_str().unwrap()).await;
    assert!(
        redirect.starts_with("http://127.0.0.1:4545/callback?"),
        "{redirect}"
    );
    let pasted = h
        .post(
            &format!("/api/v1/services/{locked_dns_id}/oauth/paste-redirect"),
            json!({"state": start.body["state"], "pasted_redirect_url": redirect}),
        )
        .await;
    assert_eq!(pasted.status, StatusCode::OK, "{:?}", pasted.body);
    assert_eq!(pasted.body["oauth_connected"], true);
    assert_eq!(pasted.body["tools_discovered"], 4);

    // 3. Legacy SSE service (callback enrollment) for the SSE proxy path.
    let legacy = h
        .post(
            &format!("/api/v1/vaults/{personal_id}/services"),
            json!({
                "slug": "dns-legacy", "display_name": "Legacy DNS", "service_kind": "mcp_remote",
                "upstream_url": demo.upstream.sse_url(), "mcp_transport": "legacy_sse", "auth_mode": "oauth21"
            }),
        )
        .await;
    let legacy_id = legacy.body["service"]["id"].as_str().unwrap().to_owned();
    let start = h
        .post(
            &format!("/api/v1/services/{legacy_id}/oauth/start"),
            json!({"callback_mode": "server_callback"}),
        )
        .await;
    let callback = authorize(&h.client, start.body["authorize_url"].as_str().unwrap()).await;
    assert_eq!(
        h.client.get(&callback).send().await.unwrap().status(),
        StatusCode::SEE_OTHER
    );
    let service = h.get(&format!("/api/v1/services/{legacy_id}")).await;
    assert_eq!(
        service.body["service"]["discovered_tools"]
            .as_array()
            .unwrap()
            .len(),
        4,
        "{:?}",
        service.body
    );

    // 4. Agent, opaque Bearer token, Grants with 3-state Policy Rules, ntfy channel.
    let agent = h
        .post(
            "/api/v1/agents",
            json!({"slug": "laptop", "display_name": "Laptop"}),
        )
        .await;
    assert_eq!(agent.status, StatusCode::CREATED);
    let agent_id = agent.body["agent"]["id"].as_str().unwrap().to_owned();
    let minted = h
        .post(
            &format!("/api/v1/agents/{agent_id}/tokens"),
            json!({"label": "cli"}),
        )
        .await;
    assert_eq!(minted.status, StatusCode::CREATED, "{:?}", minted.body);
    let token = minted.body["plaintext_token"].as_str().unwrap().to_owned();
    assert!(token.starts_with("mast_ag_"));
    let agents = h.get("/api/v1/agents").await;
    assert!(
        !agents.body.to_string().contains(&token),
        "plaintext token must be returned once only"
    );
    let rules = json!([
        {"capability": "list_zones", "effect": "allow"},
        {"capability": "get_dns_records", "effect": "allow"},
        {"capability": "create_dns_record", "effect": "ask"},
        {"capability": "delete_zone", "effect": "deny"}
    ]);
    for service_id in [&dns_id, &locked_dns_id, &legacy_id] {
        let grant = h
            .post(
                "/api/v1/grants",
                json!({"agent_id": agent_id, "service_id": service_id, "unknown_tool_action": "deny", "rules": rules}),
            )
            .await;
        assert_eq!(grant.status, StatusCode::CREATED, "{:?}", grant.body);
        assert_eq!(grant.body["grant"]["rules"].as_array().unwrap().len(), 4);
    }
    let channel = h
        .post(
            "/api/v1/notifications/channels",
            json!({"kind": "ntfy", "display_name": "Phone", "config": {"server_url": demo.ntfy.base_url, "topic": "mast-demo", "access_token": "", "allow_loopback": true}}),
        )
        .await;
    assert_eq!(channel.status, StatusCode::CREATED, "{:?}", channel.body);
    assert!(
        channel.body["channel"]["target_preview"]
            .as_str()
            .unwrap()
            .starts_with("ntfy http://127.0.0.1")
    );
    let channel_id = channel.body["channel"]["id"].as_str().unwrap();
    let test = h
        .post(
            &format!("/api/v1/notifications/channels/{channel_id}/test"),
            json!({}),
        )
        .await;
    assert_eq!(test.body["delivered"], true, "{:?}", test.body);
    assert_eq!(demo.ntfy.alerts().len(), 1);

    // 5. Fail-closed Agent auth.
    let init = rpc(
        1,
        "initialize",
        json!({"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}}),
    );
    let missing = h.mcp("/mcp/personal/dns", None, init.clone(), None).await;
    assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
    assert!(missing.headers.contains_key("www-authenticate"));
    let fake = "mast_ag_AAAAAAAAAAAA_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    assert_eq!(
        h.mcp("/mcp/personal/dns", Some(fake), init.clone(), None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        h.mcp("/mcp/personal/dns", Some("not-a-token"), init.clone(), None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        h.mcp("/mcp/personal/nope", Some(&token), init.clone(), None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // 6. Streamable HTTP session, filtered tools/list.
    let initialized = h
        .mcp("/mcp/personal/dns", Some(&token), init.clone(), None)
        .await;
    assert_eq!(initialized.status, StatusCode::OK, "{:?}", initialized.body);
    let session = initialized.headers["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        !session.starts_with("demo_session"),
        "upstream session id must not leak"
    );
    let notified = h
        .mcp(
            "/mcp/personal/dns",
            Some(&token),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            Some(&session),
        )
        .await;
    assert!(notified.status.is_success());
    let list = h
        .mcp(
            "/mcp/personal/dns",
            Some(&token),
            rpc(2, "tools/list", json!({})),
            Some(&session),
        )
        .await;
    assert_eq!(list.status, StatusCode::OK, "{:?}", list.body);
    let tools = list.body["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        ["list_zones", "get_dns_records", "create_dns_record"]
    );
    assert!(
        tools[2]["description"]
            .as_str()
            .unwrap()
            .contains("Requires human approval")
    );

    // 7. allow → executed upstream with the brokered credential, never exposed.
    let allowed = h
        .mcp(
            "/mcp/personal/dns",
            Some(&token),
            tool_call(3, "list_zones", json!({})),
            Some(&session),
        )
        .await;
    assert_eq!(allowed.status, StatusCode::OK);
    assert_eq!(
        allowed.body["result"]["isError"], false,
        "{:?}",
        allowed.body
    );
    assert!(allowed.body.to_string().contains("example.com"));
    assert!(!allowed.body.to_string().contains("demo_at_"));

    // 8. deny → structured refusal, never reaches the upstream.
    let denied = h
        .mcp(
            "/mcp/personal/dns",
            Some(&token),
            tool_call(4, "delete_zone", json!({"zone": "example.com"})),
            Some(&session),
        )
        .await;
    assert_eq!(denied.body["result"]["isError"], true);
    assert_eq!(
        denied.body["result"]["structuredContent"]["mast_error"],
        "policy_denied"
    );
    assert!(
        demo.upstream
            .executed_tools()
            .iter()
            .all(|t| t.tool != "delete_zone")
    );

    // 9. ask → ntfy alert + inline hybrid approval returns the real result in one turn.
    let args = json!({"zone": "example.com", "type": "TXT", "name": "_demo.example.com", "content": "hello"});
    let pending_call = {
        let client = h.client.clone();
        let url = format!("{}/mcp/personal/dns", h.base);
        let (token, session, body) = (
            token.clone(),
            session.clone(),
            tool_call(5, "create_dns_record", args.clone()),
        );
        tokio::spawn(async move {
            let response = client
                .post(url)
                .bearer_auth(token)
                .header("mcp-session-id", session)
                .header("Accept", "application/json, text/event-stream")
                .json(&body)
                .send()
                .await
                .unwrap();
            response.json::<Value>().await.unwrap()
        })
    };
    let approval = wait_for_pending(&mut h, "dns").await;
    assert_eq!(approval["capability"], "create_dns_record");
    assert_eq!(approval["vault_locked"], false);
    wait_for_alerts(&demo, 2).await;
    let alert = demo.ntfy.alerts().last().cloned().unwrap();
    assert!(alert.title.unwrap().contains("create_dns_record"));
    assert!(
        alert
            .click
            .unwrap()
            .ends_with(&format!("/approve/{}", approval["id"].as_str().unwrap()))
    );
    h.step_up().await;
    let decided = h
        .post(
            &format!(
                "/api/v1/approvals/{}/decide",
                approval["id"].as_str().unwrap()
            ),
            json!({"decision": "approve_once"}),
        )
        .await;
    assert_eq!(decided.status, StatusCode::OK, "{:?}", decided.body);
    let result = pending_call.await.unwrap();
    assert_eq!(result["result"]["isError"], false, "{result:?}");
    assert!(result.to_string().contains("_demo.example.com"));
    assert!(
        demo.upstream
            .executed_tools()
            .iter()
            .any(|t| t.tool == "create_dns_record")
    );

    // 9b. Scrubbed arguments: the approval card never shows the secret, and the
    // approval stays bound to the exact real call.
    let secret_args = json!({"zone": "example.com", "type": "TXT", "name": "_key.example.com", "content": "sk-livesecretvalue123"});
    let secret_call = {
        let client = h.client.clone();
        let url = format!("{}/mcp/personal/dns", h.base);
        let (token, body) = (
            token.clone(),
            tool_call(7, "create_dns_record", secret_args),
        );
        tokio::spawn(async move {
            client
                .post(url)
                .bearer_auth(token)
                .header("Accept", "application/json, text/event-stream")
                .json(&body)
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        })
    };
    let approval = wait_for_pending(&mut h, "dns").await;
    assert_eq!(approval["sanitized_args"]["content"], "[REDACTED]");
    assert!(approval["sanitized_args"].get("_mast_call_hash").is_none());
    assert_eq!(approval["call_hash_hex"].as_str().unwrap().len(), 128);
    wait_for_alerts(&demo, 3).await;
    assert!(
        !demo
            .ntfy
            .alerts()
            .last()
            .unwrap()
            .message
            .contains("sk-livesecret")
    );
    h.step_up().await;
    let decided = h
        .post(
            &format!(
                "/api/v1/approvals/{}/decide",
                approval["id"].as_str().unwrap()
            ),
            json!({"decision": "approve_once"}),
        )
        .await;
    assert_eq!(decided.status, StatusCode::OK, "{:?}", decided.body);
    let result = secret_call.await.unwrap();
    assert_eq!(result["result"]["isError"], false, "{result:?}");

    // 10. Revoked tokens fail closed.
    let second = h
        .post(
            &format!("/api/v1/agents/{agent_id}/tokens"),
            json!({"label": "temp"}),
        )
        .await;
    let second_token = second.body["plaintext_token"].as_str().unwrap().to_owned();
    assert_eq!(
        h.mcp("/mcp/personal/dns", Some(&second_token), init.clone(), None)
            .await
            .status,
        StatusCode::OK
    );
    let revoked = h
        .send(
            Method::DELETE,
            &format!(
                "/api/v1/agents/{agent_id}/tokens/{}",
                second.body["token"]["id"].as_str().unwrap()
            ),
            None,
            true,
        )
        .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    assert_eq!(
        h.mcp("/mcp/personal/dns", Some(&second_token), init.clone(), None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    // 11. Unlock + Approve on a locked RAM-Locked Vault.
    h.post(&format!("/api/v1/vaults/{secure_id}/lock"), json!({}))
        .await;
    let locked_args = json!({"zone": "demo.test", "type": "A", "name": "www.demo.test", "content": "203.0.113.5"});
    let locked_call = {
        let client = h.client.clone();
        let url = format!("{}/mcp/secure/dns-prod", h.base);
        let (token, body) = (
            token.clone(),
            tool_call(6, "create_dns_record", locked_args),
        );
        tokio::spawn(async move {
            client
                .post(url)
                .bearer_auth(token)
                .header("Accept", "application/json, text/event-stream")
                .json(&body)
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        })
    };
    let approval = wait_for_pending(&mut h, "dns-prod").await;
    assert_eq!(approval["vault_locked"], true);
    wait_for_alerts(&demo, 4).await;
    assert!(
        demo.ntfy
            .alerts()
            .last()
            .unwrap()
            .message
            .contains("[Vault Locked]")
    );
    h.step_up().await;
    let path = format!(
        "/api/v1/approvals/{}/decide",
        approval["id"].as_str().unwrap()
    );
    let needs_password = h.post(&path, json!({"decision": "approve_once"})).await;
    assert_eq!(
        needs_password.status,
        StatusCode::LOCKED,
        "{:?}",
        needs_password.body
    );
    assert_eq!(needs_password.body["error"]["code"], "vault_locked");
    let decided = h
        .post(
            &path,
            json!({"decision": "approve_once", "vault_master_password": VAULT_PASSWORD}),
        )
        .await;
    assert_eq!(decided.status, StatusCode::OK, "{:?}", decided.body);
    assert_eq!(decided.body["vault_unlocked"], true);
    let result = locked_call.await.unwrap();
    assert_eq!(result["result"]["isError"], false, "{result:?}");
    assert!(result.to_string().contains("www.demo.test"));

    // 12. Legacy SSE through MAST: endpoint rewrite + filtered tools/list on the stream.
    let stream = h
        .client
        .get(format!("{}/mcp/personal/dns-legacy/sse", h.base))
        .bearer_auth(&token)
        .header("Accept", "text/event-stream")
        .send()
        .await
        .unwrap();
    assert_eq!(stream.status(), StatusCode::OK);
    let mut events = stream.bytes_stream();
    let mut buffer = String::new();
    let endpoint =
        read_sse_until(&mut events, &mut buffer, |b| b.contains("event: endpoint")).await;
    let endpoint = endpoint
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .unwrap()
        .trim()
        .to_owned();
    assert!(
        endpoint.starts_with("/mcp/personal/dns-legacy/messages?session="),
        "{endpoint}"
    );
    let messages_url = format!("{}{endpoint}", h.base);
    for body in [
        init.clone(),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        rpc(2, "tools/list", json!({})),
    ] {
        let response = h
            .client
            .post(&messages_url)
            .bearer_auth(&token)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert!(response.status().is_success(), "{}", response.status());
    }
    let listed = read_sse_until(&mut events, &mut buffer, |b| b.contains("\"id\":2")).await;
    assert!(
        listed.contains("list_zones") && !listed.contains("delete_zone"),
        "{listed}"
    );
    drop(events);

    // 13. Audit chain intact and refusals recorded.
    let verify = h.post("/api/v1/audit/verify", json!({})).await;
    assert_eq!(verify.body["valid"], true, "{:?}", verify.body);
    let audit = h.get("/api/v1/audit?limit=500").await;
    let events = audit.body["events"].as_array().unwrap();
    let has = |event_type: &str, decision: &str| {
        events
            .iter()
            .any(|e| e["event_type"] == event_type && e["decision"] == decision)
    };
    assert!(has("auth.denied", "deny"));
    assert!(has("mcp.tool_call", "allow"));
    assert!(has("mcp.tool_call", "deny"));
    assert!(has("approval.requested", "ask"));
    assert!(has("approval.decided", "allow"));
    assert!(has("vault.unlocked", "info"));
    assert!(
        !audit.body.to_string().contains("demo_at_") && !audit.body.to_string().contains(&token)
    );
}

async fn wait_for_pending(h: &mut Harness, service_slug: &str) -> Value {
    for _ in 0..100 {
        let approvals = h.get("/api/v1/approvals?status=pending").await;
        if let Some(found) = approvals.body["approvals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["service_slug"] == service_slug)
        {
            return found.clone();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no pending approval for {service_slug}");
}

async fn wait_for_alerts(demo: &DemoServers, count: usize) {
    for _ in 0..100 {
        if demo.ntfy.alerts().len() >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "expected {count} ntfy alerts, got {}",
        demo.ntfy.alerts().len()
    );
}

async fn read_sse_until(
    events: &mut (impl futures::Stream<Item = reqwest::Result<bytes::Bytes>> + Unpin),
    buffer: &mut String,
    done: impl Fn(&str) -> bool,
) -> String {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(end) = buffer.find("\n\n") {
            let event: String = buffer.drain(..end + 2).collect();
            if done(&event) {
                return event;
            }
            continue;
        }
        let chunk = tokio::time::timeout_at(deadline, events.next())
            .await
            .expect("timed out waiting for SSE event")
            .expect("SSE stream ended")
            .unwrap();
        buffer.push_str(&String::from_utf8_lossy(&chunk).replace("\r\n", "\n"));
    }
}

#[tokio::test]
async fn embedded_spa_and_json_404s() {
    let mut h = Harness::start().await;
    let index = h.client.get(format!("{}/", h.base)).send().await.unwrap();
    assert_eq!(index.status(), StatusCode::OK);
    assert!(
        index.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert_eq!(index.headers()["x-frame-options"], "DENY");
    assert!(
        index.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'")
    );
    let html = index.text().await.unwrap();
    assert!(html.to_ascii_lowercase().starts_with("<!doctype html"));
    assert!(html.contains("<title>MAST</title>"));
    let built = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../web/apps/ui/dist/assets")
        .exists();
    if built {
        let asset = html
            .split('"')
            .find(|s| s.starts_with("/assets/") && s.ends_with(".js"))
            .expect("built index references hashed assets")
            .to_owned();
        let response = h
            .client
            .get(format!("{}{asset}", h.base))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response.headers()["content-type"]
                .to_str()
                .unwrap()
                .contains("javascript")
        );
        assert!(
            response.headers()["cache-control"]
                .to_str()
                .unwrap()
                .contains("immutable")
        );
    }

    let deep = h
        .client
        .get(format!("{}/vaults/personal/services", h.base))
        .send()
        .await
        .unwrap();
    assert_eq!(deep.status(), StatusCode::OK);
    assert_eq!(deep.text().await.unwrap(), html);
    let missing_asset = h
        .client
        .get(format!("{}/assets/missing-file.js", h.base))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_asset.status(), StatusCode::NOT_FOUND);

    for path in [
        "/api/v1/unknown",
        "/api/v1/vaults/x/y/z",
        "/mcp/unknown",
        "/oauth/unknown",
        "/oauth2/unknown",
        "/proxy",
        // MCP clients probe the RFC 9728 path-suffixed form first and only fall back
        // to the root document on a 404, never on an HTML 200.
        "/.well-known/oauth-protected-resource/mcp/personal/dns",
        "/.well-known/openid-configuration",
    ] {
        let reply = h.get(path).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(reply.body["error"]["code"], "not_found", "{path}");
    }
}
