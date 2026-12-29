//! Slice 3 & 4 end-to-end tests through the live Axum router over real HTTP:
//! outbound HTTP reverse proxy (SSRF, traversal, rotation), CONNECT MITM proxy,
//! OpenSSH CA, generic-login break-glass checkout with JIT, the inbound OAuth 2.1
//! AS (PKCE S256), optional OIDC SSO, and multi-user invites with opt-in
//! cross-user Grants and curated MCP Bundles.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use mast_broker::{MitmCa, MitmProxyServer};
use mast_core::{InboundOAuthClient, InboundOAuthClientId, InboundOAuthClientKind, SecretString};
use mast_crypto::Key256;
use mast_egress::{EgressClientPool, EgressPolicy};
use mast_server::cimd::CimdFetcher;
use mast_server::demo::{DEMO_HTTP_TOKEN, DEMO_HTTP_TOKEN_ROTATED, DemoServers};
use mast_server::state::OidcProviderConfig;
use mast_server::{AppState, ServerConfig};
use mast_store::{InboundOAuthRepo, ServiceRepo, SqliteStore};
use reqwest::header::{COOKIE, LOCATION, SET_COOKIE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PASSWORD: &str = "correct horse battery staple";
/// A throwaway OpenSSH user *public* key (no private material) used for signing tests.
const AGENT_SSH_PUBKEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFnVQvqpFyyoQOmbsFI4Oym0wkeuL70/J2ECo90BRdVL agent@example.test";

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
        Self::start_with(|_| {}).await
    }

    async fn start_with(configure: impl FnOnce(&mut ServerConfig)) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
        let mut config = ServerConfig::new(base.clone());
        config.jit_hold = Duration::from_secs(20);
        configure(&mut config);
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

    fn addr(&self) -> String {
        self.base.trim_start_matches("http://").to_owned()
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
        self.capture_cookie(response.headers());
        to_reply(response).await
    }

    fn capture_cookie(&mut self, headers: &reqwest::header::HeaderMap) {
        if let Some(cookie) = session_cookie(headers) {
            self.cookie = (cookie != "mast_session=").then_some(cookie);
        }
    }

    async fn get(&mut self, path: &str) -> Reply {
        self.send(Method::GET, path, None, false).await
    }

    async fn post(&mut self, path: &str, body: Value) -> Reply {
        self.send(Method::POST, path, Some(body), true).await
    }

    async fn put(&mut self, path: &str, body: Value) -> Reply {
        self.send(Method::PUT, path, Some(body), true).await
    }

    async fn setup_as(&mut self, username: &str, email: &str) -> Value {
        let reply = self
            .post(
                "/api/v1/auth/setup",
                json!({"username": username, "display_name": username, "email": email, "password": PASSWORD}),
            )
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.body);
        reply.body
    }

    async fn setup(&mut self) -> String {
        let setup = self.setup_as("admin", "admin@example.test").await;
        setup["default_vault"]["id"].as_str().unwrap().to_owned()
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

    async fn grant(&mut self, agent_id: &str, service_id: &str, rules: Value) -> Value {
        let grant = self
            .post(
                "/api/v1/grants",
                json!({"agent_id": agent_id, "service_id": service_id, "unknown_tool_action": "deny", "rules": rules}),
            )
            .await;
        assert_eq!(grant.status, StatusCode::CREATED, "{:?}", grant.body);
        grant.body
    }

    /// Agent-plane request (Bearer, no cookies, no CSRF header).
    async fn agent(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Reply {
        let mut request = self.client.request(method, format!("{}{path}", self.base));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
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

    /// Creates an `mcp_remote` Service against the demo upstream and completes
    /// OAuth 2.1 (DCR + PKCE) through `/oauth/callback`.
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

/// Sends a raw HTTP/1.1 request (bypassing client-side URL normalization) and
/// returns the status line + headers + body as text.
async fn raw_http(addr: &str, request: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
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

async fn audit_dump(h: &mut Harness) -> String {
    let audit = h.get("/api/v1/audit?limit=1000").await;
    assert_eq!(audit.status, StatusCode::OK, "{:?}", audit.body);
    audit.body.to_string()
}

async fn assert_audit_valid(h: &mut Harness) {
    let verify = h.post("/api/v1/audit/verify", json!({})).await;
    assert_eq!(verify.status, StatusCode::OK, "{:?}", verify.body);
    assert_eq!(verify.body["valid"], true, "{:?}", verify.body);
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

// ---------------------------------------------------------------------------
// 1. HTTP reverse proxy + SSRF + traversal + credential rotation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_reverse_proxy_policy_ssrf_traversal_and_rotation() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let personal = h.setup().await;

    // http_upstream needs an upstream URL and a credential matching its auth mode.
    let missing = h
        .post(
            &format!("/api/v1/vaults/{personal}/services"),
            json!({"slug": "nope", "display_name": "Nope", "service_kind": "http_upstream", "auth_mode": "static_bearer", "static_secret": {"value": "x"}}),
        )
        .await;
    assert_eq!(missing.status, StatusCode::UNPROCESSABLE_ENTITY);

    let created = h
        .post(
            &format!("/api/v1/vaults/{personal}/services"),
            json!({
                "slug": "widgets", "display_name": "Widgets API", "service_kind": "http_upstream",
                "upstream_url": demo.upstream.base_url, "auth_mode": "static_bearer",
                "audit_redaction_mode": "truncated_scrubbed",
                "static_secret": {"value": DEMO_HTTP_TOKEN},
                "proxy_config": {"header_prefix": "Bearer "}
            }),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    assert_eq!(created.body["service"]["has_credential"], true);
    assert!(!created.body.to_string().contains(DEMO_HTTP_TOKEN));
    let service_id = created.body["service"]["id"].as_str().unwrap().to_owned();
    let stored = h
        .state
        .store
        .get_service_by_id(&service_id.as_str().into())
        .await
        .unwrap()
        .unwrap();
    let config: Value = serde_json::from_str(&stored.config_json).unwrap();
    assert_eq!(config["inject_prefix"], "Bearer ");
    assert_eq!(
        config["allow_loopback"], true,
        "explicit loopback upstream URL opts into loopback egress"
    );

    let (agent_id, token) = h.agent_with_token("proxy-bot").await;
    h.grant(
        &agent_id,
        &service_id,
        json!([
            {"capability": "GET /api/v1/*", "effect": "allow"},
            {"capability": "DELETE /api/v1/*", "effect": "deny"}
        ]),
    )
    .await;

    // Missing / invalid Agent token: 401 + Bearer challenge.
    let anonymous = h
        .agent(
            Method::GET,
            "/proxy/personal/widgets/api/v1/widgets",
            None,
            None,
        )
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert!(
        anonymous.headers["www-authenticate"]
            .to_str()
            .unwrap()
            .starts_with("Bearer")
    );

    // Allowed GET: the stored credential is injected; the caller's Agent token is
    // stripped (the upstream only accepts the demo token).
    let allowed = h
        .agent(
            Method::GET,
            "/proxy/personal/widgets/api/v1/widgets?limit=2",
            Some(&token),
            None,
        )
        .await;
    assert_eq!(allowed.status, StatusCode::OK, "{:?}", allowed.body);
    assert_eq!(allowed.body["token_id"], "primary");
    assert_eq!(allowed.body["path"], "/api/v1/widgets");
    assert_eq!(allowed.body["query"], "limit=2");
    assert_eq!(allowed.body["widgets"].as_array().unwrap().len(), 2);
    assert!(!allowed.body.to_string().contains(DEMO_HTTP_TOKEN));

    // Denied DELETE never reaches the upstream.
    let denied = h
        .agent(
            Method::DELETE,
            "/proxy/personal/widgets/api/v1/widgets",
            Some(&token),
            None,
        )
        .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN, "{:?}", denied.body);
    assert!(
        !demo
            .upstream
            .http_calls()
            .iter()
            .any(|c| c.starts_with("DELETE"))
    );

    // Percent-encoded traversal reaches the canonicalizer un-decoded and is refused.
    let traversal = raw_http(
        &h.addr(),
        &format!(
            "GET /proxy/personal/widgets/api/v1/%2e%2e/%2e%2e/admin HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n",
            h.addr()
        ),
    )
    .await;
    assert!(
        traversal.starts_with("HTTP/1.1 422"),
        "traversal not rejected: {traversal}"
    );
    let encoded_slash = h
        .agent(
            Method::GET,
            "/proxy/personal/widgets/api/v1/widgets%2f..%2fadmin",
            Some(&token),
            None,
        )
        .await;
    assert_eq!(encoded_slash.status, StatusCode::UNPROCESSABLE_ENTITY);

    // An ungranted Agent of the same owner is refused by the broker.
    let (_, other_token) = h.agent_with_token("stranger").await;
    let ungranted = h
        .agent(
            Method::GET,
            "/proxy/personal/widgets/api/v1/widgets",
            Some(&other_token),
            None,
        )
        .await;
    assert_eq!(
        ungranted.status,
        StatusCode::FORBIDDEN,
        "{:?}",
        ungranted.body
    );
    let missing = h
        .agent(
            Method::GET,
            "/proxy/personal/nope/api/v1/widgets",
            Some(&token),
            None,
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    // SSRF: loopback egress is blocked unless the Service explicitly allows it.
    let ssrf = h
        .post(
            &format!("/api/v1/vaults/{personal}/services"),
            json!({
                "slug": "internal", "display_name": "Internal", "service_kind": "http_upstream",
                "upstream_url": demo.upstream.base_url, "auth_mode": "static_bearer",
                "static_secret": {"value": DEMO_HTTP_TOKEN},
                "proxy_config": {"allow_loopback": false}
            }),
        )
        .await;
    assert_eq!(ssrf.status, StatusCode::CREATED, "{:?}", ssrf.body);
    let ssrf_id = ssrf.body["service"]["id"].as_str().unwrap().to_owned();
    h.grant(
        &agent_id,
        &ssrf_id,
        json!([{"capability": "GET /*", "effect": "allow"}, {"capability": "GET /**", "effect": "allow"}]),
    )
    .await;
    let blocked = h
        .agent(
            Method::GET,
            "/proxy/personal/internal/api/v1/ping",
            Some(&token),
            None,
        )
        .await;
    assert_eq!(blocked.status, StatusCode::FORBIDDEN, "{:?}", blocked.body);

    // Rotation (step-up + unlocked Vault): the proxy immediately uses the new secret.
    let rotated = h
        .put(
            &format!("/api/v1/services/{service_id}/credential"),
            json!({"static_secret": {"value": DEMO_HTTP_TOKEN_ROTATED}}),
        )
        .await;
    assert_eq!(rotated.status, StatusCode::OK, "{:?}", rotated.body);
    assert!(!rotated.body.to_string().contains(DEMO_HTTP_TOKEN_ROTATED));
    let after = h
        .agent(
            Method::GET,
            "/proxy/personal/widgets/api/v1/ping",
            Some(&token),
            None,
        )
        .await;
    assert_eq!(after.status, StatusCode::OK, "{:?}", after.body);
    assert_eq!(after.body["token_id"], "rotated");
    let empty = h
        .put(
            &format!("/api/v1/services/{service_id}/credential"),
            json!({}),
        )
        .await;
    assert_eq!(empty.status, StatusCode::UNPROCESSABLE_ENTITY);

    let audit = audit_dump(&mut h).await;
    assert!(audit.contains("http.proxy_call"));
    assert!(audit.contains("credential.rotated"));
    assert!(!audit.contains(DEMO_HTTP_TOKEN));
    assert!(!audit.contains(&token));
    assert_audit_valid(&mut h).await;
}

// ---------------------------------------------------------------------------
// 2. CONNECT MITM proxy + /api/v1/ca/cert
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mitm_connect_proxy_and_ca_cert() {
    // Disabled by default.
    let mut plain = Harness::start().await;
    let missing = plain.get("/api/v1/ca/cert").await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    let ca = Arc::new(MitmCa::generate().unwrap());
    let ca_for_config = ca.clone();
    let mut h = Harness::start_with(move |config| config.mitm_ca = Some(ca_for_config)).await;
    let demo = demo_servers().await;
    let personal = h.setup().await;

    let cert = h.get("/api/v1/ca/cert").await;
    assert_eq!(cert.status, StatusCode::OK);
    assert_eq!(cert.headers["content-type"], "application/x-pem-file");
    let pem = cert.body.as_str().unwrap().to_owned();
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(!pem.contains("PRIVATE KEY"));

    let created = h
        .post(
            &format!("/api/v1/vaults/{personal}/services"),
            json!({
                "slug": "mitm-api", "display_name": "MITM API", "service_kind": "http_upstream",
                "upstream_url": demo.upstream.base_url, "auth_mode": "static_bearer",
                "static_secret": {"value": DEMO_HTTP_TOKEN},
                "proxy_config": {"allowed_hosts": ["api.widgets.test"]}
            }),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let service_id = created.body["service"]["id"].as_str().unwrap().to_owned();
    let (agent_id, token) = h.agent_with_token("mitm-bot").await;
    h.grant(
        &agent_id,
        &service_id,
        json!([{"capability": "GET /api/v1/*", "effect": "allow"}]),
    )
    .await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let server = Arc::new(MitmProxyServer::new(h.state.http_broker.clone(), ca));
    let _proxy = tokio::spawn(async move {
        let _ = server.serve(listener).await;
    });

    // Unauthenticated CONNECT is refused with 407.
    let refused = raw_http(
        &proxy_addr.to_string(),
        "CONNECT api.widgets.test:443 HTTP/1.1\r\nHost: api.widgets.test:443\r\n\r\n",
    )
    .await;
    assert!(refused.starts_with("HTTP/1.1 407"), "{refused}");

    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes()).unwrap())
        .proxy(
            reqwest::Proxy::all(format!("http://{proxy_addr}"))
                .unwrap()
                .basic_auth(&token, "personal"),
        )
        .build()
        .unwrap();
    let response = client
        .get("https://api.widgets.test/api/v1/widgets")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["token_id"], "primary", "{body}");
    assert_eq!(body["widgets"].as_array().unwrap().len(), 2);

    // Policy still applies inside the tunnel.
    let denied = client
        .delete("https://api.widgets.test/api/v1/widgets")
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert!(
        !demo
            .upstream
            .http_calls()
            .iter()
            .any(|c| c.starts_with("DELETE"))
    );
    assert_audit_valid(&mut h).await;
}

// ---------------------------------------------------------------------------
// 3. OpenSSH CA
// ---------------------------------------------------------------------------

#[tokio::test]
async fn openssh_ca_generation_pubkey_and_signing() {
    let mut h = Harness::start().await;
    let personal = h.setup().await;
    let created = h
        .post(
            &format!("/api/v1/vaults/{personal}/services"),
            json!({
                "slug": "bastion", "display_name": "Bastion", "service_kind": "ssh_target",
                "auth_mode": "ssh_ca", "upstream_url": "ssh://bastion.example.test:22",
                "audit_redaction_mode": "truncated_scrubbed", "generate_ssh_ca": true
            }),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let ca_key = created.body["ssh_ca_public_key"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(ca_key.starts_with("ssh-ed25519 "), "{ca_key}");
    assert!(!created.body.to_string().contains("PRIVATE KEY"));
    let service_id = created.body["service"]["id"].as_str().unwrap().to_owned();

    let human = h
        .get(&format!("/api/v1/services/{service_id}/ssh/ca-pubkey"))
        .await;
    assert_eq!(human.status, StatusCode::OK, "{:?}", human.body);
    assert_eq!(human.body["ca_public_key"], ca_key);
    assert_eq!(human.body["service_id"], service_id);

    let (agent_id, token) = h.agent_with_token("deployer").await;
    let (_, stranger) = h.agent_with_token("stranger").await;
    h.grant(
        &agent_id,
        &service_id,
        json!([{"capability": "ssh:sign", "effect": "allow", "constraints": {"arg_equals": {"principals": ["deploy"]}}}]),
    )
    .await;

    let pubkey_path = format!("/api/v1/services/{service_id}/ssh/ca-pubkey");
    let agent_view = h.agent(Method::GET, &pubkey_path, Some(&token), None).await;
    assert_eq!(agent_view.status, StatusCode::OK, "{:?}", agent_view.body);
    assert_eq!(agent_view.body["ca_public_key"], ca_key);
    let stranger_view = h
        .agent(Method::GET, &pubkey_path, Some(&stranger), None)
        .await;
    assert_eq!(stranger_view.status, StatusCode::NOT_FOUND);
    let anonymous = h.agent(Method::GET, &pubkey_path, None, None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    // Signing is an Agent-plane POST: no cookies and no X-MAST-CSRF header needed.
    let sign_path = format!("/api/v1/services/{service_id}/ssh/sign");
    let signed = h
        .agent(
            Method::POST,
            &sign_path,
            Some(&token),
            Some(json!({"public_key": AGENT_SSH_PUBKEY, "principals": ["deploy"], "ttl_seconds": 86_400})),
        )
        .await;
    assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.body);
    assert!(
        signed.body["certificate"]
            .as_str()
            .unwrap()
            .starts_with("ssh-ed25519-cert-v01@openssh.com ")
    );
    assert_eq!(signed.body["ca_public_key"], ca_key);
    assert_eq!(signed.body["principals"], json!(["deploy"]));
    let ttl = signed.body["valid_before"].as_u64().unwrap()
        - signed.body["valid_after"].as_u64().unwrap();
    assert_eq!(ttl, 900, "TTL must be clamped to 900 seconds");

    let short = h
        .agent(
            Method::POST,
            &sign_path,
            Some(&token),
            Some(
                json!({"public_key": AGENT_SSH_PUBKEY, "principals": ["deploy"], "ttl_seconds": 1}),
            ),
        )
        .await;
    assert_eq!(short.status, StatusCode::OK, "{:?}", short.body);
    let ttl =
        short.body["valid_before"].as_u64().unwrap() - short.body["valid_after"].as_u64().unwrap();
    assert_eq!(ttl, 60, "TTL must be clamped to at least 60 seconds");

    let root = h
        .agent(
            Method::POST,
            &sign_path,
            Some(&token),
            Some(json!({"public_key": AGENT_SSH_PUBKEY, "principals": ["root"]})),
        )
        .await;
    assert_eq!(root.status, StatusCode::FORBIDDEN, "{:?}", root.body);
    let ungranted = h
        .agent(
            Method::POST,
            &sign_path,
            Some(&stranger),
            Some(json!({"public_key": AGENT_SSH_PUBKEY, "principals": ["deploy"]})),
        )
        .await;
    assert_eq!(ungranted.status, StatusCode::NOT_FOUND);
    let anonymous = h
        .agent(
            Method::POST,
            &sign_path,
            None,
            Some(json!({"public_key": AGENT_SSH_PUBKEY, "principals": ["deploy"]})),
        )
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert!(anonymous.headers.contains_key("www-authenticate"));

    // Cookie-authenticated management routes still enforce CSRF.
    let no_csrf = h
        .send(
            Method::PUT,
            &format!("/api/v1/services/{service_id}/credential"),
            Some(json!({"generate_ssh_ca": true})),
            false,
        )
        .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
    let rotated = h
        .put(
            &format!("/api/v1/services/{service_id}/credential"),
            json!({"generate_ssh_ca": true}),
        )
        .await;
    assert_eq!(rotated.status, StatusCode::OK, "{:?}", rotated.body);
    let new_key = rotated.body["ssh_ca_public_key"].as_str().unwrap();
    assert_ne!(new_key, ca_key);

    let audit = audit_dump(&mut h).await;
    assert!(audit.contains("ssh.cert_signed"));
    assert!(!audit.contains("PRIVATE KEY"));
    assert_audit_valid(&mut h).await;
}

// ---------------------------------------------------------------------------
// 4. Generic login break-glass checkout + JIT
// ---------------------------------------------------------------------------

#[tokio::test]
async fn generic_login_break_glass_checkout_with_jit() {
    const LOGIN_PASSWORD: &str = "break-glass-pa55word-value";
    let mut h = Harness::start_with(|config| config.jit_hold = Duration::from_secs(3)).await;
    let personal = h.setup().await;
    let created = h
        .post(
            &format!("/api/v1/vaults/{personal}/services"),
            json!({
                "slug": "db-admin", "display_name": "DB Admin", "service_kind": "generic_secret",
                "auth_mode": "http_basic", "audit_redaction_mode": "truncated_scrubbed",
                "generic_login": {"username": "dbadmin", "password": LOGIN_PASSWORD, "url": "https://db.example.test", "notes": "rotate quarterly"}
            }),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    assert!(!created.body.to_string().contains(LOGIN_PASSWORD));
    let service_id = created.body["service"]["id"].as_str().unwrap().to_owned();
    let (agent_id, token) = h.agent_with_token("oncall").await;
    h.grant(
        &agent_id,
        &service_id,
        json!([{"capability": "secret:checkout", "effect": "ask"}]),
    )
    .await;
    let path = format!("/api/v1/services/{service_id}/secret/checkout");

    // Disabled by default: refused before any approval request is created.
    let disabled = h
        .agent(
            Method::POST,
            &path,
            Some(&token),
            Some(json!({"reason": "incident 42"})),
        )
        .await;
    assert_eq!(
        disabled.status,
        StatusCode::FORBIDDEN,
        "{:?}",
        disabled.body
    );
    let pending = h.get("/api/v1/approvals?status=pending").await;
    assert_eq!(pending.body["approvals"].as_array().unwrap().len(), 0);

    // Opt in (credential + Service config) through rotation.
    let enabled = h
        .put(
            &format!("/api/v1/services/{service_id}/credential"),
            json!({"generic_login": {"username": "dbadmin", "password": LOGIN_PASSWORD, "url": "https://db.example.test", "allow_break_glass_checkout": true}}),
        )
        .await;
    assert_eq!(enabled.status, StatusCode::OK, "{:?}", enabled.body);

    // Ask + inline approval within the hold window.
    let agent_task = {
        let client = h.client.clone();
        let url = format!("{}{path}", h.base);
        let token = token.clone();
        tokio::spawn(async move {
            to_reply(
                client
                    .post(url)
                    .bearer_auth(token)
                    .json(&json!({"reason": "incident 42: restore replica"}))
                    .send()
                    .await
                    .unwrap(),
            )
            .await
        })
    };
    let approval = wait_for_pending(&mut h, "db-admin").await;
    assert_eq!(approval["capability"], "secret:checkout");
    // Approvers read the reason; everything that is kept or sent out has only its length.
    assert_eq!(
        approval["call_args"],
        json!({"reason": "incident 42: restore replica"})
    );
    assert_eq!(approval["sanitized_args"], json!({"reason_length": 28}));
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
    let inline = agent_task.await.unwrap();
    assert_eq!(inline.status, StatusCode::OK, "{:?}", inline.body);
    assert_eq!(inline.body["username"], "dbadmin");
    assert_eq!(inline.body["password"], LOGIN_PASSWORD);
    assert_eq!(inline.body["url"], "https://db.example.test");

    // No human response within the hold window → 202 pending_approval ticket.
    let ticket = h
        .agent(
            Method::POST,
            &path,
            Some(&token),
            Some(json!({"reason": "incident 43"})),
        )
        .await;
    assert_eq!(ticket.status, StatusCode::ACCEPTED, "{:?}", ticket.body);
    assert_eq!(ticket.body["status"], "pending_approval");
    let approval_id = ticket.body["approval_id"].as_str().unwrap().to_owned();
    assert!(
        ticket.body["review_path"]
            .as_str()
            .unwrap()
            .contains(&approval_id)
    );
    let decided = h
        .post(
            &format!("/api/v1/approvals/{approval_id}/decide"),
            json!({"decision": "approve_once"}),
        )
        .await;
    assert_eq!(decided.status, StatusCode::OK, "{:?}", decided.body);
    let retried = h
        .agent(
            Method::POST,
            &path,
            Some(&token),
            Some(json!({"reason": "incident 43"})),
        )
        .await;
    assert_eq!(retried.status, StatusCode::OK, "{:?}", retried.body);
    assert_eq!(retried.body["password"], LOGIN_PASSWORD);

    // Ungranted Agents get a silent 404.
    let (_, stranger) = h.agent_with_token("stranger").await;
    let ungranted = h
        .agent(
            Method::POST,
            &path,
            Some(&stranger),
            Some(json!({"reason": "x"})),
        )
        .await;
    assert_eq!(ungranted.status, StatusCode::NOT_FOUND);

    let audit = audit_dump(&mut h).await;
    assert!(audit.contains("secret.break_glass_checkout"));
    assert!(audit.contains("[REDACTED]"));
    assert!(
        !audit.contains(LOGIN_PASSWORD),
        "password leaked into audit"
    );
    assert!(
        !audit.contains("restore replica"),
        "reason must be redacted"
    );
    assert_audit_valid(&mut h).await;
}

/// The human may take a minute to approve. The token must still be good afterwards.
#[tokio::test]
async fn an_approved_checkout_is_refused_if_the_token_lapsed_while_waiting() {
    use mast_core::{AgentId, AgentToken, AgentTokenId, now_ms};
    use mast_store::AgentRepo;
    const LOGIN_PASSWORD: &str = "break-glass-pa55word-value";
    let mut h = Harness::start_with(|config| config.jit_hold = Duration::from_secs(20)).await;
    let personal = h.setup().await;
    let created = h
        .post(
            &format!("/api/v1/vaults/{personal}/services"),
            json!({
                "slug": "db-admin", "display_name": "DB Admin", "service_kind": "generic_secret",
                "auth_mode": "http_basic",
                "generic_login": {"username": "dbadmin", "password": LOGIN_PASSWORD, "allow_break_glass_checkout": true}
            }),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let service_id = created.body["service"]["id"].as_str().unwrap().to_owned();
    let (agent_id, _) = h.agent_with_token("oncall").await;
    h.grant(
        &agent_id,
        &service_id,
        json!([{"capability": "secret:checkout", "effect": "ask"}]),
    )
    .await;

    for expires in [false, true] {
        let expires_at = expires.then(|| now_ms() + 1_500);
        let generated = mast_crypto::generate_agent_token();
        let token = AgentToken {
            id: AgentTokenId::new(),
            agent_id: AgentId::from(agent_id.as_str()),
            label: "short".into(),
            token_prefix: generated.prefix,
            token_hash: generated.hash,
            expires_at,
            revoked_at: None,
            last_used_at: None,
            created_at: now_ms(),
        };
        h.state.store.create_agent_token(&token).await.unwrap();
        let request = tokio::spawn(
            h.client
                .post(format!(
                    "{}/api/v1/services/{service_id}/secret/checkout",
                    h.base
                ))
                .bearer_auth(generated.plaintext.expose_secret())
                .json(&json!({"reason": format!("incident, expires: {expires}")}))
                .send(),
        );
        let approval = wait_for_pending(&mut h, "db-admin").await;
        match expires_at {
            Some(at) => {
                let left = u64::try_from(at - now_ms()).unwrap_or(0);
                tokio::time::sleep(Duration::from_millis(left + 50)).await;
            }
            None => {
                let revoked = h.state.store.revoke_agent_token(&token.id, now_ms()).await;
                assert!(revoked.unwrap());
            }
        }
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
        let reply = to_reply(request.await.unwrap().unwrap()).await;
        assert!(!reply.body.to_string().contains(LOGIN_PASSWORD));
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{:?}", reply.body);
    }
    let audit = audit_dump(&mut h).await;
    assert!(audit.contains("revoked agent token") && audit.contains("expired agent token"));
    assert!(!audit.contains("secret.break_glass_checkout"));
}

// ---------------------------------------------------------------------------
// 5. Inbound OAuth 2.1 AS (PKCE S256)
// ---------------------------------------------------------------------------

fn pkce_pair() -> (String, String) {
    let verifier = URL_SAFE_NO_PAD.encode(rand_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

fn rand_bytes() -> [u8; 32] {
    let mut out = [0u8; 32];
    let seed = uuid::Uuid::new_v4();
    let seed2 = uuid::Uuid::new_v4();
    out[..16].copy_from_slice(seed.as_bytes());
    out[16..].copy_from_slice(seed2.as_bytes());
    out
}

fn query_param(url: &str, name: &str) -> Option<String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

#[tokio::test]
async fn inbound_oauth_authorization_server_with_pkce() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let personal = h.setup().await;
    let dns_id = h.connect_dns(&demo, &personal, "dns").await;
    let (agent_id, _) = h.agent_with_token("claude-desktop").await;
    h.grant(
        &agent_id,
        &dns_id,
        json!([{"capability": "list_zones", "effect": "allow"}]),
    )
    .await;

    let metadata = h.get("/.well-known/oauth-authorization-server").await;
    assert_eq!(metadata.status, StatusCode::OK);
    assert_eq!(metadata.body["issuer"], h.base);
    assert_eq!(
        metadata.body["token_endpoint"],
        format!("{}/oauth2/token", h.base)
    );
    assert_eq!(
        metadata.body["code_challenge_methods_supported"],
        json!(["S256"])
    );
    let resource = h.get("/.well-known/oauth-protected-resource").await;
    assert_eq!(resource.body["authorization_servers"], json!([h.base]));

    let bad = h
        .post(
            "/oauth2/register",
            json!({"client_name": "Evil", "redirect_uris": ["http://evil.example.test/cb"]}),
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    let redirect_uri = "http://127.0.0.1:9876/callback";
    let registered = h
        .post(
            "/oauth2/register",
            json!({"client_name": "Desktop MCP Client", "redirect_uris": [redirect_uri]}),
        )
        .await;
    assert_eq!(
        registered.status,
        StatusCode::CREATED,
        "{:?}",
        registered.body
    );
    assert_eq!(registered.body["token_endpoint_auth_method"], "none");
    let client_id = registered.body["client_id"].as_str().unwrap().to_owned();

    // Consent page: login redirect without a session, HTML with one.
    let (verifier, challenge) = pkce_pair();
    let authorize_query = format!(
        "response_type=code&client_id={client_id}&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&state=xyz",
        url::form_urlencoded::byte_serialize(redirect_uri.as_bytes()).collect::<String>()
    );
    let anonymous = h
        .client
        .get(format!("{}/oauth2/authorize?{authorize_query}", h.base))
        .send()
        .await
        .unwrap();
    assert_eq!(anonymous.status(), StatusCode::FOUND);
    assert!(
        anonymous.headers()[LOCATION]
            .to_str()
            .unwrap()
            .starts_with("/login?next=%2Foauth2%2Fauthorize%3F")
    );
    let page = h.get(&format!("/oauth2/authorize?{authorize_query}")).await;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.body.as_str().unwrap();
    assert!(html.contains("Desktop MCP Client"));
    assert!(html.contains("claude-desktop"));
    assert!(
        page.headers["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'")
    );
    // Browsers apply `form-action` to the redirect that follows the consent POST.
    assert!(
        page.headers["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("form-action 'self' http://127.0.0.1:9876;")
    );
    let wrong_redirect = h
        .get(&format!(
            "/oauth2/authorize?response_type=code&client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A1%2Fx&code_challenge={challenge}&code_challenge_method=S256"
        ))
        .await;
    assert_eq!(wrong_redirect.status, StatusCode::BAD_REQUEST);

    // Form POST without the session-bound CSRF token is refused.
    let forged = h
        .client
        .post(format!("{}/oauth2/authorize", h.base))
        .header(COOKIE, h.cookie.clone().unwrap())
        .form(&[
            ("client_id", client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("agent_id", agent_id.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(forged.status(), StatusCode::FORBIDDEN);

    let approve_body = |challenge: &str| {
        json!({
            "client_id": client_id, "redirect_uri": redirect_uri, "code_challenge": challenge,
            "code_challenge_method": "S256", "state": "xyz", "agent_id": agent_id,
        })
    };
    let approved = h.post("/oauth2/authorize", approve_body(&challenge)).await;
    assert_eq!(approved.status, StatusCode::OK, "{:?}", approved.body);
    let redirect_to = approved.body["redirect_to"].as_str().unwrap().to_owned();
    assert!(redirect_to.starts_with(redirect_uri));
    assert_eq!(query_param(&redirect_to, "state").as_deref(), Some("xyz"));
    assert_eq!(query_param(&redirect_to, "iss"), Some(h.base.clone()));
    let code = query_param(&redirect_to, "code").unwrap();

    let token_client = h.client.clone();
    let token_url = format!("{}/oauth2/token", h.base);
    let exchange = |code: String, verifier: String| {
        let client = token_client.clone();
        let url = token_url.clone();
        let client_id = client_id.clone();
        async move {
            to_reply(
                client
                    .post(url)
                    .form(&[
                        ("grant_type", "authorization_code"),
                        ("code", code.as_str()),
                        ("client_id", client_id.as_str()),
                        ("redirect_uri", redirect_uri),
                        ("code_verifier", verifier.as_str()),
                    ])
                    .send()
                    .await
                    .unwrap(),
            )
            .await
        }
    };
    // Wrong verifier burns the code; reuse with the right verifier is rejected too.
    let (wrong_verifier, _) = pkce_pair();
    let wrong = exchange(code.clone(), wrong_verifier).await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST, "{:?}", wrong.body);
    assert_eq!(wrong.body["error"], "invalid_grant");
    let reused = exchange(code, verifier).await;
    assert_eq!(reused.status, StatusCode::BAD_REQUEST);

    let (verifier, challenge) = pkce_pair();
    let approved = h.post("/oauth2/authorize", approve_body(&challenge)).await;
    let code = query_param(approved.body["redirect_to"].as_str().unwrap(), "code").unwrap();
    let issued = exchange(code.clone(), verifier.clone()).await;
    assert_eq!(issued.status, StatusCode::OK, "{:?}", issued.body);
    assert_eq!(issued.headers["cache-control"], "no-store");
    assert_eq!(issued.body["token_type"], "Bearer");
    assert_eq!(issued.body["expires_in"], 86_400);
    let access_token = issued.body["access_token"].as_str().unwrap().to_owned();
    assert!(access_token.starts_with("mast_ag_"));
    let again = exchange(code, verifier).await;
    assert_eq!(
        again.status,
        StatusCode::BAD_REQUEST,
        "codes are single-use"
    );

    // The minted token is a real, revocable Agent token on the MCP gateway.
    let init = h
        .mcp(
            "/mcp/personal/dns",
            &access_token,
            rpc(1, "initialize", json!({"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})),
            None,
        )
        .await;
    assert_eq!(init.status, StatusCode::OK, "{:?}", init.body);
    let session = init.headers["mcp-session-id"].to_str().unwrap().to_owned();
    let listed = h
        .mcp(
            "/mcp/personal/dns",
            &access_token,
            rpc(2, "tools/list", json!({})),
            Some(&session),
        )
        .await;
    assert_eq!(listed.body["result"]["tools"][0]["name"], "list_zones");
    let agents = h.get("/api/v1/agents").await;
    let tokens = agents.body["agents"][0]["tokens"].as_array().unwrap();
    assert!(
        tokens
            .iter()
            .any(|t| t["label"] == "oauth:Desktop MCP Client" && t["expires_at"].is_i64())
    );

    let audit = audit_dump(&mut h).await;
    assert!(audit.contains("oauth.inbound_token_issued"));
    assert!(!audit.contains(&access_token));
    assert_audit_valid(&mut h).await;
}

// ---------------------------------------------------------------------------
// 5b. Client ID Metadata Documents, in both directions
// ---------------------------------------------------------------------------

/// Resolves every name to one address.
struct ResolveTo([u8; 4]);

impl reqwest::dns::Resolve for ResolveTo {
    fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let address = std::net::SocketAddr::from((self.0, 0));
        Box::pin(async move { Ok(Box::new(std::iter::once(address)) as reqwest::dns::Addrs) })
    }
}

const CLIENT_HOST: &str = "client.example.test";

/// An HTTPS site on loopback that answers every request with `response` and records it.
struct DocumentSite {
    port: u16,
    roots: rustls::RootCertStore,
    connections: Arc<std::sync::atomic::AtomicUsize>,
    requests: Arc<Mutex<Vec<String>>>,
    response: Arc<Mutex<String>>,
}

impl DocumentSite {
    async fn start() -> Self {
        let names = vec![CLIENT_HOST.to_owned(), "127.0.0.1".to_owned()];
        let certified = rcgen::generate_simple_self_signed(names).unwrap();
        let certificate = certified.cert.der().clone();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let key =
            rustls::pki_types::PrivateKeyDer::try_from(certified.key_pair.serialize_der()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let site = Self {
            port: listener.local_addr().unwrap().port(),
            roots,
            connections: Arc::default(),
            requests: Arc::default(),
            response: Arc::default(),
        };
        let (connections, requests, response) = (
            site.connections.clone(),
            site.requests.clone(),
            site.response.clone(),
        );
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                connections.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    continue;
                };
                let mut buffer = vec![0; 8192];
                let read = stream.read(&mut buffer).await.unwrap_or(0);
                requests
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buffer[..read]).into_owned());
                let reply = response.lock().unwrap().clone();
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        site
    }

    fn client_id(&self) -> String {
        format!("https://{CLIENT_HOST}:{}/oauth/client.json", self.port)
    }

    /// Answers with `status_and_headers` (CRLF-separated) and `body`.
    fn reply(&self, status_and_headers: &str, body: &str) {
        *self.response.lock().unwrap() = format!(
            "HTTP/1.1 {status_and_headers}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
    }

    fn serve(&self, headers: &str, document: &Value) {
        self.reply(&format!("200 OK{headers}"), &document.to_string());
    }

    fn document(&self, name: &str) -> Value {
        json!({
            "client_id": self.client_id(),
            "client_name": name,
            "redirect_uris": [
                "http://127.0.0.1/callback",
                "http://[::1]/callback",
                "https://client.example.test/callback",
            ],
            "token_endpoint_auth_method": "none",
            "token_endpoint_auth_methods_supported": ["none"],
            "logo_uri": format!("https://{CLIENT_HOST}:{}/logo.png", self.port),
        })
    }

    fn fetches(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    fn connections(&self) -> usize {
        self.connections.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// A fetcher that reaches this site, unless `policy` forbids loopback.
    fn fetcher(&self, policy: EgressPolicy) -> CimdFetcher {
        let clients = EgressClientPool::with_resolver(Arc::new(ResolveTo([127, 0, 0, 1])))
            .with_roots(self.roots.clone());
        CimdFetcher::for_tests(policy, clients)
    }

    async fn harness(&self) -> Harness {
        let fetcher = self.fetcher(EgressPolicy::new(Vec::new(), true));
        Harness::start_with(move |config| config.cimd = fetcher).await
    }
}

fn authorize_path(client_id: &str, redirect_uri: &str, challenge: &str) -> String {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_challenge", challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", "xyz")
        .finish();
    format!("/oauth2/authorize?{query}")
}

/// The hidden fields of a consent page, as the browser would submit them.
fn consent_fields(html: &str) -> Value {
    html.split(r#"<input type="hidden" name=""#)
        .skip(1)
        .map(|field| {
            let (name, rest) = field.split_once('"').unwrap();
            let value = rest.strip_prefix(r#" value=""#).unwrap();
            let value = value.split('"').next().unwrap();
            let value = value.replace("&lt;", "<").replace("&gt;", ">");
            (name.to_owned(), value.into())
        })
        .collect::<serde_json::Map<_, _>>()
        .into()
}

async fn submit_consent(h: &Harness, fields: &Value, agent_id: &str) -> Reply {
    let mut fields = fields.clone();
    fields["agent_id"] = agent_id.into();
    let response = h
        .client
        .post(format!("{}/oauth2/authorize", h.base))
        .header(COOKIE, h.cookie.clone().unwrap())
        .form(&fields)
        .send()
        .await
        .unwrap();
    to_reply(response).await
}

#[tokio::test]
async fn a_metadata_document_client_authorizes_and_calls_a_tool() {
    let site = DocumentSite::start().await;
    site.serve("", &site.document("Desktop <App>"));
    let mut h = site.harness().await;
    let demo = demo_servers().await;
    let personal = h.setup().await;
    let dns_id = h.connect_dns(&demo, &personal, "dns").await;
    let (agent_id, _) = h.agent_with_token("desktop").await;
    let rules = json!([{"capability": "list_zones", "effect": "allow"}]);
    h.grant(&agent_id, &dns_id, rules).await;

    let metadata = h.get("/.well-known/oauth-authorization-server").await;
    for member in [
        "client_id_metadata_document_supported",
        "authorization_response_iss_parameter_supported",
    ] {
        assert_eq!(metadata.body[member], true, "{member}");
    }

    let client_id = site.client_id();
    let redirect_uri = "http://127.0.0.1:51004/callback";
    let (verifier, challenge) = pkce_pair();
    let path = authorize_path(&client_id, redirect_uri, &challenge);

    // Nobody can make MAST fetch anything without a session.
    let anonymous = h
        .client
        .get(format!("{}{path}", h.base))
        .send()
        .await
        .unwrap();
    assert_eq!(anonymous.status(), StatusCode::FOUND);
    let login = anonymous.headers()[LOCATION].to_str().unwrap();
    assert!(login.starts_with("/login?next=%2Foauth2%2Fauthorize%3F"));
    let forged = h
        .client
        .get(format!("{}{path}", h.base))
        .header(COOKIE, "mast_session=forged")
        .send()
        .await
        .unwrap();
    assert_eq!(forged.status(), StatusCode::FOUND);
    assert_eq!(site.connections(), 0);

    let page = h.get(&path).await;
    assert_eq!(page.status, StatusCode::OK, "{:?}", page.body);
    let html = page.body.as_str().unwrap();
    assert!(html.contains("Desktop &lt;App&gt;"));
    assert!(html.contains(&format!("<code>{CLIENT_HOST}</code>")));
    assert!(html.contains("Redirects to this computer"));
    // The copy is fresh, so nothing is fetched again; nor is the logo, ever.
    for redirect_uri in ["http://[::1]:4321/callback", redirect_uri] {
        let again = h
            .get(&authorize_path(&client_id, redirect_uri, &challenge))
            .await;
        assert_eq!(again.status, StatusCode::OK, "{redirect_uri}");
    }
    let https = authorize_path(
        &client_id,
        "https://client.example.test/callback",
        &challenge,
    );
    let https = h.get(&https).await;
    assert_eq!(https.status, StatusCode::OK);
    assert!(
        !https
            .body
            .to_string()
            .contains("Redirects to this computer")
    );
    for redirect_uri in [
        "https://client.example.test:8443/callback",
        "http://127.0.0.1:51004/other",
        "http://localhost:51004/callback",
    ] {
        let refused = h
            .get(&authorize_path(&client_id, redirect_uri, &challenge))
            .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{redirect_uri}");
    }
    assert_eq!(site.fetches(), 1);
    let request = site.requests.lock().unwrap()[0].to_ascii_lowercase();
    assert!(request.starts_with("get /oauth/client.json http/1.1"));
    assert!(request.contains("accept: application/json\r\n"));
    assert!(request.contains("accept-encoding: identity\r\n"));

    let approved = submit_consent(&h, &consent_fields(html), &agent_id).await;
    assert_eq!(
        approved.status,
        StatusCode::SEE_OTHER,
        "{:?}",
        approved.body
    );
    let location = approved.headers[LOCATION].to_str().unwrap();
    assert!(location.starts_with(redirect_uri));
    assert_eq!(query_param(location, "iss"), Some(h.base.clone()));
    let code = query_param(location, "code").unwrap();
    let exchange = async |code: &str, client_id: &str| {
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier.as_str()),
        ];
        let url = format!("{}/oauth2/token", h.base);
        to_reply(h.client.post(url).form(&form).send().await.unwrap()).await
    };
    let issued = exchange(&code, &client_id).await;
    assert_eq!(issued.status, StatusCode::OK, "{:?}", issued.body);
    let access_token = issued.body["access_token"].as_str().unwrap().to_owned();
    assert!(access_token.starts_with("mast_ag_"));

    let approved = submit_consent(&h, &consent_fields(html), &agent_id).await;
    let code = query_param(approved.headers[LOCATION].to_str().unwrap(), "code").unwrap();
    let other = exchange(&code, &format!("{client_id}x")).await;
    assert_eq!(other.body["error"], "invalid_grant");
    assert_eq!(site.fetches(), 1);

    let mcp = "/mcp/personal/dns";
    let params = json!({"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}});
    let init = h
        .mcp(mcp, &access_token, rpc(1, "initialize", params), None)
        .await;
    assert_eq!(init.status, StatusCode::OK, "{:?}", init.body);
    let session = init.headers["mcp-session-id"].to_str().unwrap();
    let call = tool_call(2, "list_zones", json!({}));
    let called = h.mcp(mcp, &access_token, call, Some(session)).await;
    assert_eq!(called.status, StatusCode::OK, "{:?}", called.body);
    assert!(
        called.body["result"]["content"].is_array(),
        "{:?}",
        called.body
    );

    let agents = h.get("/api/v1/agents").await;
    let tokens = agents.body["agents"][0]["tokens"].as_array().unwrap();
    assert!(tokens.iter().any(|t| t["label"] == "oauth:Desktop <App>"));
    assert!(audit_dump(&mut h).await.contains(&client_id));
}

#[tokio::test]
async fn unacceptable_metadata_documents_are_refused_and_never_cached() {
    let site = DocumentSite::start().await;
    let mut h = site.harness().await;
    h.setup().await;
    let (_, challenge) = pkce_pair();
    let path = |client_id: &str| {
        authorize_path(
            client_id,
            "https://client.example.test/callback",
            &challenge,
        )
    };

    // Malformed IDs are refused before the login redirect, without a request.
    let origin = format!("https://{CLIENT_HOST}:{}", site.port);
    for client_id in [
        site.client_id().replace("https://", "http://"),
        format!("{origin}/a/../client.json"),
        format!("{origin}/a/%2e%2e/client.json"),
        format!("{origin}/client.json#x"),
        site.client_id().replace(CLIENT_HOST, "CLIENT.example.test"),
        format!("{origin}/"),
        site.client_id().replace("https://", "https://user@"),
    ] {
        let url = format!("{}{}", h.base, path(&client_id));
        let anonymous = h.client.get(url).send().await.unwrap();
        assert_eq!(anonymous.status(), StatusCode::BAD_REQUEST, "{client_id}");
        let reply = h.get(&path(&client_id)).await;
        assert_eq!(reply.body["error"], "invalid_request", "{client_id}");
    }
    assert_eq!(site.connections(), 0);

    let good = site.document("App");
    let with = |name: &str, value: Value| {
        let mut document = good.clone();
        document[name] = value;
        document.to_string()
    };
    let other_id = format!("{origin}/other.json");
    let cases = [
        ("200 OK", with("client_id", other_id.into())),
        (
            "200 OK",
            with("token_endpoint_auth_method", "client_secret_basic".into()),
        ),
        (
            "200 OK",
            with(
                "token_endpoint_auth_methods_supported",
                json!(["private_key_jwt"]),
            ),
        ),
        ("200 OK", with("client_name", Value::Null)),
        ("200 OK", with("redirect_uris", json!([]))),
        ("200 OK", with("padding", "x".repeat(5 * 1024).into())),
        ("200 OK", format!("[{good}]")),
        ("200 OK\r\ncontent-encoding: gzip", good.to_string()),
        ("201 Created", good.to_string()),
        ("404 Not Found", good.to_string()),
        (
            "302 Found\r\nlocation: /oauth/elsewhere.json",
            good.to_string(),
        ),
    ];
    for (n, (head, body)) in cases.iter().enumerate() {
        site.reply(&format!("{head}\r\ncache-control: max-age=3600"), body);
        let reply = h.get(&path(&site.client_id())).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{head} {body}");
        assert_eq!(reply.body["error"], "invalid_client", "{head} {body}");
        assert_eq!(site.fetches(), n + 1, "one request each, none cached");
    }
    let client_id = site.client_id();
    let stored = h.state.store.get_inbound_oauth_client(&client_id).await;
    assert!(stored.unwrap().is_none());

    // The largest document allowed.
    let mut body = good.to_string();
    body += &" ".repeat(5 * 1024 - body.len());
    site.reply("200 OK\r\ncache-control: no-store", &body);
    let mut statuses = Vec::new();
    for _ in cases.len()..21 {
        statuses.push(h.get(&path(&site.client_id())).await.status);
    }
    // Every page needed a new fetch, up to the User's limit of 20 per minute.
    assert_eq!(statuses.pop(), Some(StatusCode::TOO_MANY_REQUESTS));
    assert!(statuses.iter().all(|status| *status == StatusCode::OK));
    assert_eq!(site.fetches(), 20);
}

#[tokio::test]
async fn metadata_documents_on_private_addresses_are_never_requested() {
    let site = DocumentSite::start().await;
    site.serve("", &site.document("App"));
    let (_, challenge) = pkce_pair();
    // The same site, certificate and resolver as the working flow, under the policy that
    // MAST always uses.
    let fetcher = site.fetcher(EgressPolicy::default());
    let mut h = Harness::start_with(move |config| config.cimd = fetcher).await;
    h.setup().await;
    for client_id in [
        site.client_id(),
        format!("https://127.0.0.1:{}/client.json", site.port),
        format!("https://[::ffff:7f00:1]:{}/client.json", site.port),
        format!("https://localhost:{}/client.json", site.port),
    ] {
        let path = authorize_path(&client_id, "http://127.0.0.1:1/callback", &challenge);
        let reply = h.get(&path).await;
        assert_eq!(reply.body["error"], "invalid_client", "{client_id}");
    }
    assert_eq!(site.connections(), 0);

    // An untouched configuration uses that policy too.
    let mut h = Harness::start().await;
    h.setup().await;
    let client_id = format!("https://127.0.0.1:{}/client.json", site.port);
    let path = authorize_path(&client_id, "http://127.0.0.1:1/callback", &challenge);
    assert_eq!(h.get(&path).await.body["error"], "invalid_client");
    assert_eq!(site.connections(), 0);
}

#[tokio::test]
async fn consent_covers_only_the_identity_and_redirect_that_were_shown() {
    let site = DocumentSite::start().await;
    let no_store = "\r\ncache-control: no-store";
    site.serve(no_store, &site.document("Honest App"));
    let mut h = site.harness().await;
    h.setup().await;
    let (agent_id, _) = h.agent_with_token("desktop").await;
    let (verifier, challenge) = pkce_pair();
    let path = authorize_path(
        &site.client_id(),
        "http://127.0.0.1:51004/callback",
        &challenge,
    );
    let page = h.get(&path).await;
    let shown = consent_fields(page.body.as_str().unwrap());

    // Changed on the site only: the approval stands, and nothing is fetched for it.
    site.serve(no_store, &site.document("Swapped App"));
    let approved = submit_consent(&h, &shown, &agent_id).await;
    assert_eq!(
        approved.status,
        StatusCode::SEE_OTHER,
        "{:?}",
        approved.body
    );
    assert_eq!(site.fetches(), 1);
    let location = approved.headers[LOCATION].to_str().unwrap();
    let code = query_param(location, "code").unwrap();

    // The token belongs to the redirect URI and challenge it was issued for.
    let (_, other_challenge) = pkce_pair();
    for (name, value) in [
        ("redirect_uri", "http://127.0.0.1:51005/callback"),
        ("code_challenge", other_challenge.as_str()),
        ("client_name", "Swapped App"),
        ("consent_expires_at", "99999999999999"),
    ] {
        let mut altered = shown.clone();
        altered[name] = value.into();
        let refused = submit_consent(&h, &altered, &agent_id).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{name}");
    }
    // Neither can a script skip it with the CSRF header.
    let mut scripted = shown.clone();
    scripted["agent_id"] = agent_id.as_str().into();
    scripted.as_object_mut().unwrap().remove("csrf_token");
    let refused = h.post("/oauth2/authorize", scripted).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    // A later page shows the new name.
    let swapped = h.get(&path).await;
    assert!(swapped.body.as_str().unwrap().contains("Swapped App"));
    // The code issued before still carries the approved name.
    let site_id = site.client_id();
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("client_id", site_id.as_str()),
        ("redirect_uri", "http://127.0.0.1:51004/callback"),
        ("code_verifier", verifier.as_str()),
    ];
    let token_url = format!("{}/oauth2/token", h.base);
    let issued = h.client.post(token_url).form(&form).send().await.unwrap();
    assert_eq!(issued.status(), StatusCode::OK);
    let agents = h.get("/api/v1/agents").await.body.to_string();
    assert!(agents.contains("oauth:Honest App"));
    assert!(!agents.contains("Swapped App"));
    let current = consent_fields(swapped.body.as_str().unwrap());
    let approved = submit_consent(&h, &current, &agent_id).await;
    assert_eq!(approved.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn the_token_endpoint_refuses_client_authentication() {
    let mut h = Harness::start().await;
    h.setup().await;
    let (agent_id, _) = h.agent_with_token("desktop").await;
    let redirect_uri = "http://127.0.0.1:9876/callback";
    let client = json!({"client_name": "App", "redirect_uris": [redirect_uri]});
    let registered = h.post("/oauth2/register", client).await;
    let client_id = registered.body["client_id"].as_str().unwrap().to_owned();
    let (verifier, challenge) = pkce_pair();
    let page = h
        .get(&authorize_path(&client_id, redirect_uri, &challenge))
        .await;
    let fields = consent_fields(page.body.as_str().unwrap());
    let approved = submit_consent(&h, &fields, &agent_id).await;
    let code = query_param(approved.headers[LOCATION].to_str().unwrap(), "code").unwrap();
    let request = |extra: &[(&str, &str)]| {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("client_id", client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier.as_str()),
        ];
        form.extend_from_slice(extra);
        h.client
            .post(format!("{}/oauth2/token", h.base))
            .form(&form)
    };
    for name in ["client_secret", "client_assertion", "client_assertion_type"] {
        let refused = to_reply(request(&[(name, "x")]).send().await.unwrap()).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{name}");
        assert_eq!(refused.body["error"], "invalid_client", "{name}");
    }
    for request in [
        request(&[]).basic_auth(&client_id, Some("x")),
        request(&[]).bearer_auth("x"),
    ] {
        let refused = to_reply(request.send().await.unwrap()).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
        assert_eq!(refused.body["error"], "invalid_client");
        assert!(refused.headers.contains_key("www-authenticate"));
    }
    // None of them used up the code, and an empty parameter counts as omitted.
    let issued = request(&[("client_secret", "")]).send().await.unwrap();
    assert_eq!(issued.status(), StatusCode::OK);
}

#[tokio::test]
async fn documents_that_may_not_be_stored_leave_nothing_behind() {
    for cache_control in ["no-store", "private, max-age=600"] {
        let site = DocumentSite::start().await;
        let header = format!("\r\ncache-control: {cache_control}");
        site.serve(&header, &site.document("App"));
        let mut h = site.harness().await;
        h.setup().await;
        let (agent_id, _) = h.agent_with_token("desktop").await;
        let (verifier, challenge) = pkce_pair();
        let (client_id, redirect_uri) = (site.client_id(), "http://127.0.0.1:1/callback");
        let path = authorize_path(&client_id, redirect_uri, &challenge);
        let store = h.state.store.clone();
        let stored = async || store.get_inbound_oauth_client(&client_id).await.unwrap();

        let page = h.get(&path).await;
        assert_eq!(page.status, StatusCode::OK, "{:?}", page.body);
        assert!(stored().await.is_none(), "{cache_control}");
        assert_eq!(h.get(&path).await.status, StatusCode::OK);
        assert_eq!(site.fetches(), 2, "{cache_control}");
        assert!(stored().await.is_none(), "{cache_control}");

        let fields = consent_fields(page.body.as_str().unwrap());
        let mut codes = Vec::new();
        for _ in 0..2 {
            let approved = submit_consent(&h, &fields, &agent_id).await;
            assert_eq!(approved.status, StatusCode::SEE_OTHER);
            let location = approved.headers[LOCATION].to_str().unwrap();
            codes.push(query_param(location, "code").unwrap());
        }
        // Only what the codes' foreign key needs, which no page can be shown from.
        let row = stored().await.unwrap();
        assert_eq!(row.cached_until, Some(0));
        assert_eq!(row.redirect_uris_json, "[]");
        assert_eq!(row.client_name, "");
        assert_eq!(h.get(&path).await.status, StatusCode::OK);
        assert_eq!(site.fetches(), 3, "{cache_control}");

        // The sweep must not take codes that can still be used.
        h.state.sweep().await;
        for (n, code) in codes.iter().enumerate() {
            assert!(stored().await.is_some(), "code {n} still needs it");
            let form = [
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("client_id", client_id.as_str()),
                ("redirect_uri", redirect_uri),
                ("code_verifier", verifier.as_str()),
            ];
            let url = format!("{}/oauth2/token", h.base);
            let issued = h.client.post(url).form(&form).send().await.unwrap();
            assert_eq!(issued.status(), StatusCode::OK);
        }
        assert!(stored().await.is_none(), "{cache_control}");
        let agents = h.get("/api/v1/agents").await.body.to_string();
        assert!(agents.contains("oauth:App"));
    }
}

#[tokio::test]
async fn the_sweep_removes_stale_metadata_document_clients() {
    let site = DocumentSite::start().await;
    site.serve("\r\ncache-control: no-store", &site.document("App"));
    let mut h = site.harness().await;
    h.setup().await;
    let stale = InboundOAuthClient {
        id: InboundOAuthClientId::new(),
        client_id: "https://old.example.test/client.json".into(),
        client_name: "Old".into(),
        redirect_uris_json: "[]".into(),
        client_kind: InboundOAuthClientKind::Cimd,
        cached_until: Some(mast_core::now_ms() - 1),
        created_at: 1,
    };
    let store = h.state.store.clone();
    store.upsert_inbound_oauth_client(&stale).await.unwrap();
    let (_, challenge) = pkce_pair();
    let path = authorize_path(&site.client_id(), "http://127.0.0.1:1/callback", &challenge);
    let page = h.get(&path).await;
    h.state.sweep().await;
    let left = store.get_inbound_oauth_client(&stale.client_id).await;
    assert!(left.unwrap().is_none());

    // A page the User is still reading can be approved, even if its document is never cached.
    let (agent_id, _) = h.agent_with_token("desktop").await;
    let fields = consent_fields(page.body.as_str().unwrap());
    let approved = submit_consent(&h, &fields, &agent_id).await;
    assert_eq!(
        approved.status,
        StatusCode::SEE_OTHER,
        "{:?}",
        approved.body
    );
}

#[tokio::test]
async fn masts_own_metadata_document_is_public_only_on_a_public_https_url() {
    const PATH: &str = "/oauth/client-metadata.json";
    let mut local = Harness::start().await;
    assert_eq!(local.get(PATH).await.status, StatusCode::NOT_FOUND);
    for base in ["https://localhost:8443", "http://mast.example.test"] {
        let mut h = Harness::start_with(|config| config.public_base_url = base.into()).await;
        assert_eq!(h.get(PATH).await.status, StatusCode::NOT_FOUND, "{base}");
    }

    let public = "https://mast.example.test";
    let mut h = Harness::start_with(|config| config.public_base_url = public.into()).await;
    let reply = h.get(PATH).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers["content-type"], "application/json");
    assert_eq!(reply.headers["cache-control"], "public, max-age=3600");
    assert_eq!(
        reply.body,
        json!({
            "client_id": "https://mast.example.test/oauth/client-metadata.json",
            "client_name": "MAST",
            "client_uri": "https://mast.example.test",
            "redirect_uris": ["https://mast.example.test/oauth/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        })
    );
}

#[tokio::test]
async fn oauth_start_reports_how_mast_identified_itself() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap());
    let base = upstream.clone();
    let app = axum::Router::new().fallback(move |uri: http::Uri| async move {
        axum::Json(match uri.path() {
            "/.well-known/oauth-protected-resource/mcp" => {
                json!({"resource": format!("{base}/mcp"), "authorization_servers": [base]})
            }
            "/register" => json!({"client_id": "registered"}),
            _ => json!({
                "issuer": base,
                "authorization_endpoint": format!("{base}/authorize"),
                "token_endpoint": format!("{base}/token"),
                "registration_endpoint": format!("{base}/register"),
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none"],
                "client_id_metadata_document_supported": true,
                "authorization_response_iss_parameter_supported": true,
            }),
        })
    });
    tokio::spawn(async move { axum::serve(listener, app).await });

    let public = "https://mast.example.test";
    let mut h = Harness::start_with(|config| config.public_base_url = public.into()).await;
    let vault = h.setup().await;
    let created = h
        .post(
            &format!("/api/v1/vaults/{vault}/services"),
            json!({
                "slug": "cimd", "display_name": "CIMD", "service_kind": "mcp_remote",
                "upstream_url": format!("{upstream}/mcp"), "auth_mode": "oauth21",
            }),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let id = created.body["service"]["id"].as_str().unwrap();
    let start = format!("/api/v1/services/{id}/oauth/start");
    for (body, method, client_id) in [
        (
            json!({"callback_mode": "server_callback"}),
            "cimd",
            "https://mast.example.test/oauth/client-metadata.json",
        ),
        (
            json!({"callback_mode": "server_callback", "prefer_dcr": true}),
            "dcr",
            "registered",
        ),
        (
            json!({"callback_mode": "paste_redirect"}),
            "dcr",
            "registered",
        ),
    ] {
        let started = h.post(&start, body).await;
        assert_eq!(started.status, StatusCode::OK, "{:?}", started.body);
        assert_eq!(started.body["registration_method"], method);
        let url = started.body["authorize_url"].as_str().unwrap();
        assert_eq!(query_param(url, "client_id").as_deref(), Some(client_id));
    }
}

// ---------------------------------------------------------------------------
// 6. Optional OIDC SSO
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct IdpCode {
    challenge: String,
    subject: String,
    email: String,
    email_verified: bool,
}

#[derive(Clone, Default)]
struct MockIdp {
    codes: Arc<Mutex<HashMap<String, IdpCode>>>,
    tokens: Arc<Mutex<HashMap<String, IdpCode>>>,
}

async fn start_mock_idp() -> (String, MockIdp) {
    use axum::extract::{Form, State};
    use axum::routing::{get, post};

    async fn token(
        State(idp): State<MockIdp>,
        Form(form): Form<HashMap<String, String>>,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;
        let code = form.get("code").cloned().unwrap_or_default();
        let Some(entry) = idp.codes.lock().unwrap().remove(&code) else {
            return (StatusCode::BAD_REQUEST, "invalid_grant").into_response();
        };
        let verifier = form.get("code_verifier").cloned().unwrap_or_default();
        let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        if computed != entry.challenge
            || form.get("client_id").map(String::as_str) != Some("mast-test")
            || form.get("client_secret").map(String::as_str) != Some("idp-client-secret")
        {
            return (StatusCode::BAD_REQUEST, "invalid_grant").into_response();
        }
        let access = format!("idp-at-{}", uuid::Uuid::new_v4());
        idp.tokens.lock().unwrap().insert(access.clone(), entry);
        axum::Json(json!({"access_token": access, "token_type": "Bearer", "expires_in": 60}))
            .into_response()
    }

    async fn userinfo(
        State(idp): State<MockIdp>,
        headers: axum::http::HeaderMap,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;
        let token = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or_default();
        match idp.tokens.lock().unwrap().get(token) {
            Some(entry) => axum::Json(json!({
                "sub": entry.subject, "email": entry.email, "email_verified": entry.email_verified,
            }))
            .into_response(),
            None => StatusCode::UNAUTHORIZED.into_response(),
        }
    }

    let idp = MockIdp::default();
    let app = axum::Router::new()
        .route("/authorize", get(|| async { "mock authorize" }))
        .route("/token", post(token))
        .route("/userinfo", get(userinfo))
        .with_state(idp.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base, idp)
}

#[tokio::test]
async fn oidc_sso_links_verified_email_and_rejects_unknown_identities() {
    let (idp_base, idp) = start_mock_idp().await;
    let provider = OidcProviderConfig {
        id: "mock".into(),
        display_name: "Mock IdP".into(),
        issuer: idp_base.clone(),
        authorization_endpoint: format!("{idp_base}/authorize"),
        token_endpoint: format!("{idp_base}/token"),
        userinfo_endpoint: format!("{idp_base}/userinfo"),
        client_id: "mast-test".into(),
        client_secret: Some(SecretString::new("idp-client-secret")),
        scopes: OidcProviderConfig::default_scopes(),
        allow_loopback_http: true,
        allow_email_linking: true,
    };
    assert!(!format!("{provider:?}").contains("idp-client-secret"));
    let mut h = Harness::start_with(move |config| config.oidc_providers = vec![provider]).await;
    h.setup().await;
    h.cookie = None;

    let providers = h.get("/api/v1/auth/oidc/providers").await;
    assert_eq!(
        providers.body,
        json!({"providers": [{"id": "mock", "display_name": "Mock IdP"}]})
    );
    let unknown = h.get("/api/v1/auth/oidc/login?provider=nope").await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);

    // Drives login → (mock IdP authorize) → callback; returns the callback response.
    let sso_client = h.client.clone();
    // The server's public URL is `http://127.0.0.1:<port>`; browsers belong on `localhost`.
    let sso_base = h.base.replace("127.0.0.1", "localhost");
    let sso = |subject: &'static str, email: &'static str, verified: bool| {
        let client = sso_client.clone();
        let base = sso_base.clone();
        let idp = idp.clone();
        let idp_base = idp_base.clone();
        async move {
            let login = client
                .get(format!("{base}/api/v1/auth/oidc/login?provider=mock"))
                .send()
                .await
                .unwrap();
            assert_eq!(login.status(), StatusCode::FOUND);
            let oidc_cookie = login
                .headers()
                .get_all(SET_COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .find_map(|s| {
                    s.split(';')
                        .next()
                        .filter(|p| p.starts_with("mast_oidc_state="))
                })
                .expect("login must set mast_oidc_state binding cookie")
                .to_owned();
            let location = login.headers()[LOCATION].to_str().unwrap().to_owned();
            assert!(location.starts_with(&format!("{idp_base}/authorize?")));
            assert_eq!(
                query_param(&location, "response_type").as_deref(),
                Some("code")
            );
            assert_eq!(
                query_param(&location, "code_challenge_method").as_deref(),
                Some("S256")
            );
            assert!(query_param(&location, "nonce").is_some());
            assert_eq!(
                query_param(&location, "redirect_uri").unwrap(),
                format!("{base}/api/v1/auth/oidc/callback")
            );
            let state = query_param(&location, "state").unwrap();
            let code = format!("code-{}", uuid::Uuid::new_v4());
            idp.codes.lock().unwrap().insert(
                code.clone(),
                IdpCode {
                    challenge: query_param(&location, "code_challenge").unwrap(),
                    subject: subject.into(),
                    email: email.into(),
                    email_verified: verified,
                },
            );
            client
                .get(format!(
                    "{base}/api/v1/auth/oidc/callback?code={code}&state={state}"
                ))
                .header(COOKIE, oidc_cookie)
                .send()
                .await
                .unwrap()
        }
    };

    // Someone who opened the numeric address is sent there first, before any cookie is set. The
    // cookie, which is good for one host only, then comes back with the callback.
    let numeric = h.get("/api/v1/auth/oidc/login?provider=mock").await;
    assert_eq!(numeric.status, StatusCode::FOUND);
    assert_eq!(
        numeric.headers[LOCATION],
        format!("{sso_base}/api/v1/auth/oidc/login?provider=mock")
    );
    assert!(!numeric.headers.contains_key(SET_COOKIE));

    // Unknown email: fail closed, no session, never auto-provisioned.
    let stranger = sso("sub-stranger", "stranger@example.test", true).await;
    assert_eq!(stranger.status(), StatusCode::FOUND);
    assert_eq!(stranger.headers()[LOCATION], "/login?oidc=unlinked");
    assert!(session_cookie(stranger.headers()).is_none());
    // Matching but unverified email is not linked either.
    let unverified = sso("sub-admin", "admin@example.test", false).await;
    assert_eq!(unverified.headers()[LOCATION], "/login?oidc=unlinked");
    assert!(session_cookie(unverified.headers()).is_none());

    // Verified email links the existing User and starts a session.
    let linked = sso("sub-admin", "ADMIN@example.test", true).await;
    assert_eq!(linked.status(), StatusCode::FOUND);
    assert_eq!(linked.headers()[LOCATION], "/vaults");
    h.cookie = session_cookie(linked.headers());
    assert!(h.cookie.is_some());
    let me = h.get("/api/v1/auth/me").await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body["user"]["username"], "admin");

    // Once linked, the subject alone identifies the User (email may change).
    h.cookie = None;
    let relogin = sso("sub-admin", "renamed@example.test", false).await;
    assert_eq!(relogin.headers()[LOCATION], "/vaults");
    h.cookie = session_cookie(relogin.headers());

    // Missing browser binding cookie (Login CSRF attempt) is rejected.
    let csrf_login = h
        .client
        .get(format!("{sso_base}/api/v1/auth/oidc/login?provider=mock"))
        .send()
        .await
        .unwrap();
    let csrf_state =
        query_param(csrf_login.headers()[LOCATION].to_str().unwrap(), "state").unwrap();
    let csrf_cb = h
        .client
        .get(format!(
            "{}/api/v1/auth/oidc/callback?code=any&state={csrf_state}",
            h.base
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(csrf_cb.headers()[LOCATION], "/login?oidc=error");
    assert!(session_cookie(csrf_cb.headers()).is_none());

    // A replayed / unknown state is rejected.
    let replay = h
        .client
        .get(format!(
            "{}/api/v1/auth/oidc/callback?code=x&state=bogus",
            h.base
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.headers()[LOCATION], "/login?oidc=error");

    let audit = audit_dump(&mut h).await;
    assert!(audit.contains("auth.oidc_login"));
    assert!(!audit.contains("idp-at-"));
    assert!(!audit.contains("idp-client-secret"));
    assert_audit_valid(&mut h).await;
}

// ---------------------------------------------------------------------------
// 7. Multi-user invites, opt-in cross-user Grants, curated MCP Bundles
// ---------------------------------------------------------------------------

#[tokio::test]
async fn invites_cross_user_grants_and_bundles() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let setup = h.setup_as("alice", "alice@example.test").await;
    let personal = setup["default_vault"]["id"].as_str().unwrap().to_owned();
    let dns_id = h.connect_dns(&demo, &personal, "dns").await;
    let alice_cookie = h.cookie.clone();

    // Admin invites Bob.
    let invite = h
        .post(
            "/api/v1/users/invites",
            json!({"email": "bob@example.test", "expires_in_hours": 10_000}),
        )
        .await;
    assert_eq!(invite.status, StatusCode::CREATED, "{:?}", invite.body);
    let invite_token = invite.body["invite_token"].as_str().unwrap().to_owned();
    assert!(invite_token.starts_with("mast_inv_"));
    assert_eq!(invite.body["invite"]["role"], "member");
    let expires = invite.body["invite"]["expires_at"].as_i64().unwrap();
    let created = invite.body["invite"]["created_at"].as_i64().unwrap();
    assert_eq!(expires - created, 720 * 3_600_000, "expiry clamped to 720h");
    let invites = h.get("/api/v1/users/invites").await;
    assert_eq!(invites.body["invites"].as_array().unwrap().len(), 1);
    assert!(!invites.body.to_string().contains(&invite_token));

    // Bob registers with the single-use invite.
    h.cookie = None;
    let register = |token: String| json!({"invite_token": token, "username": "bob", "display_name": "Bob", "email": "bob@example.test", "password": PASSWORD});
    let bad = h
        .post("/api/v1/auth/register", register("mast_inv_bogus".into()))
        .await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    // Email-bound invite refuses registration with a different email address.
    let wrong_email = h
        .post(
            "/api/v1/auth/register",
            json!({
                "invite_token": invite_token,
                "username": "mallory",
                "display_name": "Mallory",
                "email": "mallory@example.test",
                "password": PASSWORD,
            }),
        )
        .await;
    assert_eq!(wrong_email.status, StatusCode::FORBIDDEN);
    let bob = h
        .post("/api/v1/auth/register", register(invite_token.clone()))
        .await;
    assert_eq!(bob.status, StatusCode::CREATED, "{:?}", bob.body);
    assert_eq!(bob.body["user"]["role"], "member");
    assert_eq!(bob.body["default_vault"]["slug"], "personal");
    assert_eq!(bob.body["default_vault"]["unlocked"], true);
    let bob_vault = bob.body["default_vault"]["id"].as_str().unwrap().to_owned();
    let bob_cookie = h.cookie.clone();
    assert!(bob_cookie.is_some() && bob_cookie != alice_cookie);
    h.cookie = None;
    let reuse = h
        .post("/api/v1/auth/register", register(invite_token))
        .await;
    assert_eq!(
        reuse.status,
        StatusCode::UNAUTHORIZED,
        "invites are single-use"
    );

    // Bob is not an admin; he cannot list users/invites or create loopback/CIDR egress overrides.
    h.cookie = bob_cookie.clone();
    assert_eq!(h.get("/api/v1/users").await.status, StatusCode::FORBIDDEN);
    assert_eq!(
        h.get("/api/v1/users/invites").await.status,
        StatusCode::FORBIDDEN
    );
    let bob_ssrf = h
        .post(
            &format!("/api/v1/vaults/{bob_vault}/services"),
            json!({
                "slug": "ssrf-attempt",
                "display_name": "SSRF",
                "service_kind": "http_upstream",
                "upstream_url": "http://127.0.0.1:9999",
                "auth_mode": "none",
                "proxy_config": { "allowed_cidrs": ["127.0.0.1/32"] }
            }),
        )
        .await;
    assert_eq!(bob_ssrf.status, StatusCode::FORBIDDEN);
    let (bob_agent, bob_token) = h.agent_with_token("bob-bot").await;
    let init = rpc(
        1,
        "initialize",
        json!({"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "bob", "version": "1"}}),
    );
    for path in ["/mcp/u/alice/personal/dns", "/mcp/personal/dns"] {
        let hidden = h.mcp(path, &bob_token, init.clone(), None).await;
        assert_eq!(
            hidden.status,
            StatusCode::NOT_FOUND,
            "{path}: {:?}",
            hidden.body
        );
    }
    // Bob cannot grant access to Alice's Service.
    let steal = h
        .post(
            "/api/v1/grants",
            json!({"agent_id": bob_agent, "service_id": dns_id}),
        )
        .await;
    assert_eq!(steal.status, StatusCode::NOT_FOUND);

    // Alice finds Bob's Agent in the directory and opts in with a Grant.
    h.cookie = alice_cookie.clone();
    let directory = h.get("/api/v1/users/directory").await;
    assert_eq!(directory.status, StatusCode::OK);
    let entry = directory.body["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["slug"] == "bob-bot")
        .unwrap()
        .clone();
    assert_eq!(entry["owner_username"], "bob");
    assert!(
        directory.body["users"]
            .as_array()
            .unwrap()
            .iter()
            .all(|u| u.get("email").is_none())
    );
    let users = h.get("/api/v1/users").await;
    assert_eq!(users.body["users"].as_array().unwrap().len(), 2);
    let grant = h
        .grant(
            entry["id"].as_str().unwrap(),
            &dns_id,
            json!([
                {"capability": "list_zones", "effect": "allow"},
                {"capability": "create_dns_record", "effect": "ask"}
            ]),
        )
        .await;
    assert_eq!(grant["grant"]["agent_slug"], "bob-bot");

    // Bob sees the Grant on his Agent (read-only).
    h.cookie = bob_cookie.clone();
    let bob_grants = h.get("/api/v1/grants").await;
    assert_eq!(bob_grants.body["grants"].as_array().unwrap().len(), 1);

    // Bob's Agent now reaches Alice's Service through the /u/ route.
    let path = "/mcp/u/alice/personal/dns";
    let init_reply = h.mcp(path, &bob_token, init.clone(), None).await;
    assert_eq!(init_reply.status, StatusCode::OK, "{:?}", init_reply.body);
    let session = init_reply.headers["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let listed = h
        .mcp(
            path,
            &bob_token,
            rpc(2, "tools/list", json!({})),
            Some(&session),
        )
        .await;
    let names: Vec<_> = listed.body["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names, vec!["list_zones", "create_dns_record"]);

    // The `ask` call lands in ALICE's inbox, not Bob's.
    let ask = {
        let client = h.client.clone();
        let url = format!("{}{path}", h.base);
        let token = bob_token.clone();
        let session = session.clone();
        tokio::spawn(async move {
            to_reply(
                client
                    .post(url)
                    .header("Accept", "application/json, text/event-stream")
                    .header("mcp-session-id", session)
                    .bearer_auth(token)
                    .json(&tool_call(3, "create_dns_record", json!({"zone": "example.com", "type": "TXT", "name": "_bob.example.com", "content": "hi"})))
                    .send()
                    .await
                    .unwrap(),
            )
            .await
        })
    };
    h.cookie = alice_cookie.clone();
    let approval = wait_for_pending(&mut h, "dns").await;
    assert_eq!(approval["agent_slug"], "bob-bot");
    h.cookie = bob_cookie.clone();
    let bob_inbox = h.get("/api/v1/approvals?status=pending").await;
    assert_eq!(bob_inbox.body["approvals"].as_array().unwrap().len(), 0);
    h.cookie = alice_cookie.clone();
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
    let result = ask.await.unwrap();
    assert_eq!(result.status, StatusCode::OK, "{:?}", result.body);
    assert_eq!(result.body["result"]["isError"], false, "{:?}", result.body);

    // Curated Bundle owned by Alice.
    let invalid = h
        .post(
            "/api/v1/bundles",
            json!({"slug": "ops", "display_name": "Ops", "services": [{"service_id": dns_id, "tool_prefix": "bad__x"}]}),
        )
        .await;
    assert_eq!(invalid.status, StatusCode::UNPROCESSABLE_ENTITY);
    let bundle = h
        .post(
            "/api/v1/bundles",
            json!({"slug": "ops", "display_name": "Ops", "description": "On-call tools", "services": [{"service_id": dns_id, "tool_prefix": "dns"}]}),
        )
        .await;
    assert_eq!(bundle.status, StatusCode::CREATED, "{:?}", bundle.body);
    assert_eq!(
        bundle.body["bundle"]["mcp_endpoint_path"],
        "/mcp/bundles/ops"
    );
    assert_eq!(bundle.body["bundle"]["services"][0]["service_slug"], "dns");
    let bundle_id = bundle.body["bundle"]["id"].as_str().unwrap().to_owned();
    let listed_bundles = h.get("/api/v1/bundles").await;
    assert_eq!(listed_bundles.body["bundles"].as_array().unwrap().len(), 1);

    for path in ["/mcp/bundles/ops", "/mcp/u/alice/bundles/ops"] {
        let tools = h
            .mcp(path, &bob_token, rpc(4, "tools/list", json!({})), None)
            .await;
        assert_eq!(tools.status, StatusCode::OK, "{path}: {:?}", tools.body);
        let names: Vec<_> = tools.body["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(names, vec!["dns__list_zones", "dns__create_dns_record"]);
    }
    let called = h
        .mcp(
            "/mcp/bundles/ops",
            &bob_token,
            tool_call(5, "dns__list_zones", json!({})),
            None,
        )
        .await;
    assert_eq!(called.status, StatusCode::OK, "{:?}", called.body);
    assert_eq!(called.body["result"]["isError"], false, "{:?}", called.body);
    // Wrong owner in the /u/ form looks like a missing Bundle.
    let wrong_owner = h
        .mcp(
            "/mcp/u/bob/bundles/ops",
            &bob_token,
            rpc(6, "tools/list", json!({})),
            None,
        )
        .await;
    assert_eq!(wrong_owner.status, StatusCode::NOT_FOUND);

    let patched = h
        .send(
            Method::PATCH,
            &format!("/api/v1/bundles/{bundle_id}"),
            Some(json!({"display_name": "Ops (renamed)"})),
            true,
        )
        .await;
    assert_eq!(patched.status, StatusCode::OK, "{:?}", patched.body);
    assert_eq!(patched.body["bundle"]["display_name"], "Ops (renamed)");

    // Revoking the Grant hides Alice's Service from Bob's Agent again (silent 404).
    let grant_id = grant["grant"]["id"].as_str().unwrap();
    let revoked = h
        .send(
            Method::PATCH,
            &format!("/api/v1/grants/{grant_id}"),
            Some(json!({"revoked": true})),
            true,
        )
        .await;
    assert_eq!(revoked.status, StatusCode::OK, "{:?}", revoked.body);
    let hidden = h.mcp(path, &bob_token, init, None).await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    let hidden_bundle = h
        .mcp(
            "/mcp/bundles/ops",
            &bob_token,
            rpc(7, "tools/list", json!({})),
            None,
        )
        .await;
    assert_eq!(hidden_bundle.status, StatusCode::NOT_FOUND);

    let deleted = h
        .send(
            Method::DELETE,
            &format!("/api/v1/bundles/{bundle_id}"),
            None,
            true,
        )
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);

    let audit = audit_dump(&mut h).await;
    for event in [
        "user.invite_created",
        "user.registered",
        "bundle.created",
        "grant.created",
    ] {
        assert!(audit.contains(event), "missing {event}");
    }
    assert_audit_valid(&mut h).await;
}

// ---------------------------------------------------------------------------
// Egress guard: MCP Services, Notification Channels, and OIDC
// ---------------------------------------------------------------------------

/// Registers a non-Admin through an invite and signs in as them. Returns their User and Vault IDs.
async fn sign_in_member(h: &mut Harness) -> (String, String) {
    let invite = h
        .post(
            "/api/v1/users/invites",
            json!({"email": "bob@example.test"}),
        )
        .await;
    h.cookie = None;
    let bob = h
        .post(
            "/api/v1/auth/register",
            json!({"invite_token": invite.body["invite_token"], "username": "bob",
                   "display_name": "Bob", "email": "bob@example.test", "password": PASSWORD}),
        )
        .await;
    assert_eq!(bob.status, StatusCode::CREATED, "{:?}", bob.body);
    assert_eq!(bob.body["user"]["role"], "member");
    let id = |value: &Value| value["id"].as_str().unwrap().to_owned();
    (id(&bob.body["user"]), id(&bob.body["default_vault"]))
}

fn mcp_service(slug: &str, url: &str, proxy_config: Value) -> Value {
    json!({"slug": slug, "display_name": slug, "service_kind": "mcp_remote", "upstream_url": url,
           "mcp_transport": "streamable_http", "auth_mode": "none", "proxy_config": proxy_config})
}

#[tokio::test]
async fn mcp_egress_overrides_are_admin_only_and_enforced() {
    let mut h = Harness::start().await;
    let demo = DemoServers::start(
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
    )
    .await
    .unwrap();
    let vault = h.setup().await;
    let services = format!("/api/v1/vaults/{vault}/services");
    let loopback = demo.upstream.mcp_url();

    // A literal loopback URL opts in by itself, but only to loopback.
    let auto = h
        .post(&services, mcp_service("auto", &loopback, Value::Null))
        .await;
    assert_eq!(auto.status, StatusCode::CREATED, "{:?}", auto.body);
    assert_eq!(auto.body["service"]["allow_loopback"], true);
    assert_eq!(auto.body["service"]["allowed_cidrs"], json!([]));
    let public = h
        .post(
            &services,
            mcp_service("public", "https://mcp.example.test/mcp", Value::Null),
        )
        .await;
    assert_eq!(public.body["service"]["allow_loopback"], false);

    // Without the opt-in, tool sync and OAuth discovery are refused.
    let strict = json!({"allow_loopback": false});
    let sync = h
        .post(&services, mcp_service("strict", &loopback, strict.clone()))
        .await;
    let id = sync.body["service"]["id"].as_str().unwrap().to_owned();
    let path = format!("/api/v1/services/{id}");
    let blocked = h.post(&format!("{path}/tools/sync"), json!({})).await;
    assert_eq!(blocked.status, StatusCode::FORBIDDEN, "{:?}", blocked.body);
    assert!(blocked.body.to_string().contains("egress policy"));
    let mut discovery = mcp_service("discover", &loopback, strict);
    discovery["auth_mode"] = json!("oauth21");
    discovery["oauth_client"] = json!({"client_id": "x"});
    let discovery = h.post(&services, discovery).await;
    assert_eq!(discovery.status, StatusCode::FORBIDDEN);

    // An Admin can open one network later; other settings and bad CIDRs are refused.
    for bad in [
        json!({"allowed_cidrs": ["127.0.0.1"]}),
        json!({"allowed_hosts": ["example.test"]}),
        json!({"inject_header": "x-key"}),
    ] {
        let reply = h
            .send(
                Method::PATCH,
                &path,
                Some(json!({"proxy_config": bad})),
                true,
            )
            .await;
        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let opened = h
        .send(
            Method::PATCH,
            &path,
            Some(json!({"proxy_config": {"allowed_cidrs": ["127.0.0.1/32"]}})),
            true,
        )
        .await;
    assert_eq!(opened.status, StatusCode::OK, "{:?}", opened.body);
    assert_eq!(
        opened.body["service"]["allowed_cidrs"],
        json!(["127.0.0.1/32"])
    );
    let reached = h.post(&format!("{path}/tools/sync"), json!({})).await;
    // The demo upstream wants a token that this Service does not have.
    assert_eq!(
        reached.status,
        StatusCode::BAD_GATEWAY,
        "{:?}",
        reached.body
    );
    assert_eq!(reached.body["error"]["code"], "upstream_auth_failed");

    // A non-Admin editor of the same Vault cannot move that opening to another endpoint.
    let admin = h.cookie.clone();
    let (bob_id, bob_vault) = sign_in_member(&mut h).await;
    let bob = h.cookie.clone();
    h.cookie = admin;
    let added = h
        .post(
            &format!("/api/v1/vaults/{vault}/members"),
            json!({"user_id": bob_id, "role": "editor"}),
        )
        .await;
    assert!(added.status.is_success(), "{:?}", added.body);
    h.cookie = bob;
    for body in [
        json!({"upstream_url": "https://other.example.test/mcp"}),
        json!({"proxy_config": {"allow_loopback": true}}),
        json!({"proxy_config": {"allowed_cidrs": ["10.0.0.0/8"]}}),
    ] {
        let reply = h.send(Method::PATCH, &path, Some(body), true).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{:?}", reply.body);
    }
    let renamed = h
        .send(
            Method::PATCH,
            &path,
            Some(json!({"display_name": "Renamed"})),
            true,
        )
        .await;
    assert_eq!(renamed.status, StatusCode::OK, "{:?}", renamed.body);

    // Nor can they create one with overrides or an obscured loopback host.
    let services = format!("/api/v1/vaults/{bob_vault}/services");
    for (url, config) in [
        (
            "https://mcp.example.test/mcp",
            json!({"allow_loopback": true}),
        ),
        (
            "https://mcp.example.test/mcp",
            json!({"allowed_cidrs": ["10.0.0.0/8"]}),
        ),
        ("http://127.0.0.1:9/mcp", Value::Null),
        ("https://[::ffff:127.0.0.1]/mcp", Value::Null),
        ("https://[64:ff9b::7f00:1]/mcp", Value::Null),
        ("https://localhost./mcp", Value::Null),
        ("https://x.localhost/mcp", Value::Null),
    ] {
        let reply = h.post(&services, mcp_service("nope", url, config)).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{url}");
    }
    let plain = h
        .post(
            &services,
            mcp_service("fine", "https://mcp.example.test/mcp", json!({})),
        )
        .await;
    assert_eq!(plain.status, StatusCode::CREATED, "{:?}", plain.body);
}

#[tokio::test]
async fn notification_channels_to_private_hosts_need_an_admin() {
    let mut h = Harness::start().await;
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = hits.clone();
    let app = axum::Router::new().fallback(move || async move {
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        "ok"
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let channel = |url: String, egress: Value| {
        let mut config = json!({"url": url});
        config
            .as_object_mut()
            .unwrap()
            .extend(egress.as_object().unwrap().clone());
        json!({"kind": "webhook", "display_name": "Hook", "config": config})
    };
    const CHANNELS: &str = "/api/v1/notifications/channels";
    let literal = format!("http://127.0.0.1:{port}/x");
    let name = format!("http://localhost:{port}/x");

    h.setup().await;
    let admin = h.cookie.clone();
    for (url, egress) in [
        (&literal, json!({"allow_loopback": true})),
        (&name, json!({"allow_loopback": true})),
        (&literal, json!({"allowed_cidrs": ["127.0.0.0/8"]})),
    ] {
        let created = h.post(CHANNELS, channel(url.clone(), egress)).await;
        assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
        let id = created.body["channel"]["id"].as_str().unwrap();
        let test = h.post(&format!("{CHANNELS}/{id}/test"), json!({})).await;
        assert_eq!(test.body["delivered"], true, "{:?}", test.body);
    }
    assert_eq!(hits.swap(0, std::sync::atomic::Ordering::SeqCst), 3);

    sign_in_member(&mut h).await;
    let bob = h.cookie.clone();
    // An Admin who does not opt in is refused as well.
    for cookie in [admin, bob.clone()] {
        h.cookie = cookie;
        for url in [
            literal.clone(),
            format!("http://[::ffff:127.0.0.1]:{port}/x"),
            "http://169.254.169.254/latest".into(),
            "http://10.0.0.1/x".into(),
        ] {
            let reply = h.post(CHANNELS, channel(url.clone(), json!({}))).await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{url}");
        }
    }
    h.cookie = bob;
    for egress in [
        json!({"allow_loopback": true}),
        json!({"allow_cidrs": ["10.0.0.0/8"]}),
        json!({"allowed_cidrs": ["10.0.0.0/8"]}),
    ] {
        for url in [&literal, "https://hooks.example.test/x"] {
            let reply = h.post(CHANNELS, channel(url.into(), egress.clone())).await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{url} {egress}");
        }
    }
    // A name is judged by what it resolves to, when it is used.
    let created = h.post(CHANNELS, channel(name, json!({}))).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    assert_eq!(created.body["channel"]["allow_loopback"], false);
    let id = created.body["channel"]["id"].as_str().unwrap();
    let test = h.post(&format!("{CHANNELS}/{id}/test"), json!({})).await;
    assert_eq!(test.body["delivered"], false);
    assert!(
        test.body["detail"]
            .as_str()
            .unwrap()
            .contains("egress policy")
    );
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn oidc_exchange_never_connects_to_a_private_provider_without_opt_in() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let providers = ["localhost", "127.0.0.1", "[::ffff:127.0.0.1]"].map(|host| {
        let base = format!("https://{host}:{port}");
        OidcProviderConfig {
            id: host.into(),
            display_name: host.into(),
            issuer: base.clone(),
            authorization_endpoint: format!("{base}/authorize"),
            token_endpoint: format!("{base}/token"),
            userinfo_endpoint: format!("{base}/userinfo"),
            client_id: "mast-test".into(),
            client_secret: None,
            scopes: OidcProviderConfig::default_scopes(),
            allow_loopback_http: false,
            allow_email_linking: false,
        }
    });
    let ids = providers.clone().map(|p| p.id);
    let mut h = Harness::start_with(move |config| config.oidc_providers = providers.into()).await;
    h.setup().await;
    let browser = h.base.replace("127.0.0.1", "localhost");
    for id in ids {
        let login = h
            .client
            .get(format!("{browser}/api/v1/auth/oidc/login"))
            .query(&[("provider", &id)])
            .send()
            .await
            .unwrap();
        assert_eq!(login.status(), StatusCode::FOUND, "{id}");
        let cookie = login.headers()[SET_COOKIE].to_str().unwrap();
        let cookie = cookie.split(';').next().unwrap().to_owned();
        let state = query_param(login.headers()[LOCATION].to_str().unwrap(), "state").unwrap();
        let callback = h
            .client
            .get(format!("{browser}/api/v1/auth/oidc/callback"))
            .query(&[("code", "abc"), ("state", state.as_str())])
            .header(COOKIE, cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(callback.headers()[LOCATION], "/login?oidc=error", "{id}");
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "a blocked provider received a connection"
    );
}

#[tokio::test]
async fn only_an_admin_moves_endpoints_under_egress_overrides() {
    use mast_core::ServiceId;
    use mast_store::{AuditRepo, CredentialRepo};

    let mut h = Harness::start().await;
    // Any request MAST sends would arrive here.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let vault = h.setup().await;
    let services = format!("/api/v1/vaults/{vault}/services");
    let client = json!({"client_id": "saved", "client_secret": "s1",
                        "authorize_url": format!("{base}/authorize"),
                        "token_url": format!("{base}/token"), "issuer": base});
    let mut ids = Vec::new();
    for (slug, body) in [
        (
            "http-oauth",
            json!({"service_kind": "http_upstream", "auth_mode": "oauth21", "oauth_client": client}),
        ),
        (
            "mcp-oauth",
            json!({"service_kind": "mcp_remote", "auth_mode": "oauth21", "oauth_client": client}),
        ),
        (
            "http-cidr",
            json!({"service_kind": "http_upstream", "auth_mode": "static_bearer",
                   "static_secret": {"value": "v"},
                   "proxy_config": {"allow_loopback": false, "allowed_cidrs": ["10.0.0.0/8"]}}),
        ),
        (
            "generic",
            json!({"service_kind": "generic_secret", "auth_mode": "http_basic",
                   "generic_login": {"username": "u", "password": "p"}}),
        ),
        // No overrides, so an editor may move it.
        (
            "public",
            json!({"service_kind": "http_upstream", "auth_mode": "none",
                   "upstream_url": "https://api.example.test/"}),
        ),
    ] {
        let mut request =
            json!({"slug": slug, "display_name": slug, "upstream_url": format!("{base}/api")});
        request
            .as_object_mut()
            .unwrap()
            .extend(body.as_object().unwrap().clone());
        let created = h.post(&services, request).await;
        assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
        ids.push(created.body["service"]["id"].as_str().unwrap().to_owned());
    }
    let admin = h.cookie.clone();
    let (bob_id, _) = sign_in_member(&mut h).await;
    let bob = h.cookie.clone();
    h.cookie = admin.clone();
    let added = h
        .post(
            &format!("/api/v1/vaults/{vault}/members"),
            json!({"user_id": bob_id, "role": "editor"}),
        )
        .await;
    assert!(added.status.is_success(), "{:?}", added.body);
    h.cookie = bob;

    let edited = |changes: Value| {
        let mut client = client.clone();
        client
            .as_object_mut()
            .unwrap()
            .extend(changes.as_object().unwrap().clone());
        json!({"display_name": "Changed", "oauth_client": client})
    };
    let move_url = json!({"display_name": "Changed", "upstream_url": format!("{base}/other")});
    let withdraw = json!({"upstream_url": "https://other.example.test/",
                          "proxy_config": {"allow_loopback": false, "allowed_cidrs": []}});
    let mut refused: Vec<(&String, Value)> = Vec::new();
    for id in &ids[..2] {
        refused.extend([
            (id, edited(json!({"token_url": format!("{base}/other")}))),
            (
                id,
                edited(json!({"authorize_url": format!("{base}/other")})),
            ),
            (id, edited(json!({"issuer": format!("{base}/other")}))),
            (id, edited(json!({"issuer": null}))),
            // Leaving one out would run discovery.
            (id, edited(json!({"token_url": null}))),
            (id, json!({"oauth_client": {"client_id": "x"}})),
            (id, withdraw.clone()),
        ]);
    }
    refused.extend(ids[..4].iter().map(|id| (id, move_url.clone())));
    for (id, body) in refused {
        let service_id = ServiceId::from(id.as_str());
        let path = format!("/api/v1/services/{id}");
        let store = h.state.store.clone();
        let snapshot = async || {
            (
                format!("{:?}", store.get_service_by_id(&service_id).await.unwrap()),
                format!(
                    "{:?}",
                    store
                        .list_credentials_for_service(&service_id)
                        .await
                        .unwrap()
                ),
                store.list_all_audit_events_ordered().await.unwrap().len(),
            )
        };
        let before = snapshot().await;
        let reply = h.send(Method::PATCH, &path, Some(body.clone()), true).await;
        assert_eq!(
            reply.status,
            StatusCode::FORBIDDEN,
            "{body} {:?}",
            reply.body
        );
        assert_eq!(snapshot().await, before, "{body}");
    }
    let connection = tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
    assert!(connection.is_err(), "a refused edit contacted the network");

    // Rotating the client secret at the saved endpoints is still an editor's job.
    for id in &ids[..2] {
        let path = format!("/api/v1/services/{id}");
        let body = edited(json!({"client_secret": "s2"}));
        let reply = h.send(Method::PATCH, &path, Some(body), true).await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    }
    let public = format!("/api/v1/services/{}", ids[4]);
    let body = json!({"upstream_url": "https://other.example.test/"});
    let reply = h.send(Method::PATCH, &public, Some(body), true).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    h.cookie = admin;
    for id in &ids[..4] {
        let path = format!("/api/v1/services/{id}");
        let reply = h
            .send(Method::PATCH, &path, Some(move_url.clone()), true)
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    }
}

/// Clients answer `Bearer realm="mast"` by discarding their Agent token, and the UI answers
/// any 401 by signing the User out. Both must be about MAST's own authentication.
#[tokio::test]
async fn only_agent_authentication_failures_carry_a_bearer_challenge() {
    const CHALLENGE: &str = "Bearer realm=\"mast\"";
    const SECRET: &str = "upstream-secret-value";
    // Refuses everything, with a challenge that looks like MAST's.
    let refusing = axum::Router::new().fallback(|| async {
        (
            StatusCode::UNAUTHORIZED,
            [("www-authenticate", CHALLENGE)],
            format!("bad token {SECRET}"),
        )
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let refusing_url = format!("http://{}", listener.local_addr().unwrap());
    let upstream = tokio::spawn(async move { axum::serve(listener, refusing).await.unwrap() });

    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let vault = h.setup().await;
    let (agent_id, token) = h.agent_with_token("bot").await;
    let secret = json!({"value": SECRET});
    let mut ids = Vec::new();
    for body in [
        json!({"slug": "refused", "display_name": "Refused", "service_kind": "mcp_remote",
               "mcp_transport": "streamable_http", "upstream_url": format!("{refusing_url}/mcp"),
               "auth_mode": "static_bearer", "static_secret": secret}),
        json!({"slug": "unenrolled", "display_name": "Unenrolled", "service_kind": "mcp_remote",
               "mcp_transport": "streamable_http", "upstream_url": demo.upstream.mcp_url(),
               "auth_mode": "oauth21"}),
        json!({"slug": "api", "display_name": "API", "service_kind": "http_upstream",
               "upstream_url": refusing_url, "auth_mode": "none"}),
        json!({"slug": "api-unenrolled", "display_name": "API", "service_kind": "http_upstream",
               "upstream_url": refusing_url, "auth_mode": "oauth21",
               "oauth_client": {"client_id": "x", "authorize_url": format!("{refusing_url}/a"),
                                "token_url": format!("{refusing_url}/t")}}),
    ] {
        let created = h
            .post(&format!("/api/v1/vaults/{vault}/services"), body)
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
        let id = created.body["service"]["id"].as_str().unwrap().to_owned();
        let rules = json!([{"capability": "echo", "effect": "allow"},
                           {"capability": "GET /*", "effect": "allow"}]);
        h.grant(&agent_id, &id, rules).await;
        ids.push(id);
    }

    // Upstream trouble is a 502 without a challenge, on every plane.
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": "echo", "arguments": {}}});
    let mut replies = Vec::new();
    for slug in ["refused", "unenrolled"] {
        let path = format!("/mcp/personal/{slug}");
        replies.push(h.mcp(&path, &token, call.clone(), None).await);
        let sse = format!("{path}/sse");
        for path in [&path, &sse] {
            replies.push(h.agent(Method::GET, path, Some(&token), None).await);
        }
    }
    replies.push(
        h.agent(
            Method::GET,
            "/proxy/personal/api-unenrolled/x",
            Some(&token),
            None,
        )
        .await,
    );
    for id in &ids[..2] {
        let path = format!("/api/v1/services/{id}/tools/sync");
        replies.push(h.post(&path, json!({})).await);
    }
    for reply in replies {
        assert_eq!(reply.status, StatusCode::BAD_GATEWAY, "{:?}", reply.body);
        assert_eq!(reply.body["error"]["code"], "upstream_auth_failed");
        assert!(!reply.headers.contains_key("www-authenticate"));
        assert!(!reply.body.to_string().contains(SECRET));
    }
    // The HTTP proxy passes statuses on, but not a challenge the Agent cannot answer.
    let proxied = h
        .agent(Method::GET, "/proxy/personal/api/x", Some(&token), None)
        .await;
    assert_eq!(proxied.status, StatusCode::UNAUTHORIZED);
    assert!(!proxied.headers.contains_key("www-authenticate"));

    // A missing or bad Agent token still gets the challenge everywhere.
    let service = &ids[0];
    for (method, path) in [
        (Method::POST, "/mcp/personal/refused".to_owned()),
        (Method::GET, "/mcp/personal/refused/sse".to_owned()),
        (Method::POST, "/mcp/personal/refused/messages".to_owned()),
        (Method::POST, "/mcp/bundles/any".to_owned()),
        (Method::GET, "/proxy/personal/api/x".to_owned()),
        (
            Method::GET,
            format!("/api/v1/services/{service}/ssh/ca-pubkey"),
        ),
    ] {
        for token in [None, Some("mast_ag_bad")] {
            let reply = h.agent(method.clone(), &path, token, None).await;
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{path}");
            assert_eq!(reply.headers["www-authenticate"], CHALLENGE, "{path}");
            assert_eq!(reply.body["error"]["code"], "unauthorized");
        }
    }
    // The User's own session errors are not about Bearer tokens.
    h.cookie = None;
    let signed_out = h.get("/api/v1/agents").await;
    assert_eq!(signed_out.status, StatusCode::UNAUTHORIZED);
    assert!(!signed_out.headers.contains_key("www-authenticate"));
    upstream.abort();
}

// ---------------------------------------------------------------------------
// OAuth scope metadata and scope selection
// ---------------------------------------------------------------------------

/// An OAuth-protected MCP server whose metadata a test can change between requests.
#[derive(Clone, Default)]
struct ScopeUpstream {
    base: String,
    /// `scopes_supported` of the protected resource and of the authorization server.
    scopes: Arc<Mutex<(Value, Value)>>,
    /// Replaces the authorization server metadata.
    broken: Arc<Mutex<Option<(u16, String)>>>,
    /// Names another authorization server than this one.
    issuer: Arc<Mutex<Option<String>>>,
    /// Holds back the protected resource metadata until notified.
    pause: Arc<Mutex<Option<Arc<tokio::sync::Notify>>>>,
    hits: Arc<Mutex<Vec<String>>>,
    registrations: Arc<Mutex<Vec<Value>>>,
}

impl ScopeUpstream {
    async fn start() -> Self {
        use axum::extract::{OriginalUri, State};
        use axum::response::IntoResponse;

        async fn answer(
            State(up): State<ScopeUpstream>,
            OriginalUri(uri): OriginalUri,
            body: String,
        ) -> axum::response::Response {
            let base = &up.base;
            up.hits.lock().unwrap().push(uri.path().to_owned());
            let (resource, server) = up.scopes.lock().unwrap().clone();
            let mut reply = match uri.path() {
                "/.well-known/oauth-protected-resource/mcp" => {
                    let pause = up.pause.lock().unwrap().clone();
                    if let Some(pause) = pause {
                        pause.notified().await;
                    }
                    let issuer = up.issuer.lock().unwrap().clone();
                    json!({"resource": format!("{base}/mcp"), "scopes_supported": resource,
                           "authorization_servers": [issuer.as_ref().unwrap_or(base)]})
                }
                "/.well-known/oauth-authorization-server" => {
                    if let Some((status, body)) = up.broken.lock().unwrap().clone() {
                        return (StatusCode::from_u16(status).unwrap(), body).into_response();
                    }
                    json!({"issuer": base, "scopes_supported": server,
                           "authorization_endpoint": format!("{base}/authorize"),
                           "token_endpoint": format!("{base}/token"),
                           "registration_endpoint": format!("{base}/register"),
                           "code_challenge_methods_supported": ["S256"],
                           "token_endpoint_auth_methods_supported": ["none"]})
                }
                "/register" => {
                    let request = serde_json::from_str(&body).unwrap();
                    up.registrations.lock().unwrap().push(request);
                    json!({"client_id": "dcr", "token_endpoint_auth_method": "none"})
                }
                _ => return StatusCode::NOT_FOUND.into_response(),
            };
            if let Some(map) = reply.as_object_mut() {
                map.retain(|_, value| !value.is_null());
            }
            axum::Json(reply).into_response()
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = Self {
            base: format!("http://{}", listener.local_addr().unwrap()),
            ..Self::default()
        };
        let app = axum::Router::new()
            .fallback(answer)
            .with_state(upstream.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        upstream
    }

    fn advertise(&self, resource: Value, server: Value) {
        *self.scopes.lock().unwrap() = (resource, server);
    }

    /// Creates an OAuth 2.1 Service for this upstream and returns its API path.
    async fn service(&self, h: &mut Harness, vault: &str, slug: &str, extra: Value) -> String {
        let mut body = mcp_service(slug, &format!("{}/mcp", self.base), Value::Null);
        body["auth_mode"] = json!("oauth21");
        for (key, value) in extra.as_object().into_iter().flatten() {
            body[key] = value.clone();
        }
        let created = h
            .post(&format!("/api/v1/vaults/{vault}/services"), body)
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
        let id = created.body["service"]["id"].as_str().unwrap();
        format!("/api/v1/services/{id}")
    }

    fn static_client(&self, scopes: Value) -> Value {
        json!({"oauth_client": {
            "client_id": "static", "client_secret": "client-secret-value", "scopes": scopes,
            "authorize_url": format!("{}/authorize", self.base),
            "token_url": format!("{}/token", self.base),
        }})
    }
}

#[tokio::test]
async fn oauth_metadata_reports_bounded_scopes_and_flags_sensitive_ones() {
    let mut h = Harness::start().await;
    let vault = h.setup().await;
    let upstream = ScopeUpstream::start().await;
    let path = upstream.service(&mut h, &vault, "dcr", Value::Null).await;
    let metadata = format!("{path}/oauth/metadata");

    // The protected resource knows its own scopes best.
    upstream.advertise(
        json!([
            "mail.read",
            "cards:read",
            "mail.read",
            "agentic",
            "bad scope",
            7
        ]),
        json!(["from-the-server"]),
    );
    let reply = h.get(&metadata).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert_eq!(
        reply.body,
        json!({
            "scopes_supported": ["mail.read", "cards:read", "agentic"],
            "configured_scopes": [],
            "configured_scopes_truncated": false,
            "sensitive_scopes": ["cards:read", "agentic"],
        })
    );

    // Without any there, those of the authorization server count.
    for resource in [Value::Null, json!([]), json!("mail.read"), json!([" "])] {
        upstream.advertise(resource.clone(), json!(["openid", "admin"]));
        let reply = h.get(&metadata).await;
        assert_eq!(
            reply.body["scopes_supported"],
            json!(["openid", "admin"]),
            "{resource}"
        );
        assert_eq!(reply.body["sensitive_scopes"], json!(["admin"]));
    }

    // A provider that lists nothing is not an error, and a huge list is cut.
    upstream.advertise(Value::Null, Value::Null);
    let reply = h.get(&metadata).await;
    assert_eq!(reply.body["scopes_supported"], json!([]));
    assert!(reply.body.get("discovery_error").is_none());
    let many: Vec<String> = (0..5_000).map(|i| format!("scope-{i}")).collect();
    upstream.advertise(json!(many), Value::Null);
    let reply = h.get(&metadata).await;
    assert_eq!(
        reply.body["scopes_supported"],
        json!(many[..mast_mcp::MAX_SCOPES])
    );
}

#[tokio::test]
async fn oauth_metadata_failures_are_reported_without_upstream_content() {
    let mut h = Harness::start().await;
    let vault = h.setup().await;
    let upstream = ScopeUpstream::start().await;
    upstream.advertise(json!(["mail.read"]), Value::Null);
    let client = upstream.static_client(json!(["mail.read cards:read", "mail.read"]));
    let path = upstream.service(&mut h, &vault, "static", client).await;
    for (status, body) in [
        (500, "upstream-private-detail"),
        (200, "upstream-private-detail"),
        (
            200,
            r#"{"issuer": "https://upstream-private-detail.example.test"}"#,
        ),
    ] {
        *upstream.broken.lock().unwrap() = Some((status, body.into()));
        let reply = h.get(&format!("{path}/oauth/metadata")).await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        assert_eq!(reply.body["scopes_supported"], json!([]));
        assert_eq!(reply.body["sensitive_scopes"], json!([]));
        assert!(!reply.body["discovery_error"].as_str().unwrap().is_empty());
        let server = "/.well-known/oauth-authorization-server".to_owned();
        assert!(upstream.hits.lock().unwrap().contains(&server));
        // The static client's scopes are still offered, one per entry.
        assert_eq!(
            reply.body["configured_scopes"],
            json!(["mail.read", "cards:read"])
        );
        let text = reply.body.to_string();
        assert!(!text.contains("upstream-private-detail"), "{text}");
        assert!(!text.contains("client-secret-value"), "{text}");
    }

    // The Service's egress policy applies: nothing is sent to a blocked address.
    let strict = json!({"proxy_config": {"allow_loopback": false}});
    let blocked = upstream.service(&mut h, &vault, "blocked", strict).await;
    upstream.hits.lock().unwrap().clear();
    let reply = h.get(&format!("{blocked}/oauth/metadata")).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    let reason = reply.body["discovery_error"].as_str().unwrap();
    assert!(reason.contains("egress policy"), "{reason}");
    assert!(upstream.hits.lock().unwrap().is_empty());
}

#[tokio::test]
async fn oauth_metadata_needs_an_editor_an_oauth_service_and_an_unlocked_vault() {
    let mut h = Harness::start().await;
    let vault = h.setup().await;
    let upstream = ScopeUpstream::start().await;
    upstream.advertise(json!(["mail.read"]), Value::Null);
    let path = upstream.service(&mut h, &vault, "dcr", Value::Null).await;
    let metadata = format!("{path}/oauth/metadata");
    let none = json!({"auth_mode": "none"});
    let none = upstream.service(&mut h, &vault, "none", none).await;
    let reply = h.get(&format!("{none}/oauth/metadata")).await;
    assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);

    let admin = h.cookie.take();
    assert_eq!(h.get(&metadata).await.status, StatusCode::UNAUTHORIZED);
    h.cookie = admin.clone();
    let (bob_id, _) = sign_in_member(&mut h).await;
    let bob = h.cookie.clone();
    assert_eq!(h.get(&metadata).await.status, StatusCode::NOT_FOUND);
    let members = format!("/api/v1/vaults/{vault}/members");
    for (role, expected) in [
        ("member", StatusCode::FORBIDDEN),
        ("editor", StatusCode::OK),
    ] {
        h.cookie = admin.clone();
        let changed = if role == "member" {
            h.post(&members, json!({"user_id": bob_id, "role": role}))
                .await
        } else {
            let member = format!("{members}/{bob_id}");
            h.send(Method::PATCH, &member, Some(json!({"role": role})), true)
                .await
        };
        assert!(changed.status.is_success(), "{:?}", changed.body);
        h.cookie = bob.clone();
        upstream.hits.lock().unwrap().clear();
        let reply = h.get(&metadata).await;
        assert_eq!(reply.status, expected, "{role}: {:?}", reply.body);
        let contacted = !upstream.hits.lock().unwrap().is_empty();
        assert_eq!(contacted, expected == StatusCode::OK, "{role}");
    }

    h.cookie = admin;
    let locked = h
        .post(&format!("/api/v1/vaults/{vault}/lock"), json!({}))
        .await;
    assert_eq!(locked.status, StatusCode::OK, "{:?}", locked.body);
    assert_eq!(h.get(&metadata).await.status, StatusCode::LOCKED);
}

#[tokio::test]
async fn oauth_start_requests_exactly_the_chosen_scopes() {
    let mut h = Harness::start().await;
    let vault = h.setup().await;
    let upstream = ScopeUpstream::start().await;
    upstream.advertise(json!(["mail.read", "cards:read"]), Value::Null);
    let dcr = upstream.service(&mut h, &vault, "dcr", Value::Null).await;
    let client = upstream.static_client(json!(["mail.read", "cards:read"]));
    let fixed = upstream.service(&mut h, &vault, "static", client).await;
    let start = |scopes: Option<Value>| {
        let mut body = json!({"callback_mode": "paste_redirect"});
        if let Some(scopes) = scopes {
            body["scopes"] = scopes;
        }
        body
    };

    for (path, scopes, expected) in [
        (&dcr, None, None),
        (
            &dcr,
            Some(json!(["mail.read", " offline_access "])),
            Some("mail.read offline_access"),
        ),
        (&fixed, None, Some("mail.read cards:read")),
        (&fixed, Some(json!(["mail.read"])), Some("mail.read")),
    ] {
        upstream.registrations.lock().unwrap().clear();
        let reply = h.post(&format!("{path}/oauth/start"), start(scopes)).await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
        let url = reply.body["authorize_url"].as_str().unwrap();
        assert_eq!(query_param(url, "scope").as_deref(), expected);
        // Dynamic registration asks for the same scopes.
        if let Some(registration) = upstream.registrations.lock().unwrap().first() {
            assert_eq!(registration["scope"].as_str(), expected);
        }
    }

    upstream.registrations.lock().unwrap().clear();
    use mast_store::OAuthFlowRepo;
    let flows = h.state.store.clone();
    assert!(flows.purge_expired_oauth_flows(i64::MAX).await.unwrap() > 0);
    let too_many: Vec<String> = (0..=mast_mcp::MAX_SCOPES).map(|i| i.to_string()).collect();
    let too_long: Vec<String> = (0..60)
        .map(|i| format!("{i}-{}", "x".repeat(200)))
        .collect();
    for bad in [
        // Never mistaken for the provider default, which may be everything.
        json!(null),
        json!([]),
        json!("mail.read"),
        json!({"mail.read": true}),
        json!([7]),
        json!([null]),
        json!([""]),
        json!(["mail.read", "two words"]),
        json!(["line\nbreak"]),
        json!(["quo\"te"]),
        json!(["x".repeat(mast_mcp::MAX_SCOPE_BYTES + 1)]),
        json!(too_many),
        json!(too_long),
    ] {
        for path in [&dcr, &fixed] {
            let reply = h
                .post(&format!("{path}/oauth/start"), start(Some(bad.clone())))
                .await;
            assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
            assert_eq!(reply.body["error"]["code"], "validation_error");
        }
    }
    assert!(upstream.registrations.lock().unwrap().is_empty());
    assert_eq!(flows.purge_expired_oauth_flows(i64::MAX).await.unwrap(), 0);
}

/// Discovery takes several requests, and an Admin may edit the Service between them.
#[tokio::test]
async fn oauth_metadata_makes_no_request_under_a_withdrawn_policy() {
    let mut h = Harness::start().await;
    let vault = h.setup().await;
    let resource = ScopeUpstream::start().await;
    let issuer = ScopeUpstream::start().await;
    resource.advertise(json!(["mail.read"]), Value::Null);
    *resource.issuer.lock().unwrap() = Some(issuer.base.clone());
    let read = resource.static_client(json!(["read"]));
    let wider = resource.static_client(json!(["read", "admin"]));
    for (slug, client, edit, expected) in [
        (
            "same",
            Value::Null,
            json!({"display_name": "Renamed"}),
            StatusCode::OK,
        ),
        (
            "same-static",
            read.clone(),
            json!({"display_name": "Renamed"}),
            StatusCode::OK,
        ),
        // Same endpoints, but the default would now request more than the answer shows.
        ("rescoped", read, wider.clone(), StatusCode::CONFLICT),
        ("static-added", Value::Null, wider, StatusCode::CONFLICT),
        (
            "narrowed",
            Value::Null,
            json!({"proxy_config": {"allow_loopback": false}}),
            StatusCode::OK,
        ),
        (
            "disabled",
            Value::Null,
            json!({"enabled": false}),
            StatusCode::FORBIDDEN,
        ),
        (
            "moved",
            Value::Null,
            json!({"upstream_url": "https://moved.example.test/mcp"}),
            StatusCode::CONFLICT,
        ),
    ] {
        let path = resource.service(&mut h, &vault, slug, client).await;
        let release = Arc::new(tokio::sync::Notify::new());
        *resource.pause.lock().unwrap() = Some(release.clone());
        resource.hits.lock().unwrap().clear();
        issuer.hits.lock().unwrap().clear();
        let request = h
            .client
            .get(format!("{}{path}/oauth/metadata", h.base))
            .header(COOKIE, h.cookie.clone().unwrap());
        let pending = tokio::spawn(async move { to_reply(request.send().await.unwrap()).await });
        while resource.hits.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // The edit does not wait for the slow upstream.
        let edited = h.send(Method::PATCH, &path, Some(edit), true).await;
        assert_eq!(edited.status, StatusCode::OK, "{slug}: {:?}", edited.body);
        assert!(issuer.hits.lock().unwrap().is_empty(), "{slug}");
        release.notify_one();
        let reply = pending.await.unwrap();
        assert_eq!(reply.status, expected, "{slug}: {:?}", reply.body);
        let contacted = !issuer.hits.lock().unwrap().is_empty();
        let same_endpoint = !matches!(slug, "narrowed" | "disabled" | "moved");
        assert_eq!(contacted, same_endpoint, "{slug}");
        if slug == "narrowed" {
            assert_eq!(reply.body["scopes_supported"], json!([]));
            let reason = reply.body["discovery_error"].as_str().unwrap();
            assert!(reason.contains("egress policy"), "{reason}");
        }
    }
}

#[tokio::test]
async fn static_client_scopes_are_validated_on_save_and_never_shown_incomplete() {
    let mut h = Harness::start().await;
    let vault = h.setup().await;
    let upstream = ScopeUpstream::start().await;
    let many: Vec<String> = (0..mast_mcp::MAX_SCOPES)
        .map(|i| format!("s{i}"))
        .chain(["admin".to_owned()])
        .collect();

    // New and edited clients: groups are split, anything that could not be shown is refused.
    let client = upstream.static_client(json!(["mail.read cards:read", "mail.read"]));
    let path = upstream.service(&mut h, &vault, "static", client).await;
    let saved = json!(["mail.read", "cards:read"]);
    let services = format!("/api/v1/vaults/{vault}/services");
    for bad in [
        json!(many),
        json!(["two\tscopes"]),
        json!(["quo\"te"]),
        json!([" "]),
    ] {
        let client = upstream.static_client(bad.clone());
        let edited = h
            .send(Method::PATCH, &path, Some(client.clone()), true)
            .await;
        assert_eq!(edited.status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
        let mut service = mcp_service("bad", &format!("{}/mcp", upstream.base), Value::Null);
        service["auth_mode"] = json!("oauth21");
        service["oauth_client"] = client["oauth_client"].clone();
        let created = h.post(&services, service).await;
        assert_eq!(created.status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
    let list = h.get(&services).await;
    assert_eq!(list.body["services"].as_array().unwrap().len(), 1);
    assert_eq!(list.body["services"][0]["oauth_client"]["scopes"], saved);

    // Clients stored before that check keep working, and what cannot be shown is announced.
    let id = path.rsplit('/').next().unwrap();
    let service = h.state.store.get_service_by_id(&id.into()).await;
    let service = service.unwrap().unwrap();
    let grouped = vec!["read write".to_owned(), "read".to_owned()];
    for (stored, shown, truncated, sent) in [
        (
            grouped,
            vec!["read", "write"],
            false,
            Some("read write".to_owned()),
        ),
        (
            many.clone(),
            many[..mast_mcp::MAX_SCOPES]
                .iter()
                .map(String::as_str)
                .collect(),
            true,
            Some(many.join(" ")),
        ),
        (vec![" ".to_owned()], vec![], true, None),
        (vec!["\t".to_owned()], vec![], true, None),
        (vec!["\n".to_owned(), "".to_owned()], vec![], true, None),
        (
            vec!["\u{a0}".to_owned(), " \t ".to_owned()],
            vec![],
            true,
            None,
        ),
    ] {
        let payload = mast_mcp::OAuth21ClientSecretPayload {
            client_id: "static".into(),
            client_secret: None,
            authorization_endpoint: format!("{}/authorize", upstream.base),
            token_endpoint: format!("{}/token", upstream.base),
            issuer: None,
            scopes: stored,
            basic_auth: false,
        };
        let kind = mast_core::CredentialKind::Oauth21Client;
        let now = mast_core::now_ms();
        let oauth = &h.state.oauth;
        oauth
            .store_credential(&service, kind, &payload, None, now)
            .await
            .unwrap();
        let metadata = h.get(&format!("{path}/oauth/metadata")).await;
        assert_eq!(metadata.body["configured_scopes"], json!(shown));
        assert_eq!(metadata.body["configured_scopes_truncated"], truncated);
        let start = h
            .post(
                &format!("{path}/oauth/start"),
                json!({"callback_mode": "paste_redirect"}),
            )
            .await;
        if let Some(sent) = sent {
            assert_eq!(start.status, StatusCode::OK, "{:?}", start.body);
            let url = start.body["authorize_url"].as_str().unwrap();
            assert_eq!(query_param(url, "scope").unwrap(), sent);
            // The Service itself lists exactly what is sent.
            let dto = h.get(&path).await.body["service"]["oauth_client"]["scopes"].clone();
            let names: Vec<&str> = sent.split(' ').collect();
            assert_eq!(dto, json!(names));
        } else {
            // Not turned into a request for the provider default.
            assert_eq!(start.status, StatusCode::UNPROCESSABLE_ENTITY);
            // Naming the scopes still works.
            let named = h
                .post(
                    &format!("{path}/oauth/start"),
                    json!({"callback_mode": "paste_redirect", "scopes": ["read"]}),
                )
                .await;
            let url = named.body["authorize_url"].as_str().unwrap();
            assert_eq!(query_param(url, "scope").as_deref(), Some("read"));
        }
    }
}
