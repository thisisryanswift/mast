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
use mast_core::{
    InboundOAuthClient, InboundOAuthClientId, InboundOAuthClientKind, SecretString, ServiceId,
    UserId, UserRole, service_revision,
};
use mast_egress::{EgressClientPool, EgressPolicy};
use mast_server::cimd::CimdFetcher;
use mast_server::demo::{DEMO_HTTP_TOKEN, DEMO_HTTP_TOKEN_ROTATED};
use mast_server::state::OidcProviderConfig;
use mast_store::{
    AuditRepo, CredentialRepo, InboundOAuthRepo, NotificationRepo, OidcRepo, ServiceRepo,
    UserChange, UserTestSupport, VaultRepo,
};
use reqwest::header::{COOKIE, LOCATION, SET_COOKIE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod common;
use common::agents::{initialize, rpc, tool_call};
use common::upstreams::{demo_servers, loopback, serve};
use common::{
    Cookie, Harness, PASSWORD, Reply, extract_session_cookie, id_of, respond, session_cookie, spawn,
};

/// A throwaway OpenSSH user *public* key (no private material) used for signing tests.
const AGENT_SSH_PUBKEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFnVQvqpFyyoQOmbsFI4Oym0wkeuL70/J2ECo90BRdVL agent@example.test";

/// Sends a raw HTTP/1.1 request (bypassing client-side URL normalization) and
/// returns the status line + headers + body as text.
async fn raw_http(addr: &str, request: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// 1. HTTP reverse proxy + SSRF + traversal + credential rotation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_reverse_proxy_policy_ssrf_traversal_and_rotation() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let (_, personal) = h.setup_admin().await;

    // http_upstream needs an upstream URL and a credential matching its auth mode.
    h.post(
        &format!("/vaults/{personal}/services"),
        json!({
            "slug": "nope", "display_name": "Nope", "service_kind": "http_upstream",
            "auth_mode": "static_bearer", "static_secret": {"value": "x"},
        }),
    )
    .await
    .expect_status(StatusCode::UNPROCESSABLE_ENTITY);

    let created = h
        .post(
            &format!("/vaults/{personal}/services"),
            json!({
                "slug": "widgets", "display_name": "Widgets API", "service_kind": "http_upstream",
                "upstream_url": demo.upstream.base_url, "auth_mode": "static_bearer",
                "audit_redaction_mode": "truncated_scrubbed",
                "static_secret": {"value": DEMO_HTTP_TOKEN},
                "proxy_config": {"header_prefix": "Bearer "}
            }),
        )
        .await
        .expect_status(StatusCode::CREATED);
    assert_eq!(created["service"]["has_credential"], true);
    assert!(!created.to_string().contains(DEMO_HTTP_TOKEN));
    let service_id = id_of(&created["service"]);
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
        .anonymous(Method::GET, "/proxy/personal/widgets/api/v1/widgets", None)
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
        .as_agent(
            Method::GET,
            "/proxy/personal/widgets/api/v1/widgets?limit=2",
            &token,
            None,
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(allowed["token_id"], "primary");
    assert_eq!(allowed["path"], "/api/v1/widgets");
    assert_eq!(allowed["query"], "limit=2");
    assert_eq!(allowed["widgets"].as_array().unwrap().len(), 2);
    assert!(!allowed.to_string().contains(DEMO_HTTP_TOKEN));

    // Denied DELETE never reaches the upstream.
    h.as_agent(
        Method::DELETE,
        "/proxy/personal/widgets/api/v1/widgets",
        &token,
        None,
    )
    .await
    .expect_status(StatusCode::FORBIDDEN);
    assert!(
        !demo
            .upstream
            .http_calls()
            .iter()
            .any(|c| c.starts_with("DELETE"))
    );

    // Percent-encoded traversal reaches the canonicalizer un-decoded and is refused.
    let host = h.base.trim_start_matches("http://");
    let traversal = raw_http(
        host,
        &format!(
            "GET /proxy/personal/widgets/api/v1/%2e%2e/%2e%2e/admin HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n",
            host
        ),
    )
    .await;
    assert!(
        traversal.starts_with("HTTP/1.1 422"),
        "traversal not rejected"
    );
    h.as_agent(
        Method::GET,
        "/proxy/personal/widgets/api/v1/widgets%2f..%2fadmin",
        &token,
        None,
    )
    .await
    .expect_status(StatusCode::UNPROCESSABLE_ENTITY);

    // An ungranted Agent of the same owner is refused by the broker.
    let (_, other_token) = h.agent_with_token("stranger").await;
    h.as_agent(
        Method::GET,
        "/proxy/personal/widgets/api/v1/widgets",
        &other_token,
        None,
    )
    .await
    .expect_status(StatusCode::FORBIDDEN);
    h.as_agent(
        Method::GET,
        "/proxy/personal/nope/api/v1/widgets",
        &token,
        None,
    )
    .await
    .expect_status(StatusCode::NOT_FOUND);

    // SSRF: loopback egress is blocked unless the Service explicitly allows it.
    let ssrf = h
        .create_service(
            &personal,
            json!({
                "slug": "internal", "display_name": "Internal", "service_kind": "http_upstream",
                "upstream_url": demo.upstream.base_url, "auth_mode": "static_bearer",
                "static_secret": {"value": DEMO_HTTP_TOKEN},
                "proxy_config": {"allow_loopback": false}
            }),
        )
        .await;
    let ssrf_id = id_of(&ssrf);
    h.grant(
        &agent_id,
        &ssrf_id,
        json!([{"capability": "GET /*", "effect": "allow"}, {"capability": "GET /**", "effect": "allow"}]),
    )
    .await;
    h.as_agent(
        Method::GET,
        "/proxy/personal/internal/api/v1/ping",
        &token,
        None,
    )
    .await
    .expect_status(StatusCode::FORBIDDEN);

    // Rotation (step-up + unlocked Vault): the proxy immediately uses the new secret.
    let rotated = h
        .put(
            &format!("/services/{service_id}/credential"),
            json!({"static_secret": {"value": DEMO_HTTP_TOKEN_ROTATED}}),
        )
        .await
        .expect_status(StatusCode::OK);
    assert!(!rotated.to_string().contains(DEMO_HTTP_TOKEN_ROTATED));
    let after = h
        .as_agent(
            Method::GET,
            "/proxy/personal/widgets/api/v1/ping",
            &token,
            None,
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(after["token_id"], "rotated");
    h.put(&format!("/services/{service_id}/credential"), json!({}))
        .await
        .expect_status(StatusCode::UNPROCESSABLE_ENTITY);

    let audit = h.audit_text().await;
    assert!(audit.contains("http.proxy_call"));
    assert!(audit.contains("credential.rotated"));
    assert!(!audit.contains(DEMO_HTTP_TOKEN));
    assert!(!audit.contains(&token));
    h.assert_audit_valid().await;
}

// ---------------------------------------------------------------------------
// 2. CONNECT MITM proxy + /api/v1/ca/cert
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mitm_connect_proxy_and_ca_cert() {
    // Disabled by default.
    let mut plain = Harness::start().await;
    plain
        .get("/ca/cert")
        .await
        .expect_status(StatusCode::NOT_FOUND);

    let ca = Arc::new(MitmCa::generate().unwrap());
    let ca_for_config = ca.clone();
    let mut h = Harness::start_with(move |config| config.mitm_ca = Some(ca_for_config)).await;
    let demo = demo_servers().await;
    let (_, personal) = h.setup_admin().await;

    let cert = h.get("/ca/cert").await;
    assert_eq!(cert.status, StatusCode::OK);
    assert_eq!(cert.headers["content-type"], "application/x-pem-file");
    let pem = cert.body.as_str().unwrap().to_owned();
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(!pem.contains("PRIVATE KEY"));

    let created = h
        .create_service(
            &personal,
            json!({
                "slug": "mitm-api", "display_name": "MITM API", "service_kind": "http_upstream",
                "upstream_url": demo.upstream.base_url, "auth_mode": "static_bearer",
                "static_secret": {"value": DEMO_HTTP_TOKEN},
                "proxy_config": {"allowed_hosts": ["api.widgets.test"]}
            }),
        )
        .await;
    let service_id = id_of(&created);
    let (agent_id, token) = h.agent_with_token("mitm-bot").await;
    h.grant(
        &agent_id,
        &service_id,
        json!([{"capability": "GET /api/v1/*", "effect": "allow"}]),
    )
    .await;

    let listener = loopback().await;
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
    assert!(refused.starts_with("HTTP/1.1 407"));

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
    assert_eq!(body["token_id"], "primary");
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
    h.assert_audit_valid().await;
}

// ---------------------------------------------------------------------------
// 3. OpenSSH CA
// ---------------------------------------------------------------------------

#[tokio::test]
async fn openssh_ca_generation_pubkey_and_signing() {
    let mut h = Harness::start().await;
    let (_, personal) = h.setup_admin().await;
    let created = h
        .post(
            &format!("/vaults/{personal}/services"),
            json!({
                "slug": "bastion", "display_name": "Bastion", "service_kind": "ssh_target",
                "auth_mode": "ssh_ca", "upstream_url": "ssh://bastion.example.test:22",
                "audit_redaction_mode": "truncated_scrubbed", "generate_ssh_ca": true
            }),
        )
        .await
        .expect_status(StatusCode::CREATED);
    let ca_key = created["ssh_ca_public_key"].as_str().unwrap().to_owned();
    assert!(ca_key.starts_with("ssh-ed25519 "));
    assert!(!created.to_string().contains("PRIVATE KEY"));
    let service_id = id_of(&created["service"]);

    let human = h
        .get(&format!("/services/{service_id}/ssh/ca-pubkey"))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(human["ca_public_key"], ca_key);
    assert_eq!(human["service_id"], service_id);

    let (agent_id, token) = h.agent_with_token("deployer").await;
    let (_, stranger) = h.agent_with_token("stranger").await;
    h.grant(
        &agent_id,
        &service_id,
        json!([{"capability": "ssh:sign", "effect": "allow", "constraints": {"arg_equals": {"principals": ["deploy"]}}}]),
    )
    .await;

    let pubkey_path = format!("/api/v1/services/{service_id}/ssh/ca-pubkey");
    let agent_view = h
        .as_agent(Method::GET, &pubkey_path, &token, None)
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(agent_view["ca_public_key"], ca_key);
    h.as_agent(Method::GET, &pubkey_path, &stranger, None)
        .await
        .expect_status(StatusCode::NOT_FOUND);
    h.anonymous(Method::GET, &pubkey_path, None)
        .await
        .expect_status(StatusCode::UNAUTHORIZED);

    // Signing is an Agent-plane POST: no cookies and no X-MAST-CSRF header needed.
    let sign_path = format!("/api/v1/services/{service_id}/ssh/sign");
    let signed = h
        .as_agent(
            Method::POST,
            &sign_path,
            &token,
            Some(json!({
                "public_key": AGENT_SSH_PUBKEY, "principals": ["deploy"], "ttl_seconds": 86_400,
            })),
        )
        .await
        .expect_status(StatusCode::OK);
    assert!(
        signed["certificate"]
            .as_str()
            .unwrap()
            .starts_with("ssh-ed25519-cert-v01@openssh.com ")
    );
    assert_eq!(signed["ca_public_key"], ca_key);
    assert_eq!(signed["principals"], json!(["deploy"]));
    let ttl = signed["valid_before"].as_u64().unwrap() - signed["valid_after"].as_u64().unwrap();
    assert_eq!(ttl, 900, "TTL must be clamped to 900 seconds");

    let short = h
        .as_agent(
            Method::POST,
            &sign_path,
            &token,
            Some(
                json!({"public_key": AGENT_SSH_PUBKEY, "principals": ["deploy"], "ttl_seconds": 1}),
            ),
        )
        .await
        .expect_status(StatusCode::OK);
    let ttl = short["valid_before"].as_u64().unwrap() - short["valid_after"].as_u64().unwrap();
    assert_eq!(ttl, 60, "TTL must be clamped to at least 60 seconds");

    h.as_agent(
        Method::POST,
        &sign_path,
        &token,
        Some(json!({"public_key": AGENT_SSH_PUBKEY, "principals": ["root"]})),
    )
    .await
    .expect_status(StatusCode::FORBIDDEN);
    h.as_agent(
        Method::POST,
        &sign_path,
        &stranger,
        Some(json!({"public_key": AGENT_SSH_PUBKEY, "principals": ["deploy"]})),
    )
    .await
    .expect_status(StatusCode::NOT_FOUND);
    let anonymous = h
        .anonymous(
            Method::POST,
            &sign_path,
            Some(json!({"public_key": AGENT_SSH_PUBKEY, "principals": ["deploy"]})),
        )
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert!(anonymous.headers.contains_key("www-authenticate"));

    // Cookie-authenticated management routes still enforce CSRF.
    let path = format!("/api/v1/services/{service_id}/credential");
    let no_csrf = h
        .browser(Method::PUT, &path)
        .json(&json!({"generate_ssh_ca": true}));
    h.send(no_csrf).await.expect_status(StatusCode::FORBIDDEN);
    let rotated = h
        .put(
            &format!("/services/{service_id}/credential"),
            json!({"generate_ssh_ca": true}),
        )
        .await
        .expect_status(StatusCode::OK);
    let new_key = rotated["ssh_ca_public_key"].as_str().unwrap();
    assert_ne!(new_key, ca_key);

    let audit = h.audit_text().await;
    assert!(audit.contains("ssh.cert_signed"));
    assert!(!audit.contains("PRIVATE KEY"));
    h.assert_audit_valid().await;
}

// ---------------------------------------------------------------------------
// 4. Generic login break-glass checkout + JIT
// ---------------------------------------------------------------------------

#[tokio::test]
async fn generic_login_break_glass_checkout_with_jit() {
    const LOGIN_PASSWORD: &str = "break-glass-pa55word-value";
    let mut h = Harness::start_with(|config| config.jit_hold = Duration::from_secs(3)).await;
    let (_, personal) = h.setup_admin().await;
    let created = h
        .post(
            &format!("/vaults/{personal}/services"),
            json!({
                "slug": "db-admin", "display_name": "DB Admin", "service_kind": "generic_secret",
                "auth_mode": "http_basic", "audit_redaction_mode": "truncated_scrubbed",
                "generic_login": {
                    "username": "dbadmin", "password": LOGIN_PASSWORD,
                    "url": "https://db.example.test", "notes": "rotate quarterly"
                }
            }),
        )
        .await
        .expect_status(StatusCode::CREATED);
    assert!(!created.to_string().contains(LOGIN_PASSWORD));
    let service_id = id_of(&created["service"]);
    let (agent_id, token) = h.agent_with_token("oncall").await;
    h.grant(
        &agent_id,
        &service_id,
        json!([{"capability": "secret:checkout", "effect": "ask"}]),
    )
    .await;
    let path = format!("/api/v1/services/{service_id}/secret/checkout");

    // Disabled by default: refused before any approval request is created.
    h.as_agent(
        Method::POST,
        &path,
        &token,
        Some(json!({"reason": "incident 42"})),
    )
    .await
    .expect_status(StatusCode::FORBIDDEN);
    let pending = h.get("/approvals?status=pending").await;
    assert_eq!(pending.body["approvals"].as_array().unwrap().len(), 0);

    // Opt in (credential + Service config) through rotation.
    h.put(
        &format!("/services/{service_id}/credential"),
        json!({
            "generic_login": {
                "username": "dbadmin", "password": LOGIN_PASSWORD,
                "url": "https://db.example.test", "allow_break_glass_checkout": true
            }
        }),
    )
    .await
    .expect_status(StatusCode::OK);

    // Ask + inline approval within the hold window.
    let request = h
        .agent_request(Method::POST, &path, &token)
        .json(&json!({"reason": "incident 42: restore replica"}));
    let agent_task = spawn(request);
    let approval = h.wait_for_pending("db-admin").await;
    assert_eq!(approval["capability"], "secret:checkout");
    // Approvers read the reason; everything that is kept or sent out has only its length.
    assert!(
        approval["call_args"] == json!({"reason": "incident 42: restore replica"}),
        "the approver sees other arguments"
    );
    assert!(
        approval["sanitized_args"] == json!({"reason_length": 28}),
        "the approver sees other arguments"
    );
    h.decide(&id_of(&approval), json!({"decision": "approve_once"}))
        .await
        .expect_status(StatusCode::OK);
    let inline = agent_task.await.unwrap();
    assert_eq!(inline.status, StatusCode::OK);
    assert_eq!(inline.body["username"], "dbadmin");
    assert!(
        inline.body["password"] == LOGIN_PASSWORD,
        "the checkout has another password"
    );
    assert_eq!(inline.body["url"], "https://db.example.test");

    // No human response within the hold window → 202 pending_approval ticket.
    let ticket = h
        .as_agent(
            Method::POST,
            &path,
            &token,
            Some(json!({"reason": "incident 43"})),
        )
        .await
        .expect_status(StatusCode::ACCEPTED);
    assert_eq!(ticket["status"], "pending_approval");
    let approval_id = ticket["approval_id"].as_str().unwrap().to_owned();
    assert!(
        ticket["review_path"]
            .as_str()
            .unwrap()
            .contains(&approval_id)
    );
    h.decide(&approval_id, json!({"decision": "approve_once"}))
        .await
        .expect_status(StatusCode::OK);
    let retried = h
        .as_agent(
            Method::POST,
            &path,
            &token,
            Some(json!({"reason": "incident 43"})),
        )
        .await
        .expect_status(StatusCode::OK);
    assert!(
        retried["password"] == LOGIN_PASSWORD,
        "the checkout has another password"
    );

    // Ungranted Agents get a silent 404.
    let (_, stranger) = h.agent_with_token("stranger").await;
    h.as_agent(Method::POST, &path, &stranger, Some(json!({"reason": "x"})))
        .await
        .expect_status(StatusCode::NOT_FOUND);

    let audit = h.audit_text().await;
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
    h.assert_audit_valid().await;
}

/// The human may take a minute to approve. The token must still be good afterwards.
#[tokio::test]
async fn an_approved_checkout_is_refused_if_the_token_lapsed_while_waiting() {
    use mast_core::{AgentId, AgentToken, AgentTokenId, now_ms};
    use mast_store::AgentRepo;
    const LOGIN_PASSWORD: &str = "break-glass-pa55word-value";
    let mut h = Harness::start_with(|config| config.jit_hold = Duration::from_secs(20)).await;
    let (_, personal) = h.setup_admin().await;
    let created = h.create_service(&personal, json!({
                "slug": "db-admin", "display_name": "DB Admin", "service_kind": "generic_secret",
                "auth_mode": "http_basic",
                "generic_login": {"username": "dbadmin", "password": LOGIN_PASSWORD, "allow_break_glass_checkout": true}
            })).await;
    let service_id = id_of(&created);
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
        let path = format!("/api/v1/services/{service_id}/secret/checkout");
        let request = h
            .agent_request(Method::POST, &path, generated.plaintext.expose_secret())
            .json(&json!({"reason": format!("incident, expires: {expires}")}));
        let request = spawn(request);
        let approval = h.wait_for_pending("db-admin").await;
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
        h.decide(&id_of(&approval), json!({"decision": "approve_once"}))
            .await
            .expect_status(StatusCode::OK);
        let reply = request.await.unwrap();
        assert!(!reply.body.to_string().contains(LOGIN_PASSWORD));
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }
    let audit = h.audit_text().await;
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

/// Redeems an authorization code.
async fn exchange_code(
    h: &Harness,
    client_id: &str,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
) -> Reply {
    let request = token_request(h, client_id, redirect_uri, code, verifier, &[]);
    Reply::read(respond(request).await).await
}

fn token_request(
    h: &Harness,
    client_id: &str,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
    extra: &[(&str, &str)],
) -> reqwest::RequestBuilder {
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("code_verifier", verifier),
    ];
    form.extend_from_slice(extra);
    h.client.post(h.url("/oauth2/token")).form(&form)
}

impl Harness {
    /// Posts JSON to `/oauth2/{endpoint}` as a script of MAST's own UI does.
    async fn post_oauth2(&mut self, endpoint: &str, body: Value) -> Reply {
        let request = self.browser(Method::POST, &format!("/oauth2/{endpoint}"));
        self.send(request.header("X-MAST-CSRF", "1").json(&body))
            .await
    }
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
    let (_, personal) = h.setup_admin().await;
    let dns_id = h.connect_dns(&demo, &personal, "dns").await;
    let (agent_id, _) = h.agent_with_token("claude-desktop").await;
    h.grant(
        &agent_id,
        &dns_id,
        json!([{"capability": "list_zones", "effect": "allow"}]),
    )
    .await;

    let metadata = h
        .open("/.well-known/oauth-authorization-server")
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(metadata["issuer"], h.base);
    assert_eq!(
        metadata["token_endpoint"],
        format!("{}/oauth2/token", h.base)
    );
    assert_eq!(
        metadata["code_challenge_methods_supported"],
        json!(["S256"])
    );
    let resource = h.open("/.well-known/oauth-protected-resource").await;
    assert_eq!(resource.body["authorization_servers"], json!([h.base]));

    h.post_oauth2(
        "register",
        json!({"client_name": "Evil", "redirect_uris": ["http://evil.example.test/cb"]}),
    )
    .await
    .expect_status(StatusCode::BAD_REQUEST);
    let redirect_uri = "http://127.0.0.1:9876/callback";
    let registered = h
        .post_oauth2(
            "register",
            json!({"client_name": "Desktop MCP Client", "redirect_uris": [redirect_uri]}),
        )
        .await
        .expect_status(StatusCode::CREATED);
    assert_eq!(registered["token_endpoint_auth_method"], "none");
    let client_id = registered["client_id"].as_str().unwrap().to_owned();

    // Consent page: login redirect without a session, HTML with one.
    let (verifier, challenge) = pkce_pair();
    let authorize_query = format!(
        "response_type=code&client_id={client_id}&redirect_uri={}&code_challenge={challenge}&code_challenge_method=S256&state=xyz",
        url::form_urlencoded::byte_serialize(redirect_uri.as_bytes()).collect::<String>()
    );
    let path = format!("/oauth2/authorize?{authorize_query}");
    let anonymous = h.anonymous(Method::GET, &path, None).await;
    assert_eq!(anonymous.status, StatusCode::FOUND);
    assert!(
        anonymous.headers[LOCATION]
            .to_str()
            .unwrap()
            .starts_with("/login?next=%2Foauth2%2Fauthorize%3F")
    );
    let page = h.open(&path).await;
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
    let path = format!(
        "/oauth2/authorize?response_type=code&client_id={client_id}&redirect_uri=http%3A%2F%2F127.0.0.1%3A1%2Fx&code_challenge={challenge}&code_challenge_method=S256"
    );
    h.open(&path).await.expect_status(StatusCode::BAD_REQUEST);

    // Form POST without the session-bound CSRF token is refused.
    let forged = h.browser(Method::POST, "/oauth2/authorize").form(&[
        ("client_id", client_id.as_str()),
        ("redirect_uri", redirect_uri),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("agent_id", agent_id.as_str()),
    ]);
    h.send(forged).await.expect_status(StatusCode::FORBIDDEN);

    let approve_body = |challenge: &str| {
        json!({
            "client_id": client_id, "redirect_uri": redirect_uri, "code_challenge": challenge,
            "code_challenge_method": "S256", "state": "xyz", "agent_id": agent_id,
        })
    };
    let approved = h
        .post_oauth2("authorize", approve_body(&challenge))
        .await
        .expect_status(StatusCode::OK);
    let redirect_to = approved["redirect_to"].as_str().unwrap().to_owned();
    assert!(redirect_to.starts_with(redirect_uri));
    assert_eq!(query_param(&redirect_to, "state").as_deref(), Some("xyz"));
    assert_eq!(query_param(&redirect_to, "iss"), Some(h.base.clone()));
    let code = query_param(&redirect_to, "code").unwrap();

    // Wrong verifier burns the code; reuse with the right verifier is rejected too.
    let (wrong_verifier, _) = pkce_pair();
    let wrong = exchange_code(&h, &client_id, redirect_uri, &code, &wrong_verifier)
        .await
        .expect_status(StatusCode::BAD_REQUEST);
    assert_eq!(wrong["error"], "invalid_grant");
    exchange_code(&h, &client_id, redirect_uri, &code, &verifier)
        .await
        .expect_status(StatusCode::BAD_REQUEST);

    let (verifier, challenge) = pkce_pair();
    let approved = h.post_oauth2("authorize", approve_body(&challenge)).await;
    let code = query_param(approved.body["redirect_to"].as_str().unwrap(), "code").unwrap();
    let issued = exchange_code(&h, &client_id, redirect_uri, &code, &verifier).await;
    assert_eq!(issued.status, StatusCode::OK);
    assert_eq!(issued.headers["cache-control"], "no-store");
    assert_eq!(issued.body["token_type"], "Bearer");
    assert_eq!(issued.body["expires_in"], 86_400);
    let access_token = issued.body["access_token"].as_str().unwrap().to_owned();
    assert!(access_token.starts_with("mast_ag_"));
    let again = exchange_code(&h, &client_id, redirect_uri, &code, &verifier).await;
    assert_eq!(
        again.status,
        StatusCode::BAD_REQUEST,
        "codes are single-use"
    );

    // The minted token is a real, revocable Agent token on the MCP gateway.
    let session = h.mcp_session("/mcp/personal/dns", &access_token).await;
    let listed = h
        .mcp(
            "/mcp/personal/dns",
            &access_token,
            rpc(2, "tools/list", json!({})),
            Some(&session),
        )
        .await;
    assert_eq!(listed.body["result"]["tools"][0]["name"], "list_zones");
    let agents = h.get("/agents").await;
    let tokens = agents.body["agents"][0]["tokens"].as_array().unwrap();
    assert!(
        tokens
            .iter()
            .any(|t| t["label"] == "oauth:Desktop MCP Client" && t["expires_at"].is_i64())
    );

    let audit = h.audit_text().await;
    assert!(audit.contains("oauth.inbound_token_issued"));
    // Generated IDs and ordinary names stay as they are.
    assert!(audit.contains("Desktop MCP Client"));
    let registered = json!({
        "client_name": "App ghp_s3ntinel", "redirect_uris": ["http://127.0.0.1:51004/cb"],
    });
    let registered = h.post_oauth2("register", registered).await;
    assert_eq!(registered.body["client_name"], "App ghp_s3ntinel");
    let audit = h.audit_text().await;
    assert!(audit.contains(registered.body["client_id"].as_str().unwrap()));
    assert!(!audit.contains("s3ntinel"));
    assert!(!audit.contains(&access_token));
    h.assert_audit_valid().await;
}

#[tokio::test]
async fn inbound_oauth_consent_handles_stale_step_up_deny_and_multiple_agents() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let redirect_uri = "http://127.0.0.1:9877/callback";
    let registered = h
        .post_oauth2(
            "register",
            json!({"client_name": "IDE Client", "redirect_uris": [redirect_uri]}),
        )
        .await
        .expect_status(StatusCode::CREATED);
    let client_id = registered["client_id"].as_str().unwrap().to_owned();
    let (_, challenge) = pkce_pair();
    let path = authorize_path(&client_id, redirect_uri, &challenge);

    // 1. Stale step-up on GET redirects to the SPA /step-up handoff before rendering consent.
    h.set_step_up_age(3_600_000).await;
    let stale = h.open(&path).await;
    assert_eq!(stale.status, StatusCode::FOUND);
    let step_up_loc = stale.headers[LOCATION].to_str().unwrap();
    assert!(
        step_up_loc.starts_with("/step-up?next=%2Foauth2%2Fauthorize%3F"),
        "expected /step-up redirect, got {step_up_loc}"
    );
    h.set_step_up_age(0).await;

    // 2. Single-Agent consent pre-checks the lone radio; multi-Agent consent requires explicit pick.
    let (agent_one, _) = h.agent_with_token("agent-one").await;
    let single_html = h
        .open(&path)
        .await
        .expect_status(StatusCode::OK)
        .as_str()
        .unwrap()
        .to_owned();
    assert!(single_html.contains("checked"));

    let (_agent_two, _) = h.agent_with_token("agent-two").await;
    let multi_html = h
        .open(&path)
        .await
        .expect_status(StatusCode::OK)
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        !multi_html.contains(" checked>"),
        "multi-Agent consent must not silently pre-select an Agent"
    );

    // 3. Explicit Cancel / Deny redirects cleanly with RFC 6749 error=access_denied, state, and iss.
    let mut fields = consent_fields(&multi_html);
    fields["decision"] = "deny".into();
    let denied = h
        .send(h.browser(Method::POST, "/oauth2/authorize").form(&fields))
        .await;
    assert_eq!(denied.status, StatusCode::SEE_OTHER);
    let denied_loc = denied.headers[LOCATION].to_str().unwrap();
    assert!(denied_loc.starts_with(redirect_uri));
    assert_eq!(
        query_param(denied_loc, "error").as_deref(),
        Some("access_denied")
    );
    assert_eq!(query_param(denied_loc, "state").as_deref(), Some("xyz"));
    assert_eq!(query_param(denied_loc, "iss"), Some(h.base.clone()));

    // 4. Stale step-up on HTML form POST returns styled HTML recovery page (not raw JSON).
    h.set_step_up_age(3_600_000).await;
    let mut approve_fields = consent_fields(&multi_html);
    approve_fields["agent_id"] = agent_one.into();
    let stale_post = h
        .send(
            h.browser(Method::POST, "/oauth2/authorize")
                .header("Accept", "text/html")
                .form(&approve_fields),
        )
        .await;
    assert_eq!(stale_post.status, StatusCode::FORBIDDEN);
    let err_html = stale_post.body.as_str().unwrap();
    assert!(err_html.contains("<!doctype html>"));
    assert!(err_html.contains("/step-up?next=%2Foauth2%2Fauthorize%3F"));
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
        let listener = loopback().await;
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
    let request = h.browser(Method::POST, "/oauth2/authorize").form(&fields);
    Reply::read(respond(request).await).await
}

#[tokio::test]
async fn a_metadata_document_client_authorizes_and_calls_a_tool() {
    let site = DocumentSite::start().await;
    site.serve("", &site.document("Desktop <App>"));
    let mut h = site.harness().await;
    let demo = demo_servers().await;
    let (_, personal) = h.setup_admin().await;
    let dns_id = h.connect_dns(&demo, &personal, "dns").await;
    let (agent_id, _) = h.agent_with_token("desktop").await;
    let rules = json!([{"capability": "list_zones", "effect": "allow"}]);
    h.grant(&agent_id, &dns_id, rules).await;

    let metadata = h.open("/.well-known/oauth-authorization-server").await;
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
    let anonymous = h.anonymous(Method::GET, &path, None).await;
    assert_eq!(anonymous.status, StatusCode::FOUND);
    let login = anonymous.headers[LOCATION].to_str().unwrap();
    assert!(login.starts_with("/login?next=%2Foauth2%2Fauthorize%3F"));
    let forged = h
        .client
        .get(h.url(&path))
        .header(COOKIE, "mast_session=forged");
    let forged = respond(forged).await;
    assert_eq!(forged.status(), StatusCode::FOUND);
    assert_eq!(site.connections(), 0);

    let page = h.open(&path).await.expect_status(StatusCode::OK);
    let html = page.as_str().unwrap();
    assert!(html.contains("Desktop &lt;App&gt;"));
    assert!(html.contains(&format!("<code>{CLIENT_HOST}</code>")));
    assert!(html.contains("Redirects to this computer"));
    // The copy is fresh, so nothing is fetched again; nor is the logo, ever.
    for redirect_uri in ["http://[::1]:4321/callback", redirect_uri] {
        let again = h
            .open(&authorize_path(&client_id, redirect_uri, &challenge))
            .await;
        assert_eq!(again.status, StatusCode::OK, "{redirect_uri}");
    }
    let https = authorize_path(
        &client_id,
        "https://client.example.test/callback",
        &challenge,
    );
    let https = h.open(&https).await.expect_status(StatusCode::OK);
    assert!(!https.to_string().contains("Redirects to this computer"));
    for redirect_uri in [
        "https://client.example.test:8443/callback",
        "http://127.0.0.1:51004/other",
        "http://localhost:51004/callback",
    ] {
        let refused = h
            .open(&authorize_path(&client_id, redirect_uri, &challenge))
            .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{redirect_uri}");
    }
    assert_eq!(site.fetches(), 1);
    let request = site.requests.lock().unwrap()[0].to_ascii_lowercase();
    assert!(request.starts_with("get /oauth/client.json http/1.1"));
    assert!(request.contains("accept: application/json\r\n"));
    assert!(request.contains("accept-encoding: identity\r\n"));

    let approved = submit_consent(&h, &consent_fields(html), &agent_id).await;
    assert_eq!(approved.status, StatusCode::SEE_OTHER);
    let location = approved.headers[LOCATION].to_str().unwrap();
    assert!(location.starts_with(redirect_uri));
    assert_eq!(query_param(location, "iss"), Some(h.base.clone()));
    let code = query_param(location, "code").unwrap();
    let exchange = async |code: &str, client_id: &str| {
        exchange_code(&h, client_id, redirect_uri, code, &verifier).await
    };
    let issued = exchange(&code, &client_id)
        .await
        .expect_status(StatusCode::OK);
    let access_token = issued["access_token"].as_str().unwrap().to_owned();
    assert!(access_token.starts_with("mast_ag_"));

    let approved = submit_consent(&h, &consent_fields(html), &agent_id).await;
    let code = query_param(approved.headers[LOCATION].to_str().unwrap(), "code").unwrap();
    let other = exchange(&code, &format!("{client_id}x")).await;
    assert_eq!(other.body["error"], "invalid_grant");
    assert_eq!(site.fetches(), 1);

    let mcp = "/mcp/personal/dns";
    let session = h.mcp_session(mcp, &access_token).await;
    let call = tool_call(2, "list_zones", json!({}));
    let called = h
        .mcp(mcp, &access_token, call, Some(&session))
        .await
        .expect_status(StatusCode::OK);
    assert!(called["result"]["content"].is_array());

    let agents = h.get("/agents").await;
    let tokens = agents.body["agents"][0]["tokens"].as_array().unwrap();
    assert!(tokens.iter().any(|t| t["label"] == "oauth:Desktop <App>"));
    // The document's path is the client's business. Audit Events only name its host.
    let audit = h.audit_text().await;
    let origin = client_id.strip_suffix("/oauth/client.json").unwrap();
    assert!(audit.contains(&format!("{origin}/[redacted]")));
    assert!(audit.contains("Desktop <App>"));
    assert!(!audit.contains(&client_id));
}

#[tokio::test]
async fn unacceptable_metadata_documents_are_refused_and_never_cached() {
    let site = DocumentSite::start().await;
    let mut h = site.harness().await;
    h.setup_admin().await;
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
        let anonymous = h.anonymous(Method::GET, &path(&client_id), None).await;
        assert_eq!(anonymous.status, StatusCode::BAD_REQUEST, "{client_id}");
        let reply = h.open(&path(&client_id)).await;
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
        let reply = h.open(&path(&site.client_id())).await;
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
        statuses.push(h.open(&path(&site.client_id())).await.status);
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
    h.setup_admin().await;
    for client_id in [
        site.client_id(),
        format!("https://127.0.0.1:{}/client.json", site.port),
        format!("https://[::ffff:7f00:1]:{}/client.json", site.port),
        format!("https://localhost:{}/client.json", site.port),
    ] {
        let path = authorize_path(&client_id, "http://127.0.0.1:1/callback", &challenge);
        let reply = h.open(&path).await;
        assert_eq!(reply.body["error"], "invalid_client", "{client_id}");
    }
    assert_eq!(site.connections(), 0);

    // An untouched configuration uses that policy too.
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let client_id = format!("https://127.0.0.1:{}/client.json", site.port);
    let path = authorize_path(&client_id, "http://127.0.0.1:1/callback", &challenge);
    assert_eq!(h.open(&path).await.body["error"], "invalid_client");
    assert_eq!(site.connections(), 0);
}

#[tokio::test]
async fn consent_covers_only_the_identity_and_redirect_that_were_shown() {
    let site = DocumentSite::start().await;
    let no_store = "\r\ncache-control: no-store";
    site.serve(no_store, &site.document("Honest App"));
    let mut h = site.harness().await;
    h.setup_admin().await;
    let (agent_id, _) = h.agent_with_token("desktop").await;
    let (verifier, challenge) = pkce_pair();
    let path = authorize_path(
        &site.client_id(),
        "http://127.0.0.1:51004/callback",
        &challenge,
    );
    let page = h.open(&path).await;
    let shown = consent_fields(page.body.as_str().unwrap());

    // Changed on the site only: the approval stands, and nothing is fetched for it.
    site.serve(no_store, &site.document("Swapped App"));
    let approved = submit_consent(&h, &shown, &agent_id).await;
    assert_eq!(approved.status, StatusCode::SEE_OTHER);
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
    h.post_oauth2("authorize", scripted)
        .await
        .expect_status(StatusCode::FORBIDDEN);

    // A later page shows the new name.
    let swapped = h.open(&path).await;
    assert!(swapped.body.as_str().unwrap().contains("Swapped App"));
    // The code issued before still carries the approved name.
    let redirect_uri = "http://127.0.0.1:51004/callback";
    exchange_code(&h, &site.client_id(), redirect_uri, &code, &verifier)
        .await
        .expect_status(StatusCode::OK);
    let agents = h.get("/agents").await.body.to_string();
    assert!(agents.contains("oauth:Honest App"));
    assert!(!agents.contains("Swapped App"));
    let current = consent_fields(swapped.body.as_str().unwrap());
    submit_consent(&h, &current, &agent_id)
        .await
        .expect_status(StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn the_token_endpoint_refuses_client_authentication() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let (agent_id, _) = h.agent_with_token("desktop").await;
    let redirect_uri = "http://127.0.0.1:9876/callback";
    let client = json!({"client_name": "App", "redirect_uris": [redirect_uri]});
    let registered = h.post_oauth2("register", client).await;
    let client_id = registered.body["client_id"].as_str().unwrap().to_owned();
    let (verifier, challenge) = pkce_pair();
    let page = h
        .open(&authorize_path(&client_id, redirect_uri, &challenge))
        .await;
    let fields = consent_fields(page.body.as_str().unwrap());
    let approved = submit_consent(&h, &fields, &agent_id).await;
    let code = query_param(approved.headers[LOCATION].to_str().unwrap(), "code").unwrap();
    let request = |extra: &[(&str, &str)]| {
        token_request(&h, &client_id, redirect_uri, &code, &verifier, extra)
    };
    for name in ["client_secret", "client_assertion", "client_assertion_type"] {
        let refused = Reply::read(respond(request(&[(name, "x")])).await).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{name}");
        assert_eq!(refused.body["error"], "invalid_client", "{name}");
    }
    for request in [
        request(&[]).basic_auth(&client_id, Some("x")),
        request(&[]).bearer_auth("x"),
    ] {
        let refused = Reply::read(respond(request).await).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
        assert_eq!(refused.body["error"], "invalid_client");
        assert!(refused.headers.contains_key("www-authenticate"));
    }
    // None of them used up the code, and an empty parameter counts as omitted.
    let issued = respond(request(&[("client_secret", "")])).await;
    assert_eq!(issued.status(), StatusCode::OK);
}

#[tokio::test]
async fn documents_that_may_not_be_stored_leave_nothing_behind() {
    for cache_control in ["no-store", "private, max-age=600"] {
        let site = DocumentSite::start().await;
        let header = format!("\r\ncache-control: {cache_control}");
        site.serve(&header, &site.document("App"));
        let mut h = site.harness().await;
        h.setup_admin().await;
        let (agent_id, _) = h.agent_with_token("desktop").await;
        let (verifier, challenge) = pkce_pair();
        let (client_id, redirect_uri) = (site.client_id(), "http://127.0.0.1:1/callback");
        let path = authorize_path(&client_id, redirect_uri, &challenge);
        let store = h.state.store.clone();
        let stored = async || store.get_inbound_oauth_client(&client_id).await.unwrap();

        let page = h.open(&path).await.expect_status(StatusCode::OK);
        assert!(stored().await.is_none(), "{cache_control}");
        assert_eq!(h.open(&path).await.status, StatusCode::OK);
        assert_eq!(site.fetches(), 2, "{cache_control}");
        assert!(stored().await.is_none(), "{cache_control}");

        let fields = consent_fields(page.as_str().unwrap());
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
        assert_eq!(h.open(&path).await.status, StatusCode::OK);
        assert_eq!(site.fetches(), 3, "{cache_control}");

        // The sweep must not take codes that can still be used.
        h.state.sweep().await;
        for (n, code) in codes.iter().enumerate() {
            assert!(stored().await.is_some(), "code {n} still needs it");
            exchange_code(&h, &client_id, redirect_uri, code, &verifier)
                .await
                .expect_status(StatusCode::OK);
        }
        assert!(stored().await.is_none(), "{cache_control}");
        let agents = h.get("/agents").await.body.to_string();
        assert!(agents.contains("oauth:App"));
    }
}

#[tokio::test]
async fn the_sweep_removes_stale_metadata_document_clients() {
    let site = DocumentSite::start().await;
    site.serve("\r\ncache-control: no-store", &site.document("App"));
    let mut h = site.harness().await;
    h.setup_admin().await;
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
    let page = h.open(&path).await;
    h.state.sweep().await;
    let left = store.get_inbound_oauth_client(&stale.client_id).await;
    assert!(left.unwrap().is_none());

    // A page the User is still reading can be approved, even if its document is never cached.
    let (agent_id, _) = h.agent_with_token("desktop").await;
    let fields = consent_fields(page.body.as_str().unwrap());
    submit_consent(&h, &fields, &agent_id)
        .await
        .expect_status(StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn masts_own_metadata_document_is_public_only_on_a_public_https_url() {
    const PATH: &str = "/oauth/client-metadata.json";
    let mut local = Harness::start().await;
    assert_eq!(local.open(PATH).await.status, StatusCode::NOT_FOUND);
    for base in ["https://localhost:8443", "http://mast.example.test"] {
        let mut h = Harness::start_with(|config| config.public_base_url = base.into()).await;
        assert_eq!(h.open(PATH).await.status, StatusCode::NOT_FOUND, "{base}");
    }

    let public = "https://mast.example.test";
    let mut h = Harness::start_with(|config| config.public_base_url = public.into()).await;
    let reply = h.open(PATH).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers["content-type"], "application/json");
    assert_eq!(reply.headers["cache-control"], "public, max-age=3600");
    assert!(
        reply.body
            == json!({
                "client_id": "https://mast.example.test/oauth/client-metadata.json",
                "client_name": "MAST",
                "client_uri": "https://mast.example.test",
                "redirect_uris": ["https://mast.example.test/oauth/callback"],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            }),
        "the metadata document differs"
    );
}

#[tokio::test]
async fn oauth_start_reports_how_mast_identified_itself() {
    let listener = loopback().await;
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
    let (_, vault) = h.setup_admin().await;
    let created = h
        .create_service(
            &vault,
            json!({
                "slug": "cimd", "display_name": "CIMD", "service_kind": "mcp_remote",
                "upstream_url": format!("{upstream}/mcp"), "auth_mode": "oauth21",
            }),
        )
        .await;
    let id = created["id"].as_str().unwrap();
    let start = format!("/services/{id}/oauth/start");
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
        let started = h.post(&start, body).await.expect_status(StatusCode::OK);
        assert_eq!(started["registration_method"], method);
        let url = started["authorize_url"].as_str().unwrap();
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
    (serve(app).await, idp)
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
    let issuer = provider.issuer.clone();
    let mut h = Harness::start_with(move |config| config.oidc_providers = vec![provider]).await;
    // The email address decides which identities may be linked below.
    let admin = json!({
        "username": "admin", "display_name": "admin", "email": "admin@example.test",
        "password": PASSWORD,
    });
    let setup = h
        .post("/auth/setup", admin)
        .await
        .expect_status(StatusCode::CREATED);
    assert!(setup["default_vault"]["id"].is_string());
    h.cookie = None;

    let providers = h.get("/auth/oidc/providers").await;
    assert!(
        providers.body == json!({"providers": [{"id": "mock", "display_name": "Mock IdP"}]}),
        "the providers differ"
    );
    h.get("/auth/oidc/login?provider=nope")
        .await
        .expect_status(StatusCode::NOT_FOUND);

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
            let callback = client
                .get(format!(
                    "{base}/api/v1/auth/oidc/callback?code={code}&state={state}"
                ))
                .header(COOKIE, oidc_cookie);
            respond(callback).await
        }
    };

    // Someone who opened the numeric address is sent there first, before any cookie is set. The
    // cookie, which is good for one host only, then comes back with the callback.
    let numeric = h.get("/auth/oidc/login?provider=mock").await;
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

    // A first login that cannot be audited leaves neither a session nor the link.
    let failed = sso("sub-admin", "admin@example.test", true);
    let failed = h.without_audit(failed).await;
    assert_eq!(failed.headers()[LOCATION], "/login?oidc=error");
    assert!(session_cookie(failed.headers()).is_none());
    let link = h.state.store.get_oidc_identity(&issuer, "sub-admin").await;
    assert!(link.unwrap().is_none());

    // Verified email links the existing User and starts a session.
    let linked = sso("sub-admin", "ADMIN@example.test", true).await;
    assert_eq!(linked.status(), StatusCode::FOUND);
    assert_eq!(linked.headers()[LOCATION], "/vaults");
    h.cookie = extract_session_cookie(linked.headers());
    assert!(h.cookie.is_some());
    let me = h.get("/auth/me").await.expect_status(StatusCode::OK);
    assert_eq!(me["user"]["username"], "admin");

    // Once linked, the subject alone identifies the User (email may change).
    h.cookie = None;
    let relogin = sso("sub-admin", "renamed@example.test", false).await;
    assert_eq!(relogin.headers()[LOCATION], "/vaults");
    h.cookie = extract_session_cookie(relogin.headers());

    // Missing browser binding cookie (Login CSRF attempt) is rejected.
    let csrf_login = h
        .client
        .get(format!("{sso_base}/api/v1/auth/oidc/login?provider=mock"))
        .send()
        .await
        .unwrap();
    let csrf_state =
        query_param(csrf_login.headers()[LOCATION].to_str().unwrap(), "state").unwrap();
    let path = format!("/api/v1/auth/oidc/callback?code=any&state={csrf_state}");
    let csrf_cb = h.anonymous(Method::GET, &path, None).await;
    assert_eq!(csrf_cb.headers[LOCATION], "/login?oidc=error");
    assert!(session_cookie(&csrf_cb.headers).is_none());

    // A replayed / unknown state is rejected.
    let path = "/api/v1/auth/oidc/callback?code=x&state=bogus";
    let replay = h.anonymous(Method::GET, path, None).await;
    assert_eq!(replay.headers[LOCATION], "/login?oidc=error");

    let audit = h.audit_text().await;
    assert!(audit.contains("auth.oidc_login"));
    assert!(!audit.contains("idp-at-"));
    assert!(!audit.contains("idp-client-secret"));
    h.assert_audit_valid().await;
}

// ---------------------------------------------------------------------------
// 7. Multi-user invites, opt-in cross-user Grants, curated MCP Bundles
// ---------------------------------------------------------------------------

#[tokio::test]
async fn invites_cross_user_grants_and_bundles() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let (_, personal) = h.setup_admin().await;
    let dns_id = h.connect_dns(&demo, &personal, "dns").await;
    let alice_cookie = h.cookie.clone();

    // Admin invites Bob.
    let invite = h
        .post(
            "/users/invites",
            json!({"email": "bob@example.test", "expires_in_hours": 10_000}),
        )
        .await
        .expect_status(StatusCode::CREATED);
    let invite_token = invite["invite_token"].as_str().unwrap().to_owned();
    assert!(invite_token.starts_with("mast_inv_"));
    assert_eq!(invite["invite"]["role"], "member");
    let expires = invite["invite"]["expires_at"].as_i64().unwrap();
    let created = invite["invite"]["created_at"].as_i64().unwrap();
    assert_eq!(expires - created, 720 * 3_600_000, "expiry clamped to 720h");
    let invites = h.get("/users/invites").await;
    assert_eq!(invites.body["invites"].as_array().unwrap().len(), 1);
    assert!(!invites.body.to_string().contains(&invite_token));

    // Bob registers with the single-use invite.
    h.cookie = None;
    let register = |token: String| json!({"invite_token": token, "username": "bob", "display_name": "Bob", "email": "bob@example.test", "password": PASSWORD});
    h.post("/auth/register", register("mast_inv_bogus".into()))
        .await
        .expect_status(StatusCode::UNAUTHORIZED);
    // Email-bound invite refuses registration with a different email address.
    h.post(
        "/auth/register",
        json!({
            "invite_token": invite_token,
            "username": "mallory",
            "display_name": "Mallory",
            "email": "mallory@example.test",
            "password": PASSWORD,
        }),
    )
    .await
    .expect_status(StatusCode::FORBIDDEN);
    let bob = h
        .post("/auth/register", register(invite_token.clone()))
        .await
        .expect_status(StatusCode::CREATED);
    assert_eq!(bob["user"]["role"], "member");
    assert_eq!(bob["default_vault"]["slug"], "personal");
    assert_eq!(bob["default_vault"]["unlocked"], true);
    let bob_vault = id_of(&bob["default_vault"]);
    let bob_cookie = h.cookie.clone();
    assert!(bob_cookie.is_some() && bob_cookie != alice_cookie);
    h.cookie = None;
    let reuse = h.post("/auth/register", register(invite_token)).await;
    assert_eq!(
        reuse.status,
        StatusCode::UNAUTHORIZED,
        "invites are single-use"
    );

    // Bob is not an admin; he cannot list users/invites or create loopback/CIDR egress overrides.
    h.cookie = bob_cookie.clone();
    assert_eq!(h.get("/users").await.status, StatusCode::FORBIDDEN);
    assert_eq!(h.get("/users/invites").await.status, StatusCode::FORBIDDEN);
    h.post(
        &format!("/vaults/{bob_vault}/services"),
        json!({
            "slug": "ssrf-attempt",
            "display_name": "SSRF",
            "service_kind": "http_upstream",
            "upstream_url": "http://127.0.0.1:9999",
            "auth_mode": "none",
            "proxy_config": { "allowed_cidrs": ["127.0.0.1/32"] }
        }),
    )
    .await
    .expect_status(StatusCode::FORBIDDEN);
    let (bob_agent, bob_token) = h.agent_with_token("bob-bot").await;
    let init = initialize();
    for path in ["/mcp/u/alice/personal/dns", "/mcp/personal/dns"] {
        let hidden = h.mcp(path, &bob_token, init.clone(), None).await;
        assert_eq!(hidden.status, StatusCode::NOT_FOUND, "{path}");
    }
    // Bob cannot grant access to Alice's Service.
    h.post(
        "/grants",
        json!({"agent_id": bob_agent, "service_id": dns_id}),
    )
    .await
    .expect_status(StatusCode::NOT_FOUND);

    // Alice finds Bob's Agent in the directory and opts in with a Grant.
    h.cookie = alice_cookie.clone();
    let directory = h
        .get("/users/directory")
        .await
        .expect_status(StatusCode::OK);
    let entry = directory["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["slug"] == "bob-bot")
        .unwrap()
        .clone();
    assert_eq!(entry["owner_username"], "bob");
    assert!(
        directory["users"]
            .as_array()
            .unwrap()
            .iter()
            .all(|u| u.get("email").is_none())
    );
    let users = h.get("/users").await;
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
    assert_eq!(grant["agent_slug"], "bob-bot");

    // Bob sees the Grant on his Agent (read-only).
    h.cookie = bob_cookie.clone();
    let bob_grants = h.get("/grants").await;
    assert_eq!(bob_grants.body["grants"].as_array().unwrap().len(), 1);

    // Bob's Agent now reaches Alice's Service through the /u/ route.
    let path = "/mcp/u/alice/personal/dns";
    let session = h.mcp_session(path, &bob_token).await;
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
    let args =
        json!({"zone": "example.com", "type": "TXT", "name": "_bob.example.com", "content": "hi"});
    let call = tool_call(3, "create_dns_record", args);
    let ask = spawn(h.mcp_request(path, &bob_token, call, Some(&session)));
    h.cookie = alice_cookie.clone();
    let approval = h.wait_for_pending("dns").await;
    assert_eq!(approval["agent_slug"], "bob-bot");
    h.cookie = bob_cookie.clone();
    let bob_inbox = h.get("/approvals?status=pending").await;
    assert_eq!(bob_inbox.body["approvals"].as_array().unwrap().len(), 0);
    h.cookie = alice_cookie.clone();
    h.decide(&id_of(&approval), json!({"decision": "approve_once"}))
        .await
        .expect_status(StatusCode::OK);
    let result = ask.await.unwrap();
    assert_eq!(result.status, StatusCode::OK);
    assert_eq!(
        result.body["result"]["isError"], false,
        "the tool call failed"
    );

    // Curated Bundle owned by Alice.
    h.post(
        "/bundles",
        json!({
            "slug": "ops", "display_name": "Ops",
            "services": [{"service_id": dns_id, "tool_prefix": "bad__x"}],
        }),
    )
    .await
    .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
    let bundle = h
        .post(
            "/bundles",
            json!({
                "slug": "ops", "display_name": "Ops", "description": "On-call tools",
                "services": [{"service_id": dns_id, "tool_prefix": "dns"}],
            }),
        )
        .await
        .expect_status(StatusCode::CREATED);
    assert_eq!(bundle["bundle"]["mcp_endpoint_path"], "/mcp/bundles/ops");
    assert_eq!(bundle["bundle"]["services"][0]["service_slug"], "dns");
    let bundle_id = id_of(&bundle["bundle"]);
    let listed_bundles = h.get("/bundles").await;
    assert_eq!(listed_bundles.body["bundles"].as_array().unwrap().len(), 1);

    for path in ["/mcp/bundles/ops", "/mcp/u/alice/bundles/ops"] {
        let tools = h
            .mcp(path, &bob_token, rpc(4, "tools/list", json!({})), None)
            .await;
        assert_eq!(tools.status, StatusCode::OK, "{path}");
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
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(called["result"]["isError"], false, "the tool call failed");
    // Wrong owner in the /u/ form looks like a missing Bundle.
    h.mcp(
        "/mcp/u/bob/bundles/ops",
        &bob_token,
        rpc(6, "tools/list", json!({})),
        None,
    )
    .await
    .expect_status(StatusCode::NOT_FOUND);

    let patched = h
        .patch(
            &format!("/bundles/{bundle_id}"),
            json!({"display_name": "Ops (renamed)"}),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(patched["bundle"]["display_name"], "Ops (renamed)");

    // Revoking the Grant hides Alice's Service from Bob's Agent again (silent 404).
    let grant_id = id_of(&grant);
    h.patch(&format!("/grants/{grant_id}"), json!({"revoked": true}))
        .await
        .expect_status(StatusCode::OK);
    h.mcp(path, &bob_token, init, None)
        .await
        .expect_status(StatusCode::NOT_FOUND);
    h.mcp(
        "/mcp/bundles/ops",
        &bob_token,
        rpc(7, "tools/list", json!({})),
        None,
    )
    .await
    .expect_status(StatusCode::NOT_FOUND);

    h.delete(&format!("/bundles/{bundle_id}"))
        .await
        .expect_status(StatusCode::NO_CONTENT);

    let audit = h.audit_text().await;
    for event in [
        "user.invite_created",
        "user.registered",
        "bundle.created",
        "grant.created",
    ] {
        assert!(audit.contains(event), "missing {event}");
    }
    h.assert_audit_valid().await;
}

// ---------------------------------------------------------------------------
// Egress guard: MCP Services, Notification Channels, and OIDC
// ---------------------------------------------------------------------------

/// Bob joins as a plain member, through an invite for his email address.
async fn invite_bob(h: &mut Harness) -> (Cookie, String, String) {
    h.invite_user_by_email("bob", PASSWORD, "bob@example.test")
        .await
}

fn mcp_service(slug: &str, url: &str, proxy_config: Value) -> Value {
    json!({"slug": slug, "display_name": slug, "service_kind": "mcp_remote", "upstream_url": url,
           "mcp_transport": "streamable_http", "auth_mode": "none", "proxy_config": proxy_config})
}

#[tokio::test]
async fn mcp_egress_overrides_are_admin_only_and_enforced() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let (_, vault) = h.setup_admin().await;
    let services = format!("/vaults/{vault}/services");
    let loopback = demo.upstream.mcp_url();

    // A literal loopback URL opts in by itself, but only to loopback.
    let auto = h
        .post(&services, mcp_service("auto", &loopback, Value::Null))
        .await
        .expect_status(StatusCode::CREATED);
    assert_eq!(auto["service"]["allow_loopback"], true);
    assert_eq!(auto["service"]["allowed_cidrs"], json!([]));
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
    let id = id_of(&sync.body["service"]);
    let path = format!("/services/{id}");
    let blocked = h
        .post(&format!("{path}/tools/sync"), json!({}))
        .await
        .expect_status(StatusCode::FORBIDDEN);
    assert!(blocked.to_string().contains("egress policy"));
    let mut discovery = mcp_service("discover", &loopback, strict);
    discovery["auth_mode"] = json!("oauth21");
    discovery["oauth_client"] = json!({"client_id": "x"});
    h.post(&services, discovery)
        .await
        .expect_status(StatusCode::FORBIDDEN);

    // An Admin can open one network later; other settings and bad CIDRs are refused.
    for bad in [
        json!({"allowed_cidrs": ["127.0.0.1"]}),
        json!({"allowed_hosts": ["example.test"]}),
        json!({"inject_header": "x-key"}),
    ] {
        h.patch(&path, json!({"proxy_config": bad}))
            .await
            .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let opened = h
        .patch(
            &path,
            json!({"proxy_config": {"allowed_cidrs": ["127.0.0.1/32"]}}),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(opened["service"]["allowed_cidrs"], json!(["127.0.0.1/32"]));
    let reached = h.post(&format!("{path}/tools/sync"), json!({})).await;
    // The demo upstream wants a token that this Service does not have.
    assert_eq!(reached.status, StatusCode::BAD_GATEWAY);
    assert_eq!(reached.body["error"]["code"], "upstream_auth_failed");

    // A non-Admin editor of the same Vault cannot move that opening to another endpoint.
    let (bob, bob_id, bob_vault) = invite_bob(&mut h).await;
    h.add_member(&vault, &bob_id, "editor").await;
    h.cookie = bob;
    for body in [
        json!({"upstream_url": "https://other.example.test/mcp"}),
        json!({"proxy_config": {"allow_loopback": true}}),
        json!({"proxy_config": {"allowed_cidrs": ["10.0.0.0/8"]}}),
    ] {
        h.patch(&path, body)
            .await
            .expect_status(StatusCode::FORBIDDEN);
    }
    h.patch(&path, json!({"display_name": "Renamed"}))
        .await
        .expect_status(StatusCode::OK);

    // Nor can they create one with overrides or an obscured loopback host.
    let services = format!("/vaults/{bob_vault}/services");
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
    h.post(
        &services,
        mcp_service("fine", "https://mcp.example.test/mcp", json!({})),
    )
    .await
    .expect_status(StatusCode::CREATED);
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
    let base = serve(app).await;
    let port = base.rsplit(':').next().unwrap();
    let channel = |url: String, egress: Value| {
        let mut config = json!({"url": url});
        config
            .as_object_mut()
            .unwrap()
            .extend(egress.as_object().unwrap().clone());
        json!({"kind": "webhook", "display_name": "Hook", "config": config})
    };
    const CHANNELS: &str = "/notifications/channels";
    let literal = format!("http://127.0.0.1:{port}/x");
    let name = format!("http://localhost:{port}/x");

    h.setup_admin().await;
    let admin = h.cookie.clone();
    for (url, egress) in [
        (&literal, json!({"allow_loopback": true})),
        (&name, json!({"allow_loopback": true})),
        (&literal, json!({"allowed_cidrs": ["127.0.0.0/8"]})),
    ] {
        let created = h
            .post(CHANNELS, channel(url.clone(), egress))
            .await
            .expect_status(StatusCode::CREATED);
        let id = created["channel"]["id"].as_str().unwrap();
        let test = h.post(&format!("{CHANNELS}/{id}/test"), json!({})).await;
        assert_eq!(test.body["delivered"], true);
    }
    assert_eq!(hits.swap(0, std::sync::atomic::Ordering::SeqCst), 3);
    let events = h.get("/audit?limit=1").await.body;
    let event = &events["events"][0];
    assert_eq!(event["event_type"], "notification.channel_created");
    let mut meta = event["sanitized_meta"].clone();
    assert!(meta["channel_id"].take().is_string());
    assert_eq!(
        meta,
        json!({
            "channel_id": null, "kind": "webhook", "allow_quick_actions": false,
            "target": format!("webhook http://127.0.0.1:{port}/…"),
            "allowed_cidrs": ["127.0.0.0/8"], "allow_loopback": false,
        })
    );

    let (bob, _, _) = invite_bob(&mut h).await;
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
    let created = h
        .post(CHANNELS, channel(name, json!({})))
        .await
        .expect_status(StatusCode::CREATED);
    assert_eq!(created["channel"]["allow_loopback"], false);
    let id = created["channel"]["id"].as_str().unwrap();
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
    let listener = loopback().await;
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
    h.setup_admin().await;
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
            .header(COOKIE, cookie);
        let callback = respond(callback).await;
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
    let listener = loopback().await;
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (_, vault) = h.setup_admin().await;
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
        ids.push(id_of(&h.create_service(&vault, request).await));
    }
    let admin = h.cookie.clone();
    let (bob, bob_id, _) = invite_bob(&mut h).await;
    h.add_member(&vault, &bob_id, "editor").await;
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
        let path = format!("/services/{id}");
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
        let reply = h.patch(&path, body).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{id}");
        assert!(snapshot().await == before, "a refused edit changed {id}");
    }
    let connection = tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
    assert!(connection.is_err(), "a refused edit contacted the network");

    // Rotating the client secret at the saved endpoints is still an editor's job.
    for id in &ids[..2] {
        let path = format!("/services/{id}");
        let body = edited(json!({"client_secret": "s2"}));
        h.patch(&path, body).await.expect_status(StatusCode::OK);
    }
    let public = format!("/services/{}", ids[4]);
    let body = json!({"upstream_url": "https://other.example.test/"});
    h.patch(&public, body).await.expect_status(StatusCode::OK);
    h.cookie = admin;
    for id in &ids[..4] {
        let path = format!("/services/{id}");
        h.patch(&path, move_url.clone())
            .await
            .expect_status(StatusCode::OK);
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
    let refusing_url = serve(refusing).await;

    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let (_, vault) = h.setup_admin().await;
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
        let created = h.create_service(&vault, body).await;
        let id = id_of(&created);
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
            replies.push(h.as_agent(Method::GET, path, &token, None).await);
        }
    }
    replies.push(
        h.as_agent(
            Method::GET,
            "/proxy/personal/api-unenrolled/x",
            &token,
            None,
        )
        .await,
    );
    for id in &ids[..2] {
        let path = format!("/services/{id}/tools/sync");
        replies.push(h.post(&path, json!({})).await);
    }
    for reply in replies {
        assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
        assert_eq!(reply.body["error"]["code"], "upstream_auth_failed");
        assert!(!reply.headers.contains_key("www-authenticate"));
        assert!(!reply.body.to_string().contains(SECRET));
    }
    // The HTTP proxy passes statuses on, but not a challenge the Agent cannot answer.
    let proxied = h
        .as_agent(Method::GET, "/proxy/personal/api/x", &token, None)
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
            let method = method.clone();
            let reply = match token {
                Some(token) => h.as_agent(method, &path, token, None).await,
                None => h.anonymous(method, &path, None).await,
            };
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{path}");
            assert_eq!(reply.headers["www-authenticate"], CHALLENGE, "{path}");
            assert_eq!(reply.body["error"]["code"], "unauthorized");
        }
    }
    // The User's own session errors are not about Bearer tokens.
    h.cookie = None;
    let signed_out = h.get("/agents").await;
    assert_eq!(signed_out.status, StatusCode::UNAUTHORIZED);
    assert!(!signed_out.headers.contains_key("www-authenticate"));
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

        let listener = loopback().await;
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
        let created = h.create_service(vault, body).await;
        let id = created["id"].as_str().unwrap();
        format!("/services/{id}")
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
    let (_, vault) = h.setup_admin().await;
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
    let reply = h.get(&metadata).await.expect_status(StatusCode::OK);
    assert!(
        reply
            == json!({
                "scopes_supported": ["mail.read", "cards:read", "agentic"],
                "configured_scopes": [],
                "configured_scopes_truncated": false,
                "sensitive_scopes": ["cards:read", "agentic"],
            }),
        "the scope metadata differs"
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
    let (_, vault) = h.setup_admin().await;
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
        let reply = h
            .get(&format!("{path}/oauth/metadata"))
            .await
            .expect_status(StatusCode::OK);
        assert_eq!(reply["scopes_supported"], json!([]));
        assert_eq!(reply["sensitive_scopes"], json!([]));
        assert!(!reply["discovery_error"].as_str().unwrap().is_empty());
        let server = "/.well-known/oauth-authorization-server".to_owned();
        assert!(upstream.hits.lock().unwrap().contains(&server));
        // The static client's scopes are still offered, one per entry.
        assert_eq!(
            reply["configured_scopes"],
            json!(["mail.read", "cards:read"])
        );
        let text = reply.to_string();
        assert!(
            !text.contains("upstream-private-detail"),
            "the text holds what it must not"
        );
        assert!(
            !text.contains("client-secret-value"),
            "client secret leaked"
        );
    }

    // The Service's egress policy applies: nothing is sent to a blocked address.
    let strict = json!({"proxy_config": {"allow_loopback": false}});
    let blocked = upstream.service(&mut h, &vault, "blocked", strict).await;
    upstream.hits.lock().unwrap().clear();
    let reply = h
        .get(&format!("{blocked}/oauth/metadata"))
        .await
        .expect_status(StatusCode::OK);
    let reason = reply["discovery_error"].as_str().unwrap();
    assert!(reason.contains("egress policy"));
    assert!(upstream.hits.lock().unwrap().is_empty());
}

#[tokio::test]
async fn oauth_metadata_needs_an_editor_an_oauth_service_and_an_unlocked_vault() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let upstream = ScopeUpstream::start().await;
    upstream.advertise(json!(["mail.read"]), Value::Null);
    let path = upstream.service(&mut h, &vault, "dcr", Value::Null).await;
    let metadata = format!("{path}/oauth/metadata");
    let none = json!({"auth_mode": "none"});
    let none = upstream.service(&mut h, &vault, "none", none).await;
    h.get(&format!("{none}/oauth/metadata"))
        .await
        .expect_status(StatusCode::UNPROCESSABLE_ENTITY);

    let admin = h.cookie.take();
    assert_eq!(h.get(&metadata).await.status, StatusCode::UNAUTHORIZED);
    h.cookie = admin.clone();
    let (bob, bob_id, _) = invite_bob(&mut h).await;
    h.cookie = bob.clone();
    assert_eq!(h.get(&metadata).await.status, StatusCode::NOT_FOUND);
    let members = format!("/vaults/{vault}/members");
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
            h.patch(&member, json!({"role": role})).await
        };
        assert!(changed.status.is_success());
        h.cookie = bob.clone();
        upstream.hits.lock().unwrap().clear();
        let reply = h.get(&metadata).await;
        assert_eq!(reply.status, expected, "{role}");
        let contacted = !upstream.hits.lock().unwrap().is_empty();
        assert_eq!(contacted, expected == StatusCode::OK, "{role}");
    }

    h.cookie = admin;
    h.post(&format!("/vaults/{vault}/lock"), json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(h.get(&metadata).await.status, StatusCode::LOCKED);
}

#[tokio::test]
async fn oauth_start_requests_exactly_the_chosen_scopes() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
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
        let reply = h
            .post(&format!("{path}/oauth/start"), start(scopes))
            .await
            .expect_status(StatusCode::OK);
        let url = reply["authorize_url"].as_str().unwrap();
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
    let (_, vault) = h.setup_admin().await;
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
        let pending = spawn(h.api(Method::GET, &format!("{path}/oauth/metadata")));
        while resource.hits.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // The edit does not wait for the slow upstream.
        let edited = h.patch(&path, edit).await;
        assert_eq!(edited.status, StatusCode::OK, "{slug}");
        assert!(issuer.hits.lock().unwrap().is_empty(), "{slug}");
        release.notify_one();
        let reply = pending.await.unwrap();
        assert_eq!(reply.status, expected, "{slug}");
        let contacted = !issuer.hits.lock().unwrap().is_empty();
        let same_endpoint = !matches!(slug, "narrowed" | "disabled" | "moved");
        assert_eq!(contacted, same_endpoint, "{slug}");
        if slug == "narrowed" {
            assert_eq!(reply.body["scopes_supported"], json!([]));
            let reason = reply.body["discovery_error"].as_str().unwrap();
            assert!(reason.contains("egress policy"));
        }
    }
}

#[tokio::test]
async fn static_client_scopes_are_validated_on_save_and_never_shown_incomplete() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let upstream = ScopeUpstream::start().await;
    let many: Vec<String> = (0..mast_mcp::MAX_SCOPES)
        .map(|i| format!("s{i}"))
        .chain(["admin".to_owned()])
        .collect();

    // New and edited clients: groups are split, anything that could not be shown is refused.
    let client = upstream.static_client(json!(["mail.read cards:read", "mail.read"]));
    let path = upstream.service(&mut h, &vault, "static", client).await;
    let saved = json!(["mail.read", "cards:read"]);
    let services = format!("/vaults/{vault}/services");
    for bad in [
        json!(many),
        json!(["two\tscopes"]),
        json!(["quo\"te"]),
        json!([" "]),
    ] {
        let client = upstream.static_client(bad.clone());
        let edited = h.patch(&path, client.clone()).await;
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
        let credentials = &h.state.credentials;
        let guard = credentials.lock(&service.id).await;
        credentials
            .store(&guard, &service, kind, &payload, None, now)
            .await
            .unwrap();
        drop(guard);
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
            assert_eq!(start.status, StatusCode::OK);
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

#[tokio::test]
async fn notification_channel_patch_updates_config_preserves_secrets_and_enforces_guards() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let admin = h.cookie.clone();
    let (bob, _, _) = invite_bob(&mut h).await;
    h.cookie = admin.clone();

    let seen_auth = Arc::new(tokio::sync::Mutex::new(Vec::<Option<String>>::new()));
    let seen_auth_srv = Arc::clone(&seen_auth);
    let receiver = axum::Router::new().route(
        "/{*path}",
        axum::routing::post(move |headers: axum::http::HeaderMap| {
            let seen = Arc::clone(&seen_auth_srv);
            async move {
                let auth = headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                seen.lock().await.push(auth);
                StatusCode::OK
            }
        }),
    );
    let base = serve(receiver).await;

    // 1. Create an ntfy channel with a bearer token and loopback egress override.
    let created = h
        .post(
            "/notifications/channels",
            json!({
                "kind": "ntfy",
                "display_name": "Phone",
                "config": {
                    "server_url": base,
                    "topic": "initial_topic",
                    "access_token": "tk_initial_secret",
                    "allow_loopback": true
                }
            }),
        )
        .await
        .expect_status(StatusCode::CREATED);
    let id = created["channel"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created["channel"]["has_secret"], true);
    // The topic is as good as a password, so it is write-only.
    assert_eq!(created["channel"]["config"], json!({ "server_url": base }));
    assert!(!created.to_string().contains("initial_topic"));
    assert!(!created["channel"].to_string().contains("tk_initial_secret"));

    // 2. PATCH display_name, enabled, topic, and allow_quick_actions preserves bearer token.
    let patched = h
        .patch(
            &format!("/notifications/channels/{id}"),
            json!({
                "display_name": "Work Phone",
                "enabled": false,
                "config": {
                    "topic": "updated_topic",
                    "allow_quick_actions": true
                }
            }),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(patched["channel"]["display_name"], "Work Phone");
    assert_eq!(patched["channel"]["enabled"], false);
    assert_eq!(patched["channel"]["allow_quick_actions"], true);
    assert_eq!(patched["channel"]["has_secret"], true);
    assert!(!patched.to_string().contains("updated_topic"));
    assert!(!patched["channel"].to_string().contains("tk_initial_secret"));

    // Test delivery proves the original secret was preserved intact.
    let delivered = h
        .post(&format!("/notifications/channels/{id}/test"), json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(delivered["delivered"], true);
    assert_eq!(
        seen_auth.lock().await.as_slice(),
        &[Some("Bearer tk_initial_secret".to_owned())]
    );

    // 3. Changing origin without re-entering or clearing secret fails closed (422).
    let moved_denied = h
        .patch(
            &format!("/notifications/channels/{id}"),
            json!({
                "config": {
                    "server_url": "https://other-ntfy.example.com"
                }
            }),
        )
        .await;
    assert_eq!(moved_denied.status, StatusCode::UNPROCESSABLE_ENTITY);

    // 4. Rotating secret updates the Authorization header sent to the receiver.
    let rotated = h
        .patch(
            &format!("/notifications/channels/{id}"),
            json!({
                "enabled": true,
                "config": {
                    "access_token": "tk_rotated_secret"
                }
            }),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(rotated["channel"]["has_secret"], true);
    let _ = h
        .post(&format!("/notifications/channels/{id}/test"), json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(
        seen_auth.lock().await.last().unwrap(),
        &Some("Bearer tk_rotated_secret".to_owned())
    );

    // 5. Clearing optional secret removes Authorization header.
    let cleared = h
        .patch(
            &format!("/notifications/channels/{id}"),
            json!({
                "config": { "clear_secret": true }
            }),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(cleared["channel"]["has_secret"], false);
    let _ = h
        .post(&format!("/notifications/channels/{id}/test"), json!({}))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(seen_auth.lock().await.last().unwrap(), &None);

    // 6. Audit log recorded notification.channel_updated without leaking secrets.
    let audit = h
        .get("/audit?event_type=notification.channel_updated&limit=5")
        .await
        .expect_status(StatusCode::OK);
    let events = audit["events"].as_array().unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["sanitized_meta"]["secret_updated"], true);
    assert!(!audit.to_string().contains("tk_initial_secret"));
    assert!(!audit.to_string().contains("tk_rotated_secret"));

    // 7. Empty PATCH and unknown fields are rejected (422); other Users get 404.
    assert_eq!(
        h.patch(&format!("/notifications/channels/{id}"), json!({}))
            .await
            .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        h.patch(
            &format!("/notifications/channels/{id}"),
            json!({ "config": { "unknown_field": true } })
        )
        .await
        .status,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Non-admin (Bob) cannot edit Admin's channel (404) and cannot add egress overrides to his own (403).
    h.cookie = bob;
    assert_eq!(
        h.patch(
            &format!("/notifications/channels/{id}"),
            json!({ "display_name": "Hijacked" })
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
    let bob_ch = h
        .post(
            "/notifications/channels",
            json!({
                "kind": "webhook",
                "display_name": "Bob Hook",
                "config": { "url": "https://hooks.example.test/bob" }
            }),
        )
        .await
        .expect_status(StatusCode::CREATED);
    let bob_id = bob_ch["channel"]["id"].as_str().unwrap();
    assert_eq!(
        h.patch(
            &format!("/notifications/channels/{bob_id}"),
            json!({ "config": { "allow_loopback": true } })
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
}

/// A receiver that answers every request with `200`, and the paths with queries it was sent.
async fn recording_receiver() -> (String, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let app = axum::Router::new().fallback(move |uri: http::Uri| async move {
        log.lock().unwrap().push(uri.to_string());
        "ok"
    });
    (serve(app).await, seen)
}

const CHANNELS: &str = "/notifications/channels";

#[tokio::test]
async fn channel_targets_are_write_only_and_survive_other_edits_exactly() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let (base, seen) = recording_receiver().await;
    let room = "/_matrix/client/v3/rooms/%21room%3Aexample.test/send/m.room.message";
    for (kind, mut config, shown, target) in [
        (
            "webhook",
            json!({ "url": format!("{base}/pa7h-token/?key=query-token") }),
            json!({}),
            "/pa7h-token/?key=query-token".to_owned(),
        ),
        (
            "webhook",
            json!({ "url": format!("{base}/pa7h-token/") }),
            json!({}),
            "/pa7h-token/".to_owned(),
        ),
        (
            "matrix",
            json!({ "webhook_url": format!("{base}/pa7h-token/?key=query-token") }),
            json!({}),
            "/pa7h-token/?key=query-token".to_owned(),
        ),
        (
            "matrix",
            json!({ "homeserver_url": base, "room_id": "!room:example.test" }),
            json!({ "homeserver_url": base, "room_id": "!room:example.test" }),
            room.to_owned(),
        ),
        (
            "matrix",
            json!({ "webhook_url": format!("{base}/pa7h-token{room}?key=query-token") }),
            json!({ "room_id": "!room:example.test" }),
            format!("/pa7h-token{room}?key=query-token"),
        ),
        (
            "ntfy",
            json!({ "server_url": format!("{base}/pa7h-token/"), "topic": "s3cret_topic" }),
            json!({}),
            "/pa7h-token/s3cret_topic".to_owned(),
        ),
    ] {
        config["allow_loopback"] = json!(true);
        let created = h
            .post(
                CHANNELS,
                json!({ "kind": kind, "display_name": "Alerts", "config": config }),
            )
            .await
            .expect_status(StatusCode::CREATED);
        let path = format!("{CHANNELS}/{}", id_of(&created["channel"]));
        // Saving back what is shown changes nothing, as little as leaving it out does.
        let renamed = h
            .patch(&path, json!({ "display_name": "Renamed", "config": shown }))
            .await
            .expect_status(StatusCode::OK);
        let listed = h.get(CHANNELS).await.expect_status(StatusCode::OK);
        for reply in [&created["channel"], &renamed["channel"]] {
            assert_eq!(reply["config"], shown, "{target}");
        }
        for reply in [&created, &renamed, &listed] {
            let text = reply.to_string();
            for secret in ["pa7h-token", "query-token", "s3cret_topic"] {
                assert!(!text.contains(secret), "{target}");
            }
        }
        h.post(&format!("{path}/test"), json!({}))
            .await
            .expect_status(StatusCode::OK);
        assert_eq!(seen.lock().unwrap().pop(), Some(target));
    }
    let audit = h.audit_text().await;
    for secret in ["pa7h-token", "query-token", "s3cret_topic"] {
        assert!(!audit.contains(secret));
    }

    // Another room keeps what the User cannot see of the URL.
    let created = h
        .post(
            CHANNELS,
            json!({ "kind": "matrix", "display_name": "Room", "config": {
                "webhook_url": format!("{base}/pa7h-token{room}?key=query-token"),
                "allow_loopback": true,
            }}),
        )
        .await
        .expect_status(StatusCode::CREATED);
    let path = format!("{CHANNELS}/{}", id_of(&created["channel"]));
    let moved = h
        .patch(
            &path,
            json!({ "config": { "room_id": "!next:example.test" } }),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(
        moved["channel"]["config"],
        json!({ "room_id": "!next:example.test" })
    );
    h.post(&format!("{path}/test"), json!({}))
        .await
        .expect_status(StatusCode::OK);
    let next = room.replace("%21room", "%21next");
    assert_eq!(
        seen.lock().unwrap().pop(),
        Some(format!("/pa7h-token{next}?key=query-token"))
    );
}

#[tokio::test]
async fn a_demoted_owner_keeps_a_channel_with_private_egress_but_cannot_retarget_it() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let (base, seen) = recording_receiver().await;
    let (carol, carol_id, _) = h.invite_user_with_role("carol", PASSWORD, "admin").await;
    h.cookie = carol;
    let created = h
        .post(
            CHANNELS,
            json!({ "kind": "ntfy", "display_name": "LAN", "config": {
                "server_url": base, "topic": "first_topic", "allow_loopback": true,
            }}),
        )
        .await
        .expect_status(StatusCode::CREATED);
    let path = format!("{CHANNELS}/{}", id_of(&created["channel"]));
    let (store, carol_id) = (h.state.store.clone(), UserId::from(carol_id.as_str()));
    let set_role = async |role| {
        let change = store.hold_user_change(&carol_id, UserChange::Role(role));
        change.await.unwrap().commit().await.unwrap();
    };
    let tested = h.post(&format!("{path}/test"), json!({})).await;
    assert_eq!(tested.body["delivered"], true);
    assert_eq!(seen.lock().unwrap().pop().as_deref(), Some("/first_topic"));
    set_role(UserRole::Member).await;
    let audited = h.state.store.list_all_audit_events_ordered().await.unwrap();

    for config in [
        json!({ "topic": "another_topic" }),
        json!({ "server_url": format!("{base}/elsewhere") }),
        json!({ "server_url": "http://127.0.0.1:1" }),
        json!({ "server_url": base, "topic": "another_topic" }),
        json!({ "allow_loopback": false }),
        json!({ "allowed_cidrs": ["10.0.0.0/8"] }),
    ] {
        let refused = h
            .patch(&path, json!({ "display_name": "Moved", "config": config }))
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{config}");
        assert!(!refused.body.to_string().contains("first_topic"));
    }
    let after = h.state.store.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(after.len(), audited.len());

    // Neither the target nor the egress changes here, even if the form sends them again.
    for body in [
        json!({ "display_name": "Old LAN" }),
        json!({ "enabled": false }),
        json!({ "enabled": true, "config": {
            "server_url": format!("{base}/"), "topic": "first_topic", "priority": 2,
        }}),
    ] {
        h.patch(&path, body).await.expect_status(StatusCode::OK);
    }
    // Nor does the channel reach any more than another member's would.
    let tested = h.post(&format!("{path}/test"), json!({})).await;
    let tested = tested.expect_status(StatusCode::OK);
    assert_eq!(tested["delivered"], false);
    let detail = tested["detail"].as_str().unwrap();
    assert!(detail.contains("egress policy"), "{detail}");
    assert!(seen.lock().unwrap().is_empty());
    // What the Admin had set is kept, so it works again for an Admin.
    set_role(UserRole::Admin).await;
    let tested = h.post(&format!("{path}/test"), json!({})).await;
    assert_eq!(tested.body["delivered"], true);
    assert_eq!(seen.lock().unwrap().as_slice(), ["/first_topic"]);
    h.delete(&path).await.expect_status(StatusCode::NO_CONTENT);
    h.delete(&path).await.expect_status(StatusCode::NOT_FOUND);
    h.assert_audit_valid().await;
}

#[tokio::test]
async fn a_rename_never_undoes_a_concurrent_token_rotation() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let created = h
        .post(
            CHANNELS,
            json!({ "kind": "ntfy", "display_name": "0", "config": {
                "server_url": "https://ntfy.example.test", "topic": "alerts",
                "access_token": "token-0",
            }}),
        )
        .await
        .expect_status(StatusCode::CREATED);
    let id = mast_core::NotificationChannelId::from(id_of(&created["channel"]).as_str());
    let path = format!("{CHANNELS}/{id}");
    let (mut name, mut token) = ("0".to_owned(), "token-0".to_owned());
    for round in 1..=20 {
        let (next_name, next_token) = (round.to_string(), format!("token-{round}"));
        let patch = |body: Value| spawn(h.api(Method::PATCH, &path).json(&body));
        let renaming = patch(json!({ "display_name": next_name }));
        let rotating = patch(json!({ "config": { "access_token": next_token } }));
        let (renamed, rotated) = (renaming.await.unwrap(), rotating.await.unwrap());
        for (reply, value, next) in [
            (&renamed, &mut name, next_name),
            (&rotated, &mut token, next_token),
        ] {
            match reply.status {
                StatusCode::OK => *value = next,
                StatusCode::CONFLICT => assert_eq!(reply.body["error"]["code"], "conflict"),
                other => panic!("{other}"),
            }
        }
        // What was reported as saved is saved, and nothing else.
        let stored = h.state.store.get_notification_channel(&id).await.unwrap();
        let stored = stored.unwrap();
        assert_eq!(stored.display_name, name);
        let config = mast_jit::decrypt_channel_config(&h.state.host_key, &stored).unwrap();
        let mast_jit::ChannelConfig::Ntfy { bearer_token, .. } = &config else {
            panic!("another kind of channel");
        };
        assert!(bearer_token.as_deref() == Some(token.as_str()));
    }
}

#[tokio::test]
async fn a_service_and_its_first_credentials_are_created_together_or_not_at_all() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let services = format!("/vaults/{vault}/services");
    let client = json!({
        "client_id": "client-alpha", "client_secret": "super-secret-value",
        "authorize_url": "https://auth.example.test/authorize",
        "token_url": "https://auth.example.test/token",
    });
    let service = |slug: &str, auth_mode: &str, credentials: Value| {
        let mut body = json!({
            "slug": slug, "display_name": slug, "service_kind": "http_upstream",
            "upstream_url": "https://api.example.test/", "auth_mode": auth_mode,
        });
        let fields = body.as_object_mut().unwrap();
        fields.extend(credentials.as_object().unwrap().clone());
        body
    };
    let login = json!({ "username": "root", "password": "pa55word" });

    let created = h
        .create_service(
            &vault,
            service(
                "oauth",
                "oauth21",
                json!({ "oauth_client": client, "generic_login": login }),
            ),
        )
        .await;
    // The revision a client gets first already covers the OAuth client.
    let id = ServiceId::from(id_of(&created).as_str());
    let stored = h.state.store.get_service_by_id(&id).await.unwrap().unwrap();
    let config: Value = serde_json::from_str(&stored.config_json).unwrap();
    assert!(config["oauth_client_fingerprint"].is_string());
    assert!(!stored.config_json.contains("super-secret-value"));
    assert_eq!(created["service_revision"], service_revision(&stored));
    assert_eq!(stored.updated_at, stored.created_at);
    let credentials = h.state.store.list_credentials_for_service(&id).await;
    assert_eq!(credentials.unwrap().len(), 2);

    let events = h.state.store.list_all_audit_events_ordered().await.unwrap();
    for (body, status) in [
        // The slug is taken.
        (
            service("oauth", "oauth21", json!({ "oauth_client": client })),
            StatusCode::CONFLICT,
        ),
        // Valid, next to one that is not.
        (
            service(
                "partial",
                "static_bearer",
                json!({ "static_secret": { "value": "valid" },
                        "generic_login": { "username": "root", "password": "" } }),
            ),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            service(
                "partial",
                "static_bearer",
                json!({ "static_secret": { "value": "valid" }, "oauth_client": client }),
            ),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        // Discovery is refused, because the loopback opt-in was withdrawn.
        (
            {
                let mut body = service(
                    "partial",
                    "oauth21",
                    json!({ "oauth_client": { "client_id": "x" }, "generic_login": login,
                            "proxy_config": { "allow_loopback": false } }),
                );
                body["upstream_url"] = json!("http://127.0.0.1:9/");
                body
            },
            StatusCode::FORBIDDEN,
        ),
    ] {
        assert_eq!(h.post(&services, body).await.status, status);
        let listed = h.get(&services).await.expect_status(StatusCode::OK);
        assert_eq!(listed["services"].as_array().unwrap().len(), 1);
        let after = h.state.store.list_all_audit_events_ordered().await.unwrap();
        assert_eq!(after.len(), events.len());
    }
}

#[tokio::test]
async fn a_refused_rotation_leaves_every_credential_as_it_was() {
    let mut h = Harness::start().await;
    let (_, vault) = h.setup_admin().await;
    let created = h
        .create_service(
            &vault,
            json!({
                "slug": "api", "display_name": "API", "service_kind": "http_upstream",
                "upstream_url": "https://api.example.test/", "auth_mode": "static_header",
                "static_secret": { "header_name": "x-api-key", "value": "original-secret-value" },
            }),
        )
        .await;
    let id = ServiceId::from(id_of(&created).as_str());
    let path = format!("/services/{id}/credential");
    let state = h.state.clone();
    let snapshot = async || {
        let service = state.store.get_service_by_id(&id).await.unwrap().unwrap();
        let credentials = state.store.list_credentials_for_service(&id).await.unwrap();
        let credentials: Vec<_> = credentials
            .into_iter()
            .map(|c| (c.credential_kind, c.ciphertext, c.updated_at))
            .collect();
        let events = state.store.list_all_audit_events_ordered().await.unwrap();
        (
            service.config_json,
            service.updated_at,
            credentials,
            events.len(),
        )
    };
    let before = snapshot().await;
    let secret = json!({ "header_name": "x-new-key", "value": "replacement" });
    let login = json!({ "username": "root", "password": "pa55word" });
    for (body, status) in [
        (
            json!({ "static_secret": secret,
                    "generic_login": { "username": "root", "password": "" } }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({ "static_secret": secret,
                    "generic_login": { "username": "x".repeat(1025), "password": "p" } }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({ "generic_login": login, "static_secret": { "value": "" } }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({ "generic_login": login,
                    "static_secret": { "header_name": "not a header", "value": "v" } }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({ "static_secret": secret, "generate_ssh_ca": true }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({ "static_secret": secret, "generic_login": login,
                    "expected_service_revision": "stale" }),
            StatusCode::CONFLICT,
        ),
    ] {
        assert_eq!(h.put(&path, body).await.status, status);
        assert!(
            snapshot().await == before,
            "a refused rotation changed something"
        );
    }

    let rotated = h
        .put(
            &path,
            json!({ "static_secret": secret, "generic_login": login,
                    "expected_service_revision": created["service_revision"] }),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(rotated["service"]["static_header_name"], "x-new-key");
    let after = snapshot().await;
    assert_eq!(after.2.len(), 2);
    assert_eq!(after.3, before.3 + 1);
}

#[tokio::test]
async fn oauth_start_works_on_the_default_localhost_url() {
    let public = "http://localhost:8443";
    let mut h = Harness::start_with(|config| config.public_base_url = public.into()).await;
    let (_, vault) = h.setup_admin().await;
    let created = h
        .create_service(
            &vault,
            json!({
                "slug": "mcp", "display_name": "MCP", "service_kind": "mcp_remote",
                "upstream_url": "https://mcp.example.test/mcp", "auth_mode": "oauth21",
                "oauth_client": {
                    "client_id": "client-alpha",
                    "authorize_url": "https://auth.example.test/authorize",
                    "token_url": "https://auth.example.test/token",
                },
            }),
        )
        .await;
    let start = format!("/services/{}/oauth/start", id_of(&created));
    let callback = "http://localhost:8443/oauth/callback";
    for body in [
        json!({ "callback_mode": "server_callback" }),
        json!({ "callback_mode": "paste_redirect", "custom_redirect_uri": callback }),
    ] {
        let started = h.post(&start, body).await.expect_status(StatusCode::OK);
        assert_eq!(started["redirect_uri"], callback);
        let url = started["authorize_url"].as_str().unwrap();
        assert_eq!(query_param(url, "redirect_uri").as_deref(), Some(callback));
    }
    let refused = h
        .post(
            &start,
            json!({ "callback_mode": "paste_redirect",
                    "custom_redirect_uri": "http://example.com/callback" }),
        )
        .await
        .expect_status(StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused["error"]["code"], "validation_error");
}

#[tokio::test]
async fn a_foreign_vault_without_a_known_owner_has_no_endpoint_path() {
    let mut h = Harness::start().await;
    let (alice, vault_id) = h.setup_admin().await;
    let created = h
        .create_service(
            &vault_id,
            mcp_service("dns", "https://mcp.example.test/mcp", json!({})),
        )
        .await;
    let store = &h.state.store;
    let id = ServiceId::from(id_of(&created).as_str());
    let service = store.get_service_by_id(&id).await.unwrap().unwrap();
    let vault = store.get_vault_by_id(&service.vault_id).await.unwrap();
    let mut vault = vault.unwrap();
    vault.owner_user_id = UserId::new();
    // The unqualified path would lead to the viewer's own Vault of this name.
    let refused = mast_server::dto::service_dto(&h.state, &alice, &vault, &service).await;
    let status = refused.map_err(|error| error.status).unwrap_err();
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn server_hardening_followups_v1_behaviors() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let admin = h.cookie.clone();
    let (bob_cookie, bob_id, _) = invite_bob(&mut h).await;
    h.cookie = admin.clone();

    // (2) Reserve Vault slug `bundles` alongside `u`.
    for reserved in ["u", "bundles"] {
        let resp = h
            .post(
                "/vaults",
                json!({
                    "slug": reserved,
                    "display_name": "Reserved",
                    "lock_policy": "auto_unlock"
                }),
            )
            .await;
        assert_eq!(resp.status, StatusCode::UNPROCESSABLE_ENTITY, "{reserved}");
    }

    // Create a shared Vault and add Bob as an editor to verify (3) owner-qualified ServiceDto paths.
    let shared_vault = h
        .post(
            "/vaults",
            json!({
                "slug": "team-ops",
                "display_name": "Team Ops",
                "lock_policy": "auto_unlock"
            }),
        )
        .await
        .expect_status(StatusCode::CREATED);
    let vault_id = shared_vault["vault"]["id"].as_str().unwrap().to_owned();
    h.post(
        &format!("/vaults/{vault_id}/members"),
        json!({ "user_id": bob_id, "role": "editor" }),
    )
    .await
    .expect_status(StatusCode::CREATED);

    // Create a static_bearer HTTP service to test (1) expected_service_revision on PUT /credential.
    let created = h
        .post(
            &format!("/vaults/{vault_id}/services"),
            json!({
                "slug": "billing",
                "display_name": "Billing",
                "service_kind": "http_upstream",
                "upstream_url": "https://api.example.test/v1",
                "auth_mode": "static_bearer",
                "static_secret": { "value": "sk_initial_1234567890" }
            }),
        )
        .await
        .expect_status(StatusCode::CREATED);
    let svc_id = created["service"]["id"].as_str().unwrap().to_owned();
    let rev1 = created["service"]["service_revision"]
        .as_str()
        .unwrap()
        .to_owned();
    // Owner sees unqualified path; Bob (shared member) sees owner-qualified `/mcp/u/admin/...`.
    assert_eq!(
        created["service"]["mcp_endpoint_path"],
        "/mcp/team-ops/billing"
    );
    h.cookie = bob_cookie.clone();
    let bob_view = h
        .get(&format!("/services/{svc_id}"))
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(
        bob_view["service"]["mcp_endpoint_path"],
        "/mcp/u/alice/team-ops/billing"
    );
    h.cookie = admin.clone();

    // (1) Stale expected_service_revision on PUT /credential returns 409; matching returns 200.
    let stale_rot = h
        .put(
            &format!("/services/{svc_id}/credential"),
            json!({
                "static_secret": { "value": "sk_should_not_store_123456" },
                "expected_service_revision": "stale-revision"
            }),
        )
        .await;
    assert_eq!(stale_rot.status, StatusCode::CONFLICT);
    assert_eq!(stale_rot.body["error"]["code"], "conflict");

    let ok_rot = h
        .put(
            &format!("/services/{svc_id}/credential"),
            json!({
                "static_secret": { "value": "sk_rotated_9876543210" },
                "expected_service_revision": rev1
            }),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(ok_rot["service"]["credential_hint"], "••••3210");

    // (4) Distinct non-role 403 error codes: `egress_forbidden` and `service_disabled`.
    let blocked_ch = h
        .post(
            "/notifications/channels",
            json!({
                "kind": "webhook",
                "display_name": "Blocked LAN",
                "config": { "url": "http://10.0.0.99/hook" }
            }),
        )
        .await;
    assert_eq!(blocked_ch.status, StatusCode::FORBIDDEN);
    assert_eq!(blocked_ch.body["error"]["code"], "egress_forbidden");

    // (5) Static OAuth client non-secret identity is covered by service_revision (secret never in config_json).
    let oauth_svc = h
        .post(
            &format!("/vaults/{vault_id}/services"),
            json!({
                "slug": "oauth-mcp",
                "display_name": "OAuth MCP",
                "service_kind": "mcp_remote",
                "upstream_url": "https://mcp.example.test/mcp",
                "auth_mode": "oauth21",
                "oauth_client": {
                    "client_id": "client-alpha",
                    "client_secret": "super-secret-value-1",
                    "authorize_url": "https://auth.example.test/authorize",
                    "token_url": "https://auth.example.test/token",
                    "scopes": ["read"]
                }
            }),
        )
        .await
        .expect_status(StatusCode::CREATED);
    let oauth_id = oauth_svc["service"]["id"].as_str().unwrap().to_owned();
    let rev_initial = oauth_svc["service"]["service_revision"]
        .as_str()
        .unwrap()
        .to_owned();

    // Verify stored config_json never contains the client_secret.
    let stored = h
        .state
        .store
        .get_service_by_id(&mast_core::ServiceId::from(oauth_id.as_str()))
        .await
        .unwrap()
        .unwrap();
    assert!(!stored.config_json.contains("super-secret-value-1"));
    assert!(stored.config_json.contains("oauth_client_fingerprint"));

    // Renaming display_name keeps service_revision stable.
    let renamed = h
        .patch(
            &format!("/services/{oauth_id}"),
            json!({ "display_name": "OAuth MCP Renamed" }),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(renamed["service"]["service_revision"], rev_initial);

    // Updating non-secret static OAuth client scopes changes service_revision.
    let scope_updated = h
        .patch(
            &format!("/services/{oauth_id}"),
            json!({
                "oauth_client": {
                    "client_id": "client-alpha",
                    "preserve_client_secret": true,
                    "authorize_url": "https://auth.example.test/authorize",
                    "token_url": "https://auth.example.test/token",
                    "scopes": ["read", "write"]
                },
                "expected_service_revision": rev_initial
            }),
        )
        .await
        .expect_status(StatusCode::OK);
    let rev_after_scopes = scope_updated["service"]["service_revision"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(rev_after_scopes, rev_initial);

    // Disabling the OAuth Service returns 403 `service_disabled` on OAuth start.
    h.patch(
        &format!("/services/{oauth_id}"),
        json!({ "enabled": false }),
    )
    .await
    .expect_status(StatusCode::OK);
    let disabled_start = h
        .post(
            &format!("/services/{oauth_id}/oauth/start"),
            json!({ "callback_mode": "paste_redirect" }),
        )
        .await;
    assert_eq!(disabled_start.status, StatusCode::FORBIDDEN);
    assert_eq!(disabled_start.body["error"]["code"], "service_disabled");
}
