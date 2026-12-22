use std::{collections::BTreeMap, sync::Arc, time::Duration};

use axum::{Router, body::Bytes, extract::Request, routing::any};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use mast_broker::*;
use mast_core::*;
use mast_crypto::{
    GeneratedToken, Key256, VaultKeyRing, generate_agent_token, install_pq_crypto_provider,
    verify_audit_chain,
};
use mast_store::{
    AgentRepo, ApprovalRepo, AuditRepo, GrantRepo, ServiceRepo, SqliteStore, UserRepo, VaultRepo,
};
use serde_json::json;
use ssh_key::{
    Algorithm, Certificate, HashAlg, PrivateKey, PublicKey, getrandom::SysRng, rand_core::UnwrapErr,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const NOW: i64 = 1_800_000_000_000;
const UPSTREAM_SECRET: &str = "fixture-upstream-credential";

struct Fixture {
    store: Arc<SqliteStore>,
    keys: Arc<VaultKeyRing>,
    agent: Agent,
    vault: Vault,
    service: Service,
    grant: Grant,
}

impl Fixture {
    async fn new(
        kind: ServiceKind,
        mode: AuthMode,
        config: serde_json::Value,
        upstream_url: Option<String>,
        cross_user: bool,
    ) -> Self {
        let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
        let owner = Self::create_user(&store, "owner").await;
        let agent_owner = if cross_user {
            Self::create_user(&store, "guest").await
        } else {
            owner.clone()
        };
        let vault = Vault {
            id: VaultId::new(),
            owner_user_id: owner.clone(),
            slug: "test-vault".into(),
            display_name: "Test Vault".into(),
            lock_policy: VaultLockPolicy::RamLocked,
            auto_lock_seconds: None,
            kek_version: 1,
            unmatched_host_policy: UnmatchedHostPolicy::Deny,
            created_at: NOW,
            updated_at: NOW,
        };
        store.create_vault(&vault).await.unwrap();
        let keys = Arc::new(VaultKeyRing::new());
        keys.unlock(
            vault.id.clone(),
            Key256::generate(),
            vault.lock_policy,
            None,
        );
        let agent = Agent {
            id: AgentId::new(),
            owner_user_id: agent_owner,
            slug: "test-agent".into(),
            display_name: "Test Agent".into(),
            description: String::new(),
            disabled_at: None,
            created_at: NOW,
            updated_at: NOW,
        };
        store.create_agent(&agent).await.unwrap();
        let service = Service {
            id: ServiceId::new(),
            vault_id: vault.id.clone(),
            slug: "test-service".into(),
            display_name: "Test Service".into(),
            service_kind: kind,
            upstream_url,
            mcp_transport: None,
            auth_mode: mode,
            config_json: config.to_string(),
            audit_redaction_mode: AuditRedactionMode::KeysOnly,
            discovered_tools_json: None,
            tools_synced_at: None,
            enabled: true,
            created_at: NOW,
            updated_at: NOW,
        };
        store.create_service(&service).await.unwrap();
        let grant = Grant {
            id: GrantId::new(),
            agent_id: agent.id.clone(),
            service_id: service.id.clone(),
            granted_by_user_id: owner,
            unknown_tool_action: UnknownToolAction::Deny,
            max_pending_approvals: 5,
            deny_cooldown_seconds: 0,
            expires_at: None,
            revoked_at: None,
            created_at: NOW,
            updated_at: NOW,
        };
        store.create_grant(&grant).await.unwrap();
        Self {
            store,
            keys,
            agent,
            vault,
            service,
            grant,
        }
    }

    async fn create_user(store: &SqliteStore, name: &str) -> UserId {
        let user = User {
            id: UserId::new(),
            username: name.into(),
            display_name: name.into(),
            email: None,
            password_hash: None,
            role: UserRole::Member,
            disabled_at: None,
            created_at: NOW,
            updated_at: NOW,
        };
        store.create_user(&user).await.unwrap();
        user.id
    }

    async fn set_rule(
        &self,
        capability: &str,
        effect: PolicyEffect,
        constraints: serde_json::Value,
    ) {
        self.store
            .replace_policy_rules(
                &self.grant.id,
                &[self.rule(capability, effect, constraints)],
            )
            .await
            .unwrap();
    }

    fn rule(
        &self,
        capability: &str,
        effect: PolicyEffect,
        constraints: serde_json::Value,
    ) -> PolicyRule {
        PolicyRule {
            id: PolicyRuleId::new(),
            grant_id: self.grant.id.clone(),
            capability: capability.into(),
            effect,
            constraints_json: constraints.to_string(),
            priority: 10,
            created_at: NOW,
            updated_at: NOW,
        }
    }

    async fn token(&self) -> GeneratedToken {
        let token = generate_agent_token();
        self.store
            .create_agent_token(&AgentToken {
                id: AgentTokenId::new(),
                agent_id: self.agent.id.clone(),
                label: "test".into(),
                token_prefix: token.prefix.clone(),
                token_hash: token.hash.clone(),
                expires_at: None,
                revoked_at: None,
                last_used_at: None,
                created_at: NOW,
            })
            .await
            .unwrap();
        token
    }

    async fn http_broker(&self) -> Arc<HttpBroker<SqliteStore>> {
        let broker = Arc::new(HttpBroker::new(self.store.clone(), self.keys.clone()));
        broker
            .store_static_secret(
                &self.service,
                &StaticSecretPayload {
                    header_name: None,
                    value: UPSTREAM_SECRET.into(),
                },
                NOW,
            )
            .await
            .unwrap();
        broker
    }
}

async fn upstream() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let app = Router::new().route(
        "/v1/items",
        any(|req: Request| async move {
            let (parts, body) = req.into_parts();
            assert_eq!(parts.method, Method::GET);
            assert!(!parts.headers.contains_key(header::AUTHORIZATION));
            assert!(!parts.headers.contains_key(header::PROXY_AUTHORIZATION));
            assert_eq!(parts.headers["x-api-key"], UPSTREAM_SECRET);
            assert_eq!(
                parts.headers[header::COOKIE],
                format!("theme=dark; d={UPSTREAM_SECRET}")
            );
            assert_eq!(
                parts.headers["x-placeholder"],
                format!("before-{UPSTREAM_SECRET}")
            );
            assert_eq!(
                parts.uri.query(),
                Some(format!("key={UPSTREAM_SECRET}&keep=1").as_str())
            );
            assert_eq!(
                axum::body::to_bytes(body, 1_024).await.unwrap(),
                UPSTREAM_SECRET
            );
            ([(header::SET_COOKIE, "session=private")], "upstream ok")
        }),
    );
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, task)
}

async fn http_fixture(url: String, cross_user: bool) -> Fixture {
    let fixture = Fixture::new(ServiceKind::HttpUpstream, AuthMode::None, json!({
        "allowed_hosts": ["api.example.test", "*.api.example.test"],
        "allow_loopback": true, "inject_header": "X-Api-Key", "cookie_name": "d", "placeholder": "TEST_PLACEHOLDER",
    }), Some(url), cross_user).await;
    fixture
        .set_rule("GET /v1/items*", PolicyEffect::Allow, json!({}))
        .await;
    fixture
}

fn client_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer downstream-agent-token"),
    );
    headers.insert(
        header::COOKIE,
        HeaderValue::from_static("d=downstream; theme=dark"),
    );
    headers.insert(
        "x-placeholder",
        HeaderValue::from_static("before-TEST_PLACEHOLDER"),
    );
    headers
}

#[tokio::test]
async fn reverse_proxy_injects_credentials_and_enforces_grant_and_method() {
    let (url, upstream) = upstream().await;
    let fixture = http_fixture(url, true).await;
    let broker = fixture.http_broker().await;
    let request = |method, raw_path: &str| BrokerHttpRequest {
        agent_id: fixture.agent.id.clone(),
        service_id: fixture.service.id.clone(),
        method,
        raw_path: raw_path.into(),
        query: Some("key=TEST_PLACEHOLDER&keep=1".into()),
        headers: client_headers(),
        body: Bytes::from_static(b"TEST_PLACEHOLDER"),
        now_ms: NOW,
    };
    let mut get = request(Method::GET, "//v1/./it%65ms");
    get.headers.insert(
        header::PROXY_AUTHORIZATION,
        HeaderValue::from_static("Basic downstream"),
    );
    let response = broker.broker_http_request(get).await.unwrap();
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body, "upstream ok");
    assert!(!response.headers.contains_key(header::SET_COOKIE));
    assert!(matches!(
        broker
            .broker_http_request(request(Method::POST, "/v1/items"))
            .await,
        Err(MastError::Forbidden(_))
    ));
    assert!(matches!(
        broker
            .broker_http_request(request(Method::GET, "/v1/items/%2e%2e"))
            .await,
        Err(MastError::Validation(_))
    ));
    let deny = fixture.rule("GET /v1/items", PolicyEffect::Deny, json!({}));
    fixture.store.append_policy_rule(&deny).await.unwrap();
    assert!(matches!(
        broker
            .broker_http_request(request(Method::GET, "/v1/items"))
            .await,
        Err(MastError::Forbidden(_))
    ));
    fixture
        .set_rule("GET /v1/items*", PolicyEffect::Allow, json!({}))
        .await;
    fixture.keys.lock(&fixture.vault.id);
    assert!(matches!(
        broker
            .broker_http_request(request(Method::GET, "/v1/items"))
            .await,
        Err(MastError::VaultLocked(_))
    ));
    let mut grant = fixture.grant.clone();
    grant.revoked_at = Some(NOW);
    fixture.store.update_grant(&grant).await.unwrap();
    assert!(matches!(
        broker
            .broker_http_request(request(Method::GET, "/v1/items"))
            .await,
        Err(MastError::Forbidden(_))
    ));
    let audit = fixture.store.list_all_audit_events_ordered().await.unwrap();
    assert!(verify_audit_chain(&audit).valid);
    assert_eq!(audit.len(), 6);
    assert_eq!(audit[0].decision, AuditDecision::Allow);
    assert!(audit[0].credential_id.is_some());
    assert!(
        audit[1..]
            .iter()
            .all(|event| event.decision == AuditDecision::Deny)
    );
    let audit = serde_json::to_string(&audit).unwrap();
    assert!(!audit.contains(UPSTREAM_SECRET));
    assert!(!audit.contains("downstream-agent-token"));
    upstream.abort();
}

#[tokio::test]
async fn connect_uses_the_same_broker_and_authenticates_before_tls() {
    install_pq_crypto_provider().unwrap();
    let (url, upstream) = upstream().await;
    let fixture = http_fixture(url, false).await;
    let broker = fixture.http_broker().await;
    let token = fixture.token().await;
    let ca = Arc::new(MitmCa::generate().unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = Arc::new(MitmProxyServer::new(broker, ca.clone()));
    let proxy = tokio::spawn(server.serve(listener));
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(ca.cert_pem().as_bytes()).unwrap())
        .proxy(
            reqwest::Proxy::all(format!("http://{address}"))
                .unwrap()
                .basic_auth(token.plaintext.expose_secret(), &fixture.vault.slug),
        )
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let url = "https://sub.api.example.test/v1/items?key=TEST_PLACEHOLDER&keep=1";
    let reply = client
        .get(url)
        .headers(client_headers())
        .body("TEST_PLACEHOLDER")
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), StatusCode::OK);
    assert!(!reply.headers().contains_key(header::SET_COOKIE));
    assert_eq!(reply.text().await.unwrap(), "upstream ok");
    assert_eq!(
        client.post(url).send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    for (host, token, status) in [
        ("sub.api.example.test", "invalid", "407"),
        (
            "unmatched.example.test",
            token.plaintext.expose_secret(),
            "403",
        ),
        (
            "notapi.example.test",
            token.plaintext.expose_secret(),
            "403",
        ),
    ] {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let mut conn = TcpStream::connect(address).await.unwrap();
        let auth = STANDARD.encode(format!("{token}:{}", fixture.vault.slug));
        conn.write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n").as_bytes()).await.unwrap();
        let mut reply = [0; 1024];
        let read = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert!(
            std::str::from_utf8(&reply[..read])
                .unwrap()
                .starts_with(&format!("HTTP/1.1 {status} "))
        );
    }
    proxy.abort();
    upstream.abort();
}

#[tokio::test]
async fn ssh_issues_a_short_lived_signed_user_certificate() {
    let fixture = Fixture::new(
        ServiceKind::SshTarget,
        AuthMode::SshCa,
        json!({}),
        None,
        false,
    )
    .await;
    fixture.set_rule("ssh:sign", PolicyEffect::Allow, json!({"arg_equals": {"principals": ["deploy"], "force_command": "git status", "ttl_seconds": 300}})).await;
    let broker = SshCaBroker::new(fixture.store.clone(), fixture.keys.clone());
    let ca = broker
        .generate_and_store_ca(&fixture.service, NOW)
        .await
        .unwrap();
    assert_eq!(
        broker.get_ca_public_key(&fixture.service).await.unwrap(),
        ca
    );
    let user_key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
    let sign = |ttl_seconds, command: &str| SshSignRequest {
        public_key: user_key.public_key().to_openssh().unwrap(),
        principals: vec!["deploy".into()],
        ttl_seconds,
        force_command: Some(command.into()),
        source_address: Some("192.0.2.0/24".into()),
    };
    let response = broker
        .sign_user_certificate(
            &fixture.agent,
            &fixture.vault,
            &fixture.service,
            &fixture.grant,
            sign(None, "git status"),
            NOW,
        )
        .await
        .unwrap();
    let certificate = Certificate::from_openssh(&response.certificate).unwrap();
    let ca = PublicKey::from_openssh(&ca).unwrap();
    certificate
        .validate_at(response.valid_after, [&ca.fingerprint(HashAlg::Sha256)])
        .unwrap();
    assert_eq!(certificate.public_key(), user_key.public_key().key_data());
    assert_eq!(
        certificate.cert_type(),
        ssh_key::certificate::CertType::User
    );
    assert_eq!(certificate.valid_principals(), ["deploy"]);
    assert_eq!(certificate.valid_after(), (NOW / 1000) as u64);
    assert_eq!(certificate.valid_before(), certificate.valid_after() + 300);
    assert_eq!(
        certificate.critical_options().get("force-command").unwrap(),
        "git status"
    );
    assert_eq!(
        certificate
            .critical_options()
            .get("source-address")
            .unwrap(),
        "192.0.2.0/24"
    );
    assert_eq!(certificate.serial(), response.serial);
    assert!(matches!(
        broker
            .sign_user_certificate(
                &fixture.agent,
                &fixture.vault,
                &fixture.service,
                &fixture.grant,
                sign(Some(901), "git status"),
                NOW
            )
            .await,
        Err(MastError::Validation(_))
    ));
    assert!(matches!(
        broker
            .sign_user_certificate(
                &fixture.agent,
                &fixture.vault,
                &fixture.service,
                &fixture.grant,
                sign(None, "another command"),
                NOW
            )
            .await,
        Err(MastError::Forbidden(_))
    ));
}

#[tokio::test]
async fn generic_login_requires_opt_in_and_policy_or_a_single_use_lease() {
    let mut fixture = Fixture::new(
        ServiceKind::GenericSecret,
        AuthMode::None,
        json!({}),
        None,
        false,
    )
    .await;
    fixture
        .set_rule("secret:checkout", PolicyEffect::Allow, json!({}))
        .await;
    let broker = GenericSecretBroker::new(fixture.store.clone(), fixture.keys.clone());
    let mut payload = GenericLoginPayload {
        username: "deploy".into(),
        password: "fixture-password".into(),
        url: None,
        notes: None,
        custom_fields: BTreeMap::new(),
        allow_break_glass_checkout: true,
    };
    let credential_id = broker
        .store_generic_login(&fixture.service, &payload, NOW)
        .await
        .unwrap();
    let checkout = |fixture: &Fixture| {
        let broker = &broker;
        let (agent, vault, service, grant) = (
            fixture.agent.clone(),
            fixture.vault.clone(),
            fixture.service.clone(),
            fixture.grant.clone(),
        );
        async move {
            broker
                .checkout_break_glass(
                    &agent,
                    &vault,
                    &service,
                    &grant,
                    "ticket with fixture-password",
                    false,
                    NOW,
                )
                .await
        }
    };
    assert!(matches!(
        checkout(&fixture).await,
        Err(MastError::Forbidden(_))
    ));
    fixture.service.config_json = json!({"allow_break_glass_checkout": true}).to_string();
    fixture
        .store
        .update_service(&fixture.service)
        .await
        .unwrap();
    payload.allow_break_glass_checkout = false;
    assert_eq!(
        broker
            .store_generic_login(&fixture.service, &payload, NOW + 1)
            .await
            .unwrap(),
        credential_id
    );
    assert!(matches!(
        checkout(&fixture).await,
        Err(MastError::Forbidden(_))
    ));
    payload.allow_break_glass_checkout = true;
    broker
        .store_generic_login(&fixture.service, &payload, NOW + 2)
        .await
        .unwrap();
    assert_eq!(
        checkout(&fixture).await.unwrap().password,
        "fixture-password"
    );
    fixture
        .set_rule("secret:checkout", PolicyEffect::Ask, json!({}))
        .await;
    assert!(matches!(
        checkout(&fixture).await,
        Err(MastError::Forbidden(_))
    ));
    let approval_id = ApprovalRequestId::new();
    let call_hash = compute_call_hash(
        fixture.agent.id.as_str(),
        fixture.service.id.as_str(),
        "secret:checkout",
        &json!({"reason": "ticket with fixture-password"}),
    );
    fixture
        .store
        .create_approval_request(&ApprovalRequest {
            id: approval_id.clone(),
            grant_id: fixture.grant.id.clone(),
            agent_id: fixture.agent.id.clone(),
            service_id: fixture.service.id.clone(),
            approver_user_id: fixture.vault.owner_user_id.clone(),
            capability: "secret:checkout".into(),
            call_hash: call_hash.clone(),
            sanitized_args_json: "{}".into(),
            status: ApprovalStatus::Approved,
            decision_scope: Some(DecisionScope::Once),
            decided_by_user_id: Some(fixture.vault.owner_user_id.clone()),
            decided_at: Some(NOW),
            consumed_at: None,
            expires_at: NOW + 1000,
            created_at: NOW,
        })
        .await
        .unwrap();
    fixture
        .store
        .create_lease(&EphemeralLease {
            id: LeaseId::new(),
            grant_id: fixture.grant.id.clone(),
            approval_request_id: approval_id,
            capability: "secret:checkout".into(),
            call_hash: Some(call_hash),
            expires_at: NOW + 1000,
            remaining_uses: Some(1),
            revoked_at: None,
            created_at: NOW,
        })
        .await
        .unwrap();
    assert_eq!(
        checkout(&fixture).await.unwrap().password,
        "fixture-password"
    );
    assert!(matches!(
        checkout(&fixture).await,
        Err(MastError::Forbidden(_))
    ));
    let audit = fixture.store.list_all_audit_events_ordered().await.unwrap();
    assert!(verify_audit_chain(&audit).valid);
    assert_eq!(audit[2].credential_id.as_ref(), Some(&credential_id));
    assert!(
        !serde_json::to_string(&audit)
            .unwrap()
            .contains("fixture-password")
    );
}

#[tokio::test]
async fn http_basic_uses_the_generic_login_and_keeps_redirects_at_the_broker() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().route(
        "/start",
        any(|headers: HeaderMap| async move {
            assert_eq!(headers[header::AUTHORIZATION], "Basic dXNlcjpwYXNz");
            assert!(!headers.contains_key("x-http-method-override"));
            (
                StatusCode::TEMPORARY_REDIRECT,
                [(header::LOCATION, "/must-not-follow")],
            )
        }),
    );
    let upstream = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let fixture = Fixture::new(
        ServiceKind::HttpUpstream,
        AuthMode::HttpBasic,
        json!({"allow_loopback": true}),
        Some(upstream_url),
        false,
    )
    .await;
    fixture
        .set_rule("GET /start", PolicyEffect::Allow, json!({}))
        .await;
    let generic = GenericSecretBroker::new(fixture.store.clone(), fixture.keys.clone());
    generic
        .store_generic_login(
            &fixture.service,
            &GenericLoginPayload {
                username: "user".into(),
                password: "pass".into(),
                url: None,
                notes: None,
                custom_fields: BTreeMap::new(),
                allow_break_glass_checkout: false,
            },
            NOW,
        )
        .await
        .unwrap();
    let broker = HttpBroker::new(fixture.store.clone(), fixture.keys.clone());
    let mut headers = client_headers();
    headers.insert("x-http-method-override", HeaderValue::from_static("POST"));
    let response = broker
        .broker_http_request(BrokerHttpRequest {
            agent_id: fixture.agent.id.clone(),
            service_id: fixture.service.id.clone(),
            method: Method::GET,
            raw_path: "/start".into(),
            query: None,
            headers,
            body: Bytes::new(),
            now_ms: NOW,
        })
        .await
        .unwrap();
    assert_eq!(response.status, StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(response.headers[header::LOCATION], "/must-not-follow");
    upstream.abort();
}
