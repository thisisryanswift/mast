use std::{collections::BTreeMap, sync::Arc, time::Duration};

use axum::{Router, body::Bytes, extract::Request, routing::any};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use mast_access::credential::CredentialSlots;
use mast_broker::*;
use mast_core::*;
use mast_crypto::{
    GeneratedToken, Key256, VaultKeyRing, generate_agent_token, install_pq_crypto_provider,
    verify_audit_chain,
};
use mast_jit::{JitApprovalHook, JitCallContext, JitResolution, RejectAskJitHook};
use mast_store::{
    AdminUserPatch, AgentRepo, ApprovalRepo, AuditRepo, CredentialRepo, GrantRepo, ServiceRepo,
    SqliteStore, UserRepo, VaultMemberRepo, VaultRepo,
};
use serde_json::json;
use ssh_key::{
    Algorithm, Certificate, HashAlg, PrivateKey, PublicKey, getrandom::SysRng, rand_core::UnwrapErr,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

/// Later than the real clock, which expiries are checked against, too.
const NOW: i64 = 4_000_000_000_000;
const UPSTREAM_SECRET: &str = "fixture-upstream-credential";

struct Fixture {
    store: Arc<SqliteStore>,
    keys: Arc<VaultKeyRing>,
    slots: Arc<CredentialSlots<SqliteStore>>,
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
        keys.unlock(&vault, Key256::generate());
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
            slots: Arc::new(CredentialSlots::new(store.clone(), keys.clone())),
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
            require_strong_auth: false,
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
            approval_mode: ApprovalMode::Any,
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

    fn checkout<'a>(
        &'a self,
        token: &'a SecretString,
        service: &'a Service,
        reason: &'a str,
    ) -> CheckoutRequest<'a> {
        CheckoutRequest {
            token,
            agent: &self.agent,
            vault: &self.vault,
            service,
            grant: &self.grant,
            reason,
            now_ms: NOW,
            agent_token: None,
        }
    }

    async fn http_broker(&self) -> Arc<HttpBroker<SqliteStore>> {
        let broker = Arc::new(HttpBroker::new(
            self.store.clone(),
            self.keys.clone(),
            self.slots.clone(),
        ));
        broker
            .store_static_secret(
                &self.slots.lock(&self.service.id).await,
                &self.service,
                &StaticSecretPayload {
                    header_name: None,
                    cookie_value: None,
                    value: UPSTREAM_SECRET.into(),
                },
                NOW,
            )
            .await
            .unwrap();
        broker
    }
}

fn released(checkout: MastResult<Checkout>) -> MastResult<GenericLoginCheckout> {
    checkout.map(|checkout| match checkout {
        Checkout::Released(login) => login,
        Checkout::PendingApproval(approval) => panic!("still pending: {approval:?}"),
    })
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
        agent_token: None,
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
    let broker = SshCaBroker::new(fixture.store.clone(), fixture.slots.clone());
    let ca = broker
        .generate_and_store_ca(
            &fixture.slots.lock(&fixture.service.id).await,
            &fixture.service,
            NOW,
        )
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
    let target = CallTarget {
        agent: &fixture.agent,
        token: None,
        vault: &fixture.vault,
        service: &fixture.service,
    };
    let response = broker
        .sign_user_certificate(target, &fixture.grant, sign(None, "git status"), NOW)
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
    assert_eq!(response.serial_str, certificate.serial().to_string());
    assert!(matches!(
        broker
            .sign_user_certificate(target, &fixture.grant, sign(Some(901), "git status"), NOW)
            .await,
        Err(MastError::Validation(_))
    ));
    assert!(matches!(
        broker
            .sign_user_certificate(target, &fixture.grant, sign(None, "another command"), NOW)
            .await,
        Err(MastError::Forbidden(_))
    ));
}

/// The Agent chooses the principals and the TTL, so they are recorded like any other arguments.
#[tokio::test]
async fn ssh_signing_is_audited_as_the_redaction_mode_of_the_service_says() {
    for (mode, principals, ttl) in [
        (
            AuditRedactionMode::TruncatedScrubbed,
            "[array: 1 item]",
            json!(300),
        ),
        (
            AuditRedactionMode::KeysOnly,
            "[REDACTED]",
            json!("[REDACTED]"),
        ),
    ] {
        let mut fixture = Fixture::new(
            ServiceKind::SshTarget,
            AuthMode::SshCa,
            json!({}),
            None,
            false,
        )
        .await;
        fixture.service.audit_redaction_mode = mode;
        fixture
            .store
            .update_service(&fixture.service)
            .await
            .unwrap();
        let only = json!({"arg_equals": {"principals": ["s3ntinel"]}});
        fixture
            .set_rule("ssh:sign", PolicyEffect::Allow, only)
            .await;
        let broker = SshCaBroker::new(fixture.store.clone(), fixture.slots.clone());
        broker
            .generate_and_store_ca(
                &fixture.slots.lock(&fixture.service.id).await,
                &fixture.service,
                NOW,
            )
            .await
            .unwrap();
        let user_key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
        let sign = async |principal: &str| {
            let request = SshSignRequest {
                public_key: user_key.public_key().to_openssh().unwrap(),
                principals: vec![principal.into()],
                ttl_seconds: Some(300),
                force_command: None,
                source_address: None,
            };
            broker
                .sign_user_certificate(
                    CallTarget {
                        agent: &fixture.agent,
                        token: None,
                        vault: &fixture.vault,
                        service: &fixture.service,
                    },
                    &fixture.grant,
                    request,
                    NOW,
                )
                .await
        };
        let signed = sign("s3ntinel").await.unwrap();
        // By Policy Rule, and because it is malformed.
        assert!(sign("other-s3ntinel").await.is_err());
        assert!(sign("s3ntinel key").await.is_err());

        let events = fixture.store.list_all_audit_events_ordered().await.unwrap();
        let recorded: Vec<_> = events
            .iter()
            .map(|event| {
                let meta: serde_json::Value =
                    serde_json::from_str(&event.sanitized_meta_json).unwrap();
                (event.decision, meta)
            })
            .collect();
        let expected = |serial: Option<u64>| json!({"principals": principals, "ttl_seconds": ttl, "serial": serial});
        assert_eq!(
            recorded,
            [
                (AuditDecision::Allow, expected(Some(signed.serial))),
                (AuditDecision::Deny, expected(None)),
                (AuditDecision::Deny, expected(None)),
            ]
        );
        assert!(!format!("{events:?}").contains("s3ntinel"));
    }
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
    let broker = GenericSecretBroker::new(
        fixture.store.clone(),
        fixture.keys.clone(),
        fixture.slots.clone(),
    );
    let mut payload = GenericLoginPayload {
        username: "deploy".into(),
        password: "fixture-password".into(),
        url: None,
        notes: None,
        custom_fields: BTreeMap::new(),
        allow_break_glass_checkout: true,
    };
    let credential_id = broker
        .store_generic_login(
            &fixture.slots.lock(&fixture.service.id).await,
            &fixture.service,
            &payload,
            NOW,
        )
        .await
        .unwrap();
    let token = fixture.token().await.plaintext;
    let checkout = async |fixture: &Fixture| {
        let reason = "ticket with fixture-password";
        let request = fixture.checkout(&token, &fixture.service, reason);
        let checkout = broker.checkout_break_glass(&RejectAskJitHook, request);
        released(checkout.await)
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
            .store_generic_login(
                &fixture.slots.lock(&fixture.service.id).await,
                &fixture.service,
                &payload,
                NOW + 1
            )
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
        .store_generic_login(
            &fixture.slots.lock(&fixture.service.id).await,
            &fixture.service,
            &payload,
            NOW + 2,
        )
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
        .create_approval_request(
            &ApprovalRequest {
                id: approval_id.clone(),
                grant_id: fixture.grant.id.clone(),
                agent_id: fixture.agent.id.clone(),
                service_id: fixture.service.id.clone(),
                approver_user_id: fixture.vault.owner_user_id.clone(),
                capability: "secret:checkout".into(),
                call_hash: call_hash.clone(),
                sanitized_args_json: "{}".into(),
                full_args_enc: None,
                approval_mode: ApprovalMode::Any,
                approval_proof_enc: None,
                status: ApprovalStatus::Approved,
                decision_scope: Some(DecisionScope::Once),
                decided_by_user_id: Some(fixture.vault.owner_user_id.clone()),
                decided_at: Some(NOW),
                consumed_at: None,
                expires_at: NOW + 1000,
                created_at: NOW,
                agent_token_id: None,
                agent_token_prefix: None,
                agent_token_label: None,
            },
            fixture.service.upstream_url.as_deref(),
        )
        .await
        .unwrap();
    fixture
        .store
        .create_lease(
            &EphemeralLease {
                id: LeaseId::new(),
                grant_id: fixture.grant.id.clone(),
                approval_request_id: approval_id,
                capability: "secret:checkout".into(),
                call_hash: Some(call_hash),
                expires_at: NOW + 1000,
                remaining_uses: Some(1),
                revoked_at: None,
                created_at: NOW,
            },
            fixture.service.upstream_url.as_deref(),
        )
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
    let generic = GenericSecretBroker::new(
        fixture.store.clone(),
        fixture.keys.clone(),
        fixture.slots.clone(),
    );
    generic
        .store_generic_login(
            &fixture.slots.lock(&fixture.service.id).await,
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
    let broker = HttpBroker::new(
        fixture.store.clone(),
        fixture.keys.clone(),
        fixture.slots.clone(),
    );
    let mut headers = client_headers();
    headers.insert("x-http-method-override", HeaderValue::from_static("POST"));
    let response = broker
        .broker_http_request(BrokerHttpRequest {
            agent_id: fixture.agent.id.clone(),
            agent_token: None,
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

#[tokio::test]
async fn restarted_ca_serves_tls_and_proxy_routes_by_longest_literal_prefix() {
    install_pq_crypto_provider().unwrap();
    let directory = std::env::temp_dir().join(format!("mast-ca-test-{}", VaultId::new()));
    let cert_path = directory.join("cert.pem");
    let key_path = directory.join("secret/key.pem");
    let original_pem = MitmCa::load_or_generate(&cert_path, &key_path)
        .unwrap()
        .cert_pem()
        .to_owned();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&cert_path), 0o644);
        assert_eq!(mode(&key_path), 0o600);
        assert_eq!(mode(key_path.parent().unwrap()), 0o700);
        std::fs::set_permissions(&key_path, PermissionsExt::from_mode(0o644)).unwrap();
        assert!(matches!(
            MitmCa::load_or_generate(&cert_path, &key_path),
            Err(MastError::Crypto(_))
        ));
        std::fs::set_permissions(&key_path, PermissionsExt::from_mode(0o600)).unwrap();
    }
    let ca = Arc::new(MitmCa::load_or_generate(&cert_path, &key_path).unwrap());
    assert_eq!(ca.cert_pem(), original_pem);
    std::fs::remove_file(&cert_path).unwrap();
    assert!(matches!(
        MitmCa::load_or_generate(&cert_path, &key_path),
        Err(MastError::Crypto(_))
    ));
    std::fs::remove_dir_all(directory).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_url = format!("http://{}", listener.local_addr().unwrap());
    let upstream = tokio::spawn(async move {
        let app = Router::new().route(
            "/items/specific",
            any(|req: Request| async move {
                assert!(!req.headers().contains_key(header::PROXY_AUTHORIZATION));
                assert_eq!(
                    req.headers()["x-placeholder"],
                    format!("before-{UPSTREAM_SECRET}")
                );
                assert_eq!(
                    req.headers()[header::COOKIE],
                    "theme=dark; d=fixture-cookie-value"
                );
                "specific service"
            }),
        );
        axum::serve(listener, app).await.unwrap();
    });
    let fixture = Fixture::new(
        ServiceKind::HttpUpstream,
        AuthMode::None,
        json!({"allowed_hosts": ["api.example.test"], "path_prefix": "items/spe*",
            "allow_loopback": true, "placeholder": "TEST_PLACEHOLDER", "cookie_name": "d"}),
        Some(upstream_url),
        false,
    )
    .await;
    fixture
        .set_rule("GET /items/specific", PolicyEffect::Allow, json!({}))
        .await;
    let broker = Arc::new(HttpBroker::new(
        fixture.store.clone(),
        fixture.keys.clone(),
        fixture.slots.clone(),
    ));
    broker
        .store_static_secret(
            &fixture.slots.lock(&fixture.service.id).await,
            &fixture.service,
            &StaticSecretPayload {
                header_name: None,
                value: UPSTREAM_SECRET.into(),
                cookie_value: Some("fixture-cookie-value".into()),
            },
            NOW,
        )
        .await
        .unwrap();
    let mut catch_all = fixture.service.clone();
    catch_all.id = ServiceId::new();
    catch_all.slug = "disabled-catch-all".into();
    catch_all.config_json = json!({"allowed_hosts": ["api.example.test"]}).to_string();
    catch_all.enabled = false;
    fixture.store.create_service(&catch_all).await.unwrap();

    let token = fixture.token().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let proxy = tokio::spawn(Arc::new(MitmProxyServer::new(broker, ca)).serve(listener));
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(original_pem.as_bytes()).unwrap())
        .proxy(
            reqwest::Proxy::all(format!("http://{address}"))
                .unwrap()
                .basic_auth(token.plaintext.expose_secret(), &fixture.vault.slug),
        )
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    for scheme in ["http", "https"] {
        let reply = client
            .get(format!("{scheme}://api.example.test/items/%73pecific"))
            .headers(client_headers())
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(reply.text().await.unwrap(), "specific service");
        let reply = client
            .get(format!("{scheme}://api.example.test/other"))
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), StatusCode::FORBIDDEN);
        assert_eq!(reply.headers()["x-mast-proxy-error"], "true");
        assert_eq!(
            reply.text().await.unwrap(),
            r#"{"error":{"code":"service_disabled","message":"Service is disabled"}}"#
        );
    }
    let audit = fixture.store.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(
        audit
            .iter()
            .filter(|event| event.service_id.as_ref() == Some(&catch_all.id)
                && event.decision == AuditDecision::Deny)
            .count(),
        2
    );
    proxy.abort();
    upstream.abort();
}

async fn connect_request(
    proxy: std::net::SocketAddr,
    target: &str,
    token: &GeneratedToken,
    slug: &str,
) -> (TcpStream, String) {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let auth = STANDARD.encode(format!("{}:{slug}", token.plaintext.expose_secret()));
    stream.write_all(format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
    ).as_bytes()).await.unwrap();
    let headers = tokio::time::timeout(Duration::from_secs(5), async {
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            headers.push(stream.read_u8().await.unwrap());
            assert!(headers.len() < 2048);
        }
        String::from_utf8(headers).unwrap().to_ascii_lowercase()
    })
    .await
    .unwrap();
    (stream, headers)
}

#[tokio::test]
async fn unmatched_connect_requires_vault_opt_in_and_validated_egress() {
    let mut fixture = Fixture::new(
        ServiceKind::GenericSecret,
        AuthMode::None,
        json!({}),
        None,
        false,
    )
    .await;
    let broker = Arc::new(HttpBroker::new(
        fixture.store.clone(),
        fixture.keys.clone(),
        fixture.slots.clone(),
    ));
    let token = fixture.token().await;
    let ca = Arc::new(MitmCa::generate().unwrap());
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_address = target.local_addr().unwrap().to_string();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let proxy =
        tokio::spawn(Arc::new(MitmProxyServer::new(broker.clone(), ca.clone())).serve(listener));
    let (mut stream, headers) =
        connect_request(address, &target_address, &token, &fixture.vault.slug).await;
    assert!(headers.starts_with("http/1.1 403 "));
    assert!(headers.contains("x-mast-proxy-error: true\r\n"));
    let expected = br#"{"error":{"code":"forbidden","message":"CONNECT host unmatched"}}"#;
    let mut body = vec![0; expected.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut body))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(body, expected);

    fixture.vault.unmatched_host_policy = UnmatchedHostPolicy::Passthrough;
    fixture.store.update_vault(&fixture.vault).await.unwrap();
    let (_, headers) = connect_request(address, &target_address, &token, &fixture.vault.slug).await;
    assert!(headers.starts_with("http/1.1 403 "));
    assert!(headers.contains("x-mast-proxy-error: true\r\n"));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err()
    );
    proxy.abort();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server =
        MitmProxyServer::new(broker, ca).with_passthrough_egress_policy(ssrf::EgressPolicy {
            allow_loopback: true,
            ..Default::default()
        });
    let proxy = tokio::spawn(Arc::new(server).serve(listener));
    let endpoint = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut request = Vec::new();
        stream.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"opaque client bytes");
        stream.write_all(b"opaque server bytes").await.unwrap();
    });
    let (mut stream, headers) =
        connect_request(address, &target_address, &token, &fixture.vault.slug).await;
    assert!(headers.starts_with("http/1.1 200 "));
    stream.write_all(b"opaque client bytes").await.unwrap();
    stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, b"opaque server bytes");
    endpoint.await.unwrap();
    let audit = fixture.store.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].event_type, "http.proxy_passthrough");
    assert_eq!(audit[0].vault_id.as_ref(), Some(&fixture.vault.id));
    assert!(audit[0].credential_id.is_none());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_url = format!("http://{}/plain", listener.local_addr().unwrap());
    let upstream = tokio::spawn(async move {
        let app = Router::new().route(
            "/plain",
            any(|req: Request| async move {
                assert!(!req.headers().contains_key(header::PROXY_AUTHORIZATION));
                assert!(!req.headers().contains_key(header::AUTHORIZATION));
                "plain passthrough"
            }),
        );
        axum::serve(listener, app).await.unwrap();
    });
    let client = reqwest::Client::builder()
        .proxy(
            reqwest::Proxy::all(format!("http://{address}"))
                .unwrap()
                .basic_auth(token.plaintext.expose_secret(), &fixture.vault.slug),
        )
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let reply = client
        .get(&target_url)
        .headers(client_headers())
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(reply.text().await.unwrap(), "plain passthrough");
    let audit = fixture.store.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[1].event_type, "http.proxy_passthrough");

    // An Agent of the same owner with NO Grant on the passthrough Vault must be refused.
    let ungranted_agent = Agent {
        id: AgentId::new(),
        owner_user_id: fixture.vault.owner_user_id.clone(),
        slug: "ungranted".into(),
        display_name: "Ungranted".into(),
        description: String::new(),
        disabled_at: None,
        created_at: NOW,
        updated_at: NOW,
    };
    fixture.store.create_agent(&ungranted_agent).await.unwrap();
    let ungranted_token = generate_agent_token();
    fixture
        .store
        .create_agent_token(&AgentToken {
            id: AgentTokenId::new(),
            agent_id: ungranted_agent.id.clone(),
            token_prefix: ungranted_token.prefix.clone(),
            token_hash: ungranted_token.hash.clone(),
            label: "ungranted".into(),
            expires_at: None,
            last_used_at: None,
            revoked_at: None,
            created_at: NOW,
        })
        .await
        .unwrap();
    let (_, headers) = connect_request(
        address,
        &target_address,
        &ungranted_token,
        &fixture.vault.slug,
    )
    .await;
    assert!(
        headers.starts_with("http/1.1 403 "),
        "ungranted agent must not use passthrough vault: {headers}"
    );

    // Nor does a Grant count while the editor who made it is disabled.
    let editor = Fixture::create_user(&fixture.store, "editor").await;
    let member = VaultMember {
        vault_id: fixture.vault.id.clone(),
        user_id: editor.clone(),
        role: VaultMemberRole::Editor,
        added_by_user_id: None,
        created_at: NOW,
        updated_at: NOW,
    };
    fixture.store.upsert_vault_member(&member).await.unwrap();
    fixture.store.delete_grant(&fixture.grant.id).await.unwrap();
    let grant = Grant {
        id: GrantId::new(),
        granted_by_user_id: editor.clone(),
        ..fixture.grant.clone()
    };
    fixture.store.create_grant(&grant).await.unwrap();
    let editor_row = fixture.store.get_user_by_id(&editor).await.unwrap();
    let admin = User {
        id: UserId::new(),
        username: "admin".into(),
        role: UserRole::Admin,
        ..editor_row.unwrap()
    };
    fixture.store.create_user(&admin).await.unwrap();
    for (disabled, status) in [(false, 200), (true, 403), (false, 200)] {
        let patch = AdminUserPatch {
            disabled: Some(disabled),
            ..Default::default()
        };
        let updated = fixture
            .store
            .admin_update_user(&editor, &admin.id, patch, NOW);
        updated.await.unwrap();
        let reply = client.get(&target_url).headers(client_headers()).send();
        let reply = reply.await.unwrap();
        assert_eq!(reply.status(), status, "granter disabled = {disabled}");
    }

    upstream.abort();
    proxy.abort();
}

struct FixtureOAuthProvider {
    service_id: ServiceId,
    credential_id: CredentialId,
}

#[async_trait::async_trait]
impl HttpOAuthTokenProvider for FixtureOAuthProvider {
    async fn bearer_token_for_service(
        &self,
        service: &Service,
        now_ms: i64,
    ) -> MastResult<(CredentialId, zeroize::Zeroizing<String>)> {
        assert_eq!(service.id, self.service_id);
        assert_eq!(now_ms, NOW);
        Ok((
            self.credential_id.clone(),
            zeroize::Zeroizing::new(UPSTREAM_SECRET.into()),
        ))
    }
}

#[tokio::test]
async fn oauth_http_service_requires_provider_and_injects_its_access_token() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_url = format!("http://{}", listener.local_addr().unwrap());
    let upstream = tokio::spawn(async move {
        let app = Router::new().route(
            "/oauth",
            any(|req: Request| async move {
                assert_eq!(
                    req.headers()[header::AUTHORIZATION],
                    format!("Bearer {UPSTREAM_SECRET}")
                );
                "oauth ok"
            }),
        );
        axum::serve(listener, app).await.unwrap();
    });
    let fixture = Fixture::new(
        ServiceKind::HttpUpstream,
        AuthMode::Oauth21,
        json!({"allow_loopback":true}),
        Some(upstream_url),
        false,
    )
    .await;
    fixture
        .set_rule("GET /oauth", PolicyEffect::Allow, json!({}))
        .await;
    let broker = HttpBroker::new(
        fixture.store.clone(),
        fixture.keys.clone(),
        fixture.slots.clone(),
    );
    let request = || BrokerHttpRequest {
        agent_id: fixture.agent.id.clone(),
        agent_token: None,
        service_id: fixture.service.id.clone(),
        method: Method::GET,
        raw_path: "/oauth".into(),
        query: None,
        headers: client_headers(),
        body: Bytes::new(),
        now_ms: NOW,
    };
    assert!(matches!(
        broker.broker_http_request(request()).await,
        Err(MastError::Forbidden(_))
    ));
    let credential_id = CredentialId::new();
    let broker = broker.with_oauth_provider(Arc::new(FixtureOAuthProvider {
        service_id: fixture.service.id.clone(),
        credential_id: credential_id.clone(),
    }));
    let reply = broker.broker_http_request(request()).await.unwrap();
    assert_eq!(reply.body, "oauth ok");
    let audit = fixture.store.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(
        audit.last().unwrap().credential_id.as_ref(),
        Some(&credential_id)
    );
    upstream.abort();
}

#[tokio::test]
async fn proxy_listener_survives_accept_errors() {
    let fixture = Fixture::new(
        ServiceKind::GenericSecret,
        AuthMode::None,
        json!({}),
        None,
        false,
    )
    .await;
    let broker = Arc::new(HttpBroker::new(
        fixture.store.clone(),
        fixture.keys.clone(),
        fixture.slots.clone(),
    ));
    let ca = Arc::new(MitmCa::generate().unwrap());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    // A shut-down listening socket makes every `accept` fail, like fd exhaustion does.
    socket2::Socket::from(listener.try_clone().unwrap())
        .shutdown(std::net::Shutdown::Both)
        .unwrap();
    let listener = TcpListener::from_std(listener).unwrap();
    let serve = Arc::new(MitmProxyServer::new(broker, ca)).serve(listener);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), serve)
            .await
            .is_err(),
        "one failed accept must not stop the proxy"
    );
}

#[tokio::test]
async fn slow_plain_http_upstreams_outlive_the_handshake_timeout() {
    let arrived = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_url = format!("http://{}", listener.local_addr().unwrap());
    let upstream = tokio::spawn({
        let (arrived, release) = (arrived.clone(), release.clone());
        async move {
            let app = Router::new().route(
                "/slow",
                any(move || async move {
                    arrived.notify_one();
                    release.notified().await;
                    "slow reply"
                }),
            );
            axum::serve(listener, app).await.unwrap();
        }
    });
    let fixture = Fixture::new(
        ServiceKind::HttpUpstream,
        AuthMode::None,
        json!({"allowed_hosts": ["api.example.test"], "allow_loopback": true}),
        Some(upstream_url),
        false,
    )
    .await;
    fixture
        .set_rule("GET /slow", PolicyEffect::Allow, json!({}))
        .await;
    let broker = Arc::new(HttpBroker::new(
        fixture.store.clone(),
        fixture.keys.clone(),
        fixture.slots.clone(),
    ));
    let token = fixture.token().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let ca = Arc::new(MitmCa::generate().unwrap());
    let proxy = tokio::spawn(Arc::new(MitmProxyServer::new(broker, ca)).serve(listener));
    let client = reqwest::Client::builder()
        .proxy(
            reqwest::Proxy::all(format!("http://{address}"))
                .unwrap()
                .basic_auth(token.plaintext.expose_secret(), &fixture.vault.slug),
        )
        .build()
        .unwrap();
    let call = tokio::spawn(client.get("http://api.example.test/slow").send());
    arrived.notified().await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(20)).await;
    tokio::time::resume();
    release.notify_one();
    let reply = call.await.unwrap().unwrap();
    assert_eq!(reply.status(), StatusCode::OK);
    assert_eq!(reply.text().await.unwrap(), "slow reply");
    proxy.abort();
    upstream.abort();
}

/// A checkout can wait a minute for approval; the approver saw the previous endpoint.
#[tokio::test]
async fn an_approved_checkout_does_not_cover_a_replaced_endpoint() {
    let fixture = Fixture::new(
        ServiceKind::GenericSecret,
        AuthMode::None,
        json!({"allow_break_glass_checkout": true}),
        Some("https://old.example.test/".into()),
        false,
    )
    .await;
    fixture
        .set_rule("secret:checkout", PolicyEffect::Ask, json!({}))
        .await;
    let broker = GenericSecretBroker::new(
        fixture.store.clone(),
        fixture.keys.clone(),
        fixture.slots.clone(),
    );
    let token = fixture.token().await.plaintext;
    let mut moved = fixture.service.clone();
    moved.upstream_url = Some("https://new.example.test/".into());
    let hook = MovingHook {
        store: fixture.store.clone(),
        keys: fixture.keys.clone(),
        slots: fixture.slots.clone(),
        moved: moved.clone(),
    };
    let checkout = async |service: &Service| {
        let request = fixture.checkout(&token, service, "incident");
        released(broker.checkout_break_glass(&hook, request).await)
            .map(|login| login.password.clone())
    };
    // Moved during the hold.
    let stale = checkout(&fixture.service).await;
    assert!(matches!(stale, Err(MastError::Conflict(_))), "{stale:?}");
    // Moved before the broker saw the request.
    let stale = checkout(&fixture.service).await;
    assert!(matches!(stale, Err(MastError::Conflict(_))), "{stale:?}");
    assert_eq!(checkout(&moved).await.unwrap(), UPSTREAM_SECRET);
}

/// Leaves a single-use Lease for the exact call `ctx`, as if approved while its Service was
/// `service`.
async fn approve_once(
    store: &SqliteStore,
    ctx: &JitCallContext,
    service: &Service,
) -> EphemeralLease {
    let (agent, service_id) = (ctx.agent.id.as_str(), ctx.service.id.as_str());
    let call_hash = ctx.args.hash(agent, service_id, &ctx.capability).unwrap();
    let approval = ApprovalRequest {
        id: ApprovalRequestId::new(),
        grant_id: ctx.grant.id.clone(),
        agent_id: ctx.agent.id.clone(),
        service_id: ctx.service.id.clone(),
        approver_user_id: ctx.vault.owner_user_id.clone(),
        capability: ctx.capability.clone(),
        call_hash: call_hash.clone(),
        sanitized_args_json: "{}".into(),
        full_args_enc: None,
        approval_mode: ApprovalMode::Any,
        approval_proof_enc: None,
        status: ApprovalStatus::Approved,
        decision_scope: Some(DecisionScope::Once),
        decided_by_user_id: Some(ctx.vault.owner_user_id.clone()),
        decided_at: Some(NOW),
        consumed_at: None,
        expires_at: NOW + 60_000,
        created_at: NOW,
        agent_token_id: ctx.agent_token.as_ref().map(|t| t.token_id.clone()),
        agent_token_prefix: ctx.agent_token.as_ref().map(|t| t.token_prefix.clone()),
        agent_token_label: ctx
            .agent_token
            .as_ref()
            .and_then(|t| sanitize_token_label(&t.token_label)),
    };
    let url = service.upstream_url.as_deref();
    store.create_approval_request(&approval, url).await.unwrap();
    let lease = EphemeralLease {
        id: LeaseId::new(),
        approval_request_id: approval.id,
        grant_id: ctx.grant.id.clone(),
        capability: ctx.capability.clone(),
        call_hash: Some(call_hash),
        remaining_uses: Some(1),
        expires_at: NOW + 60_000,
        revoked_at: None,
        created_at: NOW,
    };
    store.create_lease(&lease, url).await.unwrap();
    lease
}

/// Why a checkout that is approved cannot be served.
#[derive(Clone, Copy, Debug)]
enum Unready {
    Missing,
    Expired,
    NotOptedIn,
    VaultLocked,
}

#[tokio::test]
async fn a_checkout_that_cannot_be_served_keeps_its_lease_for_a_retry() {
    for unready in [
        Unready::Missing,
        Unready::Expired,
        Unready::NotOptedIn,
        Unready::VaultLocked,
    ] {
        let fixture = Fixture::new(
            ServiceKind::GenericSecret,
            AuthMode::None,
            json!({"allow_break_glass_checkout": true}),
            None,
            false,
        )
        .await;
        fixture
            .set_rule("secret:checkout", PolicyEffect::Ask, json!({}))
            .await;
        let (store, service) = (&fixture.store, &fixture.service);
        let broker =
            GenericSecretBroker::new(store.clone(), fixture.keys.clone(), fixture.slots.clone());
        let login = |allow_break_glass_checkout| GenericLoginPayload {
            username: "user".into(),
            password: UPSTREAM_SECRET.into(),
            url: None,
            notes: None,
            custom_fields: BTreeMap::new(),
            allow_break_glass_checkout,
        };
        let opted_in = !matches!(unready, Unready::NotOptedIn);
        broker
            .store_generic_login(
                &fixture.slots.lock(&service.id).await,
                service,
                &login(opted_in),
                NOW,
            )
            .await
            .unwrap();
        match unready {
            Unready::Missing => {
                let deleted = store.delete_credentials_for_service(&service.id).await;
                assert_eq!(deleted.unwrap(), 1);
            }
            Unready::Expired => {
                let kind = CredentialKind::GenericLogin;
                let row = store.get_credential_for_service(service, kind).await;
                let mut row = row.unwrap().unwrap();
                row.expires_at = Some(NOW);
                store.upsert_credential(&row, None).await.unwrap();
            }
            Unready::NotOptedIn => {}
            Unready::VaultLocked => assert!(fixture.keys.lock(&fixture.vault.id)),
        }
        let context = JitCallContext {
            grant: fixture.grant.clone(),
            agent: fixture.agent.clone(),
            service: service.clone(),
            vault: fixture.vault.clone(),
            capability: "secret:checkout".into(),
            args: CallArgs::new(json!({"reason": "incident"})),
            summary_args: None,
            vault_locked: false,
            may_hold: true,
            agent_token: None,
        };
        let lease = approve_once(store, &context, service).await;
        let token = fixture.token().await.plaintext;
        let checkout = async || {
            let request = fixture.checkout(&token, service, "incident");
            released(
                broker
                    .checkout_break_glass(&RejectAskJitHook, request)
                    .await,
            )
        };
        let leases = async || {
            let active = store.list_active_leases(&fixture.grant.id, "secret:checkout", NOW);
            active.await.unwrap().len()
        };
        let failed = checkout().await.map(drop);
        match unready {
            Unready::Missing | Unready::Expired => {
                assert!(
                    matches!(failed, Err(MastError::UpstreamAuth(_))),
                    "{failed:?}"
                );
            }
            Unready::NotOptedIn => {
                assert!(matches!(failed, Err(MastError::Forbidden(_))), "{failed:?}");
            }
            Unready::VaultLocked => {
                assert!(
                    matches!(failed, Err(MastError::VaultLocked(_))),
                    "{failed:?}"
                );
            }
        }
        assert_eq!(leases().await, 1, "{unready:?}");

        if matches!(unready, Unready::VaultLocked) {
            fixture.keys.unlock(&fixture.vault, Key256::generate());
        }
        broker
            .store_generic_login(
                &fixture.slots.lock(&service.id).await,
                service,
                &login(true),
                NOW + 1,
            )
            .await
            .unwrap();
        assert_eq!(checkout().await.unwrap().password, UPSTREAM_SECRET);
        assert_eq!(leases().await, 0, "{unready:?}");
        let events = store.list_all_audit_events_ordered().await.unwrap();
        let decisions: Vec<_> = events.iter().map(|event| event.decision).collect();
        assert_eq!(decisions, [AuditDecision::Deny, AuditDecision::Allow]);
        assert!(events[1].sanitized_meta_json.contains(lease.id.as_str()));
        assert!(events[1].credential_id.is_some(), "{unready:?}");
        assert!(!format!("{events:?}").contains(UPSTREAM_SECRET));
    }
}

/// Approves every call, but only after the Service got another endpoint and Credential.
struct MovingHook {
    store: Arc<SqliteStore>,
    keys: Arc<VaultKeyRing>,
    slots: Arc<CredentialSlots<SqliteStore>>,
    moved: Service,
}

#[async_trait::async_trait]
impl JitApprovalHook for MovingHook {
    async fn handle_ask(&self, ctx: JitCallContext) -> MastResult<JitResolution> {
        self.store.update_service(&self.moved).await?;
        let login = GenericLoginPayload {
            username: "user".into(),
            password: UPSTREAM_SECRET.into(),
            url: None,
            notes: None,
            custom_fields: BTreeMap::new(),
            allow_break_glass_checkout: true,
        };
        GenericSecretBroker::new(self.store.clone(), self.keys.clone(), self.slots.clone())
            .store_generic_login(
                &self.slots.lock(&self.moved.id).await,
                &self.moved,
                &login,
                NOW,
            )
            .await?;
        let lease = approve_once(&self.store, &ctx, &self.moved).await;
        Ok(JitResolution::Approved {
            approval_id: lease.approval_request_id,
            lease_id: Some(lease.id),
        })
    }
}

/// What changes while the proxy is still receiving the request body.
#[derive(Clone, Copy, Debug)]
enum DuringBody {
    Nothing,
    TokenRevoked,
    TokenExpires,
    GrantExpires,
    ServiceDisabled,
}

/// Sends a request head and half of its body, lets `during` happen, then sends the rest.
/// Returns the response and how many requests reached the upstream.
async fn slow_body_request(during: DuringBody, tunnel: bool, passthrough: bool) -> (String, usize) {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::sync::atomic::{AtomicUsize, Ordering};
    trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
    impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}

    let hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = listener.local_addr().unwrap();
    let counter = hits.clone();
    let app = Router::new().fallback(any(move |body: Bytes| async move {
        counter.fetch_add(1, Ordering::SeqCst);
        assert_eq!(body, "abcd");
        "upstream ok"
    }));
    let upstream = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut fixture = Fixture::new(
        ServiceKind::HttpUpstream,
        AuthMode::None,
        json!({"allowed_hosts": ["api.example.test"], "allow_loopback": true}),
        Some(format!("http://{upstream_address}")),
        false,
    )
    .await;
    fixture
        .set_rule("POST /upload", PolicyEffect::Allow, json!({}))
        .await;
    fixture.vault.unmatched_host_policy = UnmatchedHostPolicy::Passthrough;
    fixture.store.update_vault(&fixture.vault).await.unwrap();

    let ca = Arc::new(MitmCa::generate().unwrap());
    let mut roots = rustls::RootCertStore::empty();
    {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        roots
            .add(CertificateDer::from_pem_slice(ca.cert_pem().as_bytes()).unwrap())
            .unwrap();
    }
    let broker = Arc::new(HttpBroker::new(
        fixture.store.clone(),
        fixture.keys.clone(),
        fixture.slots.clone(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = MitmProxyServer::new(broker, ca).with_passthrough_egress_policy(EgressPolicy {
        allow_loopback: true,
        ..Default::default()
    });
    let proxy = tokio::spawn(Arc::new(server).serve(listener));

    let expiry = now_ms() + 1_000;
    let token = generate_agent_token();
    let row = AgentToken {
        id: AgentTokenId::new(),
        agent_id: fixture.agent.id.clone(),
        label: "test".into(),
        token_prefix: token.prefix.clone(),
        token_hash: token.hash.clone(),
        expires_at: matches!(during, DuringBody::TokenExpires).then_some(expiry),
        revoked_at: None,
        last_used_at: None,
        created_at: NOW,
    };
    fixture.store.create_agent_token(&row).await.unwrap();
    if matches!(during, DuringBody::GrantExpires) {
        fixture.grant.expires_at = Some(expiry);
        fixture.store.update_grant(&fixture.grant).await.unwrap();
    }

    let host = if passthrough {
        upstream_address.to_string()
    } else {
        "api.example.test".into()
    };
    let (mut stream, head): (Box<dyn Io>, String) = if tunnel {
        let (stream, headers) =
            connect_request(address, "api.example.test:443", &token, &fixture.vault.slug).await;
        assert!(headers.starts_with("http/1.1 200 "), "{headers}");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect("api.example.test".try_into().unwrap(), stream)
            .await
            .unwrap();
        (Box::new(tls), "POST /upload HTTP/1.1\r\n".into())
    } else {
        let login = STANDARD.encode(format!(
            "{}:{}",
            token.plaintext.expose_secret(),
            fixture.vault.slug
        ));
        (
            Box::new(TcpStream::connect(address).await.unwrap()),
            format!("POST http://{host}/upload HTTP/1.1\r\nProxy-Authorization: Basic {login}\r\n"),
        )
    };
    let request = format!("{head}Host: {host}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nab");
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    // Long enough for the proxy to authenticate the head and wait for the body.
    tokio::time::sleep(Duration::from_millis(300)).await;
    match during {
        DuringBody::Nothing => {}
        DuringBody::TokenRevoked => {
            let revoked = fixture.store.revoke_agent_token(&row.id, now_ms()).await;
            assert!(revoked.unwrap());
        }
        DuringBody::TokenExpires | DuringBody::GrantExpires => {
            let left = u64::try_from(expiry - now_ms()).unwrap_or(0);
            tokio::time::sleep(Duration::from_millis(left + 50)).await;
        }
        DuringBody::ServiceDisabled => {
            fixture.service.enabled = false;
            fixture
                .store
                .update_service(&fixture.service)
                .await
                .unwrap();
        }
    }
    stream.write_all(b"cd").await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = Vec::new();
    // A TLS peer may close without close_notify, after the whole response.
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut reply))
        .await
        .unwrap();
    proxy.abort();
    upstream.abort();
    (
        String::from_utf8(reply).unwrap(),
        hits.load(Ordering::SeqCst),
    )
}

/// A client can take 30 seconds to send a body. Access is decided when the request is
/// forwarded, not when its headers arrived.
#[tokio::test]
async fn the_proxy_authorizes_again_after_receiving_the_body() {
    use DuringBody::*;
    let cases = [
        // (change, through a TLS tunnel, to an unmatched host, status)
        (Nothing, false, false, 200),
        (Nothing, true, false, 200),
        (Nothing, false, true, 200),
        (TokenRevoked, false, false, 407),
        (TokenRevoked, true, false, 407),
        (TokenRevoked, false, true, 407),
        (TokenExpires, false, false, 407),
        (TokenExpires, true, false, 407),
        (TokenExpires, false, true, 407),
        (GrantExpires, false, false, 403),
        (GrantExpires, true, false, 403),
        (ServiceDisabled, false, false, 403),
        (ServiceDisabled, true, false, 403),
    ];
    let runs = cases.map(|(during, tunnel, passthrough, status)| {
        tokio::spawn(async move {
            let (reply, hits) = slow_body_request(during, tunnel, passthrough).await;
            let correct = reply.starts_with(&format!("HTTP/1.1 {status} "))
                && hits == usize::from(status == 200);
            (!correct).then(|| {
                let line = reply.lines().next().unwrap_or_default().to_owned();
                format!("{during:?} tunnel={tunnel} passthrough={passthrough}: {line}, {hits} hits, expected {status}")
            })
        })
    });
    let mut wrong = Vec::new();
    for run in runs {
        wrong.extend(run.await.unwrap());
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn streaming_http_proxy_delivers_chunks_incrementally_and_aborts_on_split_secret_echo() {
    use http_body_util::BodyExt as _;

    install_pq_crypto_provider().unwrap();
    let release_second_chunk = Arc::new(tokio::sync::Notify::new());
    let gate = release_second_chunk.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let app = Router::new()
        .route(
            "/stream",
            any({
                let gate = gate.clone();
                move || {
                    let gate = gate.clone();
                    async move {
                        let stream = futures::stream::unfold(0u8, move |step| {
                            let gate = gate.clone();
                            async move {
                                match step {
                                    0 => Some((
                                        Ok::<_, std::io::Error>(Bytes::from_static(
                                            b"data: {\"chunk\":1}\n\n",
                                        )),
                                        1,
                                    )),
                                    1 => {
                                        gate.notified().await;
                                        Some((
                                            Ok::<_, std::io::Error>(Bytes::from_static(
                                                b"data: {\"chunk\":2}\n\n",
                                            )),
                                            2,
                                        ))
                                    }
                                    _ => None,
                                }
                            }
                        });
                        axum::response::Response::builder()
                            .header(header::CONTENT_TYPE, "text/event-stream")
                            .body(axum::body::Body::from_stream(stream))
                            .unwrap()
                    }
                }
            }),
        )
        .route(
            "/leak-split",
            any(|| async {
                let half = UPSTREAM_SECRET.len() / 2;
                let first = format!("safe-prefix:{}", &UPSTREAM_SECRET[..half]);
                let second = format!("{}:tail", &UPSTREAM_SECRET[half..]);
                let stream = futures::stream::iter(vec![
                    Ok::<_, std::io::Error>(Bytes::from(first)),
                    Ok::<_, std::io::Error>(Bytes::from(second)),
                ]);
                axum::response::Response::builder()
                    .header(header::CONTENT_TYPE, "text/plain")
                    .body(axum::body::Body::from_stream(stream))
                    .unwrap()
            }),
        );
    let upstream = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let fixture = Fixture::new(
        ServiceKind::HttpUpstream,
        AuthMode::StaticBearer,
        json!({
            "allowed_hosts": ["stream.example.test"],
            "allow_loopback": true,
        }),
        Some(upstream_url),
        false,
    )
    .await;
    fixture
        .set_rule("GET /*", PolicyEffect::Allow, json!({}))
        .await;
    let broker = Arc::new(
        HttpBroker::new(
            fixture.store.clone(),
            fixture.keys.clone(),
            fixture.slots.clone(),
        )
        .with_upstream_timeout(Duration::from_secs(10)),
    );
    broker
        .store_static_secret(
            &fixture.slots.lock(&fixture.service.id).await,
            &fixture.service,
            &StaticSecretPayload {
                header_name: None,
                cookie_value: None,
                value: UPSTREAM_SECRET.into(),
            },
            NOW,
        )
        .await
        .unwrap();

    // 1. True incremental streaming: chunk 1 arrives BEFORE chunk 2 is released.
    let mut streamed = broker
        .broker_http_stream(BrokerHttpRequest {
            agent_id: fixture.agent.id.clone(),
            agent_token: None,
            service_id: fixture.service.id.clone(),
            method: Method::GET,
            raw_path: "/stream".into(),
            query: None,
            headers: HeaderMap::new(),
            body: Bytes::new(),
            now_ms: NOW,
        })
        .await
        .unwrap();
    assert_eq!(streamed.status, StatusCode::OK);
    let first_frame = tokio::time::timeout(Duration::from_secs(2), streamed.body.frame())
        .await
        .expect("first SSE chunk must arrive before upstream finishes")
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert_eq!(first_frame, Bytes::from_static(b"data: {\"chunk\":1}\n\n"));
    release_second_chunk.notify_one();
    let second_frame = tokio::time::timeout(Duration::from_secs(2), streamed.body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert_eq!(second_frame, Bytes::from_static(b"data: {\"chunk\":2}\n\n"));
    assert!(streamed.body.frame().await.is_none());

    // 2. Secret split across two chunks aborts the stream without emitting any secret bytes.
    let mut leaked = broker
        .broker_http_stream(BrokerHttpRequest {
            agent_id: fixture.agent.id.clone(),
            agent_token: None,
            service_id: fixture.service.id.clone(),
            method: Method::GET,
            raw_path: "/leak-split".into(),
            query: None,
            headers: HeaderMap::new(),
            body: Bytes::new(),
            now_ms: NOW,
        })
        .await
        .unwrap();
    let mut received = Vec::new();
    let mut saw_error = false;
    while let Some(frame) = leaked.body.frame().await {
        match frame {
            Ok(data) => {
                if let Ok(bytes) = data.into_data() {
                    received.extend_from_slice(&bytes);
                }
            }
            Err(_) => {
                saw_error = true;
                break;
            }
        }
    }
    assert!(saw_error, "split secret echo must abort stream");
    let received_text = String::from_utf8_lossy(&received);
    assert_eq!(received_text, "safe-prefix:");
    assert!(!received_text.contains(&UPSTREAM_SECRET[..4]));

    // 3. Also verify true streaming through MitmProxyServer (explicit HTTPS CONNECT).
    let ca = Arc::new(MitmCa::generate().unwrap());
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_server = Arc::new(MitmProxyServer::new(broker.clone(), ca.clone()));
    let proxy_task = tokio::spawn(proxy_server.serve(proxy_listener));
    let token = fixture.token().await;
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(ca.cert_pem().as_bytes()).unwrap())
        .proxy(
            reqwest::Proxy::all(format!("http://{proxy_addr}"))
                .unwrap()
                .basic_auth(token.plaintext.expose_secret(), &fixture.vault.slug),
        )
        .build()
        .unwrap();
    let mut resp = client
        .get("https://stream.example.test/stream")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let chunk1 = tokio::time::timeout(Duration::from_secs(2), resp.chunk())
        .await
        .expect("MITM proxy must stream first chunk before upstream finishes")
        .unwrap()
        .unwrap();
    assert_eq!(chunk1, Bytes::from_static(b"data: {\"chunk\":1}\n\n"));
    release_second_chunk.notify_one();
    let chunk2 = tokio::time::timeout(Duration::from_secs(2), resp.chunk())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(chunk2, Bytes::from_static(b"data: {\"chunk\":2}\n\n"));

    proxy_task.abort();
    upstream.abort();
}

#[tokio::test]
async fn path_placeholder_substitutes_after_policy_and_rejects_unsafe_secrets() {
    let seen_path = Arc::new(std::sync::Mutex::new(String::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let seen = seen_path.clone();
    let app = Router::new().fallback(any(move |req: Request| {
        let seen = seen.clone();
        async move {
            *seen.lock().unwrap() = req.uri().path().to_owned();
            "ok"
        }
    }));
    let upstream = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let fixture = Fixture::new(
        ServiceKind::HttpUpstream,
        AuthMode::StaticHeader,
        json!({
            "placeholder": "BOT_TOKEN_PLACEHOLDER",
            "allow_loopback": true,
        }),
        Some(upstream_url.clone()),
        false,
    )
    .await;
    fixture
        .set_rule(
            "POST /botBOT_TOKEN_PLACEHOLDER/sendMessage",
            PolicyEffect::Allow,
            json!({}),
        )
        .await;
    let broker = HttpBroker::new(
        fixture.store.clone(),
        fixture.keys.clone(),
        fixture.slots.clone(),
    );
    let bot_token = "123456789:AAHdqTcvCH1vGWJxf_Seof-SAs0";
    broker
        .store_static_secret(
            &fixture.slots.lock(&fixture.service.id).await,
            &fixture.service,
            &StaticSecretPayload {
                header_name: None,
                cookie_value: None,
                value: bot_token.into(),
            },
            NOW,
        )
        .await
        .unwrap();

    let reply = broker
        .broker_http_request(BrokerHttpRequest {
            agent_id: fixture.agent.id.clone(),
            agent_token: None,
            service_id: fixture.service.id.clone(),
            method: Method::POST,
            raw_path: "/botBOT_TOKEN_PLACEHOLDER/sendMessage".into(),
            query: None,
            headers: HeaderMap::new(),
            body: Bytes::from_static(b"{\"chat_id\":1}"),
            now_ms: NOW,
        })
        .await
        .unwrap();
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        *seen_path.lock().unwrap(),
        format!("/bot{bot_token}/sendMessage")
    );
    // Audit log must never contain the substituted secret.
    let audit = fixture.store.list_all_audit_events_ordered().await.unwrap();
    assert!(!serde_json::to_string(&audit).unwrap().contains(bot_token));

    // Secrets containing path-breaking characters must be rejected before hitting upstream.
    broker
        .store_static_secret(
            &fixture.slots.lock(&fixture.service.id).await,
            &fixture.service,
            &StaticSecretPayload {
                header_name: None,
                cookie_value: None,
                value: "bad/../admin".into(),
            },
            NOW + 1,
        )
        .await
        .unwrap();
    let err = broker
        .broker_http_request(BrokerHttpRequest {
            agent_id: fixture.agent.id.clone(),
            agent_token: None,
            service_id: fixture.service.id.clone(),
            method: Method::POST,
            raw_path: "/botBOT_TOKEN_PLACEHOLDER/sendMessage".into(),
            query: None,
            headers: HeaderMap::new(),
            body: Bytes::new(),
            now_ms: NOW + 2,
        })
        .await;
    assert!(matches!(err, Err(MastError::Validation(_))));

    upstream.abort();
}

#[tokio::test]
async fn exact_host_match_beats_wildcard_host_in_mitm_routing() {
    install_pq_crypto_provider().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let app = Router::new().fallback(any(|req: Request| async move {
        match req
            .headers()
            .get("x-service-tag")
            .and_then(|v| v.to_str().ok())
        {
            Some("secret-for-exact-service") => "matched-exact",
            Some("secret-for-wildcard-service") => "matched-wildcard",
            _ => "missing",
        }
    }));
    let upstream = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let fixture = Fixture::new(
        ServiceKind::HttpUpstream,
        AuthMode::StaticHeader,
        json!({
            "allowed_hosts": ["*.example.test"],
            "allow_loopback": true,
            "inject_header": "x-service-tag",
        }),
        Some(upstream_url.clone()),
        false,
    )
    .await;
    fixture
        .set_rule("GET /*", PolicyEffect::Allow, json!({}))
        .await;
    let exact_service = Service {
        id: ServiceId::new(),
        vault_id: fixture.vault.id.clone(),
        slug: "exact-host".into(),
        display_name: "Exact Host".into(),
        service_kind: ServiceKind::HttpUpstream,
        upstream_url: Some(upstream_url),
        mcp_transport: None,
        auth_mode: AuthMode::StaticHeader,
        audit_redaction_mode: AuditRedactionMode::KeysOnly,
        config_json: json!({
            "allowed_hosts": ["exact.example.test"],
            "allow_loopback": true,
            "inject_header": "x-service-tag",
        })
        .to_string(),
        discovered_tools_json: None,
        tools_synced_at: None,
        enabled: true,
        created_at: NOW,
        updated_at: NOW,
    };
    fixture.store.create_service(&exact_service).await.unwrap();
    let exact_grant = Grant {
        id: GrantId::new(),
        agent_id: fixture.agent.id.clone(),
        service_id: exact_service.id.clone(),
        granted_by_user_id: fixture.grant.granted_by_user_id.clone(),
        unknown_tool_action: UnknownToolAction::Deny,
        max_pending_approvals: 5,
        deny_cooldown_seconds: 60,
        expires_at: None,
        revoked_at: None,
        created_at: NOW,
        updated_at: NOW,
    };
    fixture.store.create_grant(&exact_grant).await.unwrap();
    fixture
        .store
        .append_policy_rule(&PolicyRule {
            id: PolicyRuleId::new(),
            grant_id: exact_grant.id.clone(),
            capability: "GET /*".into(),
            effect: PolicyEffect::Allow,
            approval_mode: ApprovalMode::Any,
            constraints_json: "{}".into(),
            priority: 10,
            created_at: NOW,
            updated_at: NOW,
        })
        .await
        .unwrap();

    let broker = Arc::new(HttpBroker::new(
        fixture.store.clone(),
        fixture.keys.clone(),
        fixture.slots.clone(),
    ));
    broker
        .store_static_secret(
            &fixture.slots.lock(&fixture.service.id).await,
            &fixture.service,
            &StaticSecretPayload {
                header_name: None,
                cookie_value: None,
                value: "secret-for-wildcard-service".into(),
            },
            NOW,
        )
        .await
        .unwrap();
    broker
        .store_static_secret(
            &fixture.slots.lock(&exact_service.id).await,
            &exact_service,
            &StaticSecretPayload {
                header_name: None,
                cookie_value: None,
                value: "secret-for-exact-service".into(),
            },
            NOW,
        )
        .await
        .unwrap();

    let ca = Arc::new(MitmCa::generate().unwrap());
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy =
        tokio::spawn(Arc::new(MitmProxyServer::new(broker, ca.clone())).serve(proxy_listener));
    let token = fixture.token().await;
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(ca.cert_pem().as_bytes()).unwrap())
        .proxy(
            reqwest::Proxy::all(format!("http://{proxy_addr}"))
                .unwrap()
                .basic_auth(token.plaintext.expose_secret(), &fixture.vault.slug),
        )
        .build()
        .unwrap();

    let exact_resp = client
        .get("https://exact.example.test/ping")
        .send()
        .await
        .unwrap();
    assert_eq!(exact_resp.status(), StatusCode::OK);
    assert_eq!(exact_resp.text().await.unwrap(), "matched-exact");

    let wildcard_resp = client
        .get("https://other.example.test/ping")
        .send()
        .await
        .unwrap();
    assert_eq!(wildcard_resp.status(), StatusCode::OK);
    assert_eq!(wildcard_resp.text().await.unwrap(), "matched-wildcard");

    proxy.abort();
    upstream.abort();
}

/// Serves the CONNECT proxy for `fixture`. Returns its address and a client that uses it.
async fn serve_proxy(
    fixture: &Fixture,
    broker: Arc<HttpBroker<SqliteStore>>,
    token: &GeneratedToken,
) -> (
    std::net::SocketAddr,
    reqwest::Client,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    install_pq_crypto_provider().unwrap();
    let ca = Arc::new(MitmCa::generate().unwrap());
    let root = reqwest::Certificate::from_pem(ca.cert_pem().as_bytes()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = MitmProxyServer::new(broker, ca).with_passthrough_egress_policy(EgressPolicy {
        allow_loopback: true,
        ..Default::default()
    });
    let proxy = tokio::spawn(Arc::new(server).serve(listener));
    let client = reqwest::Client::builder()
        .add_root_certificate(root)
        .proxy(
            reqwest::Proxy::all(format!("http://{address}"))
                .unwrap()
                .basic_auth(token.plaintext.expose_secret(), &fixture.vault.slug),
        )
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    (address, client, proxy)
}

#[tokio::test]
async fn connect_authentication_updates_when_the_token_was_last_used() {
    let fixture = http_fixture("http://localhost:9".into(), false).await;
    let broker = fixture.http_broker().await;
    let token = fixture.token().await;
    let (address, _, proxy) = serve_proxy(&fixture, broker, &token).await;
    let row = async || {
        let id = &fixture.agent.id;
        let mut rows = fixture.store.list_tokens_for_agent(id).await.unwrap();
        assert_eq!(rows.len(), 1);
        rows.remove(0)
    };
    let connect = async |token: &GeneratedToken| {
        let target = "api.example.test:443";
        let (_, headers) = connect_request(address, target, token, &fixture.vault.slug).await;
        headers.split(' ').nth(1).unwrap().to_owned()
    };

    // The right prefix finds the token, but that is not enough to have used it.
    let mut secret = token.plaintext.expose_secret().to_owned();
    let last = if secret.ends_with('A') { 'B' } else { 'A' };
    secret.replace_range(secret.len() - 1.., &last.to_string());
    let forged = GeneratedToken {
        plaintext: SecretString::new(secret),
        prefix: token.prefix.clone(),
        hash: token.hash.clone(),
    };
    for refused in [&forged, &generate_agent_token()] {
        assert_eq!(connect(refused).await, "407");
        assert_eq!(row().await.last_used_at, None);
    }

    let before = now_ms();
    assert_eq!(connect(&token).await, "200");
    let used = row().await;
    let used_at = used.last_used_at.expect("token was used");
    assert!((before..=now_ms()).contains(&used_at));

    assert!(
        fixture
            .store
            .revoke_agent_token(&used.id, now_ms())
            .await
            .unwrap()
    );
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert_eq!(connect(&token).await, "407");
    assert_eq!(row().await.last_used_at, Some(used_at));
    proxy.abort();
}

/// An HTTP Service, with a Credential and placeholder or without, whose upstream answers anything.
async fn audited_fixture(
    with_credential: bool,
) -> (
    Fixture,
    Arc<HttpBroker<SqliteStore>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let app = Router::new().fallback(any(|| async { "ok" }));
    let upstream = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut config = json!({ "allowed_hosts": ["api.example.test"], "allow_loopback": true });
    if with_credential {
        config["inject_header"] = "X-Api-Key".into();
        config["placeholder"] = "TEST_PLACEHOLDER".into();
    }
    let kind = ServiceKind::HttpUpstream;
    let fixture = Fixture::new(kind, AuthMode::None, config, Some(url), false).await;
    fixture
        .set_rule("GET /**", PolicyEffect::Allow, json!({}))
        .await;
    let broker = if with_credential {
        fixture.http_broker().await
    } else {
        Arc::new(HttpBroker::new(
            fixture.store.clone(),
            fixture.keys.clone(),
            fixture.slots.clone(),
        ))
    };
    (fixture, broker, upstream)
}

/// The decision and `meta` of every Audit Event, none of which may have a planted value in it.
async fn proxied_events(
    fixture: &Fixture,
    planted: &[&str],
) -> Vec<(AuditDecision, serde_json::Value)> {
    let audit = fixture.store.list_all_audit_events_ordered().await.unwrap();
    assert!(verify_audit_chain(&audit).valid);
    let stored = serde_json::to_string(&audit).unwrap();
    for (index, planted) in planted.iter().enumerate() {
        assert!(!stored.contains(planted), "planted value {index} is stored");
    }
    audit
        .iter()
        .map(|event| {
            let meta = &event.sanitized_meta_json;
            // Digits can be in IDs and hashes by chance, so look for the port only here.
            let authority = meta.contains("example.test") || meta.contains("8443");
            assert!(!authority, "an authority is stored");
            (event.decision, serde_json::from_str(meta).unwrap())
        })
        .collect()
}

const QUERY: &str = "api_key=query-secret&key=TEST_PLACEHOLDER&foo=bar";
const PLANTED: [&str; 8] = [
    UPSTREAM_SECRET,
    "TEST_PLACEHOLDER",
    "query-secret",
    "foo=bar",
    "fragment-secret",
    "user-secret",
    "alice",
    "userinfo.test",
];
const WITHHELD: &str = "/[REDACTED]";
/// A path that reads like a URL without its scheme.
const AUTHORITY: &str = "//example.test:8443/items";

/// Sends the requests through the reverse proxy and compares what is stored about them. The last
/// one is for a disabled Service.
async fn check_reverse_proxy_audit(
    with_credential: bool,
    cases: &[(Method, &str, AuditDecision, &str)],
    disabled: (&str, &str),
) {
    let (mut fixture, broker, upstream) = audited_fixture(with_credential).await;
    let send = async |method: &Method, raw_path: &str| {
        let request = BrokerHttpRequest {
            agent_id: fixture.agent.id.clone(),
            agent_token: None,
            service_id: fixture.service.id.clone(),
            method: method.clone(),
            raw_path: raw_path.into(),
            query: Some(QUERY.into()),
            headers: client_headers(),
            body: Bytes::new(),
            now_ms: NOW,
        };
        broker.broker_http_request(request).await.is_ok()
    };
    let mut expected = Vec::new();
    for (index, (method, raw_path, decision, stored)) in cases.iter().enumerate() {
        let allowed = send(method, raw_path).await;
        assert_eq!(allowed, *decision == AuditDecision::Allow, "case {index}");
        let method = if method.as_str() == "user-secret" {
            "[other]"
        } else {
            method.as_str()
        };
        expected.push((*decision, json!({ "method": method, "path": stored })));
    }
    fixture.service.enabled = false;
    fixture
        .store
        .update_service(&fixture.service)
        .await
        .unwrap();
    let (raw_path, stored) = disabled;
    assert!(!send(&Method::GET, raw_path).await);
    let meta = json!({ "method": "GET", "path": stored });
    expected.push((AuditDecision::Deny, meta));
    let events = proxied_events(&fixture, &PLANTED).await;
    assert!(events == expected, "unexpected Audit Events");
    upstream.abort();
}

#[tokio::test]
async fn reverse_proxy_audit_events_have_the_method_and_scrubbed_path() {
    use AuditDecision::{Allow, Deny};
    let agent_token = generate_agent_token();
    let with_token = format!("/v1/{}/items", agent_token.plaintext.expose_secret());
    let long = format!("/v1/{}", "a/".repeat(2_000));
    let shown = format!("{}...[truncated]", &long[..512]);
    let unusual = Method::from_bytes(b"user-secret").unwrap();
    let (get, post) = (Method::GET, Method::POST);
    let cases = [
        (get.clone(), "//v1/./it%65ms", Allow, "/v1/items"),
        (get.clone(), &with_token, Allow, "/v1/[REDACTED]/items"),
        (get.clone(), &long, Allow, &shown),
        (
            get.clone(),
            "//alice@userinfo.test/items",
            Allow,
            "/[REDACTED]/items",
        ),
        (get.clone(), "//v1//items", Allow, "/v1/items"),
        (get.clone(), AUTHORITY, Allow, "/[REDACTED]/items"),
        (post.clone(), AUTHORITY, Deny, "/[REDACTED]/items"),
        (post.clone(), "//v1//items", Deny, "/v1/items"),
        (post.clone(), &with_token, Deny, "/v1/[REDACTED]/items"),
        (
            post.clone(),
            "//alice@userinfo.test/items",
            Deny,
            "/[REDACTED]/items",
        ),
        (
            post,
            "//alice%40userinfo.test/items",
            Deny,
            "/[REDACTED]/items",
        ),
        (unusual, "/v1/items", Deny, "/v1/items"),
        // Not canonical, so refused before any Policy Rule.
        (get.clone(), "/v1/%2e%2e/items", Deny, "/v1/%2e%2e/items"),
        (
            get.clone(),
            "//alice@userinfo.test/../items",
            Deny,
            "//[REDACTED]/../items",
        ),
        (
            get.clone(),
            "/v1/x%3Fkey=user-secret/user-secret",
            Deny,
            "/v1/[REDACTED]",
        ),
        (
            get.clone(),
            "/v1/items?k=query-secret#fragment-secret",
            Deny,
            "/v1/items",
        ),
        (
            get,
            "/v1/user:user-secret@host/;x",
            Deny,
            "/v1/[REDACTED]/[REDACTED]",
        ),
    ];
    check_reverse_proxy_audit(false, &cases, ("/v1/items", "/v1/items")).await;
    check_reverse_proxy_audit(false, &[], (AUTHORITY, "/[REDACTED]/items")).await;
}

/// The Agent may know the Credential and put it in the path. That can be told only by comparing
/// them, for which a refused request gives no reason to load the Credential.
#[tokio::test]
async fn reverse_proxy_audit_events_never_have_the_credential_in_the_path() {
    use AuditDecision::{Allow, Deny};
    let secret = format!("/v1/{UPSTREAM_SECRET}/items");
    let refused_early = format!("/v1/../{UPSTREAM_SECRET}");
    let (get, post) = (Method::GET, Method::POST);
    let cases = [
        (get.clone(), "//v1//items", Allow, "/v1/items"),
        (get.clone(), AUTHORITY, Allow, "/[REDACTED]/items"),
        (post.clone(), AUTHORITY, Deny, WITHHELD),
        (get.clone(), "/v1/items", Allow, "/v1/items"),
        (
            get.clone(),
            "/v1/botTEST_PLACEHOLDER/me",
            Allow,
            "/v1/[REDACTED]/me",
        ),
        (get.clone(), &secret, Allow, "/v1/[REDACTED]/items"),
        (post.clone(), &secret, Deny, WITHHELD),
        (post.clone(), "/v1/%54EST_PLACEHOLDER", Deny, WITHHELD),
        (post, "/v1/items", Deny, WITHHELD),
        (get, &refused_early, Deny, WITHHELD),
    ];
    check_reverse_proxy_audit(true, &cases, (&secret, WITHHELD)).await;
}

/// Requests through the CONNECT proxy, in plain HTTP and in a tunnel, and what is stored.
async fn check_connect_audit(
    with_credential: bool,
    cases: &[(Method, &str, u16, &str)],
    disabled: (&str, &str),
) {
    let (mut fixture, broker, upstream) = audited_fixture(with_credential).await;
    fixture.vault.unmatched_host_policy = UnmatchedHostPolicy::Passthrough;
    fixture.store.update_vault(&fixture.vault).await.unwrap();
    let token = fixture.token().await;
    let (address, client, proxy) = serve_proxy(&fixture, broker, &token).await;
    let send = async |method: &Method, url: String| {
        let url = format!("{url}?{QUERY}#fragment-secret");
        let reply = client.request(method.clone(), url).send().await;
        reply.expect("the proxy replies").status().as_u16()
    };

    let mut expected = Vec::new();
    for scheme in ["http", "https"] {
        for (index, (method, path, status, stored)) in cases.iter().enumerate() {
            let url = format!("{scheme}://api.example.test{path}");
            assert_eq!(send(method, url).await, *status, "{scheme} case {index}");
            let decision = if *status == 200 {
                AuditDecision::Allow
            } else {
                AuditDecision::Deny
            };
            let meta = json!({ "method": method.as_str(), "path": stored });
            expected.push((decision, meta));
        }
    }

    // A host without a Service, first as a request that MAST can read, then as a tunnel.
    let unmatched = fixture.service.upstream_url.clone().unwrap();
    for (path, stored) in [
        ("/plain/token=user-secret/x", "/plain/[REDACTED]/x"),
        ("//alice@userinfo.test/x", "/[REDACTED]/x"),
        (AUTHORITY, "/[REDACTED]/items"),
        ("//v1//items", "/v1/items"),
    ] {
        assert_eq!(send(&Method::PUT, format!("{unmatched}{path}")).await, 200);
        let meta = json!({ "method": "PUT", "path": stored });
        expected.push((AuditDecision::Allow, meta));
    }
    let target = unmatched.strip_prefix("http://").unwrap();
    let (_, headers) = connect_request(address, target, &token, &fixture.vault.slug).await;
    assert!(headers.starts_with("http/1.1 200 "));
    expected.push((AuditDecision::Allow, json!({ "method": "CONNECT" })));

    fixture.service.enabled = false;
    fixture
        .store
        .update_service(&fixture.service)
        .await
        .unwrap();
    let (path, stored) = disabled;
    for scheme in ["http", "https"] {
        let url = format!("{scheme}://api.example.test{path}");
        assert_eq!(send(&Method::PATCH, url).await, 403);
        let meta = json!({ "code": "service_disabled", "method": "PATCH", "path": stored });
        expected.push((AuditDecision::Deny, meta));
    }

    let planted = [&PLANTED[..], &[token.plaintext.expose_secret()]].concat();
    let events = proxied_events(&fixture, &planted).await;
    assert!(events == expected, "unexpected Audit Events");
    proxy.abort();
    upstream.abort();
}

#[tokio::test]
async fn connect_audit_events_have_the_method_and_scrubbed_path() {
    let cases = [
        (Method::GET, "//v1//items", 200, "/v1/items"),
        (Method::GET, AUTHORITY, 200, "/[REDACTED]/items"),
        (Method::DELETE, AUTHORITY, 403, "/[REDACTED]/items"),
        (Method::GET, "/v1/items", 200, "/v1/items"),
        (Method::GET, "//alice@userinfo.test/x", 200, "/[REDACTED]/x"),
        (Method::DELETE, "/v1/items", 403, "/v1/items"),
        (
            Method::DELETE,
            "//alice@userinfo.test/x",
            403,
            "/[REDACTED]/x",
        ),
    ];
    check_connect_audit(false, &cases, ("/v1/items", "/v1/items")).await;
    check_connect_audit(false, &[], (AUTHORITY, "/[REDACTED]/items")).await;
}

#[tokio::test]
async fn connect_audit_events_never_have_the_credential_in_the_path() {
    let secret = format!("/v1/{UPSTREAM_SECRET}/items");
    let cases = [
        (Method::GET, "//v1//items", 200, "/v1/items"),
        (Method::GET, AUTHORITY, 200, "/[REDACTED]/items"),
        (Method::DELETE, AUTHORITY, 403, WITHHELD),
        (Method::GET, "/v1/items", 200, "/v1/items"),
        (
            Method::GET,
            "/v1/botTEST_PLACEHOLDER/me",
            200,
            "/v1/[REDACTED]/me",
        ),
        (Method::GET, &secret, 200, "/v1/[REDACTED]/items"),
        (Method::DELETE, &secret, 403, WITHHELD),
        (Method::DELETE, "/v1/%54EST_PLACEHOLDER/me", 403, WITHHELD),
    ];
    check_connect_audit(true, &cases, (&secret, WITHHELD)).await;
}
