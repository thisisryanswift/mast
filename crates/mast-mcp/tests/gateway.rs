use mast_core::*;
use mast_mcp::*;

#[tokio::test]
async fn default_jit_hook_denies_without_a_coordinator() {
    let fixture = Fixture::new().await;
    let result = RejectAskJitHook
        .handle_ask(JitCallContext {
            grant: fixture.grant,
            agent: fixture.agent,
            service: fixture.service,
            vault: fixture.vault,
            capability: "review".into(),
            call_hash: vec![],
            sanitized_args: serde_json::json!({}),
            vault_locked: false,
        })
        .await
        .unwrap();
    assert!(matches!(
        result,
        JitResolution::Denied { reason, cooldown_until: None }
            if reason == "human approval required (JIT coordinator not enabled)"
    ));
}

use std::collections::HashMap;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Form, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use futures::{StreamExt, future::join_all, stream};
use http::header::{AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use mast_crypto::{Key256, VaultKeyRing, generate_agent_token, verify_audit_chain};
use mast_store::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use url::Url;

struct Fixture {
    mock: Arc<MockUpstream>,
    _server: Server,
    store: Arc<SqliteStore>,
    keyring: Arc<VaultKeyRing>,
    oauth: Arc<OAuthManager<SqliteStore>>,
    gateway: McpGateway<SqliteStore>,
    user: User,
    vault: Vault,
    service: Service,
    agent: Agent,
    grant: Grant,
    token: SecretString,
    hook: Arc<TestHook>,
}

impl Fixture {
    async fn new() -> Self {
        let (mock, server) = MockUpstream::start().await;
        let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
        let keyring = Arc::new(VaultKeyRing::new());
        let oauth = Arc::new(OAuthManager::new(store.clone(), keyring.clone()).unwrap());
        let hook = Arc::new(TestHook::default());
        let gateway = McpGateway::new(store.clone(), keyring.clone(), oauth.clone(), hook.clone());
        let now = now_ms();
        let user = User {
            id: UserId::new(),
            username: "test-user".into(),
            display_name: "Test User".into(),
            email: None,
            password_hash: None,
            role: UserRole::Admin,
            disabled_at: None,
            created_at: now,
            updated_at: now,
        };
        store.create_user(&user).await.unwrap();
        let vault = Vault {
            id: VaultId::new(),
            owner_user_id: user.id.clone(),
            slug: "test-vault".into(),
            display_name: "Test Vault".into(),
            lock_policy: VaultLockPolicy::RamLocked,
            auto_lock_seconds: None,
            kek_version: 1,
            created_at: now,
            updated_at: now,
        };
        store.create_vault(&vault).await.unwrap();
        keyring.unlock(
            vault.id.clone(),
            Key256::generate(),
            vault.lock_policy,
            None,
        );
        let service = Service {
            id: ServiceId::new(),
            vault_id: vault.id.clone(),
            slug: "test-service".into(),
            display_name: "Test Service".into(),
            service_kind: ServiceKind::McpRemote,
            upstream_url: Some(format!("{}/mcp", mock.base)),
            mcp_transport: Some(McpTransport::StreamableHttp),
            auth_mode: AuthMode::Oauth21,
            config_json: "{}".into(),
            audit_redaction_mode: AuditRedactionMode::KeysOnly,
            discovered_tools_json: None,
            tools_synced_at: None,
            enabled: true,
            created_at: now,
            updated_at: now,
        };
        store.create_service(&service).await.unwrap();
        let (agent, token) = create_agent(&store, &user, "first").await;
        let grant = grant_for(&store, &user, &agent, &service).await;
        Self {
            mock,
            _server: server,
            store,
            keyring,
            oauth,
            gateway,
            user,
            vault,
            service,
            agent,
            grant,
            token,
            hook,
        }
    }

    fn request(&self, method: Method, body: Value) -> McpHttpRequest {
        self.request_for(method, body, &self.service, &self.token)
    }

    fn request_for(
        &self,
        method: Method,
        body: Value,
        service: &Service,
        token: &SecretString,
    ) -> McpHttpRequest {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            format!("Bearer {}", token.expose_secret()).parse().unwrap(),
        );
        McpHttpRequest {
            method,
            headers,
            body: body.to_string().into(),
            service_id: service.id.clone(),
            endpoint_path: format!("/mcp/{}/{}", self.vault.slug, service.slug),
            now_ms: now_ms(),
        }
    }

    async fn seed_tokens(
        &self,
        service: &Service,
        access: &str,
        refresh: Option<&str>,
        expires: i64,
    ) -> CredentialId {
        let timestamp = now_ms();
        self.oauth
            .store_credential(
                service,
                CredentialKind::Oauth21Client,
                &OAuth21ClientSecretPayload {
                    client_id: "static-client".into(),
                    client_secret: Some("configured-secret".into()),
                    authorization_endpoint: format!("{}/authorize", self.mock.base),
                    token_endpoint: format!("{}/token", self.mock.base),
                    issuer: Some(format!("{}/issuer", self.mock.base)),
                    scopes: vec!["tools".into()],
                },
                None,
                timestamp,
            )
            .await
            .unwrap();
        self.oauth
            .store_credential(
                service,
                CredentialKind::Oauth21Tokens,
                &OAuth21TokenPayload {
                    access_token: access.into(),
                    refresh_token: refresh.map(str::to_owned),
                    token_type: "Bearer".into(),
                    scope: Some("tools".into()),
                    expires_at_ms: Some(expires),
                },
                Some(expires),
                timestamp,
            )
            .await
            .unwrap()
            .id
    }
}

async fn create_agent(store: &SqliteStore, user: &User, slug: &str) -> (Agent, SecretString) {
    let now = now_ms();
    let agent = Agent {
        id: AgentId::new(),
        owner_user_id: user.id.clone(),
        slug: slug.into(),
        display_name: slug.into(),
        description: String::new(),
        disabled_at: None,
        created_at: now,
        updated_at: now,
    };
    store.create_agent(&agent).await.unwrap();
    let generated = generate_agent_token();
    store
        .create_agent_token(&AgentToken {
            id: AgentTokenId::new(),
            agent_id: agent.id.clone(),
            label: "mock".into(),
            token_prefix: generated.prefix,
            token_hash: generated.hash,
            expires_at: None,
            revoked_at: None,
            last_used_at: None,
            created_at: now,
        })
        .await
        .unwrap();
    (agent, generated.plaintext)
}

async fn grant_for(store: &SqliteStore, user: &User, agent: &Agent, service: &Service) -> Grant {
    let now = now_ms();
    let grant = Grant {
        id: GrantId::new(),
        agent_id: agent.id.clone(),
        service_id: service.id.clone(),
        granted_by_user_id: user.id.clone(),
        unknown_tool_action: UnknownToolAction::Deny,
        max_pending_approvals: 2,
        deny_cooldown_seconds: 0,
        revoked_at: None,
        expires_at: None,
        created_at: now,
        updated_at: now,
    };
    store.create_grant(&grant).await.unwrap();
    let rules: Vec<_> = [
        ("read", PolicyEffect::Allow),
        ("review", PolicyEffect::Ask),
        ("write", PolicyEffect::Deny),
    ]
    .into_iter()
    .map(|(capability, effect)| PolicyRule {
        id: PolicyRuleId::new(),
        grant_id: grant.id.clone(),
        capability: capability.into(),
        effect,
        constraints_json: "{}".into(),
        priority: 0,
        created_at: now,
        updated_at: now,
    })
    .collect();
    store.replace_policy_rules(&grant.id, &rules).await.unwrap();
    grant
}

#[derive(Default)]
struct TestHook {
    calls: Mutex<Vec<JitCallContext>>,
    approve: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl JitApprovalHook for TestHook {
    async fn handle_ask(&self, ctx: JitCallContext) -> MastResult<JitResolution> {
        self.calls.lock().await.push(ctx);
        let approval_id = ApprovalRequestId::from_string("approval-from-hook");
        Ok(if self.approve.load(Ordering::SeqCst) {
            JitResolution::Approved {
                approval_id,
                lease_id: None,
            }
        } else {
            JitResolution::Pending {
                approval_id,
                review_path: "/approvals/approval-from-hook".into(),
                expires_at: 12345,
                retry_hint: "retry after approval".into(),
            }
        })
    }
}

struct Server(tokio::task::JoinHandle<()>);

impl Drop for Server {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct MockUpstream {
    base: String,
    next_session: AtomicUsize,
    refreshes: AtomicUsize,
    calls: AtomicUsize,
    sessions: Mutex<HashMap<String, String>>,
    legacy: Mutex<HashMap<String, mpsc::Sender<Bytes>>>,
    registrations: Mutex<HashMap<String, String>>,
    codes: Mutex<HashMap<String, EnrollmentCode>>,
}

struct EnrollmentCode {
    challenge: String,
    redirect: String,
    client: String,
}

impl MockUpstream {
    async fn start() -> (Arc<Self>, Server) {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let state = Arc::new(Self {
            base: format!("http://{}", listener.local_addr().unwrap()),
            next_session: AtomicUsize::new(0),
            refreshes: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
            sessions: Mutex::default(),
            legacy: Mutex::default(),
            registrations: Mutex::default(),
            codes: Mutex::default(),
        });
        let app = Router::new()
            .route("/mcp", any(mcp_upstream))
            .route("/fallback", get(resource_challenge))
            .route("/resource-info", get(fallback_resource))
            .route(
                "/.well-known/oauth-protected-resource/mcp",
                get(resource_metadata),
            )
            .route(
                "/.well-known/oauth-authorization-server/issuer",
                get(authorization_metadata),
            )
            .route(
                "/oidc/.well-known/openid-configuration",
                get(openid_metadata),
            )
            .route("/register", post(register_client))
            .route("/token", post(exchange_token))
            .route("/sse", get(legacy_connect))
            .route("/messages", post(legacy_message))
            .with_state(state.clone());
        let server = Server(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        (state, server)
    }

    fn session_id(&self) -> String {
        format!(
            "upstream-{}",
            self.next_session.fetch_add(1, Ordering::SeqCst)
        )
    }
}

fn upstream_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

async fn mcp_upstream(
    State(state): State<Arc<MockUpstream>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let token = match (upstream_token(&headers), headers.get("x-mock-api-key")) {
        (
            Some(
                token @ ("primary-access" | "secondary-access" | "rotated-access"
                | "enrolled-access"),
            ),
            None,
        ) => token,
        (None, Some(value)) if value == "static-header-key" => "header",
        _ => return StatusCode::UNAUTHORIZED.into_response(),
    };
    let upstream_session = headers
        .get("mcp-session-id")
        .and_then(|value| value.to_str().ok());
    if let Some(session) = upstream_session
        && state.sessions.lock().await.get(session).map(String::as_str) != Some(token)
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    if method == Method::DELETE {
        if let Some(session) = upstream_session {
            state.sessions.lock().await.remove(session);
        }
        return StatusCode::NO_CONTENT.into_response();
    }
    if method == Method::GET {
        return sse_body(Body::from_stream(
            stream::once(async {
                Ok::<_, std::io::Error>(Bytes::from_static(
                    b"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n\n",
                ))
            })
            .chain(stream::pending()),
        ));
    }
    let rpc: Value = serde_json::from_slice(&body).unwrap();
    let response = match rpc["method"].as_str().unwrap() {
        "initialize" => {
            let session = state.session_id();
            state
                .sessions
                .lock()
                .await
                .insert(session.clone(), token.to_owned());
            let mut response = Json(result(
                &rpc,
                json!({"protocolVersion":"2025-03-26","capabilities":{"tools":{}}}),
            ))
            .into_response();
            response
                .headers_mut()
                .insert("mcp-session-id", session.parse().unwrap());
            return response;
        }
        "tools/list" => {
            let value = result(&rpc, json!({"tools": tools()}));
            return sse_body(Body::from_stream(
                stream::once(async move {
                    Ok::<_, std::io::Error>(Bytes::from(format!(
                        ": catalog\r\n\r\ndata: {value}\r\n\r\n"
                    )))
                })
                .chain(stream::pending()),
            ));
        }
        "notifications/initialized" => return StatusCode::ACCEPTED.into_response(),
        "tools/call" => {
            state.calls.fetch_add(1, Ordering::SeqCst);
            result(
                &rpc,
                json!({"content":[{"type":"text","text":"upstream executed"}],
                    "account": match token { "secondary-access" => "secondary", "header" => "header", _ => "primary" },
                    "session": upstream_session,
                }),
            )
        }
        _ => result(&rpc, json!({})),
    };
    Json(response).into_response()
}

fn sse_body(body: Body) -> Response {
    ([(CONTENT_TYPE, "text/event-stream")], body).into_response()
}

fn result(request: &Value, value: Value) -> Value {
    json!({"jsonrpc":"2.0","id": request["id"],"result":value})
}

fn tools() -> Value {
    json!([
        {"name":"read","description":"Read","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},
        {"name":"review","description":"Review","inputSchema":{"type":"object"}},
        {"name":"write","description":"Write","inputSchema":{"type":"object"}},
        {"name":"unconfigured","inputSchema":{"type":"object"}}
    ])
}

async fn resource_metadata(State(state): State<Arc<MockUpstream>>) -> Json<Value> {
    Json(
        json!({"resource":format!("{}/mcp", state.base), "authorization_servers":[format!("{}/issuer", state.base)]}),
    )
}

async fn resource_challenge(State(state): State<Arc<MockUpstream>>) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(
            WWW_AUTHENTICATE,
            format!("Bearer resource_metadata=\"{}/resource-info\"", state.base),
        )],
    )
        .into_response()
}

async fn fallback_resource(State(state): State<Arc<MockUpstream>>) -> Json<Value> {
    Json(
        json!({"resource":format!("{}/fallback", state.base), "authorization_servers":[format!("{}/oidc", state.base)]}),
    )
}

async fn authorization_metadata(State(state): State<Arc<MockUpstream>>) -> Json<Value> {
    Json(provider_metadata(&state, "issuer"))
}

async fn openid_metadata(State(state): State<Arc<MockUpstream>>) -> Json<Value> {
    Json(provider_metadata(&state, "oidc"))
}

fn provider_metadata(state: &MockUpstream, path: &str) -> Value {
    json!({
        "issuer":format!("{}/{path}", state.base),
        "authorization_endpoint":format!("{}/authorize", state.base),
        "token_endpoint":format!("{}/token", state.base),
        "registration_endpoint":format!("{}/register", state.base),
        "code_challenge_methods_supported":["S256"],
        "token_endpoint_auth_methods_supported":["none"],
    })
}

async fn register_client(
    State(state): State<Arc<MockUpstream>>,
    Json(body): Json<Value>,
) -> Response {
    assert_eq!(body["token_endpoint_auth_method"], "none");
    assert_eq!(
        body["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    let mut registrations = state.registrations.lock().await;
    let client = format!("dcr-{}", registrations.len());
    registrations.insert(
        client.clone(),
        body["redirect_uris"][0].as_str().unwrap().to_owned(),
    );
    (
        StatusCode::CREATED,
        Json(json!({"client_id":client,"token_endpoint_auth_method":"none"})),
    )
        .into_response()
}

async fn exchange_token(
    State(state): State<Arc<MockUpstream>>,
    Form(params): Form<HashMap<String, String>>,
) -> Response {
    match params.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            let Some(code) = state.codes.lock().await.remove(&params["code"]) else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(&params["code_verifier"]));
            assert_eq!(challenge, code.challenge);
            assert_eq!(params["client_id"], code.client);
            assert_eq!(params["redirect_uri"], code.redirect);
            assert!(!params.contains_key("client_secret"));
            Json(json!({"access_token":"enrolled-access","refresh_token":"dcr-refresh","token_type":"Bearer","expires_in":3600})).into_response()
        }
        Some("refresh_token") => {
            let count = state.refreshes.fetch_add(1, Ordering::SeqCst);
            match params["refresh_token"].as_str() {
                "initial-refresh" if count == 0 => {
                    assert_eq!(params["client_secret"], "configured-secret")
                }
                "rotated-refresh" if count == 1 => {
                    assert_eq!(params["client_secret"], "configured-secret")
                }
                "dcr-refresh" if count == 0 => {
                    assert!(
                        state
                            .registrations
                            .lock()
                            .await
                            .contains_key(&params["client_id"])
                    );
                    assert!(!params.contains_key("client_secret"));
                }
                _ => return StatusCode::UNAUTHORIZED.into_response(),
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            Json(json!({"access_token":"rotated-access","refresh_token":"rotated-refresh","token_type":"Bearer","expires_in":3600})).into_response()
        }
        _ => StatusCode::BAD_REQUEST.into_response(),
    }
}

async fn legacy_connect(State(state): State<Arc<MockUpstream>>, headers: HeaderMap) -> Response {
    assert_eq!(upstream_token(&headers), Some("primary-access"));
    let id = state.session_id();
    let (sender, receiver) = mpsc::channel(16);
    sender
        .send(Bytes::from_static(b"event: end"))
        .await
        .unwrap();
    sender
        .send(Bytes::from(format!(
            "point\r\ndata: /messages?session={id}\r"
        )))
        .await
        .unwrap();
    sender.send(Bytes::from_static(b"\n\r\n")).await.unwrap();
    state.legacy.lock().await.insert(id, sender);
    sse_body(Body::from_stream(
        ReceiverStream::new(receiver).map(Ok::<_, std::io::Error>),
    ))
}

async fn legacy_message(
    State(state): State<Arc<MockUpstream>>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    Json(rpc): Json<Value>,
) -> Response {
    assert_eq!(upstream_token(&headers), Some("primary-access"));
    let Some(sender) = state.legacy.lock().await.get(&query["session"]).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let value = match rpc["method"].as_str().unwrap() {
        "initialize" => result(
            &rpc,
            json!({"protocolVersion":"2024-11-05","capabilities":{"tools":{}}}),
        ),
        "notifications/initialized" => return StatusCode::ACCEPTED.into_response(),
        "tools/list" => result(&rpc, json!({"tools":tools()})),
        "tools/call" => {
            state.calls.fetch_add(1, Ordering::SeqCst);
            result(
                &rpc,
                json!({"content":[{"type":"text","text":"legacy executed"}]}),
            )
        }
        _ => panic!("Unexpected legacy method"),
    };
    sender
        .send(Bytes::from(format!("event: message\ndata: {value}\n\n")))
        .await
        .unwrap();
    StatusCode::ACCEPTED.into_response()
}

fn rpc(id: u32, method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
}

fn tool_call(name: &str) -> Value {
    rpc(
        3,
        "tools/call",
        json!({"name":name,"arguments":{"password":"mock-input"}}),
    )
}

async fn json_body(response: McpHttpResponse) -> Value {
    assert_eq!(response.status, StatusCode::OK);
    let bytes = match response.body {
        McpResponseBody::Bytes(bytes) => bytes.to_vec(),
        McpResponseBody::Stream(mut stream) => {
            let mut result = Vec::new();
            while let Some(chunk) = stream.next().await {
                result.extend_from_slice(&chunk.unwrap());
            }
            result
        }
    };
    serde_json::from_slice(&bytes).unwrap()
}

async fn next_event(body: &mut McpResponseBody) -> String {
    let McpResponseBody::Stream(stream) = body else {
        panic!("Expected streaming response")
    };
    let bytes = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn with_session(mut req: McpHttpRequest, session: &HeaderValue) -> McpHttpRequest {
    req.headers.insert("mcp-session-id", session.clone());
    req
}

fn assert_filtered(value: &Value) {
    let tools = value["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[0]["name"], "read");
    assert_eq!(tools[0]["description"], "Read");
    assert_eq!(tools[0]["annotations"]["readOnlyHint"], true);
    assert_eq!(tools[1]["name"], "review");
    assert_eq!(
        tools[1]["description"],
        "Review [Requires human approval via MAST]"
    );
}

#[tokio::test]
async fn streamable_http_filters_and_brokers_calls_with_jit_and_audit() {
    let fixture = Fixture::new().await;
    let credential = fixture
        .seed_tokens(&fixture.service, "primary-access", None, now_ms() + 90_000)
        .await;
    let catalog = fixture
        .gateway
        .sync_service_tools(&fixture.service, now_ms())
        .await
        .unwrap();
    assert_eq!(catalog.len(), 4);
    let cached = fixture
        .store
        .get_service_by_id(&fixture.service.id)
        .await
        .unwrap()
        .unwrap();
    let cached: Vec<DiscoveredTool> =
        serde_json::from_str(&cached.discovered_tools_json.unwrap()).unwrap();
    assert_eq!(cached[2].name, "write");

    let initialized = fixture
        .gateway
        .handle_streamable_http(fixture.request(Method::POST, rpc(1, "initialize", json!({}))))
        .await
        .unwrap();
    let session = initialized.headers["mcp-session-id"].clone();
    assert!(!session.to_str().unwrap().starts_with("upstream-"));
    assert_eq!(
        json_body(initialized).await["result"]["protocolVersion"],
        "2025-03-26"
    );
    let list = fixture
        .gateway
        .handle_streamable_http(with_session(
            fixture.request(Method::POST, rpc(2, "tools/list", json!({}))),
            &session,
        ))
        .await
        .unwrap();
    assert_filtered(&json_body(list).await);
    for (tool, expected) in [
        ("read", None),
        ("write", Some("policy_denied")),
        ("review", Some("pending_approval")),
    ] {
        let response = fixture
            .gateway
            .handle_streamable_http(with_session(
                fixture.request(Method::POST, tool_call(tool)),
                &session,
            ))
            .await
            .unwrap();
        let response = json_body(response).await;
        assert_eq!(response["id"], 3);
        if let Some(expected) = expected {
            assert_eq!(response["result"]["isError"], true);
            assert_eq!(
                response["result"]["structuredContent"]["mast_error"],
                expected
            );
            if tool == "review" {
                assert_eq!(
                    response["result"]["structuredContent"]["approval_id"],
                    "approval-from-hook"
                );
                assert_eq!(response["result"]["structuredContent"]["expires_at"], 12345);
            }
        } else {
            assert_eq!(response["result"]["account"], "primary");
            assert!(
                response["result"]["session"]
                    .as_str()
                    .unwrap()
                    .starts_with("upstream-")
            );
        }
    }
    assert_eq!(fixture.mock.calls.load(Ordering::SeqCst), 1);
    {
        let calls = fixture.hook.calls.lock().await;
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].capability, "review");
        assert!(!calls[0].sanitized_args.to_string().contains("mock-input"));
        assert_eq!(
            calls[0].call_hash,
            compute_call_hash(
                fixture.agent.id.as_str(),
                fixture.service.id.as_str(),
                "review",
                &json!({"password":"mock-input"}),
            )
        );
    }
    fixture.hook.approve.store(true, Ordering::SeqCst);
    let approved = fixture
        .gateway
        .handle_streamable_http(with_session(
            fixture.request(Method::POST, tool_call("review")),
            &session,
        ))
        .await
        .unwrap();
    assert_eq!(json_body(approved).await["result"]["account"], "primary");

    let mut get = fixture
        .gateway
        .handle_streamable_http(with_session(
            fixture.request(Method::GET, Value::Null),
            &session,
        ))
        .await
        .unwrap();
    assert!(
        next_event(&mut get.body)
            .await
            .contains("notifications/message")
    );
    assert_eq!(get.headers["mcp-session-id"], session);
    drop(get);
    let terminated = fixture
        .gateway
        .handle_streamable_http(with_session(
            fixture.request(Method::DELETE, Value::Null),
            &session,
        ))
        .await
        .unwrap();
    assert_eq!(terminated.status, StatusCode::NO_CONTENT);
    assert!(matches!(
        fixture
            .gateway
            .handle_streamable_http(with_session(
                fixture.request(Method::GET, Value::Null),
                &session,
            ))
            .await,
        Err(MastError::NotFound(_))
    ));

    let events = fixture.store.list_all_audit_events_ordered().await.unwrap();
    assert!(verify_audit_chain(&events).valid);
    assert_eq!(events.len(), 5);
    assert_eq!(events[0].event_type, "mcp.tools_list");
    assert_eq!(events[1].credential_id.as_ref(), Some(&credential));
    assert_eq!(events[2].decision, AuditDecision::Deny);
    assert_eq!(events[3].decision, AuditDecision::Ask);
    assert_eq!(events[4].decision, AuditDecision::Allow);
    assert!(!format!("{events:?}").contains("mock-input"));
}

#[tokio::test]
async fn legacy_sse_rewrites_endpoint_and_filters_list_responses_on_the_stream() {
    let mut fixture = Fixture::new().await;
    fixture.service.upstream_url = Some(format!("{}/sse", fixture.mock.base));
    fixture.service.mcp_transport = Some(McpTransport::LegacySse);
    fixture
        .store
        .update_service(&fixture.service)
        .await
        .unwrap();
    fixture
        .seed_tokens(&fixture.service, "primary-access", None, now_ms() + 90_000)
        .await;
    let tools = fixture
        .gateway
        .sync_service_tools(&fixture.service, now_ms())
        .await
        .unwrap();
    assert_eq!(tools.len(), 4);
    let mut stream = fixture
        .gateway
        .handle_legacy_sse_connect(fixture.request(Method::GET, Value::Null))
        .await
        .unwrap();
    let endpoint = next_event(&mut stream.body).await;
    assert!(
        endpoint
            .starts_with("event: endpoint\ndata: /mcp/test-vault/test-service/messages?session=")
    );
    assert!(!endpoint.contains("upstream-"));
    let session = endpoint.trim().split_once("session=").unwrap().1;
    let list = fixture
        .gateway
        .handle_legacy_sse_message(
            fixture.request(Method::POST, rpc(2, "tools/list", json!({}))),
            session,
        )
        .await
        .unwrap();
    assert_eq!(list.status, StatusCode::ACCEPTED);
    let data = next_event(&mut stream.body).await;
    let data = data
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .unwrap();
    assert_filtered(&serde_json::from_str(data).unwrap());
    let denied = fixture
        .gateway
        .handle_legacy_sse_message(fixture.request(Method::POST, tool_call("write")), session)
        .await
        .unwrap();
    assert_eq!(
        json_body(denied).await["result"]["structuredContent"]["mast_error"],
        "policy_denied"
    );
    let allowed = fixture
        .gateway
        .handle_legacy_sse_message(fixture.request(Method::POST, tool_call("read")), session)
        .await
        .unwrap();
    assert_eq!(allowed.status, StatusCode::ACCEPTED);
    assert!(
        next_event(&mut stream.body)
            .await
            .contains("legacy executed")
    );
    let (agent, token) = create_agent(&fixture.store, &fixture.user, "second").await;
    grant_for(&fixture.store, &fixture.user, &agent, &fixture.service).await;
    let cross_agent =
        fixture.request_for(Method::POST, tool_call("read"), &fixture.service, &token);
    assert!(matches!(
        fixture
            .gateway
            .handle_legacy_sse_message(cross_agent, session)
            .await,
        Err(MastError::NotFound(_))
    ));
    assert_eq!(fixture.mock.calls.load(Ordering::SeqCst), 1);
    drop(stream);
    assert!(matches!(
        fixture
            .gateway
            .handle_legacy_sse_message(fixture.request(Method::POST, tool_call("read")), session,)
            .await,
        Err(MastError::NotFound(_))
    ));
}

#[tokio::test]
async fn oauth_dcr_pkce_and_issuer_validation_work_in_both_callback_modes() {
    let mut fixture = Fixture::new().await;
    for (mode, custom, redirect) in [
        (
            OAuthCallbackMode::ServerCallback,
            None,
            "https://mast.example/oauth/callback",
        ),
        (
            OAuthCallbackMode::PasteRedirect,
            Some("http://127.0.0.1:4545/callback"),
            "http://127.0.0.1:4545/callback",
        ),
    ] {
        if matches!(mode, OAuthCallbackMode::PasteRedirect) {
            fixture.service.upstream_url = Some(format!("{}/fallback", fixture.mock.base));
            fixture
                .store
                .update_service(&fixture.service)
                .await
                .unwrap();
        }
        let scopes = vec!["tools".into()];
        let start = fixture
            .oauth
            .start_oauth_flow(
                &fixture.service,
                &fixture.user.id,
                mode,
                "https://mast.example",
                custom,
                &scopes,
            )
            .await
            .unwrap();
        assert_eq!(start.redirect_uri, redirect);
        let url = Url::parse(&start.authorize_url).unwrap();
        let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["scope"], "tools");
        assert_eq!(query["state"], start.state);
        assert_eq!(
            query["resource"],
            fixture.service.upstream_url.as_deref().unwrap()
        );
        let client = &query["client_id"];
        assert_eq!(fixture.mock.registrations.lock().await[client], redirect);
        assert_eq!(query["code_challenge"].len(), 43);
        fixture.mock.codes.lock().await.insert(
            "issued-code".into(),
            EnrollmentCode {
                challenge: query["code_challenge"].clone(),
                redirect: redirect.into(),
                client: client.clone(),
            },
        );

        let issuer_path = if matches!(mode, OAuthCallbackMode::ServerCallback) {
            "issuer"
        } else {
            "oidc"
        };
        let issuer = format!("{}/{issuer_path}", fixture.mock.base);
        let mut pasted = Url::parse(redirect).unwrap();
        pasted
            .query_pairs_mut()
            .append_pair("code", "issued-code")
            .append_pair("state", &start.state)
            .append_pair("iss", &issuer);
        assert!(matches!(
            fixture
                .oauth
                .complete_paste_redirect("different-state", pasted.as_str(), now_ms())
                .await,
            Err(MastError::Unauthorized(_))
        ));
        let completed = match mode {
            OAuthCallbackMode::ServerCallback => {
                fixture
                    .oauth
                    .complete_oauth_callback(&start.state, "issued-code", Some(&issuer), now_ms())
                    .await
            }
            OAuthCallbackMode::PasteRedirect => {
                fixture
                    .oauth
                    .complete_paste_redirect(&start.state, pasted.as_str(), now_ms())
                    .await
            }
        }
        .unwrap();
        assert_eq!(completed.service.id, fixture.service.id);
        let auth = fixture
            .oauth
            .get_valid_upstream_auth_header(&fixture.service, now_ms())
            .await
            .unwrap();
        assert_eq!(auth.header.unwrap().1, "Bearer enrolled-access");
        assert!(matches!(
            fixture
                .oauth
                .complete_oauth_callback(&start.state, "issued-code", Some(&issuer), now_ms())
                .await,
            Err(MastError::Unauthorized(_))
        ));
    }
    assert_eq!(fixture.mock.registrations.lock().await.len(), 2);
    let refresh = fixture
        .oauth
        .get_valid_upstream_auth_header(&fixture.service, now_ms() + 4_000_000)
        .await
        .unwrap();
    assert_eq!(refresh.header.unwrap().1, "Bearer rotated-access");

    let rejected = fixture
        .oauth
        .start_oauth_flow(
            &fixture.service,
            &fixture.user.id,
            OAuthCallbackMode::PasteRedirect,
            "",
            None,
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rejected.redirect_uri, "http://127.0.0.1:0/callback");
    assert!(matches!(
        fixture
            .oauth
            .complete_oauth_callback(
                &rejected.state,
                "unused",
                Some("https://wrong.example"),
                now_ms()
            )
            .await,
        Err(MastError::Unauthorized(_))
    ));
}

#[tokio::test]
async fn ten_concurrent_calls_rotate_refresh_token_once() {
    let fixture = Fixture::new().await;
    let credential = fixture
        .seed_tokens(
            &fixture.service,
            "expired-access",
            Some("initial-refresh"),
            now_ms() - 1_000,
        )
        .await;
    let calls = (0..10).map(|_| async {
        let result = fixture
            .gateway
            .handle_streamable_http(fixture.request(Method::POST, tool_call("read")))
            .await
            .unwrap();
        assert_eq!(json_body(result).await["result"]["account"], "primary");
    });
    join_all(calls).await;
    assert_eq!(fixture.mock.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.mock.calls.load(Ordering::SeqCst), 10);
    let refreshed = fixture
        .oauth
        .get_valid_upstream_auth_header(&fixture.service, now_ms() + 4_000_000)
        .await
        .unwrap();
    assert_eq!(refreshed.credential_id, Some(credential));
    assert_eq!(fixture.mock.refreshes.load(Ordering::SeqCst), 2);
    let chain = fixture.store.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(chain.len(), 10);
    assert!(verify_audit_chain(&chain).valid);
}

#[tokio::test]
async fn upstream_401_coalesces_forced_refreshes_already_in_flight() {
    let fixture = Fixture::new().await;
    fixture
        .seed_tokens(
            &fixture.service,
            "rejected-access",
            Some("initial-refresh"),
            now_ms() + 3_000_000,
        )
        .await;
    join_all((0..10).map(|_| async {
        let response = fixture
            .gateway
            .handle_streamable_http(fixture.request(Method::POST, tool_call("read")))
            .await
            .unwrap();
        assert_eq!(json_body(response).await["result"]["account"], "primary");
    }))
    .await;
    assert_eq!(fixture.mock.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.mock.calls.load(Ordering::SeqCst), 10);
}

#[tokio::test]
async fn services_and_agents_cannot_share_mcp_sessions_even_at_the_same_upstream() {
    let fixture = Fixture::new().await;
    let mut second = fixture.service.clone();
    second.id = ServiceId::new();
    second.slug = "second-service".into();
    fixture.store.create_service(&second).await.unwrap();
    grant_for(&fixture.store, &fixture.user, &fixture.agent, &second).await;
    fixture
        .seed_tokens(&fixture.service, "primary-access", None, now_ms() + 90_000)
        .await;
    fixture
        .seed_tokens(&second, "secondary-access", None, now_ms() + 90_000)
        .await;
    let mut downstream = Vec::new();
    let mut upstream = Vec::new();
    for (service, account) in [(&fixture.service, "primary"), (&second, "secondary")] {
        let init = fixture
            .gateway
            .handle_streamable_http(fixture.request_for(
                Method::POST,
                rpc(1, "initialize", json!({})),
                service,
                &fixture.token,
            ))
            .await
            .unwrap();
        let session = init.headers["mcp-session-id"].clone();
        let response = fixture
            .gateway
            .handle_streamable_http(with_session(
                fixture.request_for(Method::POST, tool_call("read"), service, &fixture.token),
                &session,
            ))
            .await
            .unwrap();
        let value = json_body(response).await;
        assert_eq!(value["result"]["account"], account);
        upstream.push(value["result"]["session"].as_str().unwrap().to_owned());
        downstream.push(session);
    }
    assert_ne!(downstream[0], downstream[1]);
    assert_ne!(upstream[0], upstream[1]);
    let cross_service = with_session(
        fixture.request_for(Method::POST, tool_call("read"), &second, &fixture.token),
        &downstream[0],
    );
    assert!(matches!(
        fixture.gateway.handle_streamable_http(cross_service).await,
        Err(MastError::NotFound(_))
    ));
    let (agent, token) = create_agent(&fixture.store, &fixture.user, "second").await;
    grant_for(&fixture.store, &fixture.user, &agent, &fixture.service).await;
    let cross_agent = with_session(
        fixture.request_for(Method::POST, tool_call("read"), &fixture.service, &token),
        &downstream[0],
    );
    assert!(matches!(
        fixture.gateway.handle_streamable_http(cross_agent).await,
        Err(MastError::NotFound(_))
    ));
    let raw_upstream = with_session(
        fixture.request(Method::POST, tool_call("read")),
        &upstream[0].parse().unwrap(),
    );
    assert!(matches!(
        fixture.gateway.handle_streamable_http(raw_upstream).await,
        Err(MastError::NotFound(_))
    ));
    assert_eq!(fixture.mock.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn absent_and_revoked_grants_and_locked_vaults_fail_closed() {
    let mut fixture = Fixture::new().await;
    fixture
        .seed_tokens(&fixture.service, "primary-access", None, now_ms() + 90_000)
        .await;
    let mut unauthenticated = fixture.request(Method::POST, tool_call("read"));
    unauthenticated.headers.remove(AUTHORIZATION);
    assert!(matches!(
        fixture
            .gateway
            .handle_streamable_http(unauthenticated)
            .await,
        Err(MastError::Unauthorized(_))
    ));
    let (_, token) = create_agent(&fixture.store, &fixture.user, "no-grant").await;
    assert!(matches!(
        fixture
            .gateway
            .handle_streamable_http(fixture.request_for(
                Method::GET,
                Value::Null,
                &fixture.service,
                &token
            ),)
            .await,
        Err(MastError::Forbidden(_))
    ));
    assert!(fixture.keyring.lock(&fixture.vault.id));
    let locked = fixture
        .gateway
        .handle_streamable_http(fixture.request(Method::POST, tool_call("read")))
        .await
        .unwrap();
    assert_eq!(
        json_body(locked).await["result"]["structuredContent"]["mast_error"],
        "vault_locked"
    );
    fixture.grant.revoked_at = Some(now_ms());
    fixture.store.update_grant(&fixture.grant).await.unwrap();
    assert!(matches!(
        fixture
            .gateway
            .handle_streamable_http(fixture.request(Method::POST, rpc(1, "initialize", json!({}))),)
            .await,
        Err(MastError::Forbidden(_))
    ));
    let events = fixture.store.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].decision, AuditDecision::Deny);
    assert_eq!(events[0].reason, "Vault locked");
    assert!(verify_audit_chain(&events).valid);
    assert_eq!(fixture.mock.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn only_one_retry_can_execute_with_an_exact_call_lease() {
    let fixture = Fixture::new().await;
    fixture
        .seed_tokens(&fixture.service, "primary-access", None, now_ms() + 90_000)
        .await;
    let now = now_ms();
    let capability = "review";
    let call = tool_call(capability);
    let call_hash = compute_call_hash(
        fixture.agent.id.as_str(),
        fixture.service.id.as_str(),
        capability,
        &call["params"]["arguments"],
    );
    let approval = ApprovalRequest {
        id: ApprovalRequestId::new(),
        grant_id: fixture.grant.id.clone(),
        agent_id: fixture.agent.id.clone(),
        service_id: fixture.service.id.clone(),
        approver_user_id: fixture.user.id.clone(),
        capability: capability.into(),
        call_hash: call_hash.clone(),
        sanitized_args_json: "{}".into(),
        status: ApprovalStatus::Approved,
        decision_scope: Some(DecisionScope::Once),
        decided_by_user_id: Some(fixture.user.id.clone()),
        decided_at: Some(now),
        consumed_at: None,
        expires_at: now + 60_000,
        created_at: now,
    };
    fixture
        .store
        .create_approval_request(&approval)
        .await
        .unwrap();
    let lease = EphemeralLease {
        id: LeaseId::new(),
        approval_request_id: approval.id.clone(),
        grant_id: fixture.grant.id.clone(),
        capability: capability.into(),
        call_hash: Some(call_hash),
        remaining_uses: Some(1),
        expires_at: now + 60_000,
        revoked_at: None,
        created_at: now,
    };
    fixture.store.create_lease(&lease).await.unwrap();

    let calls = (0..2).map(|_| async {
        let response = fixture
            .gateway
            .handle_streamable_http(fixture.request(Method::POST, call.clone()))
            .await
            .unwrap();
        json_body(response).await
    });
    let results = join_all(calls).await;
    assert_eq!(fixture.mock.calls.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.hook.calls.lock().await.len(), 1);
    assert_eq!(
        results
            .iter()
            .filter(
                |result| result["result"]["structuredContent"]["mast_error"] == "pending_approval"
            )
            .count(),
        1
    );
    let consumed = fixture
        .store
        .get_approval_request(&approval.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(consumed.status, ApprovalStatus::Consumed);
    let events = fixture.store.list_all_audit_events_ordered().await.unwrap();
    assert!(verify_audit_chain(&events).valid);
    let allow = events
        .iter()
        .find(|event| event.decision == AuditDecision::Allow)
        .unwrap();
    let metadata: Value = serde_json::from_str(&allow.sanitized_meta_json).unwrap();
    assert_eq!(metadata["lease_id"], lease.id.as_str());
}

#[tokio::test]
async fn configured_static_auth_and_credential_free_services_broker_only_their_own_headers() {
    let mut fixture = Fixture::new().await;
    for (mode, name, value) in [
        (AuthMode::StaticBearer, None, "primary-access"),
        (
            AuthMode::StaticHeader,
            Some("x-mock-api-key"),
            "static-header-key",
        ),
        (AuthMode::None, None, ""),
    ] {
        fixture.service.auth_mode = mode;
        fixture
            .store
            .update_service(&fixture.service)
            .await
            .unwrap();
        if mode != AuthMode::None {
            fixture
                .oauth
                .store_credential(
                    &fixture.service,
                    CredentialKind::StaticSecret,
                    &StaticSecretPayload {
                        header_name: name.map(str::to_owned),
                        value: value.into(),
                    },
                    None,
                    now_ms(),
                )
                .await
                .unwrap();
        }
        let mut req = fixture.request(Method::POST, tool_call("read"));
        req.headers.insert(
            "x-mock-api-key",
            HeaderValue::from_static("downstream-injected"),
        );
        let response = fixture.gateway.handle_streamable_http(req).await.unwrap();
        match mode {
            AuthMode::StaticBearer => {
                assert_eq!(json_body(response).await["result"]["account"], "primary")
            }
            AuthMode::StaticHeader => {
                assert_eq!(json_body(response).await["result"]["account"], "header")
            }
            AuthMode::None => assert_eq!(response.status, StatusCode::UNAUTHORIZED),
            _ => unreachable!(),
        }
    }
}
