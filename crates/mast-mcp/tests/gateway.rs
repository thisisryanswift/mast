mod common;

use common::{Server, TestHook, approve_once, create_agent, grant_for, json_body};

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
            args: CallArgs::new(serde_json::json!({})),
            summary_args: None,
            vault_locked: false,
            may_hold: true,
        })
        .await
        .unwrap();
    assert!(matches!(
        result,
        JitResolution::Denied { reason, cooldown_until: None, approval_id: None }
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
use mast_crypto::{Key256, VaultKeyRing, verify_audit_chain};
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
        let hook = TestHook::new(&store);
        let gateway = McpGateway::new(store.clone(), keyring.clone(), oauth.clone(), hook.clone());
        let now = now_ms();
        let user = User {
            id: UserId::new(),
            username: "test-user".into(),
            display_name: "Test User".into(),
            email: None,
            password_hash: None,
            role: UserRole::Admin,
            require_strong_auth: false,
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
            unmatched_host_policy: UnmatchedHostPolicy::Deny,
            created_at: now,
            updated_at: now,
        };
        store.create_vault(&vault).await.unwrap();
        keyring.unlock(&vault, Key256::generate());
        let service = Service {
            id: ServiceId::new(),
            vault_id: vault.id.clone(),
            slug: "test-service".into(),
            display_name: "Test Service".into(),
            service_kind: ServiceKind::McpRemote,
            upstream_url: Some(format!("{}/mcp", mock.base)),
            mcp_transport: Some(McpTransport::StreamableHttp),
            auth_mode: AuthMode::Oauth21,
            config_json: r#"{"allow_loopback":true}"#.into(),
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
                    basic_auth: false,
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

struct MockUpstream {
    base: String,
    next_session: AtomicUsize,
    refreshes: AtomicUsize,
    calls: AtomicUsize,
    sessions: Mutex<HashMap<String, String>>,
    legacy: Mutex<HashMap<String, mpsc::Sender<Bytes>>>,
    registrations: Mutex<HashMap<String, String>>,
    codes: Mutex<HashMap<String, EnrollmentCode>>,
    /// Members to set in the authorization server metadata; null removes one.
    metadata: std::sync::Mutex<Value>,
}

const CLIENT_METADATA_URL: &str = "https://mast.example/oauth/client-metadata.json";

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
            metadata: std::sync::Mutex::new(json!({})),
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
                        ": catalog\r\n\r\nid: prime\r\ndata:\r\n\r\ndata: {value}\r\n\r\n"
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
    let mut metadata = json!({
        "issuer":format!("{}/{path}", state.base),
        "authorization_endpoint":format!("{}/authorize", state.base),
        "token_endpoint":format!("{}/token", state.base),
        "registration_endpoint":format!("{}/register", state.base),
        "code_challenge_methods_supported":["S256"],
        "token_endpoint_auth_methods_supported":["none"],
    });
    for (name, value) in state.metadata.lock().unwrap().as_object().unwrap() {
        if value.is_null() {
            metadata.as_object_mut().unwrap().remove(name);
        } else {
            metadata[name] = value.clone();
        }
    }
    metadata
}

async fn register_client(
    State(state): State<Arc<MockUpstream>>,
    Json(body): Json<Value>,
) -> Response {
    let method = &body["token_endpoint_auth_method"];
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
        Json(json!({
            "client_id": client,
            "token_endpoint_auth_method": method,
            "client_secret": (method != "none").then_some("registered-secret"),
        })),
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
                    let client = &params["client_id"];
                    assert!(
                        client == CLIENT_METADATA_URL
                            || state.registrations.lock().await.contains_key(client)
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
        assert_eq!(calls[0].args.value(), &json!({"password": "mock-input"}));
        assert!(!format!("{:?}", calls[0]).contains("mock-input"));
        assert_eq!(
            calls[0]
                .args
                .hash(
                    fixture.agent.id.as_str(),
                    fixture.service.id.as_str(),
                    "review"
                )
                .unwrap(),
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
                OAuthFlowOptions {
                    callback_mode: mode,
                    public_base_url: "https://mast.example",
                    custom_redirect_uri: custom,
                    scopes: &scopes,
                    prefer_dcr: false,
                },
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
            OAuthFlowOptions {
                callback_mode: OAuthCallbackMode::PasteRedirect,
                public_base_url: "",
                custom_redirect_uri: None,
                scopes: &[],
                prefer_dcr: false,
            },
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
        full_args_enc: None,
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
        .create_approval_request(&approval, fixture.service.upstream_url.as_deref())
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
    fixture
        .store
        .create_lease(&lease, fixture.service.upstream_url.as_deref())
        .await
        .unwrap();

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
        let response = fixture.gateway.handle_streamable_http(req).await;
        if mode == AuthMode::None {
            // The upstream's 401 is not about the Agent's token.
            assert!(matches!(response, Err(MastError::UpstreamAuth(_))));
            continue;
        }
        let response = response.unwrap();
        match mode {
            AuthMode::StaticBearer => {
                assert_eq!(json_body(response).await["result"]["account"], "primary")
            }
            AuthMode::StaticHeader => {
                assert_eq!(json_body(response).await["result"]["account"], "header")
            }
            _ => unreachable!(),
        }
    }
}

#[tokio::test]
async fn http_upstream_oauth_services_get_singleflight_refreshed_bearer_tokens() {
    let fixture = Fixture::new().await;
    let now = now_ms();
    let http_service = Service {
        id: ServiceId::new(),
        vault_id: fixture.vault.id.clone(),
        slug: "rest-api".into(),
        display_name: "REST API".into(),
        service_kind: ServiceKind::HttpUpstream,
        upstream_url: Some(format!("{}/api", fixture.mock.base)),
        mcp_transport: None,
        auth_mode: AuthMode::Oauth21,
        config_json: r#"{"allow_loopback":true}"#.into(),
        audit_redaction_mode: AuditRedactionMode::KeysOnly,
        discovered_tools_json: None,
        tools_synced_at: None,
        enabled: true,
        created_at: now,
        updated_at: now,
    };
    fixture.store.create_service(&http_service).await.unwrap();
    let credential = fixture
        .seed_tokens(
            &http_service,
            "expired-access",
            Some("initial-refresh"),
            now - 1_000,
        )
        .await;
    let results = join_all((0..5).map(|_| {
        fixture
            .gateway
            .bearer_token_for_service(&http_service, now_ms())
    }))
    .await;
    for result in results {
        let (id, token) = result.unwrap();
        assert_eq!(id, credential);
        assert_eq!(token.as_str(), "rotated-access");
    }
    assert_eq!(fixture.mock.refreshes.load(Ordering::SeqCst), 1);

    // A fresh token is returned without contacting the authorization server.
    let (_, token) = fixture
        .oauth
        .get_valid_access_token(&http_service, now_ms())
        .await
        .unwrap();
    assert_eq!(token.as_str(), "rotated-access");
    assert_eq!(fixture.mock.refreshes.load(Ordering::SeqCst), 1);

    // A rejected token is rotated exactly once even if reported concurrently.
    let rotated = join_all((0..3).map(|_| {
        fixture.oauth.refresh_access_token_after_unauthorized(
            &http_service,
            "rotated-access",
            now_ms(),
        )
    }))
    .await;
    assert_eq!(fixture.mock.refreshes.load(Ordering::SeqCst), 2);
    for result in rotated {
        assert_eq!(result.unwrap().1.as_str(), "rotated-access");
    }

    // Static-credential Services never expose a token through the OAuth helper.
    let mut static_service = http_service.clone();
    static_service.auth_mode = AuthMode::StaticBearer;
    assert!(matches!(
        fixture
            .gateway
            .bearer_token_for_service(&static_service, now_ms())
            .await,
        Err(MastError::Forbidden(_))
    ));
    // Locked Vaults fail closed.
    fixture.keyring.lock(&fixture.vault.id);
    assert!(matches!(
        fixture
            .gateway
            .bearer_token_for_service(&http_service, now_ms())
            .await,
        Err(MastError::VaultLocked(_))
    ));
}

/// Approves every call, but only once the Credential has expired or is about to.
struct SlowHook {
    store: Arc<SqliteStore>,
    until: i64,
}

#[async_trait::async_trait]
impl JitApprovalHook for SlowHook {
    async fn handle_ask(&self, ctx: JitCallContext) -> MastResult<JitResolution> {
        let left = u64::try_from(self.until - now_ms()).unwrap_or(0);
        tokio::time::sleep(Duration::from_millis(left + 5)).await;
        Ok(approve_once(&self.store, &ctx).await)
    }
}

#[tokio::test]
async fn a_static_credential_is_checked_and_audited_as_of_the_end_of_the_hold() {
    for expires in [true, false] {
        let mut fixture = Fixture::new().await;
        fixture.service.auth_mode = AuthMode::StaticBearer;
        let service = &fixture.service;
        fixture.store.update_service(service).await.unwrap();
        let until = now_ms() + 300;
        let expires_at = if expires { until } else { until + 60_000 };
        let secret = StaticSecretPayload {
            header_name: None,
            value: "primary-access".into(),
        };
        let kind = CredentialKind::StaticSecret;
        fixture
            .oauth
            .store_credential(service, kind, &secret, Some(expires_at), now_ms())
            .await
            .unwrap();
        let gateway = McpGateway::new(
            fixture.store.clone(),
            fixture.keyring.clone(),
            fixture.oauth.clone(),
            Arc::new(SlowHook {
                store: fixture.store.clone(),
                until,
            }),
        );
        let request = fixture.request(Method::POST, tool_call("review"));
        assert!(request.now_ms < until, "valid when the call was made");
        let reply = gateway.handle_streamable_http(request).await;
        let calls = fixture.mock.calls.load(Ordering::SeqCst);
        let events = fixture.store.list_all_audit_events_ordered().await.unwrap();
        let event = events.last().unwrap();
        assert_eq!(event.event_type, "mcp.tool_call");
        assert!(event.occurred_at >= until, "recorded when it was decided");
        if expires {
            assert!(matches!(reply, Err(MastError::UpstreamAuth(_))));
            assert_eq!((calls, event.decision), (0, AuditDecision::Deny));
            // The approval is still good: once the Credential works, the same call runs on it.
            let leases = async || {
                let grant = &fixture.grant.id;
                let leases = fixture.store.list_active_leases(grant, "review", now_ms());
                leases.await.unwrap()
            };
            let lease = leases().await.pop().unwrap();
            assert_eq!(lease.remaining_uses, Some(1));
            let expires_at = Some(now_ms() + 60_000);
            let stored = fixture
                .oauth
                .store_credential(service, kind, &secret, expires_at, now_ms())
                .await
                .unwrap();
            // Its own hook asks for approval, which is not needed.
            let request = fixture.request(Method::POST, tool_call("review"));
            let retried = fixture.gateway.handle_streamable_http(request).await;
            let retried = json_body(retried.unwrap()).await;
            assert_eq!(retried["result"]["account"], "primary");
            assert!(fixture.hook.calls.lock().await.is_empty());
            assert!(leases().await.is_empty());
            let events = fixture.store.list_all_audit_events_ordered().await.unwrap();
            let allowed = events.last().unwrap();
            assert_eq!(allowed.decision, AuditDecision::Allow);
            assert_eq!(allowed.credential_id, Some(stored.id));
            assert!(allowed.sanitized_meta_json.contains(lease.id.as_str()));
        } else {
            assert_eq!(
                json_body(reply.unwrap()).await["result"]["account"],
                "primary"
            );
            assert_eq!((calls, event.decision), (1, AuditDecision::Allow));
        }
    }
}

/// Approves every call, but only after withdrawing the Agent's access mid-hold.
struct WithdrawingHook {
    store: Arc<SqliteStore>,
    withdrawn: Withdrawn,
}

#[derive(Clone, Copy, Debug)]
enum Withdrawn {
    Token,
    Grant,
    Service,
}

#[async_trait::async_trait]
impl JitApprovalHook for WithdrawingHook {
    async fn handle_ask(&self, ctx: JitCallContext) -> MastResult<JitResolution> {
        match self.withdrawn {
            Withdrawn::Token => {
                for token in self.store.list_tokens_for_agent(&ctx.agent.id).await? {
                    self.store.revoke_agent_token(&token.id, now_ms()).await?;
                }
            }
            Withdrawn::Grant => {
                let mut grant = ctx.grant;
                grant.revoked_at = Some(now_ms());
                self.store.update_grant(&grant).await?;
            }
            Withdrawn::Service => {
                let mut service = ctx.service;
                service.enabled = false;
                self.store.update_service(&service).await?;
            }
        }
        Ok(JitResolution::Approved {
            approval_id: ApprovalRequestId::from_string("approved-late"),
            lease_id: None,
        })
    }
}

#[tokio::test]
async fn access_withdrawn_while_a_call_is_held_blocks_the_approved_call() {
    for withdrawn in [Withdrawn::Token, Withdrawn::Grant, Withdrawn::Service] {
        let fixture = Fixture::new().await;
        fixture
            .seed_tokens(
                &fixture.service,
                "primary-access",
                None,
                now_ms() + 3_600_000,
            )
            .await;
        let gateway = McpGateway::new(
            fixture.store.clone(),
            fixture.keyring.clone(),
            fixture.oauth.clone(),
            Arc::new(WithdrawingHook {
                store: fixture.store.clone(),
                withdrawn,
            }),
        );
        let reply = gateway
            .handle_streamable_http(fixture.request(Method::POST, tool_call("review")))
            .await;
        // Not a tool result: any other request of this Agent would fail like that, too.
        let error = reply.err().expect("refused");
        let expected = match withdrawn {
            Withdrawn::Token => matches!(error, MastError::Unauthorized(_)),
            Withdrawn::Grant | Withdrawn::Service => matches!(error, MastError::Forbidden(_)),
        };
        assert!(expected, "{withdrawn:?}: {error:?}");
        let events = fixture.store.list_all_audit_events_ordered().await.unwrap();
        assert_eq!(events.last().unwrap().decision, AuditDecision::Deny);
        assert_eq!(fixture.mock.calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn catalog_requests_to_an_unresponsive_upstream_time_out() {
    let mut fixture = Fixture::new().await;
    // Accepts connections but never answers.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    fixture.service.upstream_url = Some(format!("http://{}/mcp", silent.local_addr().unwrap()));
    fixture.service.auth_mode = AuthMode::None;
    fixture
        .store
        .update_service(&fixture.service)
        .await
        .unwrap();
    let fixture = Arc::new(fixture);
    for method in ["tools/list", "resources/list"] {
        let call = tokio::spawn({
            let fixture = fixture.clone();
            async move {
                let request = fixture.request(Method::POST, rpc(1, method, json!({})));
                fixture.gateway.handle_streamable_http(request).await.err()
            }
        });
        let _connection = silent.accept().await.unwrap();
        // All database work is done; skip ahead past the gateway's RPC timeout.
        tokio::time::pause();
        let outcome = tokio::time::timeout(Duration::from_secs(300), call).await;
        tokio::time::resume();
        let error = outcome.expect("request must not hang").unwrap();
        assert!(
            matches!(error, Some(MastError::Upstream(_))),
            "{method}: {error:?}"
        );
    }
}

/// Between a rotation's commit and its key reaching the keyring, the Vault row names the
/// new version while the cached key is still the old one.
#[tokio::test]
async fn credentials_are_never_sealed_with_a_key_from_another_version() {
    let fixture = Fixture::new().await;
    fixture
        .store
        .rotate_vault_key_atomic(&fixture.vault.id, 2, &[], &[], now_ms())
        .await
        .unwrap();
    let payload = StaticSecretPayload {
        header_name: None,
        value: "sealed".into(),
    };
    let kind = CredentialKind::StaticSecret;
    let result = fixture
        .oauth
        .store_credential(&fixture.service, kind, &payload, None, now_ms())
        .await;
    assert!(matches!(result, Err(MastError::Conflict(_))), "{result:?}");

    // A write that overlaps the publication waits for the matching key.
    let rotated = fixture
        .store
        .get_vault_by_id(&fixture.vault.id)
        .await
        .unwrap()
        .unwrap();
    let publish = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        fixture.keyring.unlock(&rotated, Key256::generate());
    };
    let write = fixture
        .oauth
        .store_credential(&fixture.service, kind, &payload, None, now_ms());
    let (stored, ()) = tokio::join!(write, publish);
    assert_eq!(stored.unwrap().key_version, 2);

    // A slow unlock holding the replaced key cannot take its place.
    let current = fixture.keyring.get(&rotated.id).unwrap();
    fixture.keyring.unlock(&fixture.vault, Key256::generate());
    let cached = fixture.keyring.get(&rotated.id).unwrap();
    assert_eq!(cached.as_bytes(), current.as_bytes());
    assert_eq!(cached.kek_version, 2);
}

/// Moves `service` to another upstream the way `PATCH /services/:id` does.
async fn move_endpoint(store: &SqliteStore, service: &Service, upstream_url: String) -> Service {
    let mut moved = service.clone();
    moved.upstream_url = Some(upstream_url);
    store
        .delete_credentials_for_service(&service.id)
        .await
        .unwrap();
    store.update_service(&moved).await.unwrap();
    moved
}

#[tokio::test]
async fn credentials_entered_for_a_replaced_endpoint_are_not_stored() {
    let fixture = Fixture::new().await;
    let kind = CredentialKind::StaticSecret;
    let payload = StaticSecretPayload {
        header_name: None,
        value: "for-the-old-endpoint".into(),
    };
    let moved = move_endpoint(
        &fixture.store,
        &fixture.service,
        "https://elsewhere.example.test/mcp".into(),
    )
    .await;
    let stale = fixture
        .oauth
        .store_credential(&fixture.service, kind, &payload, None, now_ms())
        .await;
    assert!(matches!(stale, Err(MastError::Conflict(_))), "{stale:?}");
    fixture
        .oauth
        .store_credential(&moved, kind, &payload, None, now_ms())
        .await
        .unwrap();
}

/// Approves every call after moving the Service to a new endpoint with new tokens.
struct MovingHook {
    store: Arc<SqliteStore>,
    oauth: Arc<OAuthManager<SqliteStore>>,
}

#[async_trait::async_trait]
impl JitApprovalHook for MovingHook {
    async fn handle_ask(&self, ctx: JitCallContext) -> MastResult<JitResolution> {
        let moved = move_endpoint(
            &self.store,
            &ctx.service,
            "http://127.0.0.1:9/elsewhere".into(),
        )
        .await;
        let expires = now_ms() + 3_600_000;
        let tokens = OAuth21TokenPayload {
            access_token: "secondary-access".into(),
            refresh_token: None,
            token_type: "Bearer".into(),
            scope: None,
            expires_at_ms: Some(expires),
        };
        self.oauth
            .store_credential(
                &moved,
                CredentialKind::Oauth21Tokens,
                &tokens,
                Some(expires),
                now_ms(),
            )
            .await?;
        Ok(JitResolution::Approved {
            approval_id: ApprovalRequestId::from_string("approved-late"),
            lease_id: None,
        })
    }
}

#[tokio::test]
async fn a_held_call_never_sends_new_credentials_to_the_previous_endpoint() {
    let fixture = Fixture::new().await;
    fixture
        .seed_tokens(
            &fixture.service,
            "primary-access",
            None,
            now_ms() + 3_600_000,
        )
        .await;
    let gateway = McpGateway::new(
        fixture.store.clone(),
        fixture.keyring.clone(),
        fixture.oauth.clone(),
        Arc::new(MovingHook {
            store: fixture.store.clone(),
            oauth: fixture.oauth.clone(),
        }),
    );
    let reply = json_body(
        gateway
            .handle_streamable_http(fixture.request(Method::POST, tool_call("review")))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(fixture.mock.calls.load(Ordering::SeqCst), 0, "{reply}");
    assert_eq!(
        reply["result"]["structuredContent"],
        json!({"mast_error": "policy_denied", "reason": "Service endpoint changed"})
    );

    // The same holds for any request that loaded the Service before it moved.
    let auth = fixture
        .oauth
        .get_valid_upstream_auth_header(&fixture.service, now_ms())
        .await;
    assert!(matches!(auth, Err(MastError::Conflict(_))), "{auth:?}");
}

#[tokio::test]
async fn a_legacy_session_ends_when_its_service_or_grant_changes() {
    for moved in [true, false] {
        let mut fixture = Fixture::new().await;
        fixture.service.upstream_url = Some(format!("{}/sse", fixture.mock.base));
        fixture.service.mcp_transport = Some(McpTransport::LegacySse);
        fixture
            .store
            .update_service(&fixture.service)
            .await
            .unwrap();
        let expires = now_ms() + 3_600_000;
        fixture
            .seed_tokens(&fixture.service, "primary-access", None, expires)
            .await;
        let mut stream = fixture
            .gateway
            .handle_legacy_sse_connect(fixture.request(Method::GET, Value::Null))
            .await
            .unwrap();
        let endpoint = next_event(&mut stream.body).await;
        let session = endpoint.trim().split_once("session=").unwrap().1;

        if moved {
            let url = format!("{}/elsewhere", fixture.mock.base);
            let service = move_endpoint(&fixture.store, &fixture.service, url).await;
            fixture
                .seed_tokens(&service, "primary-access", None, expires)
                .await;
        } else {
            fixture.store.delete_grant(&fixture.grant.id).await.unwrap();
            grant_for(
                &fixture.store,
                &fixture.user,
                &fixture.agent,
                &fixture.service,
            )
            .await;
        }
        let result = fixture
            .gateway
            .handle_legacy_sse_message(fixture.request(Method::POST, tool_call("read")), session)
            .await
            .map(|response| response.status);
        assert!(
            matches!(result, Err(MastError::NotFound(_))),
            "moved={moved}: {result:?}"
        );
        assert_eq!(fixture.mock.calls.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn http_upstream_static_oauth_omits_resource_preserves_query_accepts_unsolicited_iss_and_supports_basic_auth()
 {
    use axum::{Form, Router, extract::State, http::HeaderMap as AxumHeaders, routing::post};
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use std::sync::Mutex as StdMutex;
    use tokio::net::TcpListener;

    type TokenRequest = (Option<String>, HashMap<String, String>);

    #[derive(Default)]
    struct TokenSpy {
        requests: StdMutex<Vec<TokenRequest>>,
    }

    async fn token_handler(
        State(spy): State<Arc<TokenSpy>>,
        headers: AxumHeaders,
        Form(params): Form<HashMap<String, String>>,
    ) -> axum::Json<Value> {
        let auth = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        spy.requests.lock().unwrap().push((auth, params.clone()));
        let grant = params.get("grant_type").map(String::as_str).unwrap_or("");
        if grant == "authorization_code" {
            axum::Json(json!({
                "access_token": "google-or-x-access-1",
                "refresh_token": "google-or-x-refresh-1",
                "token_type": "Bearer",
                "expires_in": 1
            }))
        } else {
            axum::Json(json!({
                "access_token": "google-or-x-access-2",
                "token_type": "Bearer",
                "expires_in": 3600
            }))
        }
    }

    let spy = Arc::new(TokenSpy::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/token", post(token_handler))
        .with_state(spy.clone());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let fixture = Fixture::new().await;
    let timestamp = now_ms();
    let http_service = Service {
        id: ServiceId::new(),
        vault_id: fixture.vault.id.clone(),
        slug: "google-api".into(),
        display_name: "Google API".into(),
        service_kind: ServiceKind::HttpUpstream,
        upstream_url: Some(format!("{base}/api")),
        mcp_transport: None,
        auth_mode: AuthMode::Oauth21,
        audit_redaction_mode: AuditRedactionMode::KeysOnly,
        config_json: r#"{"allow_loopback":true}"#.into(),
        discovered_tools_json: None,
        tools_synced_at: None,
        enabled: true,
        created_at: timestamp,
        updated_at: timestamp,
    };
    fixture.store.create_service(&http_service).await.unwrap();
    fixture
        .oauth
        .store_credential(
            &http_service,
            CredentialKind::Oauth21Client,
            &OAuth21ClientSecretPayload {
                client_id: "x-client-id".into(),
                client_secret: Some("x-client-secret".into()),
                authorization_endpoint: format!(
                    "{base}/authorize?access_type=offline&prompt=consent"
                ),
                token_endpoint: format!("{base}/token"),
                issuer: None,
                scopes: vec!["tweet.read".into(), "offline.access".into()],
                basic_auth: true,
            },
            None,
            timestamp,
        )
        .await
        .unwrap();

    // 1. Authorize URL preserves extra query params and omits RFC 8707 `resource`.
    let started = fixture
        .oauth
        .start_oauth_flow(
            &http_service,
            &fixture.user.id,
            OAuthFlowOptions {
                callback_mode: OAuthCallbackMode::ServerCallback,
                public_base_url: "https://mast.example.test",
                custom_redirect_uri: None,
                scopes: &[],
                prefer_dcr: false,
            },
        )
        .await
        .unwrap();
    let parsed = Url::parse(&started.authorize_url).unwrap();
    let qp: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
    assert_eq!(qp.get("access_type").map(String::as_str), Some("offline"));
    assert_eq!(qp.get("prompt").map(String::as_str), Some("consent"));
    assert!(
        !qp.contains_key("resource"),
        "http_upstream OAuth flow must omit RFC 8707 resource param"
    );

    // 2. Callback accepts unsolicited RFC 9207 `iss` when static client issuer is None,
    //    and uses HTTP Basic auth without `resource` on token exchange.
    fixture
        .oauth
        .complete_oauth_callback(
            &started.state,
            "auth-code-123",
            Some("https://accounts.google.com"),
            timestamp + 10,
        )
        .await
        .unwrap();

    // 3. Refresh also uses HTTP Basic auth and omits `resource`.
    let refreshed = fixture
        .gateway
        .bearer_token_for_service(&http_service, timestamp + 5_000)
        .await
        .unwrap();
    assert_eq!(refreshed.1.as_str(), "google-or-x-access-2");

    let expected_basic = format!("Basic {}", STANDARD.encode("x-client-id:x-client-secret"));
    {
        let requests = spy.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        for (auth, params) in requests.iter() {
            assert_eq!(auth.as_deref(), Some(expected_basic.as_str()));
            assert!(!params.contains_key("client_id"));
            assert!(!params.contains_key("client_secret"));
            assert!(!params.contains_key("resource"));
        }
    }

    // 4. When issuer IS explicitly configured, a mismatched `iss` is still rejected.
    fixture
        .oauth
        .store_credential(
            &http_service,
            CredentialKind::Oauth21Client,
            &OAuth21ClientSecretPayload {
                client_id: "x-client-id".into(),
                client_secret: Some("x-client-secret".into()),
                authorization_endpoint: format!("{base}/authorize"),
                token_endpoint: format!("{base}/token"),
                issuer: Some("https://accounts.google.com".into()),
                scopes: vec!["openid".into()],
                basic_auth: false,
            },
            None,
            timestamp + 6_000,
        )
        .await
        .unwrap();
    let started2 = fixture
        .oauth
        .start_oauth_flow(
            &http_service,
            &fixture.user.id,
            OAuthFlowOptions {
                callback_mode: OAuthCallbackMode::ServerCallback,
                public_base_url: "https://mast.example.test",
                custom_redirect_uri: None,
                scopes: &[],
                prefer_dcr: false,
            },
        )
        .await
        .unwrap();
    let mismatch = fixture
        .oauth
        .complete_oauth_callback(
            &started2.state,
            "auth-code-456",
            Some("https://evil.example.com"),
            timestamp + 6_010,
        )
        .await;
    assert!(matches!(mismatch, Err(MastError::Unauthorized(_))));

    server.abort();
}

/// Points the fixture's Service at `url` under `config`, without OAuth.
async fn reconfigure(fixture: &mut Fixture, url: String, config: &str) {
    fixture.service.upstream_url = Some(url);
    fixture.service.config_json = config.into();
    fixture.service.auth_mode = AuthMode::None;
    fixture
        .store
        .update_service(&fixture.service)
        .await
        .unwrap();
}

#[tokio::test]
async fn upstreams_on_private_addresses_need_an_explicit_egress_setting() {
    let mut fixture = Fixture::new().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let list = rpc(1, "tools/list", json!({}));
    for (url, config) in [
        (format!("http://127.0.0.1:{port}/mcp"), "{}"),
        (format!("http://localhost:{port}/mcp"), "{}"),
        (format!("https://[::ffff:127.0.0.1]:{port}/mcp"), "{}"),
        // Not even with loopback allowed: the address is not written as loopback.
        (
            format!("https://[::ffff:127.0.0.1]:{port}/mcp"),
            r#"{"allow_loopback":true}"#,
        ),
        (
            format!("http://127.0.0.1:{port}/mcp"),
            r#"{"allow_cidrs":["10.0.0.0/8"]}"#,
        ),
    ] {
        reconfigure(&mut fixture, url.clone(), config).await;
        for method in [Method::POST, Method::GET] {
            let request = fixture.request(method, list.clone());
            assert!(
                matches!(
                    fixture.gateway.handle_streamable_http(request).await.err(),
                    Some(MastError::Forbidden(_))
                ),
                "{url} {config}"
            );
        }
        let legacy = fixture.request(Method::GET, json!({}));
        assert!(
            matches!(
                fixture
                    .gateway
                    .handle_legacy_sse_connect(legacy)
                    .await
                    .err(),
                Some(MastError::Forbidden(_))
            ),
            "{url} {config}"
        );
        assert!(matches!(
            fixture
                .gateway
                .sync_service_tools(&fixture.service, now_ms())
                .await,
            Err(MastError::Forbidden(_))
        ));
    }
    // An unreadable setting never falls back to a usable policy.
    let url = format!("http://127.0.0.1:{port}/mcp");
    reconfigure(&mut fixture, url, r#"{"allow_cidrs":["127.0.0.1"]}"#).await;
    let request = fixture.request(Method::POST, list.clone());
    assert!(matches!(
        fixture.gateway.handle_streamable_http(request).await.err(),
        Some(MastError::Validation(_))
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err(),
        "a blocked upstream received a connection"
    );

    // The mock refuses a request without a token, which shows that it was reached.
    let url = format!("{}/mcp", fixture.mock.base);
    reconfigure(&mut fixture, url, r#"{"allow_cidrs":["127.0.0.1/32"]}"#).await;
    let request = fixture.request(Method::GET, json!({}));
    let response = fixture.gateway.handle_streamable_http(request).await;
    assert!(matches!(response, Err(MastError::UpstreamAuth(_))));
}

#[tokio::test]
async fn oauth_requests_follow_the_service_egress_policy() {
    use mast_egress::EgressPolicy;

    let mut fixture = Fixture::new().await;
    let resource = format!("{}/mcp", fixture.mock.base);
    let loopback = EgressPolicy::new(Vec::new(), true);
    fixture
        .oauth
        .discover_metadata(&resource, &loopback)
        .await
        .unwrap();
    for url in [
        resource.clone(),
        resource.replace("http://127.0.0.1", "https://[::ffff:127.0.0.1]"),
    ] {
        assert!(
            matches!(
                fixture
                    .oauth
                    .discover_metadata(&url, &EgressPolicy::default())
                    .await,
                Err(MastError::Forbidden(_))
            ),
            "{url}"
        );
    }

    // Enrollment and refresh use the policy stored on the Service, of either kind.
    fixture.service.config_json = "{}".into();
    for kind in [ServiceKind::McpRemote, ServiceKind::HttpUpstream] {
        fixture.service.service_kind = kind;
        fixture
            .store
            .update_service(&fixture.service)
            .await
            .unwrap();
        let started = fixture
            .oauth
            .start_oauth_flow(
                &fixture.service,
                &fixture.user.id,
                OAuthFlowOptions {
                    callback_mode: OAuthCallbackMode::PasteRedirect,
                    public_base_url: "https://mast.example.test",
                    custom_redirect_uri: None,
                    scopes: &[],
                    prefer_dcr: false,
                },
            )
            .await;
        assert!(matches!(started, Err(MastError::Forbidden(_))), "{kind:?}");
    }
    fixture
        .seed_tokens(
            &fixture.service,
            "expired-access",
            Some("initial-refresh"),
            now_ms() - 1_000,
        )
        .await;
    assert!(matches!(
        fixture
            .oauth
            .get_valid_access_token(&fixture.service, now_ms())
            .await,
        Err(MastError::Forbidden(_))
    ));
    assert_eq!(fixture.mock.refreshes.load(Ordering::SeqCst), 0);
}

/// Allowing the MCP server's address must not open the address its metadata names.
#[tokio::test]
async fn a_private_authorization_server_is_not_implied_by_a_private_service() {
    use mast_egress::EgressPolicy;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let resource = format!("http://{}/mcp", listener.local_addr().unwrap());
    let metadata = json!({"resource": resource, "authorization_servers": ["http://127.0.0.2:9"]});
    let app = Router::new().route(
        "/.well-known/oauth-protected-resource/mcp",
        get(move || async move { axum::Json(metadata) }),
    );
    let _server = Server(tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    }));
    let fixture = Fixture::new().await;
    let policy = EgressPolicy::parse(&["127.0.0.1/32"], false).unwrap();
    assert!(matches!(
        fixture.oauth.discover_metadata(&resource, &policy).await,
        Err(MastError::Forbidden(_))
    ));
}

/// Approves every call after an Admin withdrew the Service's egress settings.
struct NarrowingHook(Arc<SqliteStore>);

#[async_trait::async_trait]
impl JitApprovalHook for NarrowingHook {
    async fn handle_ask(&self, ctx: JitCallContext) -> MastResult<JitResolution> {
        let mut service = ctx.service.clone();
        service.config_json = "{}".into();
        self.0.update_service(&service).await?;
        Ok(JitResolution::Approved {
            approval_id: ApprovalRequestId::from_string("approved-late"),
            lease_id: None,
        })
    }
}

#[tokio::test]
async fn a_held_call_is_refused_if_egress_was_narrowed_meanwhile() {
    let fixture = Fixture::new().await;
    let expires = now_ms() + 3_600_000;
    fixture
        .seed_tokens(&fixture.service, "primary-access", None, expires)
        .await;
    let gateway = McpGateway::new(
        fixture.store.clone(),
        fixture.keyring.clone(),
        fixture.oauth.clone(),
        Arc::new(NarrowingHook(fixture.store.clone())),
    );
    let request = fixture.request(Method::POST, tool_call("review"));
    let reply = json_body(gateway.handle_streamable_http(request).await.unwrap()).await;
    assert_eq!(
        reply["result"]["structuredContent"],
        json!({"mast_error": "policy_denied", "reason": "Service endpoint changed"})
    );
    assert_eq!(fixture.mock.calls.load(Ordering::SeqCst), 0);
}

/// The caller read the Service before an Admin changed it.
#[tokio::test]
async fn oauth_uses_the_saved_service_not_the_callers_snapshot() {
    type Change = fn(&mut Service);
    type Expected = fn(&MastError) -> bool;
    let changes: [(&str, Change, Expected); 3] = [
        (
            "narrowed",
            |service| service.config_json = "{}".into(),
            |error| matches!(error, MastError::Forbidden(m) if m.contains("egress policy")),
        ),
        (
            "disabled",
            |service| service.enabled = false,
            |error| matches!(error, MastError::Forbidden(m) if m.contains("does not accept")),
        ),
        (
            "moved",
            |service| service.upstream_url = Some("https://moved.example.test/".into()),
            |error| matches!(error, MastError::Conflict(_)),
        ),
    ];
    let start = async |fixture: &Fixture| {
        fixture
            .oauth
            .start_oauth_flow(
                &fixture.service,
                &fixture.user.id,
                OAuthFlowOptions {
                    callback_mode: OAuthCallbackMode::PasteRedirect,
                    public_base_url: "https://mast.example.test",
                    custom_redirect_uri: None,
                    scopes: &[],
                    prefer_dcr: false,
                },
            )
            .await
            .err()
            .expect("stale Service must be refused")
    };
    for (name, change, expected) in changes {
        let fixture = Fixture::new().await;
        let mut saved = fixture.service.clone();
        change(&mut saved);
        fixture.store.update_service(&saved).await.unwrap();
        let error = start(&fixture).await;
        assert!(expected(&error), "{name}: {error:?}");
        assert!(fixture.mock.registrations.lock().await.is_empty());

        let fixture = Fixture::new().await;
        let expired = now_ms() - 1_000;
        fixture
            .seed_tokens(&fixture.service, "old", Some("initial-refresh"), expired)
            .await;
        let mut saved = fixture.service.clone();
        change(&mut saved);
        fixture.store.update_service(&saved).await.unwrap();
        let error = fixture
            .oauth
            .get_valid_access_token(&fixture.service, now_ms())
            .await
            .unwrap_err();
        assert!(expected(&error), "{name}: {error:?}");
        assert_eq!(fixture.mock.refreshes.load(Ordering::SeqCst), 0);
    }
    let fixture = Fixture::new().await;
    fixture
        .store
        .delete_service(&fixture.service.id)
        .await
        .unwrap();
    assert!(matches!(start(&fixture).await, MastError::NotFound(_)));
}

#[tokio::test]
async fn discovery_stops_at_the_first_egress_refusal() {
    use mast_egress::{EgressClientPool, EgressPolicy};
    use reqwest::dns::{Addrs, Name, Resolve, Resolving};

    /// Answers with a blocked address once, then with an allowed one.
    struct Rebinding(AtomicUsize);
    impl Resolve for Rebinding {
        fn resolve(&self, _: Name) -> Resolving {
            let ip = match self.0.fetch_add(1, Ordering::SeqCst) {
                0 => [10, 0, 0, 1],
                _ => [127, 0, 0, 1],
            };
            let address = std::net::SocketAddr::from((ip, 0));
            Box::pin(async move { Ok(Box::new(std::iter::once(address)) as Addrs) })
        }
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let resolver = Arc::new(Rebinding(AtomicUsize::new(0)));
    let fixture = Fixture::new().await;
    let oauth = OAuthManager::new(fixture.store.clone(), fixture.keyring.clone())
        .unwrap()
        .with_egress_pool(EgressClientPool::with_resolver(resolver.clone()));
    let result = oauth
        .discover_metadata(
            &format!("https://mcp.example.test:{port}/mcp"),
            &EgressPolicy::new(Vec::new(), true),
        )
        .await;
    assert!(matches!(result, Err(MastError::Forbidden(_))), "{result:?}");
    assert_eq!(resolver.0.load(Ordering::SeqCst), 1, "no second attempt");
    let connection = tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
    assert!(connection.is_err());
}

fn server_callback(public_base_url: &str) -> OAuthFlowOptions<'_> {
    OAuthFlowOptions {
        callback_mode: OAuthCallbackMode::ServerCallback,
        public_base_url,
        custom_redirect_uri: None,
        scopes: &[],
        prefer_dcr: false,
    }
}

#[test]
fn the_client_metadata_document_needs_a_public_https_base() {
    for base in ["https://mast.example", "https://mast.example/"] {
        assert_eq!(
            serde_json::to_value(ClientMetadataDocument::new(base).unwrap()).unwrap(),
            json!({
                "client_id": CLIENT_METADATA_URL,
                "client_name": "MAST",
                "client_uri": "https://mast.example",
                "redirect_uris": ["https://mast.example/oauth/callback"],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            })
        );
    }
    for base in [
        "",
        "http://mast.example",
        "http://127.0.0.1:8443",
        "https://localhost:8443",
        "https://mast.localhost",
        "https://127.0.0.1",
        "https://[::1]",
        "https://[::ffff:127.0.0.1]",
        "https://user@mast.example",
        "https://mast.example?x=1",
        "https://mast.example#x",
    ] {
        assert!(ClientMetadataDocument::new(base).is_none(), "{base}");
    }
}

/// What an authorization server must advertise for MAST to use its metadata document.
fn cimd_metadata() -> Value {
    json!({
        "client_id_metadata_document_supported": true,
        "authorization_response_iss_parameter_supported": true,
    })
}

/// Every authorization server knows MAST by the same `client_id` and redirect URI, so a
/// response that does not name its server could come from another one.
#[tokio::test]
async fn a_metadata_document_client_accepts_no_callback_without_the_exact_issuer() {
    let fixture = Fixture::new().await;
    *fixture.mock.metadata.lock().unwrap() = cimd_metadata();
    let issuer = format!("{}/issuer", fixture.mock.base);
    let slash = format!("{issuer}/");
    for iss in [None, Some(""), Some("https://other.example"), Some(&slash)] {
        let start = fixture
            .oauth
            .start_oauth_flow(
                &fixture.service,
                &fixture.user.id,
                server_callback("https://mast.example"),
            )
            .await
            .unwrap();
        assert_eq!(start.registration_method, RegistrationKind::Cimd);
        // The mock would answer an exchange of this unknown code with UpstreamAuth.
        let result = fixture
            .oauth
            .complete_oauth_callback(&start.state, "code", iss, now_ms())
            .await;
        assert!(
            matches!(result, Err(MastError::Unauthorized(_))),
            "{iss:?}: {result:?}"
        );
    }
}

#[tokio::test]
async fn a_metadata_document_client_enrolls_and_refreshes_without_registration() {
    let fixture = Fixture::new().await;
    *fixture.mock.metadata.lock().unwrap() = cimd_metadata();
    let start = fixture
        .oauth
        .start_oauth_flow(
            &fixture.service,
            &fixture.user.id,
            server_callback("https://mast.example"),
        )
        .await
        .unwrap();
    assert_eq!(start.registration_method, RegistrationKind::Cimd);
    let url = Url::parse(&start.authorize_url).unwrap();
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(query["client_id"], CLIENT_METADATA_URL);
    assert_eq!(query["redirect_uri"], "https://mast.example/oauth/callback");
    fixture.mock.codes.lock().await.insert(
        "cimd-code".into(),
        EnrollmentCode {
            challenge: query["code_challenge"].clone(),
            redirect: query["redirect_uri"].clone(),
            client: CLIENT_METADATA_URL.into(),
        },
    );
    let issuer = format!("{}/issuer", fixture.mock.base);
    fixture
        .oauth
        .complete_oauth_callback(&start.state, "cimd-code", Some(&issuer), now_ms())
        .await
        .unwrap();
    // The mock refuses a client secret and any client it does not know.
    let refreshed = fixture
        .oauth
        .get_valid_upstream_auth_header(&fixture.service, now_ms() + 4_000_000)
        .await
        .unwrap();
    assert_eq!(refreshed.header.unwrap().1, "Bearer rotated-access");
    assert_eq!(fixture.mock.refreshes.load(Ordering::SeqCst), 1);
    assert!(fixture.mock.registrations.lock().await.is_empty());
}

#[tokio::test]
async fn registration_is_the_fallback_and_a_static_client_comes_first() {
    let supported = cimd_metadata();
    let with = |name: &str, value: Value| {
        let mut metadata = cimd_metadata();
        metadata[name] = value;
        metadata
    };
    let public = server_callback("https://mast.example");
    let fixture = Fixture::new().await;
    let start = async |metadata: &Value, options: OAuthFlowOptions<'_>| {
        *fixture.mock.metadata.lock().unwrap() = metadata.clone();
        fixture
            .oauth
            .start_oauth_flow(&fixture.service, &fixture.user.id, options)
            .await
            .map(|started| started.registration_method)
    };
    let paste = |uri| OAuthFlowOptions {
        callback_mode: OAuthCallbackMode::PasteRedirect,
        custom_redirect_uri: Some(uri),
        ..public
    };
    let cases = [
        ("unsupported", json!({}), public),
        (
            "no iss",
            with(
                "authorization_response_iss_parameter_supported",
                Value::Null,
            ),
            public,
        ),
        (
            "secret only",
            with(
                "token_endpoint_auth_methods_supported",
                json!(["client_secret_post"]),
            ),
            public,
        ),
        // Means client_secret_basic, not "none".
        (
            "unlisted methods",
            with("token_endpoint_auth_methods_supported", Value::Null),
            public,
        ),
        (
            "preferred",
            supported.clone(),
            OAuthFlowOptions {
                prefer_dcr: true,
                ..public
            },
        ),
        (
            "pasted",
            supported.clone(),
            paste("http://127.0.0.1:4545/callback"),
        ),
        (
            "pasted published URI",
            supported.clone(),
            paste("https://mast.example/oauth/callback"),
        ),
        (
            "local HTTPS",
            supported.clone(),
            server_callback("https://localhost:8443"),
        ),
        (
            "local HTTP",
            supported.clone(),
            OAuthFlowOptions {
                public_base_url: "http://127.0.0.1:8443",
                ..paste("http://127.0.0.1:8443/oauth/callback")
            },
        ),
    ];
    let expected = cases.len();
    for (name, metadata, options) in cases {
        let kind = start(&metadata, options).await.unwrap();
        assert_eq!(kind, RegistrationKind::Dcr, "{name}");
    }
    assert_eq!(fixture.mock.registrations.lock().await.len(), expected);
    let kind = start(&supported, public).await.unwrap();
    assert_eq!(kind, RegistrationKind::Cimd);

    let expires = now_ms() + 3_600_000;
    fixture
        .seed_tokens(&fixture.service, "primary-access", None, expires)
        .await;
    let kind = start(&supported, public).await.unwrap();
    assert_eq!(kind, RegistrationKind::Static);
    assert_eq!(fixture.mock.registrations.lock().await.len(), expected);
}

#[tokio::test]
async fn discovery_requires_an_explicit_pkce_s256_method() {
    use mast_egress::EgressPolicy;

    let fixture = Fixture::new().await;
    let resource = format!("{}/mcp", fixture.mock.base);
    for methods in [Value::Null, json!([]), json!(["plain"])] {
        *fixture.mock.metadata.lock().unwrap() =
            json!({"code_challenge_methods_supported": methods});
        let result = fixture
            .oauth
            .discover_metadata(&resource, &EgressPolicy::new(Vec::new(), true))
            .await;
        assert!(
            matches!(&result, Err(MastError::Upstream(m)) if m.contains("S256")),
            "{methods}: {result:?}"
        );
    }
}

#[tokio::test]
async fn discovery_tries_the_well_known_locations_in_order() {
    use mast_egress::EgressPolicy;

    const LOCATIONS: [&str; 3] = [
        "/.well-known/oauth-authorization-server/tenant",
        "/.well-known/openid-configuration/tenant",
        "/tenant/.well-known/openid-configuration",
    ];
    for serving in 0..LOCATIONS.len() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let resource = format!("{base}/mcp");
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let app = Router::new().fallback(move |uri: http::Uri| {
            let (base, log) = (base.clone(), log.clone());
            async move {
                let path = uri.path().to_owned();
                if path == "/.well-known/oauth-protected-resource/mcp" {
                    return Json(json!({
                        "resource": format!("{base}/mcp"),
                        "authorization_servers": [format!("{base}/tenant")],
                    }))
                    .into_response();
                }
                let found = path == LOCATIONS[serving];
                log.lock().unwrap().push(path);
                if found {
                    return Json(json!({
                        "issuer": format!("{base}/tenant"),
                        "authorization_endpoint": format!("{base}/authorize"),
                        "token_endpoint": format!("{base}/token"),
                        "code_challenge_methods_supported": ["S256"],
                    }))
                    .into_response();
                }
                // A web app that answers every unknown path with its page.
                "<!doctype html>".into_response()
            }
        });
        let _server = Server(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let fixture = Fixture::new().await;
        let metadata = fixture
            .oauth
            .discover_metadata(&resource, &EgressPolicy::new(Vec::new(), true))
            .await
            .unwrap();
        assert!(!metadata.client_id_metadata_document_supported);
        assert_eq!(*seen.lock().unwrap(), LOCATIONS[..=serving]);
    }
}

#[tokio::test]
async fn discovery_accepts_only_json_objects_with_status_200() {
    use mast_egress::EgressPolicy;

    // The document under test is served first; the others are always valid.
    for (resource_path, status, as_array, accepted) in [
        (true, StatusCode::OK, false, true),
        (true, StatusCode::OK, true, false),
        (true, StatusCode::CREATED, false, false),
        (
            true,
            StatusCode::NON_AUTHORITATIVE_INFORMATION,
            false,
            false,
        ),
        (false, StatusCode::OK, false, true),
        (false, StatusCode::OK, true, false),
        (false, StatusCode::CREATED, false, false),
        (false, StatusCode::NO_CONTENT, false, false),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let resource = format!("{base}/mcp");
        let app = Router::new().fallback(move |uri: http::Uri| async move {
            let is_resource = uri.path() == "/.well-known/oauth-protected-resource/mcp";
            let (object, array) = if is_resource {
                let (resource, servers) = (format!("{base}/mcp"), json!([base]));
                (
                    json!({"resource": resource, "authorization_servers": servers}),
                    json!([resource, servers]),
                )
            } else if uri.path().starts_with("/.well-known/oauth-authorization") {
                let (authorize, token) = (format!("{base}/authorize"), format!("{base}/token"));
                (
                    json!({
                        "issuer": base,
                        "authorization_endpoint": authorize,
                        "token_endpoint": token,
                        "code_challenge_methods_supported": ["S256"],
                    }),
                    // The same values in the order of the struct's fields.
                    json!([
                        base,
                        authorize,
                        token,
                        null,
                        [],
                        ["S256"],
                        null,
                        false,
                        false
                    ]),
                )
            } else {
                return StatusCode::NOT_FOUND.into_response();
            };
            if is_resource != resource_path {
                return Json(object).into_response();
            }
            let body = if as_array { array } else { object };
            (status, Json(body)).into_response()
        });
        let _server = Server(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));
        let fixture = Fixture::new().await;
        let result = fixture
            .oauth
            .discover_metadata(&resource, &EgressPolicy::new(Vec::new(), true))
            .await;
        assert_eq!(
            result.is_ok(),
            accepted,
            "{resource_path} {status} {as_array}: {result:?}"
        );
    }
}

/// A discovery that timed out has not looked at the Service since it began.
#[tokio::test]
async fn scope_options_notice_a_replaced_client_even_after_a_timeout() {
    for replaced in [false, true] {
        let mut fixture = Fixture::new().await;
        // Accepts connections and never answers.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = silent.local_addr().unwrap();
        fixture.service.upstream_url = Some(format!("http://{address}/mcp"));
        fixture
            .store
            .update_service(&fixture.service)
            .await
            .unwrap();
        let client = |scopes: &[&str]| OAuth21ClientSecretPayload {
            client_id: "static".into(),
            client_secret: None,
            authorization_endpoint: format!("http://{address}/authorize"),
            token_endpoint: format!("http://{address}/token"),
            issuer: None,
            scopes: scopes.iter().map(|&scope| scope.into()).collect(),
            basic_auth: false,
        };
        let store = async |scopes: &[&str]| {
            let kind = CredentialKind::Oauth21Client;
            fixture
                .oauth
                .store_credential(&fixture.service, kind, &client(scopes), None, now_ms())
                .await
                .unwrap();
        };
        store(&["read"]).await;

        let (oauth, service) = (fixture.oauth.clone(), fixture.service.clone());
        let pending = tokio::spawn(async move { oauth.scope_options(&service).await });
        let _connection = silent.accept().await.unwrap();
        store(if replaced {
            &["read", "admin"]
        } else {
            &["read"]
        })
        .await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(21)).await;
        tokio::time::resume();

        let result = pending.await.unwrap();
        if replaced {
            assert!(matches!(result, Err(MastError::Conflict(_))), "{result:?}");
        } else {
            let options = result.unwrap();
            assert_eq!(options.configured, ["read"]);
            let reason = options.discovery_error.unwrap();
            assert!(reason.contains("timed out"), "{reason}");
        }
    }
}
