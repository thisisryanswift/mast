//! MCP `resources/*` + `prompts/*` brokering and Bundle dispatch to stateful upstreams.

mod common;

use common::{Server, TestHook, create_agent, json_body};

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use http::header::AUTHORIZATION;
use http::{HeaderMap, Method, StatusCode};
use mast_core::*;
use mast_crypto::{Key256, VaultKeyRing};
use mast_mcp::*;
use mast_store::*;
use serde_json::{Value, json};
use tokio::sync::Mutex;

const SESSION: &str = "mcp-session-id";

#[tokio::test]
async fn resource_and_prompt_catalogs_are_forwarded_and_audited() {
    let f = Fixture::new().await;
    let listed = f.direct(&f.full, rpc("resources/list", json!({}))).await;
    assert_eq!(
        listed["result"]["resources"][0]["uri"],
        "file:///docs/readme.md"
    );
    let templates = f
        .direct(&f.full, rpc("resources/templates/list", json!({})))
        .await;
    assert_eq!(
        templates["result"]["resourceTemplates"][0]["uriTemplate"],
        "file:///docs/{name}"
    );
    let prompts = f.direct(&f.full, rpc("prompts/list", json!({}))).await;
    let prompt_names: Vec<_> = prompts["result"]["prompts"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["name"].as_str())
        .collect();
    assert!(prompt_names.contains(&"summarize"));
    assert!(
        !prompt_names.contains(&"dangerous"),
        "denied prompt must be filtered out: {prompt_names:?}"
    );

    assert_eq!(
        f.upstream_methods("full").await,
        ["resources/list", "resources/templates/list", "prompts/list"]
    );
    let events = f.audit().await;
    assert_eq!(
        events
            .iter()
            .map(|e| e.event_type.as_str())
            .collect::<Vec<_>>(),
        [
            "mcp.resources_list",
            "mcp.resources_list",
            "mcp.prompts_list"
        ]
    );
    assert!(events.iter().all(|e| e.decision == AuditDecision::Allow
        && e.service_id.as_ref() == Some(&f.full.id)
        && e.credential_id.is_some()));
}

#[tokio::test]
async fn upstreams_without_resources_or_prompts_yield_clean_empty_catalogs() {
    let f = Fixture::new().await;
    for (method, key) in [
        ("resources/list", "resources"),
        ("resources/templates/list", "resourceTemplates"),
        ("prompts/list", "prompts"),
    ] {
        let response = f.direct(&f.bare, rpc(method, json!({}))).await;
        assert_eq!(
            response,
            json!({"jsonrpc":"2.0","id":7,"result":{key: []}}),
            "{method}"
        );
    }
    assert_eq!(f.upstream_methods("bare").await.len(), 3);
    let events = f.audit().await;
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(|e| e.decision == AuditDecision::Allow));
}

#[tokio::test]
async fn resources_read_is_policy_gated_by_resource_uri() {
    let f = Fixture::new().await;
    let read = f
        .direct(
            &f.full,
            rpc("resources/read", json!({"uri":"file:///docs/readme.md"})),
        )
        .await;
    assert_eq!(read["result"]["contents"][0]["text"], "readme contents");

    for uri in ["file:///secret/key.pem", "file:///unlisted.txt"] {
        let denied = f
            .direct(&f.full, rpc("resources/read", json!({"uri": uri})))
            .await;
        assert_refusal(&denied, "policy_denied");
    }
    // Only the allowed read reached the upstream.
    assert_eq!(f.upstream_methods("full").await, ["resources/read"]);

    let events = f.audit().await;
    assert_eq!(
        events
            .iter()
            .map(|e| (
                e.event_type.as_str(),
                e.capability.as_deref().unwrap(),
                e.decision
            ))
            .collect::<Vec<_>>(),
        [
            (
                "mcp.resources_read",
                "resource:file:///docs/readme.md",
                AuditDecision::Allow
            ),
            (
                "mcp.resources_read",
                "resource:file:///secret/key.pem",
                AuditDecision::Deny
            ),
            (
                "mcp.resources_read",
                "resource:file:///unlisted.txt",
                AuditDecision::Deny
            ),
        ]
    );
    let missing = f
        .send_direct(&f.full, rpc("resources/read", json!({})))
        .await;
    assert!(matches!(missing, Err(MastError::Validation(_))));
}

#[tokio::test]
async fn prompts_get_is_policy_gated_with_jit_support() {
    let f = Fixture::new().await;
    let got = f
        .direct(
            &f.full,
            rpc(
                "prompts/get",
                json!({"name":"summarize","arguments":{"topic":"x"}}),
            ),
        )
        .await;
    assert_eq!(got["result"]["messages"][0]["role"], "user");

    let denied = f
        .direct(&f.full, rpc("prompts/get", json!({"name":"dangerous"})))
        .await;
    assert_refusal(&denied, "policy_denied");

    let pending = f
        .direct(&f.full, rpc("prompts/get", json!({"name":"review"})))
        .await;
    assert_refusal(&pending, "pending_approval");
    let calls = f.hook.calls.lock().await;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].capability, "prompt:review");
    drop(calls);

    f.hook.approve.store(true, Ordering::SeqCst);
    let approved = f
        .direct(&f.full, rpc("prompts/get", json!({"name":"review"})))
        .await;
    assert_eq!(approved["result"]["messages"][0]["role"], "user");

    assert_eq!(
        f.upstream_methods("full").await,
        ["prompts/get", "prompts/get"]
    );
    let decisions: Vec<_> = f
        .audit()
        .await
        .into_iter()
        .map(|e| {
            assert_eq!(e.event_type, "mcp.prompts_get");
            (e.capability.unwrap(), e.decision)
        })
        .collect();
    assert_eq!(
        decisions,
        [
            ("prompt:summarize".to_owned(), AuditDecision::Allow),
            ("prompt:dangerous".to_owned(), AuditDecision::Deny),
            ("prompt:review".to_owned(), AuditDecision::Ask),
            ("prompt:review".to_owned(), AuditDecision::Allow),
        ]
    );
}

#[tokio::test]
async fn bundles_answer_catalog_probes_with_empty_lists() {
    let f = Fixture::new().await;
    for (method, key) in [
        ("resources/list", "resources"),
        ("resources/templates/list", "resourceTemplates"),
        ("prompts/list", "prompts"),
    ] {
        let response = json_body(f.bundle(rpc(method, json!({}))).await.unwrap()).await;
        assert_eq!(response["result"], json!({key: []}), "{method}");
    }
    for body in [
        rpc("resources/read", json!({"uri":"file:///docs/readme.md"})),
        rpc("prompts/get", json!({"name":"summarize"})),
    ] {
        assert!(matches!(f.bundle(body).await, Err(MastError::Forbidden(_))));
    }
    assert!(f.mock.calls.lock().await.is_empty());
}

#[tokio::test]
async fn bundle_initializes_stateful_upstream_sessions_and_recovers_from_stale_ones() {
    let f = Fixture::new().await;
    // The stateful upstream refuses calls that skip initialization.
    let direct = f.send_direct(&f.stateful, tool_call("echo")).await.unwrap();
    assert_eq!(direct.status, StatusCode::BAD_REQUEST);
    f.mock.calls.lock().await.clear();

    let first = json_body(f.bundle(tool_call("state__echo")).await.unwrap()).await;
    assert_eq!(first["result"]["echo"], "echo");
    let second = json_body(f.bundle(tool_call("state__echo")).await.unwrap()).await;
    assert_eq!(second["result"]["echo"], "echo");
    assert_eq!(
        f.mock.calls_for("stateful").await,
        [
            ("initialize".to_owned(), None),
            (
                "notifications/initialized".to_owned(),
                Some("session-1".to_owned())
            ),
            ("tools/call".to_owned(), Some("session-1".to_owned())),
            ("tools/call".to_owned(), Some("session-1".to_owned())),
        ]
    );

    // The upstream restarts and forgets every session: MAST re-initializes once.
    f.mock.sessions.lock().await.clear();
    f.mock.calls.lock().await.clear();
    let recovered = json_body(f.bundle(tool_call("state__echo")).await.unwrap()).await;
    assert_eq!(recovered["result"]["echo"], "echo");
    assert_eq!(
        f.mock.calls_for("stateful").await,
        [
            ("tools/call".to_owned(), Some("session-1".to_owned())),
            ("initialize".to_owned(), None),
            (
                "notifications/initialized".to_owned(),
                Some("session-2".to_owned())
            ),
            ("tools/call".to_owned(), Some("session-2".to_owned())),
        ]
    );
    // One policy decision per call (the direct probe plus three Bundle calls),
    // even though the transport retried after the stale session.
    let tool_events = f
        .audit()
        .await
        .into_iter()
        .filter(|e| e.event_type == "mcp.tool_call")
        .count();
    assert_eq!(tool_events, 4);
}

#[tokio::test]
async fn bundle_calls_answered_with_400_run_once_and_leave_the_session() {
    let f = Fixture::new().await;
    f.bundle(tool_call("state__echo")).await.unwrap();
    f.mock.calls.lock().await.clear();

    // The upstream may have acted before it answered, so the call must not run again.
    f.mock.reject_calls.store(true, Ordering::SeqCst);
    let rejected = f.bundle(tool_call("state__echo")).await.unwrap();
    assert_eq!(rejected.status, StatusCode::BAD_REQUEST);
    assert_eq!(f.upstream_methods("stateful").await, ["tools/call"]);

    // The 400 may have meant a lost session: the next call does not depend on it.
    f.mock.reject_calls.store(false, Ordering::SeqCst);
    f.mock.sessions.lock().await.clear();
    f.mock.calls.lock().await.clear();
    let next = json_body(f.bundle(tool_call("state__echo")).await.unwrap()).await;
    assert_eq!(next["result"]["echo"], "echo");
    assert_eq!(
        f.upstream_methods("stateful").await,
        ["initialize", "notifications/initialized", "tools/call"]
    );
}

#[tokio::test]
async fn bundle_calls_without_an_upstream_session_run_once_on_404() {
    let f = Fixture::new().await;
    f.mock.stateless.store(true, Ordering::SeqCst);
    f.bundle(tool_call("state__echo")).await.unwrap();
    // The session is pooled, although the upstream gave it no ID.
    f.mock.calls.lock().await.clear();
    f.bundle(tool_call("state__echo")).await.unwrap();
    assert_eq!(f.upstream_methods("stateful").await, ["tools/call"]);

    // Without a session to lose, 404 answers the call itself, which may have run.
    f.mock.calls.lock().await.clear();
    f.mock.missing_calls.store(true, Ordering::SeqCst);
    let missing = f.bundle(tool_call("state__echo")).await.unwrap();
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(f.upstream_methods("stateful").await, ["tools/call"]);
}

#[tokio::test]
async fn refused_bundle_sessions_are_never_kept() {
    let f = Fixture::new().await;
    let handshake = ["initialize", "notifications/initialized", "tools/call"];
    let refusals = [
        (&f.mock.reject_calls, StatusCode::BAD_REQUEST),
        (&f.mock.missing_calls, StatusCode::NOT_FOUND),
    ];
    for (refuse, status) in refusals {
        // The first call of a session is refused, so the next one starts another.
        refuse.store(true, Ordering::SeqCst);
        for _ in 0..2 {
            f.mock.calls.lock().await.clear();
            let refused = f.bundle(tool_call("state__echo")).await.unwrap();
            assert_eq!(refused.status, status);
            assert_eq!(f.upstream_methods("stateful").await, handshake);
        }
        refuse.store(false, Ordering::SeqCst);
    }

    // The same goes for the repeated call after a lost session.
    f.bundle(tool_call("state__echo")).await.unwrap();
    f.mock.missing_calls.store(true, Ordering::SeqCst);
    f.mock.calls.lock().await.clear();
    f.bundle(tool_call("state__echo")).await.unwrap();
    let repeated = [&["tools/call"][..], &handshake].concat();
    assert_eq!(f.upstream_methods("stateful").await, repeated);
    f.mock.calls.lock().await.clear();
    f.bundle(tool_call("state__echo")).await.unwrap();
    assert_eq!(f.upstream_methods("stateful").await, handshake);
}

fn rpc(method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0","id":7,"method":method,"params":params})
}

fn tool_call(name: &str) -> Value {
    rpc("tools/call", json!({"name": name, "arguments": {}}))
}

fn assert_refusal(response: &Value, error: &str) {
    assert_eq!(response["id"], 7);
    assert_eq!(response["result"]["isError"], true);
    assert_eq!(response["result"]["structuredContent"]["mast_error"], error);
}

struct Fixture {
    store: Arc<SqliteStore>,
    gateway: Arc<McpGateway<SqliteStore>>,
    bundle_gateway: BundleGateway<SqliteStore>,
    bundle: Bundle,
    agent: Agent,
    token: SecretString,
    full: Service,
    bare: Service,
    stateful: Service,
    hook: Arc<TestHook>,
    mock: Arc<Mock>,
    _server: Server,
}

impl Fixture {
    async fn new() -> Self {
        let mock = Arc::new(Mock::default());
        let app = axum::Router::new()
            .route("/{service}", axum::routing::post(mock_upstream))
            .with_state(mock.clone());
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = Server(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap()
        }));

        let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
        let keyring = Arc::new(VaultKeyRing::new());
        let oauth = Arc::new(OAuthManager::new(store.clone(), keyring.clone()).unwrap());
        let hook = Arc::new(TestHook::default());
        let gateway = Arc::new(McpGateway::new(
            store.clone(),
            keyring.clone(),
            oauth.clone(),
            hook.clone(),
        ));
        let bundle_gateway = BundleGateway::new(gateway.clone(), store.clone());
        let now = now_ms();
        let user = User {
            id: UserId::new(),
            username: "owner".into(),
            display_name: "Owner".into(),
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
            slug: "work".into(),
            display_name: "Work".into(),
            lock_policy: VaultLockPolicy::RamLocked,
            auto_lock_seconds: None,
            kek_version: 1,
            unmatched_host_policy: UnmatchedHostPolicy::Deny,
            created_at: now,
            updated_at: now,
        };
        store.create_vault(&vault).await.unwrap();
        keyring.unlock(&vault, Key256::generate());
        let (agent, token) = create_agent(&store, &user, "agent").await;

        let mut services = Vec::new();
        for slug in ["full", "bare", "stateful"] {
            let service = Service {
                id: ServiceId::new(),
                vault_id: vault.id.clone(),
                slug: slug.into(),
                display_name: slug.into(),
                service_kind: ServiceKind::McpRemote,
                upstream_url: Some(format!("{base}/{slug}")),
                mcp_transport: Some(McpTransport::StreamableHttp),
                auth_mode: AuthMode::StaticBearer,
                config_json: r#"{"allow_loopback":true}"#.into(),
                audit_redaction_mode: AuditRedactionMode::KeysOnly,
                discovered_tools_json: Some(
                    json!([{"name":"echo","description":"Echo","input_schema":{"type":"object"}}])
                        .to_string(),
                ),
                tools_synced_at: Some(now),
                enabled: true,
                created_at: now,
                updated_at: now,
            };
            store.create_service(&service).await.unwrap();
            oauth
                .store_credential(
                    &service,
                    CredentialKind::StaticSecret,
                    &StaticSecretPayload {
                        header_name: None,
                        value: format!("{slug}-secret"),
                    },
                    None,
                    now,
                )
                .await
                .unwrap();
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
                ("echo", PolicyEffect::Allow),
                ("resource:file:///docs/readme.md", PolicyEffect::Allow),
                ("resource:file:///docs/{name}", PolicyEffect::Allow),
                ("resource:file:///secret/**", PolicyEffect::Deny),
                ("prompt:summarize", PolicyEffect::Allow),
                ("prompt:dangerous", PolicyEffect::Deny),
                ("prompt:review", PolicyEffect::Ask),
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
            services.push(service);
        }
        let stateful = services.pop().unwrap();
        let bare = services.pop().unwrap();
        let full = services.pop().unwrap();

        let bundle = Bundle {
            id: BundleId::new(),
            owner_user_id: user.id.clone(),
            slug: "work".into(),
            display_name: "Work".into(),
            description: String::new(),
            created_at: now,
            updated_at: now,
        };
        let entries = [BundleService {
            id: BundleServiceId::new(),
            bundle_id: bundle.id.clone(),
            service_id: stateful.id.clone(),
            tool_prefix: "state".into(),
            position: 0,
            created_at: now,
        }];
        store.create_bundle(&bundle, &entries).await.unwrap();
        Self {
            store,
            gateway,
            bundle_gateway,
            bundle,
            agent,
            token,
            full,
            bare,
            stateful,
            hook,
            mock,
            _server: server,
        }
    }

    fn headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            format!("Bearer {}", self.token.expose_secret())
                .parse()
                .unwrap(),
        );
        headers
    }

    async fn send_direct(&self, service: &Service, body: Value) -> MastResult<McpHttpResponse> {
        self.gateway
            .handle_streamable_http(McpHttpRequest {
                method: Method::POST,
                service_id: service.id.clone(),
                endpoint_path: format!("/mcp/work/{}", service.slug),
                headers: self.headers(),
                body: body.to_string().into(),
                now_ms: now_ms(),
            })
            .await
    }

    async fn direct(&self, service: &Service, body: Value) -> Value {
        json_body(self.send_direct(service, body).await.unwrap()).await
    }

    async fn bundle(&self, body: Value) -> MastResult<McpHttpResponse> {
        self.bundle_gateway
            .handle_bundle_http(BundleHttpRequest {
                agent: self.agent.clone(),
                bundle: self.bundle.clone(),
                method: Method::POST,
                headers: self.headers(),
                body: body.to_string().into(),
                now_ms: now_ms(),
            })
            .await
    }

    async fn upstream_methods(&self, service: &str) -> Vec<String> {
        self.mock
            .calls_for(service)
            .await
            .into_iter()
            .map(|(method, _)| method)
            .collect()
    }

    async fn audit(&self) -> Vec<AuditEvent> {
        self.store.list_all_audit_events_ordered().await.unwrap()
    }
}

type Call = (String, String, Option<String>);

#[derive(Default)]
struct Mock {
    calls: Mutex<Vec<Call>>,
    sessions: Mutex<HashSet<String>>,
    initialized: Mutex<HashSet<String>>,
    next_session: AtomicUsize,
    /// Answer every `tools/call` with 400.
    reject_calls: AtomicBool,
    /// Answer every `tools/call` with 404.
    missing_calls: AtomicBool,
    /// Issue no session IDs and accept calls without one.
    stateless: AtomicBool,
}

impl Mock {
    async fn calls_for(&self, service: &str) -> Vec<(String, Option<String>)> {
        self.calls
            .lock()
            .await
            .iter()
            .filter(|(name, ..)| name == service)
            .map(|(_, method, session)| (method.clone(), session.clone()))
            .collect()
    }
}

async fn mock_upstream(
    axum::extract::Path(service): axum::extract::Path<String>,
    axum::extract::State(mock): axum::extract::State<Arc<Mock>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let rpc: Value = serde_json::from_slice(&body).unwrap();
    let method = rpc["method"].as_str().unwrap().to_owned();
    let session = headers
        .get(SESSION)
        .map(|value| value.to_str().unwrap().to_owned());
    mock.calls
        .lock()
        .await
        .push((service.clone(), method.clone(), session.clone()));
    if headers[AUTHORIZATION] != format!("Bearer {service}-secret") {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if method == "tools/call" && mock.reject_calls.load(Ordering::SeqCst) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if method == "tools/call" && mock.missing_calls.load(Ordering::SeqCst) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let reply = |result: Value| {
        axum::Json(json!({"jsonrpc":"2.0","id":rpc["id"],"result":result})).into_response()
    };
    if service == "stateful" && mock.stateless.load(Ordering::SeqCst) {
        return match method.as_str() {
            "initialize" => reply(json!({"protocolVersion":"2025-06-18"})),
            "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
            _ => reply(json!({"content":[],"echo":rpc["params"]["name"]})),
        };
    }
    if service == "stateful" {
        return match method.as_str() {
            "initialize" => {
                let id = format!(
                    "session-{}",
                    mock.next_session.fetch_add(1, Ordering::SeqCst) + 1
                );
                mock.sessions.lock().await.insert(id.clone());
                let mut response =
                    reply(json!({"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}));
                response.headers_mut().insert(SESSION, id.parse().unwrap());
                response
            }
            _ if session.is_none() => StatusCode::BAD_REQUEST.into_response(),
            _ if !mock
                .sessions
                .lock()
                .await
                .contains(session.as_ref().unwrap()) =>
            {
                StatusCode::NOT_FOUND.into_response()
            }
            _ if headers.get("mcp-protocol-version").unwrap() != "2025-06-18" => {
                StatusCode::BAD_REQUEST.into_response()
            }
            "notifications/initialized" => {
                mock.initialized.lock().await.insert(session.unwrap());
                StatusCode::ACCEPTED.into_response()
            }
            "tools/call"
                if mock
                    .initialized
                    .lock()
                    .await
                    .contains(session.as_ref().unwrap()) =>
            {
                reply(json!({"content":[],"echo":rpc["params"]["name"]}))
            }
            _ => StatusCode::BAD_REQUEST.into_response(),
        };
    }
    let catalog_method = method.starts_with("resources/") || method.starts_with("prompts/");
    if service == "bare" && catalog_method {
        return axum::Json(json!({
            "jsonrpc":"2.0","id":rpc["id"],
            "error":{"code":-32601,"message":"Method not found"}
        }))
        .into_response();
    }
    match method.as_str() {
        "resources/list" => reply(json!({"resources":[
            {"uri":"file:///docs/readme.md","name":"readme"}
        ]})),
        "resources/templates/list" => reply(json!({"resourceTemplates":[
            {"uriTemplate":"file:///docs/{name}","name":"docs"}
        ]})),
        "resources/read" => reply(json!({"contents":[
            {"uri":rpc["params"]["uri"],"text":"readme contents"}
        ]})),
        "prompts/list" => reply(json!({"prompts":[{"name":"summarize"}]})),
        "prompts/get" => reply(json!({"messages":[
            {"role":"user","content":{"type":"text","text":"prompt"}}
        ]})),
        "tools/call" => reply(json!({"content":[],"echo":rpc["params"]["name"]})),
        _ => StatusCode::BAD_REQUEST.into_response(),
    }
}
