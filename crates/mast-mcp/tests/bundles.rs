mod common;

use common::{Server, TestHook, Wiring, create_agent, grant_for, json_body};

use std::sync::{Arc, atomic::Ordering};

use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode, header::AUTHORIZATION};
use mast_core::*;
use mast_crypto::{Key256, VaultKeyRing};
use mast_mcp::*;
use mast_store::*;
use serde_json::{Value, json};
use tokio::sync::Mutex;

#[tokio::test]
async fn zero_active_grants_reject_bundle_requests() {
    let fixture = Fixture::new().await;
    for body in [
        rpc("initialize", json!({"protocolVersion":"2025-03-26"})),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        rpc("ping", json!({})),
        rpc("tools/list", json!({})),
        call("dns__read"),
    ] {
        assert!(matches!(
            fixture.send(body).await,
            Err(MastError::Forbidden(_))
        ));
    }
    assert!(fixture.upstream_calls.lock().await.is_empty());
    assert!(fixture.hook.calls.lock().await.is_empty());
}

#[tokio::test]
async fn bundle_rejects_a_bearer_token_for_a_different_agent() {
    let fixture = Fixture::new().await;
    grant_for(&fixture.store, &fixture.alice, &fixture.agent, &fixture.dns).await;
    let (other, _) = create_agent(&fixture.store, &fixture.alice, "other").await;
    let response = fixture
        .bundle_gateway
        .handle_bundle_http(BundleHttpRequest {
            agent: other,
            bundle: fixture.bundle.clone(),
            method: Method::POST,
            headers: fixture.headers(),
            body: rpc("tools/list", json!({})).to_string().into(),
            now_ms: now_ms(),
        })
        .await;
    assert!(matches!(response, Err(MastError::Unauthorized(_))));
    assert!(fixture.upstream_calls.lock().await.is_empty());
}

#[test]
fn tool_names_preserve_separators_in_the_raw_name() {
    let name = prefix_tool_name("dns", "read__zone");
    assert_eq!(name, "dns__read__zone");
    assert_eq!(split_prefixed_tool_name(&name), Some(("dns", "read__zone")));
}

#[tokio::test]
async fn bundle_lists_filtered_tools_and_dispatches_with_per_service_credentials() {
    let fixture = Fixture::new().await;
    grant_for(&fixture.store, &fixture.alice, &fixture.agent, &fixture.dns).await;
    grant_for(
        &fixture.store,
        &fixture.bob,
        &fixture.agent,
        &fixture.billing,
    )
    .await;

    let initialized = fixture
        .send(rpc("initialize", json!({"protocolVersion":"2025-03-26"})))
        .await
        .unwrap();
    assert_eq!(
        json_body(initialized).await["result"],
        json!({
            "protocolVersion":"2025-03-26", "serverInfo":{"name":"mast-bundle-work","version":env!("CARGO_PKG_VERSION")},
            "capabilities":{"tools":{}}
        })
    );
    let notification = fixture
        .send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
        .await
        .unwrap();
    assert_eq!(notification.status, StatusCode::ACCEPTED);
    assert_eq!(
        json_body(fixture.send(rpc("ping", json!({}))).await.unwrap()).await["result"],
        json!({})
    );
    assert!(fixture.upstream_calls.lock().await.is_empty());

    let listed = json_body(fixture.send(rpc("tools/list", json!({}))).await.unwrap()).await;
    assert_eq!(
        tool_names(&listed),
        [
            "dns__read",
            "dns__review",
            "billing__read",
            "billing__review"
        ]
    );
    for tool in listed["result"]["tools"].as_array().unwrap() {
        assert_eq!(tool["inputSchema"], json!({"type":"object"}));
        if tool["name"].as_str().unwrap().ends_with("__review") {
            assert!(
                tool["description"]
                    .as_str()
                    .unwrap()
                    .contains("[Requires human approval via MAST]")
            );
        }
    }
    let discoveries = std::mem::take(&mut *fixture.upstream_calls.lock().await);
    assert_eq!(
        discoveries
            .iter()
            .map(|(service, request)| (service.as_str(), request["method"].as_str().unwrap()))
            .collect::<Vec<_>>(),
        [
            ("billing", "initialize"),
            ("billing", "notifications/initialized"),
            ("billing", "tools/list")
        ]
    );
    let events = fixture.store.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, "mcp.bundle_tools_list");
    assert_eq!(events[0].decision, AuditDecision::Allow);
    assert_eq!(
        serde_json::from_str::<Value>(&events[0].sanitized_meta_json).unwrap()["tool_count"],
        4
    );

    for service in ["dns", "billing"] {
        let response = json_body(
            fixture
                .send(call(&format!("{service}__read")))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(response["result"]["service"], service);
        assert_eq!(response["result"]["tool"], "read");
    }
    let denied = json_body(fixture.send(call("dns__write")).await.unwrap()).await;
    assert_refusal(&denied, "policy_denied");
    // Each Service gets one MAST-owned upstream session before its first call.
    assert_eq!(
        fixture
            .upstream_calls
            .lock()
            .await
            .iter()
            .map(|(service, request)| (service.as_str(), request["method"].as_str().unwrap()))
            .collect::<Vec<_>>(),
        [
            ("dns", "initialize"),
            ("dns", "notifications/initialized"),
            ("dns", "tools/call"),
            ("billing", "initialize"),
            ("billing", "notifications/initialized"),
            ("billing", "tools/call"),
        ]
    );
}

#[tokio::test]
async fn bundle_tools_list_preserves_annotations_only_when_present() {
    let fixture = Fixture::new().await;
    grant_for(&fixture.store, &fixture.alice, &fixture.agent, &fixture.dns).await;
    grant_for(
        &fixture.store,
        &fixture.bob,
        &fixture.agent,
        &fixture.billing,
    )
    .await;

    let listed = json_body(fixture.send(rpc("tools/list", json!({}))).await.unwrap()).await;
    let annotations: Vec<_> = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| (tool["name"].as_str().unwrap(), tool.get("annotations")))
        .collect();
    // The dns catalog is cached; billing's is discovered live.
    assert_eq!(
        annotations,
        [
            (
                "dns__read",
                Some(&json!({
                    "readOnlyHint":true, "destructiveHint":false,
                    "idempotentHint":true, "openWorldHint":false
                }))
            ),
            ("dns__review", None),
            ("billing__read", Some(&json!({"openWorldHint":true}))),
            ("billing__review", None),
        ]
    );
}

#[tokio::test]
async fn bundle_hides_ungranted_services_and_refuses_their_prefix_like_an_unknown_prefix() {
    let fixture = Fixture::new().await;
    grant_for(&fixture.store, &fixture.alice, &fixture.agent, &fixture.dns).await;
    let mut expired = grant_for(
        &fixture.store,
        &fixture.bob,
        &fixture.agent,
        &fixture.billing,
    )
    .await;
    expired.expires_at = Some(now_ms());
    fixture.store.update_grant(&expired).await.unwrap();

    let response = json_body(fixture.send(rpc("tools/list", json!({}))).await.unwrap()).await;
    assert_eq!(tool_names(&response), ["dns__read", "dns__review"]);
    for name in [
        "billing__review",
        "unknown__review",
        "review",
        "dns__",
        "__review",
    ] {
        let response = json_body(fixture.send(call(name)).await.unwrap()).await;
        assert_refusal(&response, "bundle_tool_not_found");
    }
    assert!(fixture.upstream_calls.lock().await.is_empty());
    assert!(fixture.hook.calls.lock().await.is_empty());
    let events = fixture
        .store
        .list_audit_events(&AuditListFilter {
            decision: Some(AuditDecision::Deny),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(events.len(), 5);
    assert!(
        events
            .iter()
            .all(|event| event.event_type == "mcp.bundle_tool_call" && event.service_id.is_none())
    );
}

/// A Bundle is a curated list, so what cannot be used is left out of it.
#[tokio::test]
async fn bundle_leaves_out_a_disabled_service() {
    let fixture = Fixture::new().await;
    grant_for(&fixture.store, &fixture.alice, &fixture.agent, &fixture.dns).await;
    grant_for(
        &fixture.store,
        &fixture.bob,
        &fixture.agent,
        &fixture.billing,
    )
    .await;
    let disabled = Service {
        enabled: false,
        ..fixture.billing.clone()
    };
    fixture.store.update_service(&disabled).await.unwrap();
    let response = json_body(fixture.send(rpc("tools/list", json!({}))).await.unwrap()).await;
    assert_eq!(tool_names(&response), ["dns__read", "dns__review"]);
    let response = json_body(fixture.send(call("billing__read")).await.unwrap()).await;
    assert_refusal(&response, "bundle_tool_not_found");
    // Asked for by name, it is refused as disabled.
    let direct = fixture.direct_billing(rpc("tools/list", json!({}))).await;
    assert!(matches!(direct, Err(MastError::ServiceDisabled(_))));
    assert!(fixture.upstream_calls.lock().await.is_empty());
}

#[tokio::test]
async fn cross_user_grant_authorizes_bobs_service_and_routes_ask_to_bobs_vault() {
    let fixture = Fixture::new().await;
    grant_for(&fixture.store, &fixture.alice, &fixture.agent, &fixture.dns).await;
    for body in [rpc("tools/list", json!({})), call("review")] {
        assert!(matches!(
            fixture.direct_billing(body).await,
            Err(MastError::Forbidden(_))
        ));
    }
    assert_refusal(
        &json_body(fixture.send(call("billing__review")).await.unwrap()).await,
        "bundle_tool_not_found",
    );
    assert!(fixture.hook.calls.lock().await.is_empty());
    assert!(fixture.upstream_calls.lock().await.is_empty());

    let grant = grant_for(
        &fixture.store,
        &fixture.bob,
        &fixture.agent,
        &fixture.billing,
    )
    .await;
    let direct_list = json_body(
        fixture
            .direct_billing(rpc("tools/list", json!({})))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(tool_names(&direct_list), ["read", "review"]);
    fixture.hook.approve.store(true, Ordering::SeqCst);
    for result in [
        fixture.direct_billing(call("review")).await,
        fixture.send(call("billing__review")).await,
    ] {
        let response = json_body(result.unwrap()).await;
        assert_eq!(response["result"]["service"], "billing");
        assert_eq!(response["result"]["tool"], "review");
    }
    let calls = fixture.hook.calls.lock().await;
    assert_eq!(calls.len(), 2);
    for ctx in calls.iter() {
        assert_eq!(ctx.agent.owner_user_id, fixture.alice.id);
        assert_eq!(ctx.vault.owner_user_id, fixture.bob.id);
        assert_eq!(ctx.vault.id, fixture.billing.vault_id);
        assert_eq!(ctx.grant.id, grant.id);
        assert_eq!(ctx.capability, "review");
    }
}

#[tokio::test]
async fn bundle_tools_list_skips_un_enrolled_service_without_hiding_healthy_ones() {
    let fixture = Fixture::new().await;
    // Remove billing's credential (simulating an OAuth service not yet enrolled).
    fixture
        .store
        .delete_credentials_for_service(&fixture.billing.id)
        .await
        .unwrap();
    grant_for(&fixture.store, &fixture.alice, &fixture.agent, &fixture.dns).await;
    grant_for(
        &fixture.store,
        &fixture.bob,
        &fixture.agent,
        &fixture.billing,
    )
    .await;

    let listed = json_body(fixture.send(rpc("tools/list", json!({}))).await.unwrap()).await;
    assert_eq!(tool_names(&listed), ["dns__read", "dns__review"]);
}

fn tool_names(response: &Value) -> Vec<&str> {
    response["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect()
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
    alice: User,
    bob: User,
    agent: Agent,
    token: SecretString,
    dns: Service,
    billing: Service,
    hook: Arc<TestHook>,
    upstream_calls: UpstreamCalls,
    _server: Server,
}

impl Fixture {
    async fn new() -> Self {
        let upstream_calls = Arc::new(Mutex::new(Vec::new()));
        let app = axum::Router::new()
            .route("/{service}", axum::routing::post(mock_upstream))
            .with_state(upstream_calls.clone());
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = Server(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap()
        }));
        let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
        let keyring = Arc::new(VaultKeyRing::new());
        let wiring = Arc::new(Wiring::new(&store, &keyring));
        let hook = TestHook::new(&store);
        let gateway = Arc::new(wiring.gateway(hook.clone()));
        let bundle_gateway = BundleGateway::new(gateway.clone(), store.clone());
        let alice = user(&store, "alice").await;
        let bob = user(&store, "bob").await;
        let (agent, token) = create_agent(&store, &alice, "agent").await;
        let now = now_ms();
        let bundle = Bundle {
            id: BundleId::new(),
            owner_user_id: alice.id.clone(),
            slug: "work".into(),
            display_name: "Work".into(),
            description: String::new(),
            created_at: now,
            updated_at: now,
        };
        let mut services = Vec::new();
        let mut entries = Vec::new();
        for (slug, owner, position, cached) in
            [("billing", &bob, 1, false), ("dns", &alice, 0, true)]
        {
            let vault = Vault {
                id: VaultId::new(),
                owner_user_id: owner.id.clone(),
                slug: slug.into(),
                display_name: slug.into(),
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
                vault_id: vault.id,
                slug: slug.into(),
                display_name: slug.into(),
                service_kind: ServiceKind::McpRemote,
                upstream_url: Some(format!("{base}/{slug}")),
                mcp_transport: Some(McpTransport::StreamableHttp),
                auth_mode: AuthMode::Oauth21,
                config_json: r#"{"allow_loopback":true}"#.into(),
                audit_redaction_mode: AuditRedactionMode::KeysOnly,
                discovered_tools_json: cached.then(|| {
                    json!([
                        {"name":"read","description":"Read","input_schema":{"type":"object"},
                         "annotations":{"readOnlyHint":true,"destructiveHint":false,
                                        "idempotentHint":true,"openWorldHint":false}},
                        {"name":"review","description":"Review","input_schema":{"type":"object"}},
                        {"name":"write","description":"Write","input_schema":{"type":"object"}}
                    ])
                    .to_string()
                }),
                tools_synced_at: cached.then_some(now),
                enabled: true,
                created_at: now,
                updated_at: now,
            };
            store.create_service(&service).await.unwrap();
            wiring
                .put(
                    &service,
                    CredentialKind::Oauth21Tokens,
                    &OAuth21TokenPayload {
                        access_token: format!("{slug}-mock-access"),
                        refresh_token: None,
                        token_type: "Bearer".into(),
                        scope: None,
                        expires_at_ms: Some(now + 3_600_000),
                    },
                    Some(now + 3_600_000),
                    now,
                )
                .await
                .unwrap();
            entries.push(BundleService {
                id: BundleServiceId::new(),
                bundle_id: bundle.id.clone(),
                service_id: service.id.clone(),
                tool_prefix: slug.into(),
                position,
                created_at: now,
            });
            services.push(service);
        }
        store.create_bundle(&bundle, &entries).await.unwrap();
        let dns = services.pop().unwrap();
        let billing = services.pop().unwrap();
        Self {
            store,
            gateway,
            bundle_gateway,
            bundle,
            alice,
            bob,
            agent,
            token,
            dns,
            billing,
            hook,
            upstream_calls,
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

    async fn direct_billing(&self, body: Value) -> MastResult<McpHttpResponse> {
        self.gateway
            .handle_streamable_http(McpHttpRequest {
                method: Method::POST,
                service_id: self.billing.id.clone(),
                endpoint_path: "/mcp/billing/billing".into(),
                headers: self.headers(),
                body: body.to_string().into(),
                now_ms: now_ms(),
            })
            .await
    }

    async fn send(&self, body: Value) -> MastResult<McpHttpResponse> {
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
}

async fn user(store: &SqliteStore, name: &str) -> User {
    let now = now_ms();
    let user = User {
        id: UserId::new(),
        username: name.into(),
        display_name: name.into(),
        email: None,
        password_hash: None,
        role: UserRole::Admin,
        require_strong_auth: false,
        disabled_at: None,
        created_at: now,
        updated_at: now,
    };
    store.create_user(&user).await.unwrap();
    user
}

type UpstreamCalls = Arc<Mutex<Vec<(String, Value)>>>;

async fn mock_upstream(
    axum::extract::Path(service): axum::extract::Path<String>,
    axum::extract::State(calls): axum::extract::State<UpstreamCalls>,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let rpc: Value = serde_json::from_slice(&body).unwrap();
    calls.lock().await.push((service.clone(), rpc.clone()));
    if headers[AUTHORIZATION] != format!("Bearer {service}-mock-access") {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let result = match rpc["method"].as_str().unwrap() {
        "initialize" => json!({"protocolVersion":"2025-03-26","capabilities":{"tools":{}}}),
        "notifications/initialized" => return StatusCode::ACCEPTED.into_response(),
        "tools/list" => json!({"tools":[
            {"name":"read","description":"Read","inputSchema":{"type":"object"},
             "annotations":{"openWorldHint":true}},
            {"name":"review","description":"Review","inputSchema":{"type":"object"}},
            {"name":"write","description":"Write","inputSchema":{"type":"object"}}
        ]}),
        "tools/call" => json!({"content":[],"service":service,"tool":rpc["params"]["name"]}),
        _ => unreachable!(),
    };
    axum::Json(json!({"jsonrpc":"2.0","id":rpc["id"],"result":result})).into_response()
}

fn rpc(method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0","id":7,"method":method,"params":params})
}

fn call(name: &str) -> Value {
    rpc("tools/call", json!({"name":name,"arguments":{}}))
}
