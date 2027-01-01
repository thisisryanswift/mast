//! What a faulty or hostile upstream MCP server can make an Agent see.

mod common;

use common::{Server, TestHook, Wiring, create_agent, grant_for, json_body};

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures::{StreamExt, stream};
use http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, LOCATION, RETRY_AFTER,
    WWW_AUTHENTICATE,
};
use http::{HeaderMap, HeaderName, Method, StatusCode};
use mast_core::*;
use mast_crypto::{Key256, VaultKeyRing};
use mast_mcp::*;
use mast_store::*;
use serde_json::{Value, json};

const SECRET: &str = "upstream-secret-value";
const SESSION: &str = "mcp-session-id";

#[derive(Clone)]
struct Seen {
    method: Method,
    headers: HeaderMap,
    raw: String,
    body: Value,
}

type Answer = Arc<dyn Fn(&Seen) -> Response + Send + Sync>;

struct Fixture {
    seen: Arc<Mutex<Vec<Seen>>>,
    _server: Server,
    store: Arc<SqliteStore>,
    keyring: Arc<VaultKeyRing>,
    wiring: Arc<Wiring>,
    gateway: Arc<McpGateway<SqliteStore>>,
    service: Service,
    agent: Agent,
    grant: Grant,
    token: SecretString,
    user: User,
}

impl Fixture {
    /// An upstream that gives `answer` to every request, behind a static bearer Credential.
    async fn new(answer: impl Fn(&Seen) -> Response + Send + Sync + 'static) -> Self {
        let answer: Answer = Arc::new(answer);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let app = axum::Router::new().fallback(
            move |method: Method, headers: HeaderMap, body: Bytes| async move {
                let request = Seen {
                    method,
                    headers,
                    raw: String::from_utf8(body.to_vec()).unwrap(),
                    body: serde_json::from_slice(&body).unwrap_or(Value::Null),
                };
                log.lock().unwrap().push(request.clone());
                answer(&request)
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = Server(tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }));

        let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
        let keyring = Arc::new(VaultKeyRing::new());
        let wiring = Arc::new(Wiring::new(&store, &keyring));
        let gateway = Arc::new(wiring.gateway(TestHook::new(&store)));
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
        let service = Service {
            id: ServiceId::new(),
            vault_id: vault.id.clone(),
            slug: "mock".into(),
            display_name: "Mock".into(),
            service_kind: ServiceKind::McpRemote,
            upstream_url: Some(format!("{base}/mcp")),
            mcp_transport: Some(McpTransport::StreamableHttp),
            auth_mode: AuthMode::StaticBearer,
            config_json: r#"{"allow_loopback":true}"#.into(),
            audit_redaction_mode: AuditRedactionMode::KeysOnly,
            discovered_tools_json: None,
            tools_synced_at: None,
            enabled: true,
            created_at: now,
            updated_at: now,
        };
        store.create_service(&service).await.unwrap();
        let (agent, token) = create_agent(&store, &user, "agent").await;
        let grant = grant_for(&store, &user, &agent, &service).await;
        // Besides these, `grant_for` allows `read`, asks for `review` and denies `write`.
        let mut rules = store.list_policy_rules(&grant.id).await.unwrap();
        for capability in [
            "resource:file:///ok",
            "resource:file:///ok/{name}",
            "prompt:ok",
        ] {
            rules.push(PolicyRule {
                id: PolicyRuleId::new(),
                capability: capability.into(),
                effect: PolicyEffect::Allow,
                ..rules[0].clone()
            });
        }
        store.replace_policy_rules(&grant.id, &rules).await.unwrap();
        let fixture = Self {
            seen,
            _server: server,
            store,
            keyring,
            wiring,
            gateway,
            service,
            agent,
            grant,
            token,
            user,
        };
        fixture.set_static(None, None).await;
        fixture
    }

    async fn set_static(&self, header_name: Option<&str>, expires_at: Option<i64>) {
        self.wiring
            .put(
                &self.service,
                CredentialKind::StaticSecret,
                &StaticSecretPayload {
                    header_name: header_name.map(str::to_owned),
                    value: SECRET.into(),
                },
                expires_at,
                now_ms(),
            )
            .await
            .unwrap();
    }

    async fn set_auth_mode(&mut self, mode: AuthMode) {
        self.service.auth_mode = mode;
        self.store.update_service(&self.service).await.unwrap();
    }

    fn headers(&self) -> HeaderMap {
        let bearer = format!("Bearer {}", self.token.expose_secret());
        HeaderMap::from_iter([(AUTHORIZATION, bearer.parse().unwrap())])
    }

    fn request(&self, method: Method, body: impl Into<Bytes>) -> McpHttpRequest {
        McpHttpRequest {
            method,
            service_id: self.service.id.clone(),
            endpoint_path: "/mcp/work/mock".into(),
            headers: self.headers(),
            body: body.into(),
            now_ms: now_ms(),
        }
    }

    async fn post(&self, body: Value) -> MastResult<McpHttpResponse> {
        self.gateway
            .handle_streamable_http(self.request(Method::POST, body.to_string()))
            .await
    }

    async fn get(&self) -> MastResult<McpHttpResponse> {
        self.gateway
            .handle_streamable_http(self.request(Method::GET, ""))
            .await
    }

    async fn connect_legacy(&self) -> MastResult<McpHttpResponse> {
        self.gateway
            .handle_legacy_sse_connect(self.request(Method::GET, ""))
            .await
    }

    async fn token_id(&self) -> AgentTokenId {
        let tokens = self.store.list_tokens_for_agent(&self.agent.id).await;
        tokens.unwrap()[0].id.clone()
    }

    fn requests(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

fn rpc(method: &str, params: Value) -> Value {
    json!({"jsonrpc":"2.0","id":7,"method":method,"params":params})
}

fn call_read() -> Value {
    rpc("tools/call", json!({"name":"read","arguments":{}}))
}

fn reply(request: &Seen, result: Value) -> Response {
    axum::Json(json!({"jsonrpc":"2.0","id":request.body["id"],"result":result})).into_response()
}

/// An error page that repeats the request's Credential in every place it can.
fn echo(status: StatusCode, request: &Seen) -> Response {
    let secret = request.headers[AUTHORIZATION].to_str().unwrap().to_owned();
    (
        status,
        [
            (WWW_AUTHENTICATE, format!("Bearer realm=\"{secret}\"")),
            (LOCATION, format!("https://elsewhere.example.test/{secret}")),
            (HeaderName::from_static("x-debug"), secret.clone()),
        ],
        format!("debug: Authorization: {secret}"),
    )
        .into_response()
}

/// An event stream that stays open after `text`.
fn open_stream(text: impl Into<Bytes>) -> Response {
    let first = Ok::<_, std::io::Error>(text.into());
    let body = Body::from_stream(stream::iter([first]).chain(stream::pending()));
    ([(CONTENT_TYPE, "text/event-stream")], body).into_response()
}

async fn next(response: &mut McpHttpResponse) -> MastResult<String> {
    let McpResponseBody::Stream(stream) = &mut response.body else {
        panic!("expected a stream");
    };
    tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .expect("event in time")
        .expect("open stream")
        .map(|bytes| String::from_utf8(bytes.to_vec()).unwrap())
}

fn data_of(event: &str) -> Value {
    let data = event.lines().find_map(|line| line.strip_prefix("data: "));
    serde_json::from_str(data.unwrap_or_else(|| panic!("no data in {event:?}"))).unwrap()
}

fn body_text(response: McpHttpResponse) -> String {
    match response.body {
        McpResponseBody::Bytes(bytes) => String::from_utf8(bytes.to_vec()).unwrap(),
        McpResponseBody::Stream(_) => panic!("an upstream error body was streamed"),
    }
}

#[tokio::test]
async fn upstream_auth_failures_and_redirects_never_reach_the_agent() {
    for (status, auth_failure) in [
        (401, true),
        (403, true),
        (407, true),
        (300, false),
        (302, false),
        (304, false),
        (308, false),
    ] {
        let status = StatusCode::from_u16(status).unwrap();
        let f = Fixture::new(move |request| echo(status, request)).await;
        for (route, result) in [
            ("tools/call", f.post(call_read()).await),
            ("initialize", f.post(rpc("initialize", json!({}))).await),
            ("tools/list", f.post(rpc("tools/list", json!({}))).await),
            ("prompts/list", f.post(rpc("prompts/list", json!({}))).await),
            ("GET", f.get().await),
            ("legacy", f.connect_legacy().await),
        ] {
            let error = result.err().unwrap_or_else(|| panic!("{status} {route}"));
            assert!(
                match &error {
                    MastError::UpstreamAuth(_) => auth_failure,
                    MastError::Upstream(_) => !auth_failure,
                    _ => false,
                },
                "{status} {route}: {error:?}"
            );
            assert!(!format!("{error:?} {error}").contains(SECRET));
        }
        let sync = f.gateway.sync_service_tools(&f.service, now_ms()).await;
        assert_eq!(
            matches!(sync, Err(MastError::UpstreamAuth(_))),
            auth_failure
        );
    }
}

#[tokio::test]
async fn other_upstream_errors_keep_only_their_status_and_a_numeric_retry_after() {
    for (status, sent, kept) in [
        (400, Some("5"), None),
        (404, None, None),
        (405, None, None),
        (422, None, None),
        (429, Some("17"), Some("17")),
        (429, Some("+17"), None),
        (429, Some("Wed, 21 Oct 2026 07:28:00 GMT"), None),
        (429, Some("99999999999999"), None),
        (429, Some(SECRET), None),
        (500, Some("5"), None),
        (503, Some("0"), Some("0")),
    ] {
        let status = StatusCode::from_u16(status).unwrap();
        let f = Fixture::new(move |request| {
            let mut response = echo(status, request);
            if let Some(sent) = sent {
                let headers = response.headers_mut();
                headers.insert(RETRY_AFTER, sent.parse().unwrap());
            }
            response
        })
        .await;
        let response = f.post(call_read()).await.unwrap();
        assert_eq!(response.status, status);
        let retry = response.headers.get(RETRY_AFTER);
        assert_eq!(retry.map(|value| value.to_str().unwrap()), kept, "{sent:?}");
        assert_eq!(response.headers[CONTENT_TYPE], "application/json");
        assert_eq!(response.headers.len(), 1 + usize::from(kept.is_some()));
        let body = body_text(response);
        assert!(!body.contains(SECRET), "{status}: {body}");
        assert!(serde_json::from_str::<Value>(&body).unwrap()["error"].is_object());

        let legacy = f.connect_legacy().await.unwrap();
        assert_eq!(legacy.status, status);
        assert!(!body_text(legacy).contains(SECRET));
    }
}

#[tokio::test]
async fn lost_sessions_and_unsupported_methods_keep_the_status_clients_act_on() {
    let f = Fixture::new(|request| match request.body["method"].as_str() {
        Some("initialize") => {
            let mut response = reply(request, json!({"protocolVersion":"2025-03-26"}));
            let headers = response.headers_mut();
            headers.insert(SESSION, "upstream-session".parse().unwrap());
            response
        }
        Some(_) => echo(StatusCode::NOT_FOUND, request),
        None => echo(StatusCode::METHOD_NOT_ALLOWED, request),
    })
    .await;
    let started = f.post(rpc("initialize", json!({}))).await.unwrap();
    let session = started.headers[SESSION].clone();
    for (method, body, status) in [
        (Method::POST, call_read(), StatusCode::NOT_FOUND),
        (Method::GET, Value::Null, StatusCode::METHOD_NOT_ALLOWED),
        (Method::DELETE, Value::Null, StatusCode::METHOD_NOT_ALLOWED),
    ] {
        let mut request = f.request(method.clone(), body.to_string());
        request.headers.insert(SESSION, session.clone());
        let response = f.gateway.handle_streamable_http(request).await.unwrap();
        assert_eq!(response.status, status, "{method}");
        assert!(!response.headers.contains_key(WWW_AUTHENTICATE));
        assert!(!body_text(response).contains(SECRET));
        let sent = f.requests().pop().unwrap();
        assert_eq!(sent.method, method);
        assert_eq!(sent.headers[SESSION], "upstream-session");
    }
}

#[tokio::test]
async fn unusable_upstream_credentials_are_not_agent_auth_failures() {
    let mut f = Fixture::new(|request| reply(request, json!({}))).await;
    async fn refused(f: &Fixture, case: &str) {
        let sync = f.gateway.sync_service_tools(&f.service, now_ms()).await;
        for error in [
            f.post(call_read()).await.err(),
            f.post(rpc("tools/list", json!({}))).await.err(),
            f.get().await.err(),
            f.connect_legacy().await.err(),
            sync.err(),
        ] {
            assert!(
                matches!(error, Some(MastError::UpstreamAuth(_))),
                "{case}: {error:?}"
            );
        }
    }
    f.set_static(None, Some(now_ms() - 1)).await;
    refused(&f, "expired").await;

    f.set_auth_mode(AuthMode::StaticHeader).await;
    f.set_static(None, None).await;
    refused(&f, "no header name").await;
    for name in [
        "accept",
        "Accept-Encoding",
        "connection",
        "content-length",
        "content-type",
        "Cookie",
        "host",
        "last-event-id",
        "mcp-protocol-version",
        "mcp-session-id",
        "Proxy-Authorization",
        "TE",
        "Trailer",
        "transfer-encoding",
        "Upgrade",
    ] {
        f.set_static(Some(name), None).await;
        refused(&f, name).await;
    }

    f.set_auth_mode(AuthMode::Oauth21).await;
    refused(&f, "not enrolled").await;
    let expired = now_ms() - 1;
    f.wiring
        .put(
            &f.service,
            CredentialKind::Oauth21Tokens,
            &OAuth21TokenPayload {
                access_token: "old".into(),
                refresh_token: None,
                token_type: "Bearer".into(),
                scope: None,
                expires_at_ms: Some(expired),
            },
            Some(expired),
            now_ms(),
        )
        .await
        .unwrap();
    refused(&f, "no refresh token").await;
    assert!(f.requests().is_empty(), "nothing may be sent");

    // The Agent's own token is still what `Unauthorized` is about.
    let mut request = f.request(Method::POST, call_read().to_string());
    request.headers.remove(AUTHORIZATION);
    let result = f.gateway.handle_streamable_http(request).await;
    assert!(matches!(result, Err(MastError::Unauthorized(_))));
}

/// The OAuth slots of the same Service hold nothing that OAuth code could read.
#[tokio::test]
async fn a_static_secret_works_whatever_is_in_the_oauth_slots() {
    let mut f = Fixture::new(|request| reply(request, json!({"content":[]}))).await;
    let url = f.service.upstream_url.clone();
    for kind in [CredentialKind::Oauth21Client, CredentialKind::Oauth21Tokens] {
        let junk = f.wiring.put(&f.service, kind, &"junk", Some(1), now_ms());
        let mut junk = junk.await.unwrap();
        junk.ciphertext = b"unreadable".to_vec();
        let stored = f.store.upsert_credential(&junk, url.as_deref()).await;
        stored.unwrap();
    }
    for (mode, header) in [
        (AuthMode::StaticBearer, None),
        (AuthMode::StaticHeader, Some("x-api-key")),
    ] {
        f.set_auth_mode(mode).await;
        f.set_static(header, None).await;
        json_body(f.post(call_read()).await.unwrap()).await;
        let request = f.requests().pop().unwrap();
        let sent = match header {
            Some(name) => (&request.headers[name], SECRET.to_owned()),
            None => (&request.headers[AUTHORIZATION], format!("Bearer {SECRET}")),
        };
        assert_eq!(sent.0, sent.1.as_str());
    }
    let requests = f.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|r| r.body["method"] == "tools/call"));
}

type Refresh = Arc<Mutex<Option<Box<dyn FnOnce() -> Response + Send>>>>;

/// An OAuth Service whose upstream accepts only the token `new`, and a slot for what its
/// token endpoint answers once.
async fn oauth_fixture() -> (Fixture, Refresh) {
    let refresh: Refresh = Arc::default();
    let answer = refresh.clone();
    let mut f = Fixture::new(move |request| {
        if request.raw.contains("grant_type=refresh_token") {
            return answer.lock().unwrap().take().expect("one refresh")();
        }
        if request.headers[AUTHORIZATION] != "Bearer new" {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        match request.body["method"].as_str() {
            Some("initialize") => reply(request, json!({"protocolVersion":"2025-03-26"})),
            Some("tools/list") => reply(request, json!({"tools":[]})),
            _ => reply(request, json!({"content":[]})),
        }
    })
    .await;
    f.set_auth_mode(AuthMode::Oauth21).await;
    let base = f.service.upstream_url.clone().unwrap();
    let client = OAuth21ClientSecretPayload {
        client_id: "client".into(),
        client_secret: None,
        authorization_endpoint: format!("{base}/authorize"),
        token_endpoint: format!("{base}/token"),
        issuer: None,
        scopes: vec![],
        basic_auth: false,
    };
    let kind = CredentialKind::Oauth21Client;
    f.wiring
        .put(&f.service, kind, &client, None, now_ms())
        .await
        .unwrap();
    let kind = CredentialKind::Oauth21Tokens;
    let tokens = oauth_tokens("old");
    f.wiring
        .put(&f.service, kind, &tokens, tokens.expires_at_ms, now_ms())
        .await
        .unwrap();
    (f, refresh)
}

fn oauth_tokens(access: &str) -> OAuth21TokenPayload {
    OAuth21TokenPayload {
        access_token: access.into(),
        refresh_token: Some("r1".into()),
        token_type: "Bearer".into(),
        scope: None,
        expires_at_ms: Some(now_ms() + 3_600_000),
    }
}

fn refreshed() -> Response {
    axum::Json(json!({"access_token":"new","token_type":"Bearer","expires_in":3600}))
        .into_response()
}

/// Access changes while the refresh is under way, after it has read the Service.
#[tokio::test]
async fn the_retry_after_a_refresh_needs_unchanged_access() {
    for change in [
        "nothing",
        "egress",
        "disabled",
        "token",
        "grant",
        "credential",
        "credential deleted",
    ] {
        for sync in [false, true] {
            let (f, refresh) = oauth_fixture().await;
            let (store, slots) = (f.store.clone(), f.wiring.slots.clone());
            let (mut service, mut grant) = (f.service.clone(), f.grant.clone());
            let token = f.token_id().await;
            let (queued, waiting) = std::sync::mpsc::channel();
            let edit = async move {
                match change {
                    "egress" => {
                        // Still allows this upstream, so only the comparison can refuse it.
                        service.config_json = r#"{"allow_cidrs":["127.0.0.0/8"]}"#.into();
                        store.update_service(&service).await.unwrap();
                    }
                    "disabled" => {
                        service.enabled = false;
                        store.update_service(&service).await.unwrap();
                    }
                    "token" => {
                        store.revoke_agent_token(&token, now_ms()).await.unwrap();
                    }
                    "grant" => {
                        grant.revoked_at = Some(now_ms());
                        store.update_grant(&grant).await.unwrap();
                    }
                    "credential" | "credential deleted" => {
                        // The refresh holds this lock. Waiting for it puts the edit between
                        // the refresh and the retry, which takes the lock again.
                        let lock = slots.lock(&service.id);
                        futures::pin_mut!(lock);
                        assert!(futures::poll!(&mut lock).is_pending());
                        queued.send(()).unwrap();
                        let guard = lock.await;
                        if change == "credential deleted" {
                            store
                                .delete_credentials_for_service(&service.id)
                                .await
                                .unwrap();
                            return;
                        }
                        let kind = CredentialKind::Oauth21Tokens;
                        let other = oauth_tokens("other");
                        let expires = other.expires_at_ms;
                        slots
                            .store(&guard, &service, kind, &other, expires, now_ms())
                            .await
                            .unwrap();
                    }
                    _ => {}
                }
                // Dropping the sender is the signal for the edits that do not wait.
                drop(queued);
            };
            *refresh.lock().unwrap() = Some(Box::new(move || {
                std::thread::spawn(move || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build();
                    runtime.unwrap().block_on(edit);
                });
                let _ = waiting.recv();
                refreshed()
            }));

            let error = if sync {
                let result = f.gateway.sync_service_tools(&f.service, now_ms()).await;
                result.err()
            } else {
                f.post(call_read()).await.err()
            };
            let name = format!("{change}, sync {sync}");
            let ok = match change {
                "nothing" => error.is_none(),
                // Discovery does not act for an Agent.
                "token" | "grant" if sync => error.is_none(),
                "token" => matches!(error, Some(MastError::Unauthorized(_))),
                "grant" => matches!(error, Some(MastError::Forbidden(_))),
                "disabled" => matches!(error, Some(MastError::ServiceDisabled(_))),
                "credential deleted" => matches!(error, Some(MastError::UpstreamAuth(_))),
                _ => matches!(error, Some(MastError::Conflict(_))),
            };
            assert!(ok, "{name}: {error:?}");
            let resent = f.requests().iter().any(|request| {
                request
                    .headers
                    .get(AUTHORIZATION)
                    .is_some_and(|v| v == "Bearer new")
            });
            assert_eq!(resent, error.is_none(), "{name}");
            assert!(refresh.lock().unwrap().is_none(), "{name}: no refresh");
        }
    }
}

#[tokio::test]
async fn a_refused_refresh_is_an_upstream_auth_failure() {
    let json = |status: u16, body: Value| {
        (StatusCode::from_u16(status).unwrap(), axum::Json(body)).into_response()
    };
    let refusal = || json!({"error":"invalid_grant","error_description":SECRET});
    for (answer, auth_failure) in [
        (json(400, refusal()), true),
        (json(401, json!({"error":"invalid_client"})), true),
        (json(403, Value::Null), true),
        (json(200, refusal()), true),
        (json(200, json!({})), false),
        (json(404, refusal()), false),
        (json(429, refusal()), false),
        (json(500, refusal()), false),
        (json(302, refusal()), false),
    ] {
        let status = answer.status();
        let (f, refresh) = oauth_fixture().await;
        *refresh.lock().unwrap() = Some(Box::new(move || answer));
        let error = f.post(call_read()).await.err().unwrap();
        assert!(
            match &error {
                MastError::UpstreamAuth(_) => auth_failure,
                MastError::Upstream(_) => !auth_failure,
                _ => false,
            },
            "{status}: {error:?}"
        );
        assert!(!format!("{error:?}").contains(SECRET));
    }
}

#[tokio::test]
async fn batches_are_refused_and_duplicate_keys_are_resolved_before_forwarding() {
    let f = Fixture::new(|request| match request.method {
        Method::GET => open_stream("event: endpoint\ndata: /messages\n\n"),
        _ => reply(request, json!({"content":[]})),
    })
    .await;
    let now = now_ms();
    let bundle = Bundle {
        id: BundleId::new(),
        owner_user_id: f.user.id.clone(),
        slug: "work".into(),
        display_name: "Work".into(),
        description: String::new(),
        created_at: now,
        updated_at: now,
    };
    let entry = BundleService {
        id: BundleServiceId::new(),
        bundle_id: bundle.id.clone(),
        service_id: f.service.id.clone(),
        tool_prefix: "mock".into(),
        position: 0,
        created_at: now,
    };
    f.store.create_bundle(&bundle, &[entry]).await.unwrap();
    let bundles = BundleGateway::new(f.gateway.clone(), f.store.clone());
    let mut legacy = f.connect_legacy().await.unwrap();
    let endpoint = next(&mut legacy).await.unwrap();
    let session = endpoint.trim().split_once("session=").unwrap().1;
    f.seen.lock().unwrap().clear();

    for batch in [json!([call_read()]), json!([])] {
        let batch = batch.to_string();
        let bundled = bundles.handle_bundle_http(BundleHttpRequest {
            agent: f.agent.clone(),
            bundle: bundle.clone(),
            method: Method::POST,
            headers: f.headers(),
            body: batch.clone().into(),
            now_ms: now_ms(),
        });
        let message = f.request(Method::POST, batch.clone());
        for (route, result) in [
            (
                "streamable",
                f.gateway
                    .handle_streamable_http(f.request(Method::POST, batch.clone()))
                    .await,
            ),
            (
                "legacy",
                f.gateway.handle_legacy_sse_message(message, session).await,
            ),
            ("bundle", bundled.await),
        ] {
            assert!(matches!(result, Err(MastError::Validation(_))), "{route}");
        }
    }
    assert!(f.requests().is_empty());

    // A lenient upstream could read the first `name`, which is denied.
    let twice = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call",
        "params":{"name":"write","name":"read","arguments":{}}}"#;
    let request = f.request(Method::POST, twice);
    f.gateway.handle_streamable_http(request).await.unwrap();
    let request = f.request(Method::POST, twice);
    f.gateway
        .handle_legacy_sse_message(request, session)
        .await
        .unwrap();
    let sent = f.requests();
    assert_eq!(sent.len(), 2);
    for request in sent {
        assert!(!request.raw.contains("write"), "{}", request.raw);
        assert_eq!(request.body, call_read());
    }
}

#[tokio::test]
async fn encoded_upstream_responses_are_refused() {
    for (encoding, accepted) in [
        (None, true),
        (Some("identity"), true),
        (Some("Identity"), true),
        (Some("gzip"), false),
        (Some("identity, br"), false),
        (Some("x-unknown"), false),
    ] {
        for sse in [false, true] {
            let f = Fixture::new(move |request| {
                let result = match request.body["method"].as_str() {
                    Some("tools/list") => json!({"tools":[]}),
                    _ => json!({"content":[]}),
                };
                let mut response = if sse || request.method == Method::GET {
                    let message = json!({"jsonrpc":"2.0","id":7,"result":result});
                    open_stream(format!("data: {message}\n\n"))
                } else {
                    reply(request, result)
                };
                if let Some(encoding) = encoding {
                    let headers = response.headers_mut();
                    headers.insert(CONTENT_ENCODING, encoding.parse().unwrap());
                }
                response
            })
            .await;
            for result in [
                f.post(call_read()).await,
                f.post(rpc("tools/list", json!({}))).await,
                f.get().await,
                f.connect_legacy().await,
            ] {
                match result {
                    Ok(_) => assert!(accepted, "{encoding:?}"),
                    Err(error) => {
                        assert!(!accepted, "{encoding:?}: {error:?}");
                        assert!(matches!(error, MastError::Upstream(_)), "{error:?}");
                    }
                }
            }
            for request in f.requests() {
                let sent: Vec<_> = request.headers.get_all(ACCEPT_ENCODING).iter().collect();
                assert_eq!(sent, ["identity"], "{}", request.method);
            }
        }
    }
}

/// Every catalog at once, each with one visible and one denied entry.
fn catalogs() -> Value {
    json!({"jsonrpc":"2.0","id":1,"result":{
        "tools":[{"name":"read"},{"name":"write"}],
        "resources":[{"uri":"file:///ok"},{"uri":"file:///hidden"},{"name":"hidden"}],
        "resourceTemplates":[{"uriTemplate":"file:///ok/{name}"},{"uriTemplate":"hidden"}],
        "prompts":[{"name":"ok"},{"name":"hidden"}],
    }})
}

fn assert_filtered(event: &str) {
    assert!(!event.contains("hidden"), "{event}");
    assert!(!event.contains("write"), "{event}");
    assert_eq!(
        data_of(event)["result"],
        json!({
            "tools":[{"name":"read"}],
            "resources":[{"uri":"file:///ok"}],
            "resourceTemplates":[{"uriTemplate":"file:///ok/{name}"}],
            "prompts":[{"name":"ok"}],
        })
    );
}

#[tokio::test]
async fn both_event_streams_filter_every_catalog_an_upstream_sends() {
    let all = catalogs();
    let events = [
        // First in the stream, where clients drop a BOM.
        format!("\u{feff}data: {all}\n\n"),
        format!("event: message\nid: 5\ndata: {all}\n\n"),
        // Read as one value by MAST, and possibly as the other by the client.
        format!(
            "data: {{\"result\":{{\"tools\":[{{\"name\":\"write\"}}]}},{}\n\n",
            &all.to_string()[1..]
        ),
    ];
    let text = format!(
        "{}: ping\nid: prime\ndata:\n\ndata: {{\"method\":\"a\",\"method\":\"b\"}}\n\n",
        events.concat()
    );
    let f = Fixture::new(move |_| open_stream(text.clone())).await;
    for legacy in [false, true] {
        let mut stream = if legacy {
            f.connect_legacy().await.unwrap()
        } else {
            let mut request = f.request(Method::GET, "");
            request
                .headers
                .insert("last-event-id", "4".parse().unwrap());
            f.gateway.handle_streamable_http(request).await.unwrap()
        };
        assert_eq!(stream.headers[CONTENT_TYPE], "text/event-stream");
        assert_filtered(&next(&mut stream).await.unwrap());
        let second = next(&mut stream).await.unwrap();
        assert_filtered(&second);
        assert!(second.starts_with("event: message\nid: 5\ndata: "));
        assert_filtered(&next(&mut stream).await.unwrap());
        // Clients take the resumption point from this event, so it stays as it is.
        let prime = next(&mut stream).await.unwrap();
        assert_eq!(prime, ": ping\nid: prime\ndata:\n\n");
        let last = next(&mut stream).await.unwrap();
        assert_eq!(last, "data: {\"method\":\"b\"}\n\n");
    }
}

/// Two messages that list nothing, so only the access check can hold back the second.
const MESSAGES: &str = "data: {\"method\":\"notifications/message\"}\n\n\
                        data: {\"method\":\"notifications/message\"}\n\n";

#[tokio::test]
async fn an_open_stream_ends_when_access_does() {
    let endpoints = "event: endpoint\ndata: /messages\n\n".repeat(2);
    for change in [
        "nothing", "token", "grant", "vault", "disabled", "url", "egress", "agent", "deleted",
    ] {
        for (legacy, text) in [
            (false, MESSAGES),
            (true, MESSAGES),
            (true, endpoints.as_str()),
        ] {
            let text = text.to_owned();
            let f = Fixture::new(move |_| open_stream(text.clone())).await;
            let mut stream = if legacy {
                f.connect_legacy().await.unwrap()
            } else {
                f.get().await.unwrap()
            };
            next(&mut stream).await.unwrap();
            let mut service = f.service.clone();
            match change {
                "token" => {
                    let id = f.token_id().await;
                    f.store.revoke_agent_token(&id, now_ms()).await.unwrap();
                }
                "grant" => {
                    let mut grant = f.grant.clone();
                    grant.revoked_at = Some(now_ms());
                    f.store.update_grant(&grant).await.unwrap();
                }
                "vault" => assert!(f.keyring.lock(&service.vault_id)),
                "agent" => {
                    f.store.delete_agent(&f.agent.id).await.unwrap();
                }
                "deleted" => {
                    f.store.delete_service(&service.id).await.unwrap();
                }
                "disabled" => service.enabled = false,
                "url" => service.upstream_url = Some("https://moved.example.test/".into()),
                "egress" => service.config_json = "{}".into(),
                _ => {}
            }
            if matches!(change, "disabled" | "url" | "egress") {
                f.store.update_service(&service).await.unwrap();
            }
            let result = next(&mut stream).await;
            assert!(
                match change {
                    "nothing" => result.is_ok(),
                    "token" | "agent" => matches!(result, Err(MastError::Unauthorized(_))),
                    "vault" => matches!(result, Err(MastError::VaultLocked(_))),
                    "url" | "egress" => matches!(result, Err(MastError::Conflict(_))),
                    "disabled" => matches!(result, Err(MastError::ServiceDisabled(_))),
                    _ => matches!(result, Err(MastError::Forbidden(_))),
                },
                "{change}, legacy {legacy}: {result:?}"
            );
        }
    }
}

#[tokio::test]
async fn an_open_stream_ends_when_its_token_expires() {
    let mut f = Fixture::new(|_| open_stream(MESSAGES)).await;
    let generated = mast_crypto::generate_agent_token();
    let now = now_ms();
    let token = AgentToken {
        id: AgentTokenId::new(),
        agent_id: f.agent.id.clone(),
        label: "short".into(),
        token_prefix: generated.prefix,
        token_hash: generated.hash,
        expires_at: Some(now + 1_500),
        revoked_at: None,
        last_used_at: None,
        created_at: now,
    };
    f.store.create_agent_token(&token).await.unwrap();
    // The Agent's first token stays valid, but the stream does not belong to it.
    f.token = generated.plaintext;
    let mut stream = f.get().await.unwrap();
    next(&mut stream).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1_600)).await;
    let result = next(&mut stream).await;
    assert!(matches!(result, Err(MastError::Unauthorized(_))));
}

/// An upstream must not be able to keep a Vault unlocked by sending messages.
#[tokio::test]
async fn stream_messages_do_not_postpone_the_vault_auto_lock() {
    let event = format!("data: {}\n\n", catalogs());
    let f = Fixture::new(move |_| open_stream(event.repeat(2))).await;
    let mut streams = [f.get().await.unwrap(), f.connect_legacy().await.unwrap()];
    f.keyring.set_auto_lock(&f.service.vault_id, Some(2));
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    for stream in &mut streams {
        next(stream).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    for stream in &mut streams {
        let result = next(stream).await;
        assert!(matches!(result, Err(MastError::VaultLocked(_))));
    }
}

#[tokio::test]
async fn unreadable_messages_end_a_stream() {
    for data in [
        json!([catalogs()]).to_string(),
        "not json".into(),
        json!({"result":{"resources":{"a":"file:///hidden"}}}).to_string(),
        json!({"result":{"tools":{"a":"write"}}}).to_string(),
    ] {
        let text = format!("data: {data}\n\n");
        let f = Fixture::new(move |_| open_stream(text.clone())).await;
        for mut stream in [f.get().await.unwrap(), f.connect_legacy().await.unwrap()] {
            let error = next(&mut stream).await.unwrap_err();
            assert!(matches!(error, MastError::Upstream(_)), "{data}: {error:?}");
        }
    }
    // Without the right content type there are no events to filter.
    let f = Fixture::new(|request| {
        let mut response = reply(request, json!({}));
        *response.body_mut() = Body::from(catalogs().to_string());
        response
    })
    .await;
    assert!(matches!(f.get().await, Err(MastError::Upstream(_))));
}

#[tokio::test]
async fn a_batched_event_fails_a_catalog_request_at_once() {
    let f = Fixture::new(|request| {
        let id = &request.body["id"];
        open_stream(format!(
            "data: [{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{}}}}]\n\n"
        ))
    })
    .await;
    for method in ["tools/list", "resources/list"] {
        let result = tokio::time::timeout(Duration::from_secs(5), f.post(rpc(method, json!({}))))
            .await
            .expect("must not wait for the end of the stream");
        assert!(matches!(result, Err(MastError::Upstream(_))));
    }
}

#[tokio::test]
async fn catalog_responses_are_filtered_whatever_else_they_list() {
    let f = Fixture::new(|request| reply(request, catalogs()["result"].clone())).await;
    for method in [
        "tools/list",
        "resources/list",
        "resources/templates/list",
        "prompts/list",
    ] {
        let value = json_body(f.post(rpc(method, json!({}))).await.unwrap()).await;
        assert_filtered(&format!("data: {value}"));
    }
    // Some servers write an empty list as null.
    let f = Fixture::new(|request| reply(request, json!({"resources":null}))).await;
    let value = json_body(f.post(rpc("resources/list", json!({}))).await.unwrap()).await;
    assert_eq!(value["result"], json!({"resources":null}));
}
