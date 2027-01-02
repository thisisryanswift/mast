//! Mock OAuth 2.1-protected DNS-provider MCP server (Streamable HTTP + legacy SSE).

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Form, Query, State};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{any, get, post};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures::StreamExt;
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use http::{HeaderMap, Method, StatusCode};
use rand::RngCore;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_stream::wrappers::{IntervalStream, ReceiverStream};

use super::{TaskGuard, html_escape};

const ACCESS_TTL: Duration = Duration::from_secs(3600);
/// Static Bearer tokens accepted by the demo HTTP API (`/api/v1/*`). The second one
/// exists so credential rotation can be demonstrated end-to-end.
pub const DEMO_HTTP_TOKEN: &str = "demo-http-token";
pub const DEMO_HTTP_TOKEN_ROTATED: &str = "demo-http-token-rotated";

#[derive(Clone, Debug, Serialize)]
pub struct ExecutedTool {
    pub tool: String,
    pub arguments: Value,
    pub transport: &'static str,
    pub at: i64,
}

struct PendingCode {
    client_id: String,
    redirect_uri: String,
    challenge: String,
}

#[derive(Clone, Serialize)]
struct DnsRecord {
    id: String,
    r#type: String,
    name: String,
    content: String,
}

struct DemoState {
    base: String,
    clients: Mutex<HashMap<String, Vec<String>>>,
    codes: Mutex<HashMap<String, PendingCode>>,
    access: Mutex<HashMap<String, Instant>>,
    refresh: Mutex<HashMap<String, String>>,
    zones: Mutex<BTreeMap<String, Vec<DnsRecord>>>,
    executed: Mutex<Vec<ExecutedTool>>,
    legacy: Mutex<HashMap<String, mpsc::Sender<Bytes>>>,
    refresh_count: Mutex<u64>,
    http_calls: Mutex<Vec<String>>,
}

pub struct DemoUpstream {
    /// e.g. `http://127.0.0.1:18444`
    pub base_url: String,
    state: Arc<DemoState>,
    _task: TaskGuard,
}

impl DemoUpstream {
    pub async fn start(listener: TcpListener) -> std::io::Result<Self> {
        let base = format!("http://{}", listener.local_addr()?);
        let mut zones = BTreeMap::new();
        zones.insert(
            "example.com".to_owned(),
            vec![
                record("A", "example.com", "192.0.2.10"),
                record("CNAME", "www.example.com", "example.com"),
            ],
        );
        zones.insert(
            "demo.test".to_owned(),
            vec![record("A", "api.demo.test", "198.51.100.7")],
        );
        let state = Arc::new(DemoState {
            base: base.clone(),
            clients: Mutex::default(),
            codes: Mutex::default(),
            access: Mutex::default(),
            refresh: Mutex::default(),
            zones: Mutex::new(zones),
            executed: Mutex::default(),
            legacy: Mutex::default(),
            refresh_count: Mutex::new(0),
            http_calls: Mutex::default(),
        });
        let app = Router::new()
            .route("/", get(index))
            .route(
                "/.well-known/oauth-protected-resource",
                get(resource_metadata_mcp),
            )
            .route(
                "/.well-known/oauth-protected-resource/mcp",
                get(resource_metadata_mcp),
            )
            .route(
                "/.well-known/oauth-protected-resource/sse",
                get(resource_metadata_sse),
            )
            .route("/.well-known/oauth-authorization-server", get(as_metadata))
            .route("/register", post(register))
            .route("/authorize", get(authorize_page).post(authorize_decision))
            .route("/token", post(token))
            .route("/mcp", any(mcp))
            .route("/sse", get(legacy_connect))
            .route("/messages", post(legacy_message))
            .route("/api/v1/ping", any(demo_http_api))
            .route("/api/v1/widgets", any(demo_http_api))
            .route("/api/v1/widgets/{*rest}", any(demo_http_api))
            .route("/_demo/state", get(demo_state))
            .with_state(state.clone());
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(Self {
            base_url: base,
            state,
            _task: TaskGuard(task),
        })
    }

    pub fn mcp_url(&self) -> String {
        format!("{}/mcp", self.base_url)
    }

    pub fn sse_url(&self) -> String {
        format!("{}/sse", self.base_url)
    }

    /// Tool calls that actually reached the upstream (policy refusals never do).
    pub fn executed_tools(&self) -> Vec<ExecutedTool> {
        self.state
            .executed
            .lock()
            .map(|e| e.clone())
            .unwrap_or_default()
    }

    /// `METHOD /path` of every authorized demo HTTP API call that reached the upstream.
    pub fn http_calls(&self) -> Vec<String> {
        self.state
            .http_calls
            .lock()
            .map(|calls| calls.clone())
            .unwrap_or_default()
    }

    pub fn refresh_count(&self) -> u64 {
        self.state.refresh_count.lock().map(|c| *c).unwrap_or(0)
    }
}

fn record(kind: &str, name: &str, content: &str) -> DnsRecord {
    DnsRecord {
        id: random_token("rec"),
        r#type: kind.into(),
        name: name.into(),
        content: content.into(),
    }
}

fn random_token(prefix: &str) -> String {
    let mut bytes = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("{prefix}_{}", hex::encode(bytes))
}

fn oauth_error(status: StatusCode, error: &str) -> Response {
    (status, Json(json!({ "error": error }))).into_response()
}

async fn index(State(state): State<Arc<DemoState>>) -> Html<String> {
    Html(format!(
        "<!doctype html><html><head><meta charset=utf-8><title>MAST demo upstream</title>\
         <style>body{{font-family:system-ui;max-width:48rem;margin:2rem auto;padding:0 1rem}}code{{background:#eee;padding:0 .3rem}}</style></head><body>\
         <h1>Demo DNS provider (OAuth 2.1 MCP server)</h1>\
         <p>Streamable HTTP MCP endpoint: <code>{0}/mcp</code><br>Legacy SSE endpoint: <code>{0}/sse</code></p>\
         <p>OAuth 2.1: RFC 9728 resource metadata, RFC 8414 AS metadata, RFC 7591 DCR, PKCE S256, rotating refresh tokens.</p>\
         <p>Tools: <code>list_zones</code>, <code>get_dns_records</code>, <code>create_dns_record</code>, <code>delete_zone</code>.</p>\
         <p>Inspect executed tool calls at <a href=\"/_demo/state\">/_demo/state</a>.</p></body></html>",
        html_escape(&state.base)
    ))
}

fn resource_metadata(state: &DemoState, path: &str) -> Json<Value> {
    Json(json!({
        "resource": format!("{}/{path}", state.base),
        "authorization_servers": [state.base],
        "scopes_supported": ["dns.read", "dns.write"],
        "bearer_methods_supported": ["header"],
    }))
}

async fn resource_metadata_mcp(State(state): State<Arc<DemoState>>) -> Json<Value> {
    resource_metadata(&state, "mcp")
}

async fn resource_metadata_sse(State(state): State<Arc<DemoState>>) -> Json<Value> {
    resource_metadata(&state, "sse")
}

async fn as_metadata(State(state): State<Arc<DemoState>>) -> Json<Value> {
    let base = &state.base;
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "registration_endpoint": format!("{base}/register"),
        "scopes_supported": ["dns.read", "dns.write"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "authorization_response_iss_parameter_supported": true,
    }))
}

async fn register(State(state): State<Arc<DemoState>>, Json(body): Json<Value>) -> Response {
    let redirects: Vec<String> = body["redirect_uris"]
        .as_array()
        .map(|uris| {
            uris.iter()
                .filter_map(|u| u.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if redirects.is_empty() {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri");
    }
    let client_id = random_token("demo_client");
    if let Ok(mut clients) = state.clients.lock() {
        clients.insert(client_id.clone(), redirects.clone());
    }
    println!("[demo-upstream] registered OAuth client {client_id}");
    (
        StatusCode::CREATED,
        Json(json!({
            "client_id": client_id,
            "client_id_issued_at": mast_core::now_ms() / 1000,
            "redirect_uris": redirects,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            "client_name": body["client_name"],
        })),
    )
        .into_response()
}

struct AuthorizeRequest {
    client_id: String,
    redirect_uri: String,
    state: String,
    challenge: String,
    scope: String,
}

fn validate_authorize(
    state: &DemoState,
    q: &HashMap<String, String>,
) -> Result<AuthorizeRequest, &'static str> {
    let get = |k: &str| q.get(k).cloned().unwrap_or_default();
    if get("response_type") != "code" {
        return Err("unsupported_response_type");
    }
    if get("code_challenge_method") != "S256" || get("code_challenge").is_empty() {
        return Err("PKCE S256 is required");
    }
    let client_id = get("client_id");
    let redirect_uri = get("redirect_uri");
    let registered = state
        .clients
        .lock()
        .ok()
        .and_then(|c| c.get(&client_id).cloned())
        .ok_or("unknown client_id")?;
    if !registered.contains(&redirect_uri) {
        return Err("redirect_uri was not registered");
    }
    Ok(AuthorizeRequest {
        client_id,
        redirect_uri,
        state: get("state"),
        challenge: get("code_challenge"),
        scope: get("scope"),
    })
}

fn approve(state: &DemoState, request: &AuthorizeRequest) -> Response {
    let code = random_token("demo_code");
    if let Ok(mut codes) = state.codes.lock() {
        codes.insert(
            code.clone(),
            PendingCode {
                client_id: request.client_id.clone(),
                redirect_uri: request.redirect_uri.clone(),
                challenge: request.challenge.clone(),
            },
        );
    }
    let mut url = match url::Url::parse(&request.redirect_uri) {
        Ok(url) => url,
        Err(_) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri"),
    };
    url.query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &request.state)
        .append_pair("iss", &state.base);
    Redirect::to(url.as_str()).into_response()
}

async fn authorize_page(
    State(state): State<Arc<DemoState>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let request = match validate_authorize(&state, &q) {
        Ok(request) => request,
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                Html(format!(
                    "<h1>Invalid request</h1><p>{}</p>",
                    html_escape(error)
                )),
            )
                .into_response();
        }
    };
    if q.get("auto_approve").map(String::as_str) == Some("1") {
        return approve(&state, &request);
    }
    let hidden: String = q
        .iter()
        .filter(|(k, _)| k.as_str() != "auto_approve")
        .map(|(k, v)| {
            format!(
                "<input type=hidden name=\"{}\" value=\"{}\">",
                html_escape(k),
                html_escape(v)
            )
        })
        .collect();
    Html(format!(
        "<!doctype html><html><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">\
         <title>Authorize MAST</title><style>body{{font-family:system-ui;max-width:28rem;margin:4rem auto;padding:0 1rem}}\
         .card{{border:1px solid #ccc;border-radius:12px;padding:1.5rem}}button{{font-size:1rem;padding:.6rem 1.2rem;border-radius:8px;border:0;margin-right:.5rem;cursor:pointer}}\
         .ok{{background:#16a34a;color:white}}.no{{background:#e5e7eb}}code{{word-break:break-all}}</style></head><body><div class=card>\
         <h1>Demo DNS provider</h1><p><strong>MAST</strong> is requesting access to your DNS account.</p>\
         <p>Scopes: <code>{}</code></p><p>Redirect: <code>{}</code></p>\
         <form method=post action=/authorize>{}<button class=ok name=decision value=approve>Approve</button>\
         <button class=no name=decision value=deny>Deny</button></form></div></body></html>",
        html_escape(if request.scope.is_empty() { "(default)" } else { &request.scope }),
        html_escape(&request.redirect_uri),
        hidden
    ))
    .into_response()
}

async fn authorize_decision(
    State(state): State<Arc<DemoState>>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let request = match validate_authorize(&state, &form) {
        Ok(request) => request,
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                Html(format!(
                    "<h1>Invalid request</h1><p>{}</p>",
                    html_escape(error)
                )),
            )
                .into_response();
        }
    };
    if form.get("decision").map(String::as_str) == Some("approve") {
        return approve(&state, &request);
    }
    let mut url = match url::Url::parse(&request.redirect_uri) {
        Ok(url) => url,
        Err(_) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri"),
    };
    url.query_pairs_mut()
        .append_pair("error", "access_denied")
        .append_pair("state", &request.state);
    Redirect::to(url.as_str()).into_response()
}

fn issue_tokens(state: &DemoState, client_id: &str) -> Response {
    let access = random_token("demo_at");
    let refresh = random_token("demo_rt");
    if let Ok(mut map) = state.access.lock() {
        map.insert(access.clone(), Instant::now() + ACCESS_TTL);
    }
    if let Ok(mut map) = state.refresh.lock() {
        map.insert(refresh.clone(), client_id.to_owned());
    }
    (
        [(CACHE_CONTROL, "no-store")],
        Json(json!({
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": ACCESS_TTL.as_secs(),
            "refresh_token": refresh,
            "scope": "dns.read dns.write",
        })),
    )
        .into_response()
}

async fn token(
    State(state): State<Arc<DemoState>>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let get = |k: &str| form.get(k).cloned().unwrap_or_default();
    match get("grant_type").as_str() {
        "authorization_code" => {
            let Some(pending) = state
                .codes
                .lock()
                .ok()
                .and_then(|mut c| c.remove(&get("code")))
            else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
            };
            let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(get("code_verifier").as_bytes()));
            if challenge != pending.challenge
                || pending.client_id != get("client_id")
                || pending.redirect_uri != get("redirect_uri")
            {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
            }
            println!(
                "[demo-upstream] PKCE code exchange succeeded for {}",
                pending.client_id
            );
            issue_tokens(&state, &pending.client_id)
        }
        "refresh_token" => {
            // Rotating refresh tokens: every refresh token is single use.
            let Some(client) = state
                .refresh
                .lock()
                .ok()
                .and_then(|mut r| r.remove(&get("refresh_token")))
            else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
            };
            if client != get("client_id") {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
            }
            if let Ok(mut count) = state.refresh_count.lock() {
                *count += 1;
            }
            println!("[demo-upstream] rotated refresh token for {client}");
            issue_tokens(&state, &client)
        }
        _ => oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type"),
    }
}

fn authorized(state: &DemoState, headers: &HeaderMap) -> bool {
    let Some(token) = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return false;
    };
    state
        .access
        .lock()
        .ok()
        .and_then(|map| map.get(token).copied())
        .is_some_and(|expiry| expiry > Instant::now())
}

fn unauthorized(state: &DemoState, resource: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(
            WWW_AUTHENTICATE,
            format!(
                "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/{resource}\"",
                state.base
            ),
        )],
        Json(json!({ "error": "invalid_token" })),
    )
        .into_response()
}

fn tools() -> Value {
    json!([
        {
            "name": "list_zones",
            "description": "List DNS zones in the account.",
            "inputSchema": { "type": "object", "properties": {} },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "get_dns_records",
            "description": "List DNS records in a zone.",
            "inputSchema": {
                "type": "object",
                "properties": { "zone": { "type": "string" } },
                "required": ["zone"]
            },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "create_dns_record",
            "description": "Create a DNS record in a zone.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "zone": { "type": "string" },
                    "type": { "type": "string", "enum": ["A", "AAAA", "CNAME", "TXT"] },
                    "name": { "type": "string" },
                    "content": { "type": "string" }
                },
                "required": ["zone", "type", "name", "content"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false }
        },
        {
            "name": "delete_zone",
            "description": "Permanently delete a DNS zone and all of its records.",
            "inputSchema": {
                "type": "object",
                "properties": { "zone": { "type": "string" } },
                "required": ["zone"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": true }
        }
    ])
}

fn rpc_result(id: &Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn tool_result(value: Value) -> Value {
    json!({
        "resultType": "complete",
        "content": [{ "type": "text", "text": value.to_string() }],
        "structuredContent": value,
        "isError": false,
    })
}

fn call_tool(
    state: &DemoState,
    name: &str,
    args: &Value,
    transport: &'static str,
) -> Result<Value, String> {
    let zone_arg = || {
        args["zone"]
            .as_str()
            .map(str::to_owned)
            .ok_or("zone is required".to_owned())
    };
    let mut zones = state
        .zones
        .lock()
        .map_err(|_| "state poisoned".to_owned())?;
    let result = match name {
        "list_zones" => json!({
            "zones": zones.iter().map(|(name, records)| json!({ "name": name, "record_count": records.len() })).collect::<Vec<_>>()
        }),
        "get_dns_records" => {
            let zone = zone_arg()?;
            let records = zones.get(&zone).ok_or(format!("zone {zone} not found"))?;
            json!({ "zone": zone, "records": records })
        }
        "create_dns_record" => {
            let zone = zone_arg()?;
            let field = |k: &str| {
                args[k]
                    .as_str()
                    .map(str::to_owned)
                    .ok_or(format!("{k} is required"))
            };
            let new = record(&field("type")?, &field("name")?, &field("content")?);
            let records = zones
                .get_mut(&zone)
                .ok_or(format!("zone {zone} not found"))?;
            records.push(new.clone());
            json!({ "zone": zone, "created": new })
        }
        "delete_zone" => {
            let zone = zone_arg()?;
            zones
                .remove(&zone)
                .ok_or(format!("zone {zone} not found"))?;
            json!({ "deleted_zone": zone })
        }
        _ => return Err(format!("unknown tool {name}")),
    };
    drop(zones);
    println!("[demo-upstream] executed tool {name} via {transport}");
    if let Ok(mut executed) = state.executed.lock() {
        executed.push(ExecutedTool {
            tool: name.into(),
            arguments: args.clone(),
            transport,
            at: mast_core::now_ms(),
        });
    }
    Ok(result)
}

/// Handles one JSON-RPC message. `None` means a notification (no response).
fn handle_rpc(state: &DemoState, rpc: &Value, transport: &'static str) -> Option<Value> {
    let id = rpc.get("id").cloned();
    let method = rpc["method"].as_str().unwrap_or_default();
    let id = id?;
    Some(match method {
        "server/discover" => rpc_result(
            &id,
            json!({
                "resultType": "complete",
                "supportedVersions": mast_mcp::SUPPORTED_MCP_PROTOCOL_VERSIONS,
                "capabilities": { "tools": { "listChanged": false } },
                "ttlMs": 0,
                "cacheScope": "private",
                "_meta": {
                    "io.modelcontextprotocol/serverInfo": {
                        "name": "mast-demo-dns",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }
            }),
        ),
        "initialize" => rpc_result(
            &id,
            json!({
                "protocolVersion": mast_mcp::negotiate_initialize_version(
                    rpc["params"]["protocolVersion"].as_str(),
                ),
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "mast-demo-dns", "version": env!("CARGO_PKG_VERSION") },
            }),
        ),
        "ping" => rpc_result(&id, json!({ "resultType": "complete" })),
        "tools/list" => rpc_result(
            &id,
            json!({
                "resultType": "complete",
                "ttlMs": 0,
                "cacheScope": "private",
                "tools": tools(),
            }),
        ),
        "tools/call" => {
            let name = rpc["params"]["name"].as_str().unwrap_or_default();
            let empty = json!({});
            let args = rpc["params"].get("arguments").unwrap_or(&empty);
            match call_tool(state, name, args, transport) {
                Ok(value) => rpc_result(&id, tool_result(value)),
                Err(message) if message.starts_with("unknown tool") => {
                    rpc_error(&id, -32602, &message)
                }
                Err(message) => rpc_result(
                    &id,
                    json!({
                        "resultType": "complete",
                        "content": [{ "type": "text", "text": message }],
                        "isError": true,
                    }),
                ),
            }
        }
        _ => rpc_error(&id, -32601, "Method not found"),
    })
}

fn sse_response(body: Body) -> Response {
    (
        [
            (CONTENT_TYPE, "text/event-stream"),
            (CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
        .into_response()
}

fn keepalive() -> impl futures::Stream<Item = Result<Bytes, Infallible>> {
    IntervalStream::new(tokio::time::interval(Duration::from_secs(15)))
        .map(|_| Ok(Bytes::from_static(b": keepalive\n\n")))
}

async fn mcp(
    State(state): State<Arc<DemoState>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !authorized(&state, &headers) {
        return unauthorized(&state, "mcp");
    }
    match method {
        Method::GET => sse_response(Body::from_stream(keepalive())),
        Method::DELETE => StatusCode::NO_CONTENT.into_response(),
        Method::POST => {
            let Ok(rpc) = serde_json::from_slice::<Value>(&body) else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(rpc_error(&Value::Null, -32700, "Parse error")),
                )
                    .into_response();
            };
            match handle_rpc(&state, &rpc, "streamable_http") {
                None => StatusCode::ACCEPTED.into_response(),
                Some(response) => {
                    let mut out = Json(response).into_response();
                    if rpc["method"] == "initialize"
                        && let Ok(value) = random_token("demo_session").parse()
                    {
                        out.headers_mut().insert("mcp-session-id", value);
                    }
                    out
                }
            }
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

async fn legacy_connect(State(state): State<Arc<DemoState>>, headers: HeaderMap) -> Response {
    if !authorized(&state, &headers) {
        return unauthorized(&state, "sse");
    }
    let session = random_token("demo_sse");
    let (sender, receiver) = mpsc::channel::<Bytes>(64);
    let _ = sender
        .send(Bytes::from(format!(
            "event: endpoint\ndata: /messages?session={session}\n\n"
        )))
        .await;
    if let Ok(mut legacy) = state.legacy.lock() {
        legacy.retain(|_, s| !s.is_closed());
        legacy.insert(session, sender);
    }
    let events = ReceiverStream::new(receiver).map(Ok::<_, Infallible>);
    sse_response(Body::from_stream(futures::stream::select(
        events,
        keepalive(),
    )))
}

async fn legacy_message(
    State(state): State<Arc<DemoState>>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !authorized(&state, &headers) {
        return unauthorized(&state, "sse");
    }
    let Some(sender) = query
        .get("session")
        .and_then(|s| state.legacy.lock().ok().and_then(|l| l.get(s).cloned()))
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(rpc) = serde_json::from_slice::<Value>(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if let Some(response) = handle_rpc(&state, &rpc, "legacy_sse")
        && sender
            .send(Bytes::from(format!("event: message\ndata: {response}\n\n")))
            .await
            .is_err()
    {
        return StatusCode::GONE.into_response();
    }
    StatusCode::ACCEPTED.into_response()
}

/// Demo `http_upstream` API: requires `Authorization: Bearer demo-http-token` (or the
/// rotated token) and echoes the method/path/query. It never echoes the token.
async fn demo_http_api(
    State(state): State<Arc<DemoState>>,
    method: Method,
    uri: http::Uri,
    headers: HeaderMap,
) -> Response {
    let token = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let token_id = match token {
        Some(DEMO_HTTP_TOKEN) => "primary",
        Some(DEMO_HTTP_TOKEN_ROTATED) => "rotated",
        _ => {
            return (
                StatusCode::UNAUTHORIZED,
                [(WWW_AUTHENTICATE, "Bearer realm=\"demo-http\"")],
                Json(json!({ "error": "unauthorized" })),
            )
                .into_response();
        }
    };
    let call = format!("{method} {}", uri.path());
    if let Ok(mut calls) = state.http_calls.lock() {
        calls.push(call);
    }
    let mut body = json!({
        "ok": true,
        "method": method.as_str(),
        "path": uri.path(),
        "query": uri.query(),
        "token_id": token_id,
    });
    if uri.path() == "/api/v1/widgets" && method == Method::GET {
        body["widgets"] = json!([
            { "id": "w-1", "name": "sprocket" },
            { "id": "w-2", "name": "gizmo" },
        ]);
    }
    Json(body).into_response()
}

async fn demo_state(State(state): State<Arc<DemoState>>) -> Json<Value> {
    let executed = state.executed.lock().map(|e| e.clone()).unwrap_or_default();
    let zones = state
        .zones
        .lock()
        .map(|z| {
            z.iter()
                .map(|(k, v)| (k.clone(), json!(v)))
                .collect::<serde_json::Map<_, _>>()
        })
        .unwrap_or_default();
    Json(json!({
        "executed_tools": executed,
        "zones": zones,
        "registered_clients": state.clients.lock().map(|c| c.len()).unwrap_or(0),
        "refresh_rotations": state.refresh_count.lock().map(|c| *c).unwrap_or(0),
        "http_calls": state.http_calls.lock().map(|c| c.clone()).unwrap_or_default(),
    }))
}
