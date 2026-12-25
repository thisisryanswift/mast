use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::{Stream, StreamExt};
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use mast_core::*;
use mast_crypto::{
    VaultKeyRing, generate_session_token, parse_agent_token_prefix, verify_agent_token,
};
use mast_policy::{
    PolicyDecision, PolicyInput, evaluate_policy, filter_tools_for_grant, scrub_arguments,
};
use mast_store::Store;
use reqwest::{Client, Response};
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock};
use url::Url;
use zeroize::Zeroizing;

use crate::jit_hook::{JitApprovalHook, JitCallContext, JitResolution};
use crate::oauth::{OAuthManager, UpstreamAuthHeader, service_endpoint, upstream};
use crate::sse::{self, BodyStream};

const SESSION_HEADER: &str = "mcp-session-id";
const PROTOCOL_HEADER: &str = "mcp-protocol-version";
const SESSION_TTL: Duration = Duration::from_secs(60 * 60);
const RPC_TIMEOUT: Duration = Duration::from_secs(30);
const ACCEPT_MCP: &str = "application/json, text/event-stream";

pub struct McpHttpRequest {
    pub method: Method,
    /// Service resolved by the router from the requested Vault and Service slugs.
    pub service_id: ServiceId,
    /// Used when constructing a same-origin legacy messages URL.
    pub endpoint_path: String,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub now_ms: i64,
}

pub struct McpHttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: McpResponseBody,
}

pub enum McpResponseBody {
    Bytes(Bytes),
    Stream(Pin<Box<dyn Stream<Item = MastResult<Bytes>> + Send>>),
}

impl McpHttpResponse {
    fn json(value: &Value) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        Self {
            status: StatusCode::OK,
            headers,
            body: McpResponseBody::Bytes(value.to_string().into()),
        }
    }

    fn accepted() -> Self {
        Self {
            status: StatusCode::ACCEPTED,
            headers: HeaderMap::new(),
            body: McpResponseBody::Bytes(Bytes::new()),
        }
    }
}

type SessionKey = (AgentId, ServiceId, String);

struct HttpSession {
    upstream_id: HeaderValue,
    endpoint: Url,
    grant_id: GrantId,
    last_used: Instant,
}

struct LegacySession {
    /// What the stream was opened for. `endpoint` came from this Service URL and must not
    /// receive Credentials for any other.
    service_url: Url,
    grant_id: GrantId,
    endpoint: RwLock<Option<Url>>,
}

struct CallAccess {
    agent: Agent,
    service: Service,
    vault: Vault,
    grant: Grant,
}

pub(crate) struct Rpc<'a> {
    value: &'a Value,
    id: Option<&'a Value>,
    pub(crate) method: &'a str,
}

impl<'a> Rpc<'a> {
    pub(crate) fn parse(value: &'a Value) -> MastResult<Self> {
        let invalid = || MastError::Validation("Invalid MCP JSON-RPC request".into());
        let object = value.as_object().ok_or_else(invalid)?;
        if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
            || object.contains_key("result")
            || object.contains_key("error")
        {
            return Err(invalid());
        }
        let method = object
            .get("method")
            .and_then(Value::as_str)
            .ok_or_else(invalid)?;
        let id = object.get("id");
        if id.is_some_and(|id| !id.is_string() && !id.is_i64() && !id.is_u64()) {
            return Err(invalid());
        }
        match method {
            "initialize"
            | "tools/list"
            | "tools/call"
            | "resources/list"
            | "resources/templates/list"
            | "resources/read"
            | "prompts/list"
            | "prompts/get"
                if id.is_some() => {}
            "notifications/initialized" if id.is_none() => {}
            "ping" => {}
            _ => return Err(MastError::Forbidden("Unsupported MCP method".into())),
        }
        Ok(Self { value, id, method })
    }

    pub(crate) fn respond(&self, result: Value) -> McpHttpResponse {
        match self.id {
            Some(id) => McpHttpResponse::json(&json!({"jsonrpc":"2.0", "id":id, "result":result})),
            None => McpHttpResponse::accepted(),
        }
    }

    pub(crate) fn refuse(&self, payload: Value) -> McpHttpResponse {
        self.respond(json!({
            "isError": true,
            "structuredContent": payload,
            "content": [{"type": "text", "text": payload.to_string()}],
        }))
    }
}

struct ToolAudit {
    event: &'static str,
    args: Value,
    matched_rule: Option<PolicyRuleId>,
    lease: Option<LeaseId>,
    approval: Option<ApprovalRequestId>,
}

impl ToolAudit {
    fn metadata(&self) -> Value {
        json!({
            "arguments": self.args,
            "matched_rule_id": self.matched_rule,
            "lease_id": self.lease,
            "approval_id": self.approval,
        })
    }
}

/// Catalog methods forwarded unfiltered. Upstreams that do not implement them
/// answer with a clean empty catalog instead of an error.
#[derive(Clone, Copy)]
enum CatalogKind {
    Resources,
    ResourceTemplates,
    Prompts,
}

impl CatalogKind {
    fn from_method(method: &str) -> Option<Self> {
        match method {
            "resources/list" => Some(Self::Resources),
            "resources/templates/list" => Some(Self::ResourceTemplates),
            "prompts/list" => Some(Self::Prompts),
            _ => None,
        }
    }

    fn result_key(self) -> &'static str {
        match self {
            Self::Resources => "resources",
            Self::ResourceTemplates => "resourceTemplates",
            Self::Prompts => "prompts",
        }
    }

    fn outcome(self, credential: Option<CredentialId>, unsupported: bool) -> AuditOutcome<'static> {
        let (event, reason) = match (self, unsupported) {
            (Self::Prompts, false) => ("mcp.prompts_list", "Prompt catalog forwarded"),
            (Self::Prompts, true) => ("mcp.prompts_list", "Upstream has no prompts"),
            (_, false) => ("mcp.resources_list", "Resource catalog forwarded"),
            (_, true) => ("mcp.resources_list", "Upstream has no resources"),
        };
        AuditOutcome {
            event,
            capability: None,
            decision: AuditDecision::Allow,
            reason,
            credential,
            metadata: json!({"method": self.method()}),
        }
    }

    fn method(self) -> &'static str {
        match self {
            Self::Resources => "resources/list",
            Self::ResourceTemplates => "resources/templates/list",
            Self::Prompts => "prompts/list",
        }
    }
}

const METHOD_NOT_FOUND: i64 = -32601;

enum Inspection {
    Forward,
    List(Vec<PolicyRule>),
    Catalog(CatalogKind),
    Tool {
        capability: String,
        audit: ToolAudit,
        auth: UpstreamAuthHeader,
    },
    Refusal(McpHttpResponse),
}

struct AuditOutcome<'a> {
    event: &'static str,
    capability: Option<&'a str>,
    decision: AuditDecision,
    reason: &'static str,
    credential: Option<CredentialId>,
    metadata: Value,
}

impl AuditOutcome<'_> {
    fn tool<'a>(
        capability: &'a str,
        audit: &ToolAudit,
        decision: AuditDecision,
        reason: &'static str,
    ) -> AuditOutcome<'a> {
        AuditOutcome {
            event: audit.event,
            capability: Some(capability),
            decision,
            reason,
            credential: None,
            metadata: audit.metadata(),
        }
    }

    fn list(credential: Option<CredentialId>) -> Self {
        Self {
            event: "mcp.tools_list",
            capability: None,
            decision: AuditDecision::Allow,
            reason: "Filtered tool catalog",
            credential,
            metadata: json!({}),
        }
    }
}

pub struct McpGateway<S: Store + ?Sized> {
    store: Arc<S>,
    keyring: Arc<VaultKeyRing>,
    oauth: Arc<OAuthManager<S>>,
    jit: Arc<dyn JitApprovalHook>,
    http_client: Client,
    sessions: RwLock<HashMap<SessionKey, HttpSession>>,
    legacy_sessions: Mutex<HashMap<SessionKey, Weak<LegacySession>>>,
    pooled_sessions: Mutex<HashMap<PooledKey, PooledSession>>,
}

impl<S: Store + ?Sized + 'static> McpGateway<S> {
    pub fn new(
        store: Arc<S>,
        keyring: Arc<VaultKeyRing>,
        oauth: Arc<OAuthManager<S>>,
        jit: Arc<dyn JitApprovalHook>,
    ) -> Self {
        Self {
            store,
            keyring,
            http_client: oauth.client(),
            oauth,
            jit,
            sessions: RwLock::default(),
            legacy_sessions: Mutex::default(),
            pooled_sessions: Mutex::default(),
        }
    }

    /// Returns a current OAuth 2.1 access token for an `mcp_remote` or
    /// `http_upstream` Service, refreshing it (singleflight) when it is expiring.
    pub async fn bearer_token_for_service(
        &self,
        service: &Service,
        now_ms: i64,
    ) -> MastResult<(CredentialId, Zeroizing<String>)> {
        self.oauth.get_valid_access_token(service, now_ms).await
    }

    /// Forwards one Bundle-dispatched JSON-RPC POST to a Service through a
    /// MAST-owned upstream session. Stateful Streamable HTTP upstreams receive
    /// `initialize` + `notifications/initialized` before the first call, and a
    /// stale upstream session is re-initialized once.
    pub(crate) async fn handle_pooled_post(
        &self,
        mut req: McpHttpRequest,
    ) -> MastResult<McpHttpResponse> {
        if req.method != Method::POST {
            return Err(MastError::Validation("Unsupported MCP HTTP method".into()));
        }
        let access = self.authorize(&req).await?;
        let endpoint = service_endpoint(&access.service)?;
        // Downstream session and protocol headers describe the Bundle session, not this upstream.
        req.headers.remove(SESSION_HEADER);
        req.headers.remove(PROTOCOL_HEADER);
        let value = parse_request(&req.body)?;
        req.body = value.to_string().into();
        let rpc = Rpc::parse(&value)?;
        if matches!(rpc.method, "initialize" | "notifications/initialized") {
            return Err(MastError::Validation(
                "Bundle upstream sessions are managed by MAST".into(),
            ));
        }
        let transport = Transport {
            endpoint,
            upstream_id: None,
            pooled: true,
        };
        match self
            .forward_post(&req, &access, &rpc, &transport, false)
            .await?
        {
            PostResult::Local(response) => Ok(response),
            PostResult::Upstream(response) => {
                let headers = response_headers(&response);
                Ok(proxy_response(response, headers))
            }
        }
    }

    pub async fn handle_streamable_http(
        &self,
        mut req: McpHttpRequest,
    ) -> MastResult<McpHttpResponse> {
        let access = self.authorize(&req).await?;
        let endpoint = service_endpoint(&access.service)?;
        let downstream = session_header(&req.headers)?;
        let (session_key, upstream_id) = self.http_session(&access, &endpoint, downstream).await?;

        if matches!(req.method, Method::GET | Method::DELETE) {
            if req.method == Method::DELETE && session_key.is_none() {
                return Err(unknown_session());
            }
            let transport = Transport {
                endpoint,
                upstream_id,
                pooled: false,
            };
            let auth = self
                .oauth
                .get_valid_upstream_auth_header(&access.service, req.now_ms)
                .await?;
            let response = self.send(&req, &access.service, &transport, &auth).await?;
            if req.method == Method::DELETE
                && (response.status().is_success() || response.status() == StatusCode::NOT_FOUND)
                && let Some(key) = session_key
            {
                self.sessions.write().await.remove(&key);
            }
            let mut headers = response_headers(&response);
            if req.method == Method::GET
                && let Some(session) = downstream
            {
                set_session_header(&mut headers, session)?;
            }
            return Ok(proxy_response(response, headers));
        }
        if req.method != Method::POST {
            return Err(MastError::Validation("Unsupported MCP HTTP method".into()));
        }
        let value = parse_request(&req.body)?;
        // Forward only the inspected representation, including when JSON contained
        // duplicate object keys and the upstream parser resolves them differently.
        req.body = value.to_string().into();
        let rpc = Rpc::parse(&value)?;
        if rpc.method == "initialize" && downstream.is_some() {
            return Err(MastError::Validation(
                "Initialize must start a new MCP session".into(),
            ));
        }
        let transport = Transport {
            endpoint,
            upstream_id,
            pooled: false,
        };
        let result = self
            .forward_post(&req, &access, &rpc, &transport, false)
            .await?;
        match result {
            PostResult::Local(mut response) => {
                if let Some(session) = downstream {
                    set_session_header(&mut response.headers, session)?;
                }
                Ok(response)
            }
            PostResult::Upstream(response) => {
                let mut headers = response_headers(&response);
                if response.status().is_success() {
                    let mapped = self
                        .map_response_session(
                            &access,
                            session_key,
                            &response,
                            rpc.method == "initialize",
                        )
                        .await?;
                    if let Some(session) = mapped {
                        set_session_header(&mut headers, &session)?;
                    }
                }
                Ok(proxy_response(response, headers))
            }
        }
    }

    pub async fn handle_legacy_sse_connect(
        &self,
        req: McpHttpRequest,
    ) -> MastResult<McpHttpResponse> {
        if req.method != Method::GET {
            return Err(MastError::Validation(
                "Legacy SSE connect requires GET".into(),
            ));
        }
        let access = self.authorize(&req).await?;
        let endpoint = service_endpoint(&access.service)?;
        let transport = Transport {
            endpoint: endpoint.clone(),
            upstream_id: None,
            pooled: false,
        };
        let auth = self
            .oauth
            .get_valid_upstream_auth_header(&access.service, req.now_ms)
            .await?;
        let response = self.send(&req, &access.service, &transport, &auth).await?;
        let headers = response_headers(&response);
        if !response.status().is_success() {
            return Ok(proxy_response(response, headers));
        }
        if !sse::is_sse(response.headers()) {
            return Err(upstream(
                "Legacy MCP connection did not return an SSE stream",
            ));
        }
        let session_id = opaque_id();
        let route = legacy_route(&req.endpoint_path, &session_id)?;
        let session = Arc::new(LegacySession {
            service_url: endpoint.clone(),
            grant_id: access.grant.id.clone(),
            endpoint: RwLock::new(None),
        });
        let key = (
            access.agent.id.clone(),
            access.service.id.clone(),
            session_id,
        );
        {
            let mut sessions = self.legacy_sessions.lock().await;
            sessions.retain(|_, session| session.strong_count() != 0);
            sessions.insert(key, Arc::downgrade(&session));
        }

        let store = self.store.clone();
        let keyring = self.keyring.clone();
        let grant_id = access.grant.id;
        let vault_id = access.vault.id;
        let body = sse::events(sse::response_stream(response)).then(move |event| {
            let (session, endpoint, route, store, keyring, grant_id, vault_id) = (
                session.clone(),
                endpoint.clone(),
                route.clone(),
                store.clone(),
                keyring.clone(),
                grant_id.clone(),
                vault_id.clone(),
            );
            async move {
                let event = event?;
                match (event.event.as_deref(), event.data.as_deref()) {
                    (Some("endpoint"), Some(data)) => {
                        let url = sse::legacy_endpoint(&endpoint, data)?;
                        let mut stored = session.endpoint.write().await;
                        if stored.as_ref().is_some_and(|previous| previous != &url) {
                            return Err(upstream("Legacy MCP endpoint changed during session"));
                        }
                        *stored = Some(url);
                        Ok(event.with_data(&route))
                    }
                    (Some("endpoint"), None) => Err(upstream("Legacy MCP endpoint missing")),
                    (_, Some(data)) => {
                        let mut value: Value = serde_json::from_str(data)
                            .map_err(|_| upstream("Invalid legacy MCP SSE message"))?;
                        if value.is_array() {
                            return Err(upstream("Batched legacy MCP messages are unsupported"));
                        }
                        if value
                            .get("result")
                            .and_then(|result| result.get("tools"))
                            .is_some()
                        {
                            let grant = store.get_grant_by_id(&grant_id).await?;
                            let rules = store.list_policy_rules(&grant_id).await?;
                            keyring.get(&vault_id)?;
                            filter_catalog(&mut value, grant.as_ref(), &rules, now_ms())?;
                            return Ok(event.with_data(&value.to_string()));
                        }
                        Ok(event.into_raw())
                    }
                    _ => Ok(event.into_raw()),
                }
            }
        });
        Ok(McpHttpResponse {
            status: StatusCode::OK,
            headers,
            body: McpResponseBody::Stream(Box::pin(body)),
        })
    }

    pub async fn handle_legacy_sse_message(
        &self,
        mut req: McpHttpRequest,
        session_id: &str,
    ) -> MastResult<McpHttpResponse> {
        if req.method != Method::POST {
            return Err(MastError::Validation(
                "Legacy SSE messages require POST".into(),
            ));
        }
        let access = self.authorize(&req).await?;
        let service_url = service_endpoint(&access.service)?;
        let key = (
            access.agent.id.clone(),
            access.service.id.clone(),
            session_id.to_owned(),
        );
        let session = self
            .legacy_sessions
            .lock()
            .await
            .get(&key)
            .and_then(Weak::upgrade)
            .filter(|session| {
                session.service_url == service_url && session.grant_id == access.grant.id
            })
            .ok_or_else(unknown_session)?;
        let endpoint = session
            .endpoint
            .read()
            .await
            .clone()
            .ok_or_else(unknown_session)?;
        let value = parse_request(&req.body)?;
        // Forward only the inspected representation, including when JSON contained
        // duplicate object keys and the upstream parser resolves them differently.
        req.body = value.to_string().into();
        let rpc = Rpc::parse(&value)?;
        let transport = Transport {
            endpoint,
            upstream_id: None,
            pooled: false,
        };
        match self
            .forward_post(&req, &access, &rpc, &transport, true)
            .await?
        {
            PostResult::Local(response) => Ok(response),
            PostResult::Upstream(response) => {
                let headers = response_headers(&response);
                Ok(proxy_response(response, headers))
            }
        }
    }

    pub async fn sync_service_tools(
        &self,
        service: &Service,
        now_ms: i64,
    ) -> MastResult<Vec<DiscoveredTool>> {
        require_service(service)?;
        let tools = tokio::time::timeout(RPC_TIMEOUT, async {
            match service.mcp_transport {
                Some(McpTransport::LegacySse) => self.sync_legacy(service, now_ms).await,
                _ => self.sync_http(service, now_ms).await,
            }
        })
        .await
        .map_err(|_| sse::stream_error())??;
        let encoded = serde_json::to_string(&tools)
            .map_err(|_| MastError::Internal("Could not serialize tool catalog".into()))?;
        self.store
            .update_service_discovered_tools(&service.id, Some(&encoded), now_ms)
            .await?;
        Ok(tools)
    }

    async fn sync_http(&self, service: &Service, now: i64) -> MastResult<Vec<DiscoveredTool>> {
        let mut transport = Transport {
            endpoint: service_endpoint(service)?,
            upstream_id: None,
            pooled: false,
        };
        let mut req = internal_request(service, Method::POST, now);
        let auth = self
            .oauth
            .get_valid_upstream_auth_header(service, now)
            .await?;
        match self.handshake(service, &transport, &auth, now).await? {
            Handshake::Ready {
                upstream_id,
                protocol,
            } => {
                transport.upstream_id = upstream_id;
                req.headers.insert(PROTOCOL_HEADER, protocol);
            }
            Handshake::Refused(StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_FOUND)
                if matches!(service.mcp_transport, None | Some(McpTransport::Auto)) =>
            {
                return self.sync_legacy(service, now).await;
            }
            Handshake::Refused(_) => return Err(upstream("Upstream MCP initialization failed")),
        }
        let mut catalog = Catalog::default();
        loop {
            req.body = catalog.request().to_string().into();
            let response = self.send(&req, service, &transport, &auth).await?;
            if !response.status().is_success() {
                return Err(upstream("Upstream tools/list failed"));
            }
            let value = sse::matching_result(response, &json!(2)).await?;
            if catalog.append(value)? {
                if transport.upstream_id.is_some() {
                    req.method = Method::DELETE;
                    let _ = self.send(&req, service, &transport, &auth).await;
                }
                return Ok(catalog.tools);
            }
        }
    }

    /// Runs `initialize` + `notifications/initialized` against a Streamable HTTP upstream.
    async fn handshake(
        &self,
        service: &Service,
        transport: &Transport,
        auth: &UpstreamAuthHeader,
        now: i64,
    ) -> MastResult<Handshake> {
        let mut req = internal_request(service, Method::POST, now);
        req.body = initialize_request().to_string().into();
        let response = self.send(&req, service, transport, auth).await?;
        if !response.status().is_success() {
            return Ok(Handshake::Refused(response.status()));
        }
        let upstream_id = response_session(&response)?;
        let initialized =
            tokio::time::timeout(RPC_TIMEOUT, sse::matching_result(response, &json!(1)))
                .await
                .map_err(|_| sse::stream_error())??;
        let protocol = initialized["result"]["protocolVersion"]
            .as_str()
            .ok_or_else(|| upstream("Upstream MCP initialization failed"))?;
        let protocol = HeaderValue::from_str(protocol)
            .map_err(|_| upstream("Invalid upstream MCP protocol version"))?;
        req.headers.insert(PROTOCOL_HEADER, protocol.clone());
        req.body = initialized_notification().to_string().into();
        let session_transport = Transport {
            endpoint: transport.endpoint.clone(),
            upstream_id: upstream_id.clone(),
            pooled: false,
        };
        let response = self.send(&req, service, &session_transport, auth).await?;
        if !response.status().is_success() {
            return Err(upstream("Upstream MCP initialized notification failed"));
        }
        Ok(Handshake::Ready {
            upstream_id,
            protocol,
        })
    }

    /// Sends a POST either directly or through the pooled upstream session.
    async fn send_post(
        &self,
        req: &McpHttpRequest,
        access: &CallAccess,
        transport: &Transport,
        auth: &UpstreamAuthHeader,
    ) -> MastResult<Response> {
        if !transport.pooled {
            return self.send(req, &access.service, transport, auth).await;
        }
        let key = (access.agent.id.clone(), access.service.id.clone());
        let cached = {
            let mut sessions = self.pooled_sessions.lock().await;
            sessions.retain(|_, session| session.last_used.elapsed() < SESSION_TTL);
            sessions
                .get_mut(&key)
                .filter(|session| {
                    session.endpoint == transport.endpoint && session.grant_id == access.grant.id
                })
                .map(|session| {
                    session.last_used = Instant::now();
                    session.clone()
                })
        };
        let (session, reused) = match cached {
            Some(session) => (session, true),
            None => (
                self.open_pooled(req, access, transport, auth, &key).await?,
                false,
            ),
        };
        let response = self
            .send_in_session(req, access, transport, auth, &session)
            .await?;
        if !reused
            || !matches!(
                response.status(),
                StatusCode::NOT_FOUND | StatusCode::BAD_REQUEST
            )
        {
            return Ok(response);
        }
        // The upstream forgot or rejected the session: re-initialize and retry once.
        drop(response);
        {
            let mut sessions = self.pooled_sessions.lock().await;
            if sessions
                .get(&key)
                .is_some_and(|current| current.upstream_id == session.upstream_id)
            {
                sessions.remove(&key);
            }
        }
        let session = self.open_pooled(req, access, transport, auth, &key).await?;
        self.send_in_session(req, access, transport, auth, &session)
            .await
    }

    async fn open_pooled(
        &self,
        req: &McpHttpRequest,
        access: &CallAccess,
        transport: &Transport,
        auth: &UpstreamAuthHeader,
        key: &PooledKey,
    ) -> MastResult<PooledSession> {
        let direct = Transport {
            endpoint: transport.endpoint.clone(),
            upstream_id: None,
            pooled: false,
        };
        let Handshake::Ready {
            upstream_id,
            protocol,
        } = self
            .handshake(&access.service, &direct, auth, req.now_ms)
            .await?
        else {
            return Err(upstream("Upstream MCP initialization failed"));
        };
        let session = PooledSession {
            upstream_id,
            protocol,
            endpoint: transport.endpoint.clone(),
            grant_id: access.grant.id.clone(),
            last_used: Instant::now(),
        };
        self.pooled_sessions
            .lock()
            .await
            .insert(key.clone(), session.clone());
        Ok(session)
    }

    async fn send_in_session(
        &self,
        req: &McpHttpRequest,
        access: &CallAccess,
        transport: &Transport,
        auth: &UpstreamAuthHeader,
        session: &PooledSession,
    ) -> MastResult<Response> {
        let mut headers = req.headers.clone();
        headers.insert(PROTOCOL_HEADER, session.protocol.clone());
        let session_req = McpHttpRequest {
            method: Method::POST,
            service_id: req.service_id.clone(),
            endpoint_path: req.endpoint_path.clone(),
            headers,
            body: req.body.clone(),
            now_ms: req.now_ms,
        };
        let session_transport = Transport {
            endpoint: transport.endpoint.clone(),
            upstream_id: session.upstream_id.clone(),
            pooled: false,
        };
        self.send(&session_req, &access.service, &session_transport, auth)
            .await
    }

    async fn sync_legacy(&self, service: &Service, now: i64) -> MastResult<Vec<DiscoveredTool>> {
        let mut transport = Transport {
            endpoint: service_endpoint(service)?,
            upstream_id: None,
            pooled: false,
        };
        let mut req = internal_request(service, Method::GET, now);
        let auth = self
            .oauth
            .get_valid_upstream_auth_header(service, now)
            .await?;
        let response = self.send(&req, service, &transport, &auth).await?;
        if !response.status().is_success() || !sse::is_sse(response.headers()) {
            return Err(upstream("Legacy MCP catalog connection failed"));
        }
        let mut events = sse::events(sse::response_stream(response));
        transport.endpoint = loop {
            let event = events
                .next()
                .await
                .ok_or_else(|| upstream("Missing legacy MCP endpoint"))??;
            if event.event.as_deref() == Some("endpoint") {
                let data = event
                    .data
                    .ok_or_else(|| upstream("Missing legacy MCP endpoint"))?;
                break sse::legacy_endpoint(&transport.endpoint, &data)?;
            }
        };
        req.method = Method::POST;
        req.body = initialize_request().to_string().into();
        self.accept_legacy(&req, service, &transport, &auth).await?;
        let initialized = sse::next_result(&mut events, &json!(1)).await?;
        if !initialized["result"]["protocolVersion"].is_string() {
            return Err(upstream("Legacy MCP initialization failed"));
        }
        req.body = initialized_notification().to_string().into();
        self.accept_legacy(&req, service, &transport, &auth).await?;
        let mut catalog = Catalog::default();
        loop {
            req.body = catalog.request().to_string().into();
            self.accept_legacy(&req, service, &transport, &auth).await?;
            if catalog.append(sse::next_result(&mut events, &json!(2)).await?)? {
                return Ok(catalog.tools);
            }
        }
    }

    async fn accept_legacy(
        &self,
        req: &McpHttpRequest,
        service: &Service,
        transport: &Transport,
        auth: &UpstreamAuthHeader,
    ) -> MastResult<()> {
        if !self
            .send(req, service, transport, auth)
            .await?
            .status()
            .is_success()
        {
            return Err(upstream("Legacy MCP message was refused"));
        }
        Ok(())
    }

    pub(crate) async fn authenticate_agent(
        &self,
        headers: &HeaderMap,
        now_ms: i64,
    ) -> MastResult<Agent> {
        let unauthorized = || MastError::Unauthorized("Valid Agent token required".into());
        let mut auth = headers.get_all(AUTHORIZATION).iter();
        let token = auth
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .map(|(_, token)| token)
            .ok_or_else(unauthorized)?;
        if auth.next().is_some() {
            return Err(unauthorized());
        }
        let prefix = parse_agent_token_prefix(token).ok_or_else(unauthorized)?;
        let token_row = self
            .store
            .get_agent_token_by_prefix(&prefix)
            .await?
            .filter(|row| {
                row.revoked_at.is_none()
                    && row.expires_at.is_none_or(|expires| expires > now_ms)
                    && verify_agent_token(token, &row.token_hash)
            })
            .ok_or_else(unauthorized)?;
        self.store
            .get_agent_by_id(&token_row.agent_id)
            .await?
            .filter(|agent| agent.disabled_at.is_none())
            .ok_or_else(unauthorized)
    }

    pub(crate) async fn active_grant(
        &self,
        agent_id: &AgentId,
        service_id: &ServiceId,
        now_ms: i64,
    ) -> MastResult<Option<Grant>> {
        let Some(grant) = self
            .store
            .get_grant_by_agent_and_service(agent_id, service_id)
            .await?
            .filter(|grant| active(grant, now_ms))
        else {
            return Ok(None);
        };
        let Some(agent) = self.store.get_agent_by_id(agent_id).await? else {
            return Ok(None);
        };
        let Some(service) = self.store.get_service_by_id(service_id).await? else {
            return Ok(None);
        };
        let Some(vault) = self.store.get_vault_by_id(&service.vault_id).await? else {
            return Ok(None);
        };
        if !mast_store::grant_granter_is_authorized(&*self.store, &vault, &agent, &grant).await? {
            return Ok(None);
        }
        Ok(Some(grant))
    }

    pub(crate) async fn bundle_catalog(
        &self,
        service: &Service,
        now_ms: i64,
    ) -> MastResult<Vec<DiscoveredTool>> {
        let tools: Vec<DiscoveredTool> = service
            .discovered_tools_json
            .as_deref()
            .filter(|catalog| !catalog.trim().is_empty())
            .map(serde_json::from_str)
            .transpose()
            .map_err(|_| MastError::Internal("Invalid cached tool catalog".into()))?
            .unwrap_or_default();
        if !tools.is_empty() || !self.keyring.is_unlocked(&service.vault_id) {
            return Ok(tools);
        }
        match self.sync_service_tools(service, now_ms).await {
            Err(MastError::VaultLocked(_)) => Ok(Vec::new()),
            result => result,
        }
    }

    async fn authorize(&self, req: &McpHttpRequest) -> MastResult<CallAccess> {
        self.authorize_at(req, req.now_ms).await
    }

    async fn authorize_at(&self, req: &McpHttpRequest, now_ms: i64) -> MastResult<CallAccess> {
        let agent = self.authenticate_agent(&req.headers, now_ms).await?;
        let service = self
            .store
            .get_service_by_id(&req.service_id)
            .await?
            .ok_or_else(|| MastError::NotFound("Service".into()))?;
        require_service(&service)?;
        let vault = self
            .store
            .get_vault_by_id(&service.vault_id)
            .await?
            .ok_or_else(|| MastError::NotFound("Vault".into()))?;
        let grant = self
            .active_grant(&agent.id, &service.id, now_ms)
            .await?
            .ok_or_else(|| MastError::Forbidden("No active Grant".into()))?;
        Ok(CallAccess {
            agent,
            service,
            vault,
            grant,
        })
    }

    async fn inspect(
        &self,
        req: &McpHttpRequest,
        access: &CallAccess,
        rpc: &Rpc<'_>,
    ) -> MastResult<Inspection> {
        match rpc.method {
            "tools/call" | "resources/read" | "prompts/get" => {
                self.inspect_tool(req, access, rpc).await
            }
            "tools/list" => Ok(Inspection::List(
                self.store.list_policy_rules(&access.grant.id).await?,
            )),
            method => {
                Ok(CatalogKind::from_method(method)
                    .map_or(Inspection::Forward, Inspection::Catalog))
            }
        }
    }

    async fn inspect_tool(
        &self,
        req: &McpHttpRequest,
        access: &CallAccess,
        rpc: &Rpc<'_>,
    ) -> MastResult<Inspection> {
        let (event, capability, args) = capability_call(rpc)?;
        let (capability, args) = (capability.as_str(), &args);
        let call_hash = compute_call_hash(
            access.agent.id.as_str(),
            access.service.id.as_str(),
            capability,
            args,
        );
        let rules = self.store.list_policy_rules(&access.grant.id).await?;
        let mut audit = ToolAudit {
            event,
            args: scrub_arguments(args, access.service.audit_redaction_mode),
            matched_rule: None,
            approval: None,
            lease: None,
        };
        // Explicit Deny rules MUST be checked before claiming or honoring any Lease (ADR 0003).
        let pre_lease = evaluate_policy(PolicyInput {
            grant: Some(&access.grant),
            rules: &rules,
            active_lease: None,
            capability,
            args,
            now_ms: req.now_ms,
        });
        // Locked calls and explicitly denied calls must never burn an otherwise usable Lease.
        let vault_locked = !self.keyring.is_unlocked(&access.vault.id);
        let explicitly_denied = matches!(
            pre_lease,
            PolicyDecision::Deny {
                matched_rule_id: Some(_),
                ..
            }
        );
        let mut lease = if vault_locked || explicitly_denied {
            None
        } else {
            self.store
                .try_consume_matching_lease(&access.grant.id, capability, &call_hash, req.now_ms)
                .await?
        };
        if let Some(lease) = &mut lease {
            self.record_lease_claim(lease, req.now_ms, &mut audit)
                .await?;
            // The Store returns the post-claim counter. The policy input represents
            // the use already claimed by this request, including the final use.
            if lease.remaining_uses == Some(0) {
                lease.remaining_uses = Some(1);
            }
        }
        let decision = evaluate_policy(PolicyInput {
            grant: Some(&access.grant),
            rules: &rules,
            active_lease: lease.as_ref(),
            capability,
            args,
            now_ms: req.now_ms,
        });
        let refusal = match decision {
            PolicyDecision::Deny {
                reason,
                matched_rule_id,
            } => {
                audit.matched_rule = matched_rule_id;
                Some((
                    AuditDecision::Deny,
                    "Policy denied",
                    json!({"mast_error": "policy_denied", "reason": reason}),
                ))
            }
            PolicyDecision::Ask {
                matched_rule_id, ..
            } => {
                audit.matched_rule = matched_rule_id;
                match self
                    .jit
                    .handle_ask(JitCallContext {
                        grant: access.grant.clone(),
                        agent: access.agent.clone(),
                        service: access.service.clone(),
                        vault: access.vault.clone(),
                        capability: capability.to_owned(),
                        call_hash: call_hash.clone(),
                        sanitized_args: audit.args.clone(),
                        vault_locked,
                    })
                    .await?
                {
                    JitResolution::Approved {
                        approval_id,
                        lease_id,
                    } => {
                        let recheck_now = now_ms().max(req.now_ms);
                        // The hold can last a minute: the Agent token, Agent, Service,
                        // Grant, or its granter may have lost access meanwhile, and the
                        // approver only saw the endpoint this request was prepared for.
                        let mut refusal = "Grant is no longer active";
                        let fresh_grant = match self.authorize_at(req, recheck_now).await {
                            Ok(fresh)
                                if fresh.service.upstream_url != access.service.upstream_url =>
                            {
                                refusal = "Service endpoint changed";
                                None
                            }
                            Ok(fresh) => {
                                Some(fresh.grant).filter(|grant| grant.id == access.grant.id)
                            }
                            Err(
                                MastError::Unauthorized(_)
                                | MastError::Forbidden(_)
                                | MastError::NotFound(_),
                            ) => None,
                            Err(error) => return Err(error),
                        };
                        let Some(fresh_grant) = fresh_grant else {
                            return self
                                .refuse_tool(
                                    access,
                                    req,
                                    rpc,
                                    AuditOutcome::tool(
                                        capability,
                                        &audit,
                                        AuditDecision::Deny,
                                        refusal,
                                    ),
                                    json!({"mast_error": "policy_denied", "reason": refusal}),
                                )
                                .await;
                        };
                        let fresh_rules = self.store.list_policy_rules(&fresh_grant.id).await?;
                        if let PolicyDecision::Deny {
                            reason,
                            matched_rule_id: Some(rule_id),
                        } = evaluate_policy(PolicyInput {
                            grant: Some(&fresh_grant),
                            rules: &fresh_rules,
                            active_lease: None,
                            capability,
                            args,
                            now_ms: recheck_now,
                        }) {
                            audit.matched_rule = Some(rule_id);
                            return self
                                .refuse_tool(
                                    access,
                                    req,
                                    rpc,
                                    AuditOutcome::tool(
                                        capability,
                                        &audit,
                                        AuditDecision::Deny,
                                        "Denied by updated Policy Rule",
                                    ),
                                    json!({"mast_error": "policy_denied", "reason": reason}),
                                )
                                .await;
                        }
                        audit.approval = Some(approval_id.clone());
                        if let Some(lease_id) = lease_id
                            && self.keyring.is_unlocked(&access.vault.id)
                        {
                            let claimed = self
                                .store
                                .try_consume_matching_lease(
                                    &access.grant.id,
                                    capability,
                                    &call_hash,
                                    now_ms().max(req.now_ms),
                                )
                                .await?;
                            let Some(claimed) = claimed.filter(|lease| {
                                lease.id == lease_id && lease.approval_request_id == approval_id
                            }) else {
                                return self.refuse_tool(access, req, rpc, AuditOutcome::tool(
                                    capability, &audit, AuditDecision::Deny, "Approval Lease unavailable",
                                ), json!({"mast_error": "policy_denied", "reason": "Approval Lease unavailable"})).await;
                            };
                            self.record_lease_claim(&claimed, req.now_ms, &mut audit)
                                .await?;
                        }
                        None
                    }
                    JitResolution::Pending {
                        approval_id,
                        review_path,
                        expires_at,
                        retry_hint,
                    } => {
                        audit.approval = Some(approval_id.clone());
                        Some((
                            AuditDecision::Ask,
                            "Approval pending",
                            json!({
                                "mast_error": "pending_approval", "approval_id": approval_id, "review_path": review_path,
                                "expires_at": expires_at, "retry_hint": retry_hint,
                            }),
                        ))
                    }
                    JitResolution::Denied {
                        reason,
                        cooldown_until,
                    } => Some((
                        AuditDecision::Deny,
                        "Approval denied",
                        json!({
                            "mast_error": "policy_denied", "reason": reason, "cooldown_until": cooldown_until,
                        }),
                    )),
                    JitResolution::RateLimited { reason } => Some((
                        AuditDecision::Deny,
                        "Approval rate limited",
                        json!({
                            "mast_error": "rate_limited", "reason": reason,
                        }),
                    )),
                }
            }
            PolicyDecision::Allow {
                matched_rule_id,
                lease_id,
                ..
            } => {
                audit.matched_rule = matched_rule_id;
                audit.lease = lease_id;
                None
            }
        };
        if let Some((decision, reason, payload)) = refusal {
            return self
                .refuse_tool(
                    access,
                    req,
                    rpc,
                    AuditOutcome::tool(capability, &audit, decision, reason),
                    payload,
                )
                .await;
        }

        match self
            .oauth
            .get_valid_upstream_auth_header(&access.service, req.now_ms)
            .await
        {
            Ok(auth) => Ok(Inspection::Tool {
                capability: capability.to_owned(),
                audit,
                auth,
            }),
            Err(MastError::VaultLocked(_)) => {
                self.refuse_tool(
                    access,
                    req,
                    rpc,
                    AuditOutcome::tool(capability, &audit, AuditDecision::Deny, "Vault locked"),
                    json!({"mast_error": "vault_locked", "reason": "Vault is locked"}),
                )
                .await
            }
            Err(error) => {
                self.audit(
                    access,
                    req.now_ms,
                    AuditOutcome::tool(
                        capability,
                        &audit,
                        AuditDecision::Deny,
                        "Upstream Credential unavailable",
                    ),
                )
                .await?;
                Err(error)
            }
        }
    }

    async fn record_lease_claim(
        &self,
        lease: &EphemeralLease,
        now: i64,
        audit: &mut ToolAudit,
    ) -> MastResult<()> {
        audit.lease = Some(lease.id.clone());
        audit.approval = Some(lease.approval_request_id.clone());
        if lease.remaining_uses == Some(0) {
            self.store
                .mark_approval_consumed(&lease.approval_request_id, now)
                .await?;
        }
        Ok(())
    }

    async fn refuse_tool(
        &self,
        access: &CallAccess,
        req: &McpHttpRequest,
        rpc: &Rpc<'_>,
        outcome: AuditOutcome<'_>,
        payload: Value,
    ) -> MastResult<Inspection> {
        self.audit(access, req.now_ms, outcome).await?;
        Ok(Inspection::Refusal(rpc.refuse(payload)))
    }

    async fn forward_post(
        &self,
        req: &McpHttpRequest,
        access: &CallAccess,
        rpc: &Rpc<'_>,
        transport: &Transport,
        legacy: bool,
    ) -> MastResult<PostResult> {
        let inspection = self.inspect(req, access, rpc).await?;
        let rules = match inspection {
            Inspection::Refusal(response) => return Ok(PostResult::Local(response)),
            Inspection::Tool {
                capability,
                audit,
                auth,
            } => {
                let mut outcome =
                    AuditOutcome::tool(&capability, &audit, AuditDecision::Allow, "Policy allowed");
                outcome.credential = auth.credential_id.clone();
                // Record the authorization before any upstream side effect.
                self.audit(access, req.now_ms, outcome).await?;
                return Ok(PostResult::Upstream(
                    self.send_post(req, access, transport, &auth).await?,
                ));
            }
            Inspection::Catalog(kind) => {
                return self
                    .forward_catalog(req, access, rpc, transport, legacy, kind)
                    .await;
            }
            Inspection::List(rules) => Some(rules),
            Inspection::Forward => None,
        };
        let auth = self
            .oauth
            .get_valid_upstream_auth_header(&access.service, req.now_ms)
            .await?;
        let response = self.send_post(req, access, transport, &auth).await?;
        let Some(rules) = rules.filter(|_| response.status().is_success()) else {
            return Ok(PostResult::Upstream(response));
        };
        if legacy && response.status() == StatusCode::ACCEPTED {
            self.audit(access, req.now_ms, AuditOutcome::list(auth.credential_id))
                .await?;
            return Ok(PostResult::Upstream(response));
        }
        let id = rpc.id.expect("tools/list has a request ID");
        let mut value = tokio::time::timeout(RPC_TIMEOUT, sse::matching_result(response, id))
            .await
            .map_err(|_| sse::stream_error())??;
        match (value.get("result"), value.get("error")) {
            (Some(_), None) => filter_catalog(&mut value, Some(&access.grant), &rules, req.now_ms)?,
            (None, Some(_)) => {}
            _ => return Err(upstream("Invalid upstream tools/list response")),
        }
        self.audit(access, req.now_ms, AuditOutcome::list(auth.credential_id))
            .await?;
        Ok(PostResult::Local(McpHttpResponse::json(&value)))
    }

    /// Forwards `resources/list`, `resources/templates/list` or `prompts/list`.
    /// An upstream JSON-RPC method-not-found becomes a clean empty catalog so
    /// clients that probe every capability on connect keep working.
    async fn forward_catalog(
        &self,
        req: &McpHttpRequest,
        access: &CallAccess,
        rpc: &Rpc<'_>,
        transport: &Transport,
        legacy: bool,
        kind: CatalogKind,
    ) -> MastResult<PostResult> {
        let auth = self
            .oauth
            .get_valid_upstream_auth_header(&access.service, req.now_ms)
            .await?;
        let response = self.send_post(req, access, transport, &auth).await?;
        if !response.status().is_success() {
            return Ok(PostResult::Upstream(response));
        }
        if legacy && response.status() == StatusCode::ACCEPTED {
            self.audit(access, req.now_ms, kind.outcome(auth.credential_id, false))
                .await?;
            return Ok(PostResult::Upstream(response));
        }
        let id = rpc.id.expect("catalog methods have a request ID");
        let mut value = tokio::time::timeout(RPC_TIMEOUT, sse::matching_result(response, id))
            .await
            .map_err(|_| sse::stream_error())??;
        let unsupported = value["error"]["code"].as_i64() == Some(METHOD_NOT_FOUND);
        if unsupported {
            value = json!({"jsonrpc": "2.0", "id": id, "result": {kind.result_key(): []}});
        } else if value.get("result").is_none() == value.get("error").is_none() {
            return Err(upstream("Invalid upstream catalog response"));
        } else if let Some(items) = value
            .get_mut("result")
            .and_then(|r| r.get_mut(kind.result_key()))
            .and_then(Value::as_array_mut)
        {
            let rules = self.store.list_policy_rules(&access.grant.id).await?;
            let empty_args = json!({});
            items.retain(|item| {
                let capability = match kind {
                    CatalogKind::Resources => item
                        .get("uri")
                        .and_then(Value::as_str)
                        .map(|u| format!("resource:{u}")),
                    CatalogKind::ResourceTemplates => item
                        .get("uriTemplate")
                        .and_then(Value::as_str)
                        .map(|u| format!("resource:{u}")),
                    CatalogKind::Prompts => item
                        .get("name")
                        .and_then(Value::as_str)
                        .map(|n| format!("prompt:{n}")),
                };
                let Some(capability) = capability else {
                    return false;
                };
                !matches!(
                    evaluate_policy(PolicyInput {
                        grant: Some(&access.grant),
                        rules: &rules,
                        active_lease: None,
                        capability: &capability,
                        args: &empty_args,
                        now_ms: req.now_ms,
                    }),
                    PolicyDecision::Deny { .. }
                )
            });
        }
        self.audit(
            access,
            req.now_ms,
            kind.outcome(auth.credential_id, unsupported),
        )
        .await?;
        Ok(PostResult::Local(McpHttpResponse::json(&value)))
    }

    async fn audit(
        &self,
        access: &CallAccess,
        now: i64,
        outcome: AuditOutcome<'_>,
    ) -> MastResult<()> {
        self.store
            .append_audit_event(NewAuditEvent {
                id: AuditEventId::new(),
                occurred_at: now,
                event_type: outcome.event.into(),
                actor_kind: ActorKind::Agent,
                actor_id: Some(access.agent.id.to_string()),
                owner_user_id: Some(access.vault.owner_user_id.clone()),
                vault_id: Some(access.vault.id.clone()),
                service_id: Some(access.service.id.clone()),
                credential_id: outcome.credential,
                capability: outcome.capability.map(str::to_owned),
                decision: outcome.decision,
                reason: outcome.reason.into(),
                sanitized_meta_json: outcome.metadata.to_string(),
            })
            .await?;
        Ok(())
    }

    async fn send(
        &self,
        req: &McpHttpRequest,
        service: &Service,
        transport: &Transport,
        auth: &UpstreamAuthHeader,
    ) -> MastResult<Response> {
        self.keyring.get(&service.vault_id)?;
        let response = self.send_once(req, transport, auth).await?;
        if response.status() == StatusCode::UNAUTHORIZED && service.auth_mode == AuthMode::Oauth21 {
            drop(response);
            let refreshed = self
                .oauth
                .refresh_after_unauthorized(service, auth, req.now_ms)
                .await?;
            self.keyring.get(&service.vault_id)?;
            return self.send_once(req, transport, &refreshed).await;
        }
        Ok(response)
    }

    /// Sends once and waits for the response headers. Methods a human or a slow tool may
    /// legitimately hold open are unbounded; protocol traffic gets `RPC_TIMEOUT`.
    async fn send_once(
        &self,
        req: &McpHttpRequest,
        transport: &Transport,
        auth: &UpstreamAuthHeader,
    ) -> MastResult<Response> {
        // Forward only the transport fields understood by MCP. In particular, downstream
        // Authorization, cookies, upstream session IDs and hop-by-hop headers stay local.
        let mut request = self
            .http_client
            .request(req.method.clone(), transport.endpoint.clone())
            .header(
                ACCEPT,
                if req.method == Method::GET {
                    "text/event-stream"
                } else {
                    ACCEPT_MCP
                },
            );
        if let Some(value) = req.headers.get(PROTOCOL_HEADER) {
            request = request.header(PROTOCOL_HEADER, value.clone());
        }
        if let Some(session_id) = &transport.upstream_id {
            request = request.header(SESSION_HEADER, session_id.clone());
            if let Some(last_event) = req.headers.get("last-event-id") {
                request = request.header("last-event-id", last_event.clone());
            }
        }
        if let Some((name, value)) = &auth.header {
            request = request.header(name.clone(), value.clone());
        }
        if req.method == Method::POST {
            request = request
                .header(CONTENT_TYPE, "application/json")
                .body(req.body.clone());
        }
        let response = request.send();
        let response = if may_run_long(req) {
            response.await
        } else {
            tokio::time::timeout(RPC_TIMEOUT, response)
                .await
                .map_err(|_| sse::stream_error())?
        };
        response.map_err(|_| upstream("Upstream MCP request failed"))
    }

    async fn http_session(
        &self,
        access: &CallAccess,
        endpoint: &Url,
        downstream: Option<&str>,
    ) -> MastResult<(Option<SessionKey>, Option<HeaderValue>)> {
        let mut sessions = self.sessions.write().await;
        sessions.retain(|_, session| session.last_used.elapsed() < SESSION_TTL);
        let Some(downstream) = downstream else {
            return Ok((None, None));
        };
        let key = (
            access.agent.id.clone(),
            access.service.id.clone(),
            downstream.to_owned(),
        );
        let session = sessions
            .get_mut(&key)
            .filter(|session| &session.endpoint == endpoint && session.grant_id == access.grant.id)
            .ok_or_else(unknown_session)?;
        session.last_used = Instant::now();
        Ok((Some(key), Some(session.upstream_id.clone())))
    }

    async fn map_response_session(
        &self,
        access: &CallAccess,
        key: Option<SessionKey>,
        response: &Response,
        initialize: bool,
    ) -> MastResult<Option<String>> {
        let mut sessions = self.sessions.write().await;
        if let Some(key) = key {
            let session = sessions.get(&key).ok_or_else(unknown_session)?;
            if response_session(response)?.is_some_and(|id| id != session.upstream_id) {
                return Err(upstream("Upstream MCP session ID changed"));
            }
            return Ok(Some(key.2));
        }
        let Some(upstream_id) = response_session(response)? else {
            return Ok(None);
        };
        if !initialize {
            return Err(upstream(
                "Upstream MCP session was issued outside initialization",
            ));
        }
        if sessions
            .iter()
            .any(|(key, session)| key.1 == access.service.id && session.upstream_id == upstream_id)
        {
            return Err(upstream("Upstream reused an active MCP session"));
        }
        let id = opaque_id();
        sessions.insert(
            (
                access.agent.id.clone(),
                access.service.id.clone(),
                id.clone(),
            ),
            HttpSession {
                upstream_id,
                endpoint: service_endpoint(&access.service)?,
                grant_id: access.grant.id.clone(),
                last_used: Instant::now(),
            },
        );
        Ok(Some(id))
    }
}

struct Transport {
    endpoint: Url,
    upstream_id: Option<HeaderValue>,
    /// Use the gateway-owned upstream session for this Agent and Service,
    /// initializing it lazily (Bundle dispatch has no downstream session).
    pooled: bool,
}

type PooledKey = (AgentId, ServiceId);

/// Upstream MCP session MAST initialized on an Agent's behalf.
#[derive(Clone)]
struct PooledSession {
    upstream_id: Option<HeaderValue>,
    protocol: HeaderValue,
    endpoint: Url,
    grant_id: GrantId,
    last_used: Instant,
}

enum Handshake {
    Ready {
        upstream_id: Option<HeaderValue>,
        protocol: HeaderValue,
    },
    Refused(StatusCode),
}

enum PostResult {
    Local(McpHttpResponse),
    Upstream(Response),
}

pub(crate) fn parse_request(body: &[u8]) -> MastResult<Value> {
    serde_json::from_slice(body)
        .map_err(|_| MastError::Validation("Invalid MCP JSON-RPC request body".into()))
}

/// Maps a policy-gated MCP request to its audit event, Policy Rule capability and
/// the arguments evaluated against Policy Rule constraints.
///
/// Resources and prompts use namespaced capabilities (`resource:<uri>`,
/// `prompt:<name>`) so they never collide with tool names.
fn capability_call(rpc: &Rpc<'_>) -> MastResult<(&'static str, String, Value)> {
    let params = rpc
        .value
        .get("params")
        .and_then(Value::as_object)
        .ok_or_else(|| MastError::Validation(format!("MCP {} params are required", rpc.method)))?;
    let required = |field: &str, what: &str| {
        params
            .get(field)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| MastError::Validation(format!("MCP {what} is required")))
    };
    let arguments = |what: &str| {
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if args.is_object() {
            Ok(args)
        } else {
            Err(MastError::Validation(format!(
                "MCP {what} arguments must be an object"
            )))
        }
    };
    match rpc.method {
        "tools/call" => Ok((
            "mcp.tool_call",
            required("name", "tool name")?.to_owned(),
            arguments("tool")?,
        )),
        "prompts/get" => Ok((
            "mcp.prompts_get",
            format!("prompt:{}", required("name", "prompt name")?),
            arguments("prompt")?,
        )),
        "resources/read" => {
            let uri = required("uri", "resource URI")?;
            Ok((
                "mcp.resources_read",
                format!("resource:{uri}"),
                json!({ "uri": uri }),
            ))
        }
        _ => Err(MastError::Internal(
            "Unexpected MCP capability method".into(),
        )),
    }
}

/// SSE streams and capability calls have no gateway-imposed deadline.
fn may_run_long(req: &McpHttpRequest) -> bool {
    req.method == Method::GET
        || (req.method == Method::POST
            && serde_json::from_slice::<Value>(&req.body).is_ok_and(|value| {
                matches!(
                    value["method"].as_str(),
                    Some("tools/call" | "resources/read" | "prompts/get")
                )
            }))
}

fn active(grant: &Grant, now: i64) -> bool {
    grant.revoked_at.is_none() && grant.expires_at.is_none_or(|expires| expires > now)
}

pub(crate) fn require_service(service: &Service) -> MastResult<()> {
    if !service.enabled || service.service_kind != ServiceKind::McpRemote {
        return Err(MastError::NotFound("MCP Service".into()));
    }
    Ok(())
}

fn session_header(headers: &HeaderMap) -> MastResult<Option<&str>> {
    let mut values = headers.get_all(SESSION_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some()
        || value.as_bytes().is_empty()
        || value.as_bytes().len() > 1024
        || !value.as_bytes().iter().all(u8::is_ascii_graphic)
    {
        return Err(MastError::Validation("Invalid MCP session ID".into()));
    }
    value
        .to_str()
        .map(Some)
        .map_err(|_| MastError::Validation("Invalid MCP session ID".into()))
}

fn response_session(response: &Response) -> MastResult<Option<HeaderValue>> {
    session_header(response.headers()).map_err(|_| upstream("Invalid upstream MCP session ID"))?;
    Ok(response.headers().get(SESSION_HEADER).cloned())
}

fn set_session_header(headers: &mut HeaderMap, session: &str) -> MastResult<()> {
    headers.insert(
        SESSION_HEADER,
        HeaderValue::from_str(session)
            .map_err(|_| MastError::Internal("Invalid generated MCP session ID".into()))?,
    );
    Ok(())
}

fn unknown_session() -> MastError {
    MastError::NotFound("MCP session".into())
}

fn opaque_id() -> String {
    generate_session_token().0.expose_secret().to_owned()
}

fn response_headers(response: &Response) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(content_type) = response.headers().get(CONTENT_TYPE) {
        headers.insert(CONTENT_TYPE, content_type.clone());
    }
    headers
}

fn proxy_response(response: Response, headers: HeaderMap) -> McpHttpResponse {
    let status = response.status();
    let body: BodyStream = sse::response_stream(response);
    McpHttpResponse {
        status,
        headers,
        body: McpResponseBody::Stream(body),
    }
}

fn legacy_route(path: &str, id: &str) -> MastResult<String> {
    if !path.starts_with("/mcp/")
        || path
            .bytes()
            .any(|byte| matches!(byte, b'?' | b'#' | b'\\') || byte.is_ascii_control())
    {
        return Err(MastError::Validation("Invalid MCP route".into()));
    }
    Ok(format!(
        "{}/messages?session={id}",
        path.trim_end_matches('/')
    ))
}

fn internal_request(service: &Service, method: Method, now_ms: i64) -> McpHttpRequest {
    McpHttpRequest {
        method,
        service_id: service.id.clone(),
        endpoint_path: String::new(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
        now_ms,
    }
}

fn initialize_request() -> Value {
    json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":"2025-03-26","capabilities":{},
        "clientInfo":{"name":"MAST","version":env!("CARGO_PKG_VERSION")},
    }})
}

fn initialized_notification() -> Value {
    json!({"jsonrpc":"2.0","method":"notifications/initialized"})
}

fn tool_list(result: &Value) -> MastResult<Vec<DiscoveredTool>> {
    let tools = result
        .get("tools")
        .and_then(Value::as_array)
        .ok_or_else(|| upstream("Invalid upstream tool catalog"))?;
    let mut names = HashSet::new();
    tools
        .iter()
        .map(|tool| {
            let name = tool["name"]
                .as_str()
                .filter(|name| !name.is_empty() && names.insert(*name))
                .ok_or_else(|| upstream("Invalid upstream tool name"))?;
            Ok(DiscoveredTool {
                name: name.to_owned(),
                description: tool["description"].as_str().map(str::to_owned),
                input_schema: tool.get("inputSchema").cloned(),
            })
        })
        .collect()
}

fn filter_catalog(
    value: &mut Value,
    grant: Option<&Grant>,
    rules: &[PolicyRule],
    now: i64,
) -> MastResult<()> {
    let tools = tool_list(&value["result"])?;
    let filtered: HashMap<_, _> = filter_tools_for_grant(&tools, grant, rules, now)
        .into_iter()
        .map(|tool| (tool.name, tool.description))
        .collect();
    let raw = value["result"]["tools"]
        .as_array_mut()
        .expect("validated upstream tool catalog");
    // Retain MCP fields unknown to the persisted catalog, including annotations
    // and output schemas. The policy filter supplies only visibility and description.
    raw.retain_mut(|tool| {
        let Some(description) = tool["name"].as_str().and_then(|name| filtered.get(name)) else {
            return false;
        };
        if let Some(description) = description {
            tool["description"] = description.clone().into();
        }
        true
    });
    Ok(())
}

#[derive(Default)]
struct Catalog {
    tools: Vec<DiscoveredTool>,
    cursor: Option<String>,
    seen: HashSet<String>,
}

impl Catalog {
    fn request(&self) -> Value {
        let mut request = json!({"jsonrpc":"2.0","id":2,"method":"tools/list"});
        if let Some(cursor) = &self.cursor {
            request["params"] = json!({"cursor": cursor});
        }
        request
    }

    fn append(&mut self, value: Value) -> MastResult<bool> {
        self.tools.extend(tool_list(&value["result"])?);
        let next = value["result"].get("nextCursor");
        let Some(cursor) = next else { return Ok(true) };
        let cursor = cursor
            .as_str()
            .filter(|cursor| {
                !cursor.is_empty()
                    && self.seen.len() < 256
                    && self.seen.insert((*cursor).to_owned())
            })
            .ok_or_else(|| upstream("Invalid MCP tool catalog cursor"))?;
        self.cursor = Some(cursor.to_owned());
        Ok(false)
    }
}
