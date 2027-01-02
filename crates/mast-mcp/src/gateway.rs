//! MCP gateway: authenticates Agents, applies policy, and proxies to upstream servers.

mod access;
mod catalog;
mod legacy;
mod policy;
mod rpc;
mod sessions;
mod stream;
mod transport;

pub(crate) use catalog::cached_tools;

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Weak};

use bytes::Bytes;
use futures::Stream;
use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use mast_access::credential::CredentialSlots;
use mast_core::*;
use mast_crypto::VaultKeyRing;
use mast_egress::EgressClientPool;
use mast_store::Store;
use serde_json::Value;
use tokio::sync::{Mutex, RwLock};
use zeroize::Zeroizing;

use crate::endpoint::{service_endpoint, upstream};
use crate::jit_hook::JitApprovalHook;
use crate::oauth::OAuthConnections;
use crate::protocol::{
    ERR_UNSUPPORTED_PROTOCOL_VERSION, LATEST_MCP_PROTOCOL_VERSION, METHOD_HEADER, NAME_HEADER,
    PROTOCOL_HEADER, discover_result, negotiate_initialize_version, sanitize_downstream_request,
    sanitize_server_capabilities, server_discover_request, set_protocol_header,
    validate_non_post_headers, validate_post_protocol,
};
use crate::sse;
use access::CallAccess;
use legacy::LegacySession;
use sessions::{
    HttpSession, PooledKey, PooledSession, SESSION_HEADER, SessionKey, session_header,
    set_session_header, unknown_session,
};
use transport::{
    Caller, Handshake, PostResult, RPC_TIMEOUT, Transport, internal_request,
    is_stateless_rejection, proxy_response, response_headers,
};
use url::Url;

pub(crate) use rpc::{Rpc, parse_request};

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

impl McpHttpResponse {
    pub(super) fn json(value: &Value) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        Self {
            status: StatusCode::OK,
            headers,
            body: McpResponseBody::Bytes(value.to_string().into()),
        }
    }

    pub(super) fn accepted() -> Self {
        Self {
            status: StatusCode::ACCEPTED,
            headers: HeaderMap::new(),
            body: McpResponseBody::Bytes(Bytes::new()),
        }
    }
}

pub enum McpResponseBody {
    Bytes(Bytes),
    Stream(Pin<Box<dyn Stream<Item = MastResult<Bytes>> + Send>>),
}

pub struct McpGateway<S: Store + ?Sized> {
    store: Arc<S>,
    keyring: Arc<VaultKeyRing>,
    slots: Arc<CredentialSlots<S>>,
    oauth: Arc<OAuthConnections<S>>,
    egress: Arc<EgressClientPool>,
    jit: Arc<dyn JitApprovalHook>,
    sessions: RwLock<HashMap<SessionKey, HttpSession>>,
    legacy_sessions: Mutex<HashMap<SessionKey, Weak<LegacySession>>>,
    pooled_sessions: Mutex<HashMap<PooledKey, PooledSession>>,
}

impl<S: Store + ?Sized + 'static> McpGateway<S> {
    /// `slots` and `egress` are the ones `oauth` uses, so that both see the same locks and
    /// share connections.
    pub fn new(
        store: Arc<S>,
        keyring: Arc<VaultKeyRing>,
        slots: Arc<CredentialSlots<S>>,
        oauth: Arc<OAuthConnections<S>>,
        egress: Arc<EgressClientPool>,
        jit: Arc<dyn JitApprovalHook>,
    ) -> Self {
        Self {
            store,
            keyring,
            slots,
            oauth,
            egress,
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
        // Downstream session, protocol and routing headers describe the Bundle call, not this upstream.
        req.headers.remove(SESSION_HEADER);
        req.headers.remove(PROTOCOL_HEADER);
        req.headers.remove(METHOD_HEADER);
        req.headers.remove(NAME_HEADER);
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
        let downstream = session_header(&req.headers)?.map(str::to_owned);
        let resolved = self
            .http_session(&access, &endpoint, downstream.as_deref())
            .await?;

        if matches!(req.method, Method::GET | Method::DELETE) {
            let effective_ver = match validate_non_post_headers(&req.headers) {
                Ok(ver) => ver,
                Err(response) => return Ok(response),
            };
            if req.method == Method::DELETE && resolved.key.is_none() {
                return Err(unknown_session());
            }
            // Stateless MCP 2026-07-28 removed protocol-level GET streams and session DELETE.
            if effective_ver == Some(LATEST_MCP_PROTOCOL_VERSION) && downstream.is_none() {
                let mut headers = HeaderMap::new();
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                let error = serde_json::json!({"error": {
                    "code": "internal_error",
                    "message": "MCP 2026-07-28 stateless transport does not support GET or DELETE",
                    "details": {},
                }});
                return Ok(McpHttpResponse {
                    status: StatusCode::METHOD_NOT_ALLOWED,
                    headers,
                    body: McpResponseBody::Bytes(error.to_string().into()),
                });
            }
            // Bridged legacy session backed by a stateless 2026-07-28 upstream: end local session cleanly.
            if req.method == Method::DELETE
                && resolved.upstream_id.is_none()
                && let Some(key) = resolved.key
            {
                self.sessions.write().await.remove(&key);
                return Ok(McpHttpResponse {
                    status: StatusCode::NO_CONTENT,
                    headers: HeaderMap::new(),
                    body: McpResponseBody::Bytes(Bytes::new()),
                });
            }
            let transport = Transport {
                endpoint,
                upstream_id: resolved.upstream_id,
                pooled: false,
            };
            let auth = self.upstream_auth(&access.service, req.now_ms).await?;
            let response = self
                .send(&req, Caller::Agent(&access), &transport, &auth)
                .await?;
            if req.method == Method::DELETE
                && (response.status().is_success() || response.status() == StatusCode::NOT_FOUND)
                && let Some(key) = resolved.key
            {
                self.sessions.write().await.remove(&key);
            }
            let mut headers = response_headers(&response);
            if response.status().is_success()
                && let Some(ver) = effective_ver
                && !headers.contains_key(PROTOCOL_HEADER)
            {
                set_protocol_header(&mut headers, ver);
            }
            if req.method == Method::GET
                && let Some(session) = downstream.as_deref()
            {
                set_session_header(&mut headers, session)?;
            }
            if req.method == Method::GET && response.status().is_success() {
                // Anything but an event stream cannot be filtered.
                if !sse::is_sse(response.headers()) {
                    return Err(upstream("Upstream MCP GET did not return an SSE stream"));
                }
                return Ok(McpHttpResponse {
                    status: response.status(),
                    headers,
                    body: McpResponseBody::Stream(self.filtered_events(&access, response)),
                });
            }
            return Ok(proxy_response(response, headers));
        }
        if req.method != Method::POST {
            return Err(MastError::Validation("Unsupported MCP HTTP method".into()));
        }
        let mut value = parse_request(&req.body)?;
        let effective_ver = {
            let rpc = Rpc::parse(&value)?;
            if rpc.method == "initialize" && downstream.is_some() {
                return Err(MastError::Validation(
                    "Initialize must start a new MCP session".into(),
                ));
            }
            match validate_post_protocol(&req.headers, &rpc) {
                Ok(ver) => ver,
                Err(response) => return Ok(response),
            }
        };
        sanitize_downstream_request(&mut value)?;
        // Forward only the inspected representation, including when JSON contained
        // duplicate object keys and the upstream parser resolves them differently.
        req.body = value.to_string().into();
        let rpc = Rpc::parse(&value)?;

        if rpc.method == "server/discover" {
            let mut response = self
                .handle_discover(&access, &endpoint, &rpc, effective_ver, req.now_ms)
                .await?;
            if let Some(session) = downstream.as_deref() {
                set_session_header(&mut response.headers, session)?;
            }
            return Ok(response);
        }
        if rpc.method == "initialize" {
            return self
                .handle_initialize(&req, &access, &endpoint, &rpc, effective_ver)
                .await;
        }
        // Bridged legacy session backed by a stateless 2026-07-28 upstream: acknowledge
        // `notifications/initialized` locally instead of sending it to an upstream that removed it.
        if rpc.method == "notifications/initialized"
            && resolved
                .upstream_protocol
                .as_ref()
                .is_some_and(|p| p == LATEST_MCP_PROTOCOL_VERSION)
        {
            let mut response = McpHttpResponse::accepted();
            if let Some(ver) = effective_ver {
                set_protocol_header(&mut response.headers, ver);
            }
            if let Some(session) = downstream.as_deref() {
                set_session_header(&mut response.headers, session)?;
            }
            return Ok(response);
        }

        // Translate `MCP-Protocol-Version` when a downstream session negotiated a different
        // revision upstream (e.g. a 2025-x client bridged to a 2026-07-28 upstream, or vice versa).
        if let Some(ref up_proto) = resolved.upstream_protocol
            && (up_proto == LATEST_MCP_PROTOCOL_VERSION
                || req.headers.contains_key(PROTOCOL_HEADER))
        {
            req.headers.insert(PROTOCOL_HEADER, up_proto.clone());
        }

        // Stateless 2026-07-28 clients send capability/catalog calls without `initialize` or
        // `Mcp-Session-Id`. Pool an upstream session so legacy 2025-x stateful upstreams still work.
        let use_pooled = downstream.is_none() && effective_ver == Some(LATEST_MCP_PROTOCOL_VERSION);
        if use_pooled {
            req.headers.remove(PROTOCOL_HEADER);
            req.headers.remove(METHOD_HEADER);
            req.headers.remove(NAME_HEADER);
        }
        let transport = Transport {
            endpoint,
            upstream_id: resolved.upstream_id,
            pooled: use_pooled,
        };
        let result = self
            .forward_post(&req, &access, &rpc, &transport, false)
            .await?;
        match result {
            PostResult::Local(mut response) => {
                if let Some(ver) = effective_ver {
                    set_protocol_header(&mut response.headers, ver);
                }
                if let Some(session) = downstream.as_deref() {
                    set_session_header(&mut response.headers, session)?;
                }
                Ok(response)
            }
            PostResult::Upstream(response) => {
                let mut headers = response_headers(&response);
                if response.status().is_success() {
                    if let Some(ver) = effective_ver {
                        set_protocol_header(&mut headers, ver);
                    }
                    if !use_pooled {
                        let mapped = self
                            .map_response_session(&access, resolved.key, &response, false)
                            .await?;
                        if let Some(session) = mapped {
                            set_session_header(&mut headers, &session)?;
                        }
                    }
                }
                Ok(proxy_response(response, headers))
            }
        }
    }

    async fn handle_discover(
        &self,
        access: &CallAccess,
        endpoint: &Url,
        rpc: &Rpc<'_>,
        effective_ver: Option<&'static str>,
        now: i64,
    ) -> MastResult<McpHttpResponse> {
        let auth = self.upstream_auth(&access.service, now).await?;
        let direct = Transport {
            endpoint: endpoint.clone(),
            upstream_id: None,
            pooled: false,
        };
        let mut probe = internal_request(&access.service, Method::POST, now);
        probe.headers.insert(
            PROTOCOL_HEADER,
            HeaderValue::from_static(LATEST_MCP_PROTOCOL_VERSION),
        );
        probe.body = server_discover_request().to_string().into();
        let response = self
            .send(&probe, Caller::Agent(access), &direct, &auth)
            .await?;
        let server_name = format!("mast-{}", access.service.slug);
        let reply_version = effective_ver.unwrap_or(LATEST_MCP_PROTOCOL_VERSION);

        if response.status().is_success() {
            let msg = tokio::time::timeout(
                RPC_TIMEOUT,
                sse::matching_result(response, &serde_json::json!(1)),
            )
            .await
            .map_err(|_| sse::stream_error())??;
            if msg.get("result").is_some() {
                let mut out = rpc.respond(discover_result(&server_name, msg.get("result"), true));
                set_protocol_header(&mut out.headers, reply_version);
                return Ok(out);
            }
            if !matches!(
                msg["error"]["code"].as_i64(),
                Some(ERR_UNSUPPORTED_PROTOCOL_VERSION | -32601)
            ) {
                return Err(upstream("Invalid upstream server/discover response"));
            }
        } else if response.status() != StatusCode::BAD_REQUEST {
            let headers = response_headers(&response);
            return Ok(proxy_response(response, headers));
        }

        // Legacy 2025-x upstream that rejected `server/discover`: verify via legacy `initialize`.
        match self
            .handshake(Caller::Agent(access), &direct, &auth, now)
            .await?
        {
            Handshake::Ready {
                upstream_id,
                protocol,
            } => {
                if let Some(uid) = upstream_id {
                    let mut cleanup = internal_request(&access.service, Method::DELETE, now);
                    cleanup.headers.insert(PROTOCOL_HEADER, protocol);
                    let temp = Transport {
                        endpoint: endpoint.clone(),
                        upstream_id: Some(uid),
                        pooled: false,
                    };
                    let _ = self
                        .send(&cleanup, Caller::Agent(access), &temp, &auth)
                        .await;
                }
                let mut out = rpc.respond(discover_result(&server_name, None, true));
                set_protocol_header(&mut out.headers, reply_version);
                Ok(out)
            }
            Handshake::Refused(status) => {
                let mut headers = HeaderMap::new();
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                let error = serde_json::json!({"error": {
                    "code": "internal_error",
                    "message": "Upstream MCP server returned an error",
                    "details": {},
                }});
                Ok(McpHttpResponse {
                    status,
                    headers,
                    body: McpResponseBody::Bytes(error.to_string().into()),
                })
            }
        }
    }

    async fn handle_initialize(
        &self,
        req: &McpHttpRequest,
        access: &CallAccess,
        endpoint: &Url,
        rpc: &Rpc<'_>,
        effective_ver: Option<&'static str>,
    ) -> MastResult<McpHttpResponse> {
        let auth = self.upstream_auth(&access.service, req.now_ms).await?;
        let direct = Transport {
            endpoint: endpoint.clone(),
            upstream_id: None,
            pooled: false,
        };
        let requested = rpc
            .value()
            .get("params")
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str)
            .or(effective_ver);
        let response = self
            .send(req, Caller::Agent(access), &direct, &auth)
            .await?;

        if response.status() == StatusCode::BAD_REQUEST {
            if is_stateless_rejection(response).await
                && let Some(bridged) = self
                    .bridge_stateless_initialize(access, &direct, &auth, rpc, requested, req.now_ms)
                    .await?
            {
                return Ok(bridged);
            }
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            let error = serde_json::json!({"error": {
                "code": "internal_error",
                "message": "Upstream MCP server returned an error",
                "details": {},
            }});
            return Ok(McpHttpResponse {
                status: StatusCode::BAD_REQUEST,
                headers,
                body: McpResponseBody::Bytes(error.to_string().into()),
            });
        }
        if !response.status().is_success() {
            let headers = response_headers(&response);
            return Ok(proxy_response(response, headers));
        }

        let resp_headers = response.headers().clone();
        let id = rpc.id().expect("initialize has a request ID");
        let mut msg = tokio::time::timeout(RPC_TIMEOUT, sse::matching_result(response, id))
            .await
            .map_err(|_| sse::stream_error())??;
        if matches!(
            msg["error"]["code"].as_i64(),
            Some(ERR_UNSUPPORTED_PROTOCOL_VERSION | -32601)
        ) && let Some(bridged) = self
            .bridge_stateless_initialize(access, &direct, &auth, rpc, requested, req.now_ms)
            .await?
        {
            return Ok(bridged);
        }

        if let Some(caps) = msg.get("result").and_then(|r| r.get("capabilities")) {
            let safe = sanitize_server_capabilities(Some(caps), true);
            msg["result"]["capabilities"] = safe;
        }
        let negotiated_proto = msg["result"]["protocolVersion"]
            .as_str()
            .and_then(|v| HeaderValue::from_str(v).ok());
        let mapped = self
            .map_response_session_headers(
                access,
                None,
                &resp_headers,
                negotiated_proto.clone(),
                true,
                false,
            )
            .await?;
        let mut out = McpHttpResponse::json(&msg);
        if let Some(proto) =
            negotiated_proto.or_else(|| effective_ver.and_then(|v| HeaderValue::from_str(v).ok()))
        {
            out.headers.insert(PROTOCOL_HEADER, proto);
        }
        if let Some(session) = mapped {
            set_session_header(&mut out.headers, &session)?;
        }
        Ok(out)
    }

    async fn bridge_stateless_initialize(
        &self,
        access: &CallAccess,
        direct: &Transport,
        auth: &crate::upstream_auth::UpstreamAuthHeader,
        rpc: &Rpc<'_>,
        requested: Option<&str>,
        now: i64,
    ) -> MastResult<Option<McpHttpResponse>> {
        let Handshake::Ready { protocol, .. } = self
            .discover_handshake(Caller::Agent(access), direct, auth, now)
            .await?
        else {
            return Ok(None);
        };
        let negotiated = negotiate_initialize_version(requested);
        let session = self
            .map_response_session_headers(
                access,
                None,
                &HeaderMap::new(),
                Some(protocol),
                true,
                true,
            )
            .await?;
        let mut out = rpc.respond(serde_json::json!({
            "protocolVersion": negotiated,
            "capabilities": { "tools": {}, "resources": {}, "prompts": {} },
            "serverInfo": {
                "name": format!("mast-{}", access.service.slug),
                "version": env!("CARGO_PKG_VERSION"),
            },
        }));
        set_protocol_header(&mut out.headers, negotiated);
        if let Some(session) = session {
            set_session_header(&mut out.headers, &session)?;
        }
        Ok(Some(out))
    }
}
