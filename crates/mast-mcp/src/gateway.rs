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
    LATEST_MCP_PROTOCOL_VERSION, PROTOCOL_HEADER, discover_result, expected_target_name,
    finalize_local_rpc_response, is_stateless_rejection_code, method_not_allowed_response,
    negotiate_initialize_version, prepare_upstream_initialize_body, sanitize_downstream_request,
    sanitize_server_capabilities, server_discover_request, set_protocol_header,
    strip_routing_and_param_headers, supported_handshake_version,
    validate_incoming_mcp_param_headers, validate_non_post_headers, validate_post_protocol,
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
        downstream_version: Option<&'static str>,
    ) -> MastResult<McpHttpResponse> {
        if req.method != Method::POST {
            return Err(MastError::Validation("Unsupported MCP HTTP method".into()));
        }
        let access = self.authorize(&req).await?;
        let endpoint = service_endpoint(&access.service)?;
        // Downstream session, protocol, routing, and spoofed approval-proof headers stay local.
        req.headers.remove(SESSION_HEADER);
        req.headers.remove(PROTOCOL_HEADER);
        req.headers.remove(mast_jit::APPROVAL_PROOF_HEADER);
        strip_routing_and_param_headers(&mut req.headers);
        let mut value = parse_request(&req.body)?;
        sanitize_downstream_request(&mut value)?;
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
            PostResult::Local(mut response) => {
                finalize_local_rpc_response(&mut response, rpc.method, downstream_version)?;
                if let Some(ver) = downstream_version {
                    set_protocol_header(&mut response.headers, ver);
                }
                Ok(response)
            }
            PostResult::Upstream(response) => {
                let mut headers = response_headers(&response);
                if response.status().is_success()
                    && let Some(ver) = downstream_version
                {
                    set_protocol_header(&mut headers, ver);
                }
                self.sanitize_post_response(
                    &access,
                    response,
                    headers,
                    &rpc,
                    downstream_version,
                    req.now_ms,
                )
                .await
            }
        }
    }

    pub async fn handle_streamable_http(
        &self,
        mut req: McpHttpRequest,
    ) -> MastResult<McpHttpResponse> {
        req.headers.remove(mast_jit::APPROVAL_PROOF_HEADER);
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
            // Stateless MCP 2026-07-28 removed protocol-level GET streams and session DELETE.
            if effective_ver == Some(LATEST_MCP_PROTOCOL_VERSION) && downstream.is_none() {
                return Ok(method_not_allowed_response(
                    "POST",
                    "MCP 2026-07-28 stateless transport does not support GET or DELETE",
                ));
            }
            if req.method == Method::DELETE && resolved.key.is_none() {
                return Err(unknown_session());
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
                    body: McpResponseBody::Stream(self.filtered_events_with(
                        &access,
                        response,
                        None,
                        effective_ver,
                    )),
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
        {
            let rpc = Rpc::parse(&value)?;
            if rpc.method == "tools/call" {
                let cached_schema = expected_target_name(&value, rpc.method).and_then(|target| {
                    cached_tools(&access.service).ok().and_then(|tools| {
                        tools
                            .into_iter()
                            .find(|t| t.name == target)
                            .and_then(|t| t.input_schema)
                    })
                });
                if let Err(response) = validate_incoming_mcp_param_headers(
                    &req.headers,
                    cached_schema.as_ref(),
                    &rpc,
                    effective_ver,
                ) {
                    return Ok(response);
                }
            }
        }
        sanitize_downstream_request(&mut value)?;
        // Forward only the inspected representation, including when JSON contained
        // duplicate object keys and the upstream parser resolves them differently.
        req.body = value.to_string().into();
        strip_routing_and_param_headers(&mut req.headers);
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
                finalize_local_rpc_response(&mut response, rpc.method, effective_ver)?;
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
                self.sanitize_post_response(
                    &access,
                    response,
                    headers,
                    &rpc,
                    effective_ver,
                    req.now_ms,
                )
                .await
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
            if !msg["error"]["code"]
                .as_i64()
                .is_some_and(is_stateless_rejection_code)
            {
                return Err(upstream("Invalid upstream server/discover response"));
            }
        } else if !matches!(
            response.status(),
            StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND
        ) {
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
        let target_ver = negotiate_initialize_version(requested);
        // `initialize` is a handshake-era request (`<= 2025-11-25`): never forward
        // `MCP-Protocol-Version: 2026-07-28`, `Mcp-Method`, `Mcp-Name`, or modern `_meta` keys.
        let mut up_req = McpHttpRequest {
            method: Method::POST,
            service_id: req.service_id.clone(),
            endpoint_path: req.endpoint_path.clone(),
            headers: HeaderMap::new(),
            body: prepare_upstream_initialize_body(rpc.value(), target_ver).into(),
            now_ms: req.now_ms,
        };
        if let Some(authz) = req.headers.get(http::header::AUTHORIZATION) {
            up_req
                .headers
                .insert(http::header::AUTHORIZATION, authz.clone());
        }
        let response = self
            .send(&up_req, Caller::Agent(access), &direct, &auth)
            .await?;

        let status = response.status();
        if matches!(status, StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND) {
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
                status,
                headers,
                body: McpResponseBody::Bytes(error.to_string().into()),
            });
        }
        if !status.is_success() {
            let headers = response_headers(&response);
            return Ok(proxy_response(response, headers));
        }

        let resp_headers = response.headers().clone();
        let id = rpc.id().expect("initialize has a request ID");
        let mut msg = tokio::time::timeout(RPC_TIMEOUT, sse::matching_result(response, id))
            .await
            .map_err(|_| sse::stream_error())??;
        if msg["error"]["code"]
            .as_i64()
            .is_some_and(is_stateless_rejection_code)
            && let Some(bridged) = self
                .bridge_stateless_initialize(access, &direct, &auth, rpc, requested, req.now_ms)
                .await?
        {
            return Ok(bridged);
        }

        let up_ver = msg["result"]["protocolVersion"]
            .as_str()
            .and_then(supported_handshake_version)
            .ok_or_else(|| upstream("Unsupported upstream MCP protocol version"))?;
        if let Some(caps) = msg.get("result").and_then(|r| r.get("capabilities")) {
            let safe = sanitize_server_capabilities(Some(caps), true);
            msg["result"]["capabilities"] = safe;
        }
        let negotiated_proto = HeaderValue::from_static(up_ver);
        let mapped = self
            .map_response_session_headers(
                access,
                None,
                &resp_headers,
                Some(negotiated_proto.clone()),
                true,
                false,
            )
            .await?;
        let mut out = McpHttpResponse::json(&msg);
        out.headers.insert(PROTOCOL_HEADER, negotiated_proto);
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
