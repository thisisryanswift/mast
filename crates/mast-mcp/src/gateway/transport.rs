//! Requests to upstream MCP servers.

use std::time::Duration;

use bytes::Bytes;
use http::header::{ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use mast_core::*;
use mast_egress::EgressTimeouts;
use mast_store::Store;
use reqwest::Response;
use serde_json::{Value, json};
use url::Url;

use super::access::{CallAccess, require_service, require_unchanged};
use super::catalog::{cached_tools, filter_catalogs, has_catalog};
use super::policy::Inspection;
use super::rpc::Rpc;
use super::sessions::{SESSION_HEADER, response_session};
use super::{McpGateway, McpHttpRequest, McpHttpResponse, McpResponseBody};
use crate::endpoint::{send_error, service_egress_policy, upstream, upstream_auth};
use crate::protocol::{
    LATEST_HANDSHAKE_PROTOCOL_VERSION, LATEST_MCP_PROTOCOL_VERSION, METHOD_HEADER, NAME_HEADER,
    adapt_body_for_upstream_version, derive_mcp_param_headers, encode_mcp_name,
    expected_target_name, is_stateless_rejection_code, sanitize_upstream_rpc_message,
    server_discover_request, supported_handshake_version, supported_version,
};
use crate::sse::{self, BodyStream};
use crate::static_secret;
use crate::upstream_auth::UpstreamAuthHeader;

pub(super) use crate::protocol::PROTOCOL_HEADER;

pub(super) const RPC_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) const ACCEPT_MCP: &str = "application/json, text/event-stream";

pub(super) struct Transport {
    pub(super) endpoint: Url,
    pub(super) upstream_id: Option<HeaderValue>,
    /// Use the gateway-owned upstream session for this Agent and Service,
    /// initializing it lazily (Bundle dispatch has no downstream session).
    pub(super) pooled: bool,
}

/// On whose behalf MAST contacts an upstream.
#[derive(Clone, Copy)]
pub(super) enum Caller<'a> {
    Agent(&'a CallAccess),
    /// Tool discovery, started by a User or by MAST itself.
    Sync(&'a Service),
}

impl<'a> Caller<'a> {
    fn service(self) -> &'a Service {
        match self {
            Self::Agent(access) => &access.service,
            Self::Sync(service) => service,
        }
    }
}

pub(super) enum Handshake {
    Ready {
        upstream_id: Option<HeaderValue>,
        protocol: HeaderValue,
    },
    Refused(StatusCode),
}

pub(super) enum PostResult {
    Local(McpHttpResponse),
    Upstream(Response),
}

impl<S: Store + ?Sized + 'static> McpGateway<S> {
    /// What MAST authenticates with at the upstream of `service`, ready to send at `now`.
    pub(super) async fn upstream_auth(
        &self,
        service: &Service,
        now: i64,
    ) -> MastResult<UpstreamAuthHeader> {
        self.keyring.get(&service.vault_id)?;
        match service.auth_mode {
            AuthMode::Oauth21 => self.oauth.auth_header(service, now).await,
            AuthMode::StaticBearer | AuthMode::StaticHeader => {
                static_secret::auth_header(&self.slots, service, now).await
            }
            AuthMode::None => Ok(UpstreamAuthHeader::none()),
            _ => Err(upstream_auth("Unsupported MCP authentication mode")),
        }
    }

    pub(super) async fn forward_post(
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
            Inspection::Tool(auth) => {
                // The call may have been held for a while.
                let req = &McpHttpRequest {
                    method: req.method.clone(),
                    service_id: req.service_id.clone(),
                    endpoint_path: req.endpoint_path.clone(),
                    headers: req.headers.clone(),
                    body: req.body.clone(),
                    now_ms: now_ms().max(req.now_ms),
                };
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
        let auth = self.upstream_auth(&access.service, req.now_ms).await?;
        let tools_listed = || {
            AuditRecord::McpToolsListed {
                target: access.target(),
                credential: auth.credential_id.as_ref(),
            }
            .at(req.now_ms)
        };
        let response = self.send_post(req, access, transport, &auth).await?;
        let Some(rules) = rules.filter(|_| response.status().is_success()) else {
            return Ok(PostResult::Upstream(response));
        };
        if legacy && response.status() == StatusCode::ACCEPTED {
            self.store.append_audit_event(tools_listed()).await?;
            return Ok(PostResult::Upstream(response));
        }
        let id = rpc.id.expect("tools/list has a request ID");
        let mut value = tokio::time::timeout(RPC_TIMEOUT, sse::matching_result(response, id))
            .await
            .map_err(|_| sse::stream_error())??;
        match (value.get("result"), value.get("error")) {
            (Some(result), None) if result.get("tools").is_some() => {
                sanitize_upstream_rpc_message(&mut value, Some(rpc.method), None)?;
                filter_catalogs(&mut value, Some(&access.grant), &rules, req.now_ms)?;
            }
            (None, Some(_)) => {}
            _ => return Err(upstream("Invalid upstream tools/list response")),
        }
        self.store.append_audit_event(tools_listed()).await?;
        Ok(PostResult::Local(McpHttpResponse::json(&value)))
    }

    /// Runs `initialize` + `notifications/initialized` against a Streamable HTTP upstream, or
    /// falls back to `server/discover` when the upstream is a stateless MCP `2026-07-28` server.
    pub(super) async fn handshake(
        &self,
        caller: Caller<'_>,
        transport: &Transport,
        auth: &UpstreamAuthHeader,
        now: i64,
    ) -> MastResult<Handshake> {
        let auth = auth.without_approval_proof();
        let mut req = internal_request(caller.service(), Method::POST, now);
        req.body = initialize_request().to_string().into();
        let response = self.send(&req, caller, transport, &auth).await?;
        let status = response.status();
        if matches!(status, StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND) {
            if is_stateless_rejection(response).await {
                return self.discover_handshake(caller, transport, &auth, now).await;
            }
            return Ok(Handshake::Refused(status));
        }
        if !status.is_success() {
            return Ok(Handshake::Refused(status));
        }
        let upstream_id = response_session(&response)?;
        let initialized =
            tokio::time::timeout(RPC_TIMEOUT, sse::matching_result(response, &json!(1)))
                .await
                .map_err(|_| sse::stream_error())??;
        if initialized["error"]["code"]
            .as_i64()
            .is_some_and(is_stateless_rejection_code)
        {
            return self.discover_handshake(caller, transport, &auth, now).await;
        }
        let raw_protocol = initialized["result"]["protocolVersion"]
            .as_str()
            .ok_or_else(|| upstream("Upstream MCP initialization failed"))?;
        let valid_protocol = supported_handshake_version(raw_protocol)
            .ok_or_else(|| upstream("Unsupported upstream MCP protocol version"))?;
        let protocol = HeaderValue::from_static(valid_protocol);
        req.headers.insert(PROTOCOL_HEADER, protocol.clone());
        req.body = initialized_notification().to_string().into();
        let session_transport = Transport {
            endpoint: transport.endpoint.clone(),
            upstream_id: upstream_id.clone(),
            pooled: false,
        };
        let response = self.send(&req, caller, &session_transport, &auth).await?;
        if !response.status().is_success() {
            return Err(upstream("Upstream MCP initialized notification failed"));
        }
        Ok(Handshake::Ready {
            upstream_id,
            protocol,
        })
    }

    /// Probes a stateless MCP `2026-07-28` upstream with `server/discover`.
    pub(super) async fn discover_handshake(
        &self,
        caller: Caller<'_>,
        transport: &Transport,
        auth: &UpstreamAuthHeader,
        now: i64,
    ) -> MastResult<Handshake> {
        let auth = auth.without_approval_proof();
        let mut req = internal_request(caller.service(), Method::POST, now);
        req.headers.insert(
            PROTOCOL_HEADER,
            HeaderValue::from_static(LATEST_MCP_PROTOCOL_VERSION),
        );
        req.body = server_discover_request().to_string().into();
        let direct = Transport {
            endpoint: transport.endpoint.clone(),
            upstream_id: None,
            pooled: false,
        };
        let response = self.send(&req, caller, &direct, &auth).await?;
        if !response.status().is_success() {
            return Ok(Handshake::Refused(response.status()));
        }
        let discovered =
            tokio::time::timeout(RPC_TIMEOUT, sse::matching_result(response, &json!(1)))
                .await
                .map_err(|_| sse::stream_error())??;
        let supports_modern = discovered["result"]["supportedVersions"]
            .as_array()
            .is_some_and(|arr| {
                arr.iter()
                    .any(|v| v.as_str() == Some(LATEST_MCP_PROTOCOL_VERSION))
            });
        if !supports_modern {
            return Err(upstream("Upstream MCP discovery failed"));
        }
        Ok(Handshake::Ready {
            upstream_id: None,
            protocol: HeaderValue::from_static(LATEST_MCP_PROTOCOL_VERSION),
        })
    }

    /// Sends with one OAuth refresh and retry if the upstream answers 401.
    ///
    /// Returns only responses an Agent may learn the status of; see [`check_response`]. The
    /// body of an unsuccessful one is still the upstream's, so pass it on only through
    /// [`proxy_response`].
    pub(super) async fn send(
        &self,
        req: &McpHttpRequest,
        caller: Caller<'_>,
        transport: &Transport,
        auth: &UpstreamAuthHeader,
    ) -> MastResult<Response> {
        let service = caller.service();
        self.keyring.get(&service.vault_id)?;
        let response = self.send_once(req, service, transport, auth).await?;
        if response.status() == StatusCode::UNAUTHORIZED && service.auth_mode == AuthMode::Oauth21 {
            drop(response);
            let refreshed = self
                .oauth
                .refresh_after_unauthorized(service, auth, req.now_ms)
                .await?
                .with_approval_proof(auth.approval_proof.clone());
            let current = self
                .recheck_for_retry(caller, &refreshed, req.now_ms)
                .await?;
            self.keyring.get(&current.vault_id)?;
            let response = self.send_once(req, &current, transport, &refreshed).await?;
            return check_response(response);
        }
        check_response(response)
    }

    /// The refresh took a while, and the caller was authorized before the first send. Returns
    /// the saved Service if the request may still be sent to it with `refreshed`.
    async fn recheck_for_retry(
        &self,
        caller: Caller<'_>,
        refreshed: &UpstreamAuthHeader,
        now: i64,
    ) -> MastResult<Service> {
        let seen = caller.service();
        // Edits of the Service and its Credentials hold this lock too, so one that has begun
        // is finished first, and the checks below see one state.
        let guard = self.slots.lock(&seen.id).await;
        let current = match caller {
            Caller::Agent(access) => {
                let now = now_ms().max(now);
                let checked = access.recheck(&*self.store, &self.keyring, now);
                checked.await?.0
            }
            Caller::Sync(_) => {
                let current = self
                    .store
                    .get_service_by_id(&seen.id)
                    .await?
                    .ok_or_else(|| MastError::NotFound("Service".into()))?;
                require_service(&current)?;
                require_unchanged(&current, seen)?;
                current
            }
        };
        self.oauth
            .require_current_token(&guard, &current, refreshed)
            .await?;
        Ok(current)
    }

    /// Sends once and waits for the response headers. Methods a human or a slow tool may
    /// legitimately hold open are unbounded; protocol traffic gets `RPC_TIMEOUT`.
    pub(super) async fn send_once(
        &self,
        req: &McpHttpRequest,
        service: &Service,
        transport: &Transport,
        auth: &UpstreamAuthHeader,
    ) -> MastResult<Response> {
        // Forward only the transport fields understood by MCP. In particular, downstream
        // Authorization, cookies, upstream session IDs and hop-by-hop headers stay local.
        let mut request = self
            .egress
            .client(&service_egress_policy(service)?, EgressTimeouts::default())?
            .request(req.method.clone(), transport.endpoint.clone())?
            .header(
                ACCEPT,
                if req.method == Method::GET {
                    "text/event-stream"
                } else {
                    ACCEPT_MCP
                },
            )
            .header(ACCEPT_ENCODING, "identity");
        let out_version = req
            .headers
            .get(PROTOCOL_HEADER)
            .and_then(|v| v.to_str().ok());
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
        if let Some(proof) = &auth.approval_proof {
            let endpoint_origin = transport.endpoint.origin().ascii_serialization();
            if proof.aud != endpoint_origin {
                return Err(upstream_auth(
                    "Passkey approval proof audience does not match upstream origin",
                ));
            }
            if proof.expires_at <= now_ms().max(req.now_ms) {
                return Err(upstream_auth("Passkey approval proof has expired"));
            }
            let mut value = HeaderValue::from_str(proof.header_value.expose_secret())
                .map_err(|_| upstream_auth("Invalid Passkey approval proof header"))?;
            value.set_sensitive(true);
            request = request.header("X-MAST-Approval-Proof", value);
        }
        if req.method == Method::POST {
            let body = adapt_body_for_upstream_version(&req.body, out_version)
                .map_or_else(|| req.body.clone(), Bytes::from);
            if out_version == Some(LATEST_MCP_PROTOCOL_VERSION)
                && let Ok(parsed) = serde_json::from_slice::<Value>(&body)
                && let Some(method) = parsed.get("method").and_then(Value::as_str)
            {
                if let Ok(method_hdr) = HeaderValue::from_str(method) {
                    request = request.header(METHOD_HEADER, method_hdr);
                }
                if let Some(target) = expected_target_name(&parsed, method) {
                    request = request.header(NAME_HEADER, encode_mcp_name(target));
                    if method == "tools/call"
                        && let Some(args) = parsed.get("params").and_then(|p| p.get("arguments"))
                        && let Ok(tools) = cached_tools(service)
                        && let Some(schema) = tools
                            .iter()
                            .find(|t| t.name == target)
                            .and_then(|t| t.input_schema.as_ref())
                    {
                        for (hdr_name, hdr_val) in derive_mcp_param_headers(schema, args) {
                            request = request.header(hdr_name, hdr_val);
                        }
                    }
                }
            }
            request = request.header(CONTENT_TYPE, "application/json").body(body);
        }
        let response = request.send();
        let response = if may_run_long(req) {
            response.await
        } else {
            tokio::time::timeout(RPC_TIMEOUT, response)
                .await
                .map_err(|_| sse::stream_error())?
        };
        response.map_err(|error| send_error(&error, "Upstream MCP request failed"))
    }

    /// Sanitizes an upstream `POST` response (JSON or `text/event-stream`) before delivering it to
    /// an Agent: blocks `resultType: "input_required"` and unbrokered server-to-client requests,
    /// exempts `ping` keep-alives, filters catalogs, and stamps `2026-07-28` result metadata.
    pub(super) async fn sanitize_post_response(
        &self,
        access: &CallAccess,
        response: Response,
        mut headers: HeaderMap,
        rpc: &Rpc<'_>,
        reply_version: Option<&'static str>,
        now_ms: i64,
    ) -> MastResult<McpHttpResponse> {
        let status = response.status();
        if !status.is_success() {
            return Ok(proxy_response(response, headers));
        }
        if sse::is_sse(response.headers()) {
            return Ok(McpHttpResponse {
                status,
                headers,
                body: McpResponseBody::Stream(self.filtered_events_with(
                    access,
                    response,
                    Some(rpc.method.to_owned()),
                    reply_version,
                )),
            });
        }
        let bytes = sse::bounded_bytes(response).await?;
        if rpc.id.is_none()
            || matches!(status, StatusCode::ACCEPTED | StatusCode::NO_CONTENT)
            || bytes.iter().all(u8::is_ascii_whitespace)
        {
            return Ok(McpHttpResponse {
                status,
                headers,
                body: McpResponseBody::Bytes(bytes.into()),
            });
        }
        let mut value: Value = serde_json::from_slice(&bytes)
            .map_err(|_| upstream("Invalid upstream JSON-RPC response"))?;
        sanitize_upstream_rpc_message(&mut value, Some(rpc.method), reply_version)?;
        if has_catalog(&value) {
            let rules = self.store.list_policy_rules(&access.grant.id).await?;
            filter_catalogs(&mut value, Some(&access.grant), &rules, now_ms)?;
        }
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        Ok(McpHttpResponse {
            status,
            headers,
            body: McpResponseBody::Bytes(value.to_string().into()),
        })
    }
}

/// SSE streams and capability calls have no gateway-imposed deadline.
pub(super) fn may_run_long(req: &McpHttpRequest) -> bool {
    req.method == Method::GET
        || (req.method == Method::POST
            && serde_json::from_slice::<Value>(&req.body).is_ok_and(|value| {
                matches!(
                    value["method"].as_str(),
                    Some("tools/call" | "resources/read" | "prompts/get")
                )
            }))
}

/// Refuses responses that must not reach an Agent in any form.
///
/// A 401, 403 or 407 is about MAST's Credential. Passed on, it would tell the Agent that its
/// own token is bad. Redirects are never followed. Other statuses describe the request, and
/// clients act on some: 404 ends a session and 405 means there is no GET stream.
fn check_response(response: Response) -> MastResult<Response> {
    let status = response.status();
    if matches!(
        status,
        StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::PROXY_AUTHENTICATION_REQUIRED
    ) {
        return Err(upstream_auth("Upstream MCP server refused the Credential"));
    }
    if status.is_redirection() || status.is_informational() {
        return Err(upstream("Upstream MCP server returned an unusable status"));
    }
    // MAST asked for `identity` and cannot inspect anything else.
    let encoded = response
        .headers()
        .get_all(CONTENT_ENCODING)
        .iter()
        .any(|value| {
            !value.to_str().is_ok_and(|value| {
                value
                    .split(',')
                    .all(|coding| coding.trim().eq_ignore_ascii_case("identity"))
            })
        });
    if encoded {
        return Err(upstream("Upstream MCP server returned an encoded response"));
    }
    Ok(response)
}

/// `Retry-After` in seconds, if the upstream sent a usable one with a status it applies to.
fn retry_after(response: &Response) -> Option<HeaderValue> {
    if !matches!(
        response.status(),
        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
    ) {
        return None;
    }
    let value = response.headers().get(RETRY_AFTER)?.to_str().ok()?;
    let digits = value.bytes().all(|byte| byte.is_ascii_digit());
    let seconds: u32 = value.parse().ok().filter(|_| digits)?;
    Some(seconds.into())
}

pub(super) fn response_headers(response: &Response) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(content_type) = response.headers().get(CONTENT_TYPE) {
        headers.insert(CONTENT_TYPE, content_type.clone());
    }
    if response.status().is_success()
        && let Some(proto) = response
            .headers()
            .get(PROTOCOL_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(supported_version)
    {
        headers.insert(PROTOCOL_HEADER, HeaderValue::from_static(proto));
    }
    headers
}

/// Streams a successful response. Of any other, only the status and `Retry-After` pass:
/// upstream error pages can echo the request, including the injected Credential.
pub(super) fn proxy_response(response: Response, mut headers: HeaderMap) -> McpHttpResponse {
    let status = response.status();
    if !status.is_success() {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(seconds) = retry_after(&response) {
            headers.insert(RETRY_AFTER, seconds);
        }
        let error = json!({"error": {
            "code": "internal_error",
            "message": "Upstream MCP server returned an error",
            "details": {},
        }});
        return McpHttpResponse {
            status,
            headers,
            body: McpResponseBody::Bytes(error.to_string().into()),
        };
    }
    let body: BodyStream = sse::response_stream(response);
    McpHttpResponse {
        status,
        headers,
        body: McpResponseBody::Stream(body),
    }
}

pub(super) fn internal_request(service: &Service, method: Method, now_ms: i64) -> McpHttpRequest {
    McpHttpRequest {
        method,
        service_id: service.id.clone(),
        endpoint_path: String::new(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
        now_ms,
    }
}

pub(super) async fn is_stateless_rejection(response: Response) -> bool {
    let Ok(Ok(bytes)) =
        tokio::time::timeout(RPC_TIMEOUT, sse::bounded_bytes_capped(response, 64 * 1024)).await
    else {
        return false;
    };
    serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|v| v["error"]["code"].as_i64())
        .is_some_and(is_stateless_rejection_code)
}

pub(super) fn initialize_request() -> Value {
    json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":LATEST_HANDSHAKE_PROTOCOL_VERSION,"capabilities":{},
        "clientInfo":{"name":"MAST","version":env!("CARGO_PKG_VERSION")},
    }})
}

pub(super) fn initialized_notification() -> Value {
    json!({"jsonrpc":"2.0","method":"notifications/initialized"})
}
