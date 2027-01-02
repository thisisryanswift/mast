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
use crate::sse;
use legacy::LegacySession;
use sessions::{
    HttpSession, PooledKey, PooledSession, SESSION_HEADER, SessionKey, session_header,
    set_session_header, unknown_session,
};
use transport::{Caller, PROTOCOL_HEADER, PostResult, Transport, proxy_response, response_headers};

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
        // Downstream session, protocol, and spoofed approval-proof headers stay local.
        req.headers.remove(SESSION_HEADER);
        req.headers.remove(PROTOCOL_HEADER);
        req.headers.remove(mast_jit::APPROVAL_PROOF_HEADER);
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
        req.headers.remove(mast_jit::APPROVAL_PROOF_HEADER);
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
            let auth = self.upstream_auth(&access.service, req.now_ms).await?;
            let response = self
                .send(&req, Caller::Agent(&access), &transport, &auth)
                .await?;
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
}
