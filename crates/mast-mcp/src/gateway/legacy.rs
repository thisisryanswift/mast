//! Legacy HTTP+SSE transport: a long-lived event stream plus a separate messages URL.

use std::sync::{Arc, Weak};

use futures::StreamExt;
use http::{Method, StatusCode};
use mast_core::*;
use mast_store::Store;
use serde_json::{Value, json};
use tokio::sync::RwLock;
use url::Url;

use super::catalog::{Catalog, filter_catalog};
use super::rpc::{Rpc, parse_request};
use super::sessions::{opaque_id, unknown_session};
use super::transport::{
    PostResult, Transport, initialize_request, initialized_notification, internal_request,
    proxy_response, response_headers,
};
use super::{McpGateway, McpHttpRequest, McpHttpResponse, McpResponseBody};
use crate::oauth::{UpstreamAuthHeader, service_endpoint, upstream};
use crate::sse;

pub(super) struct LegacySession {
    /// What the stream was opened for. `endpoint` came from this Service URL and must not
    /// receive Credentials for any other.
    pub(super) service_url: Url,
    pub(super) grant_id: GrantId,
    pub(super) endpoint: RwLock<Option<Url>>,
}

impl<S: Store + ?Sized + 'static> McpGateway<S> {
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

    pub(super) async fn sync_legacy(
        &self,
        service: &Service,
        now: i64,
    ) -> MastResult<Vec<DiscoveredTool>> {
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

    pub(super) async fn accept_legacy(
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
}

pub(super) fn legacy_route(path: &str, id: &str) -> MastResult<String> {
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
