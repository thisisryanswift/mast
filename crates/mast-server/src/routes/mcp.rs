//! Agent-plane MCP gateway routes (Streamable HTTP + legacy SSE).
//!
//! Every request is authenticated fail-closed with an opaque `mast_ag_...` Bearer
//! token before any Vault/Service resolution; failures return `401` and append an
//! `auth.denied` Audit Event. The resolved Service is then delegated to
//! `mast_mcp::McpGateway`, and streamed responses are forwarded chunk-by-chunk.

use std::collections::HashMap;

use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use futures::StreamExt;
use http::{HeaderMap, Method};
use mast_core::*;
use mast_mcp::{BundleHttpRequest, McpHttpRequest, McpHttpResponse, McpResponseBody};
use mast_store::{BundleRepo, UserRepo};

use super::agent_auth::{AgentEndpoint, Plane, authenticate_agent};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

enum Transport {
    Streamable,
    SseConnect,
    /// With the `session` the client sent, if any.
    SseMessage(Option<String>),
}

type Params = Path<HashMap<String, String>>;

/// `/mcp/{vault}/{service}` and `/mcp/u/{username}/{vault}/{service}`.
pub async fn streamable(
    State(state): State<AppState>,
    Path(params): Params,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    respond(
        dispatch(
            &state,
            &params,
            Transport::Streamable,
            method,
            headers,
            body,
        )
        .await,
    )
}

/// `GET .../sse`.
pub async fn sse(
    State(state): State<AppState>,
    Path(params): Params,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let transport = Transport::SseConnect;
    respond(dispatch(&state, &params, transport, method, headers, Bytes::new()).await)
}

/// `POST .../messages?session=...`.
pub async fn messages(
    State(state): State<AppState>,
    Path(params): Params,
    Query(mut query): Query<HashMap<String, String>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let transport = Transport::SseMessage(query.remove("session"));
    respond(dispatch(&state, &params, transport, method, headers, body).await)
}

async fn dispatch(
    state: &AppState,
    params: &HashMap<String, String>,
    transport: Transport,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<McpHttpResponse> {
    let now = now_ms();
    let endpoint = AgentEndpoint::from_params(Plane::Mcp, params)?;
    let (_, service) = endpoint.admit(state, &headers, now).await?;
    let request = McpHttpRequest {
        method,
        service_id: service.id,
        endpoint_path: endpoint.path(),
        headers,
        body,
        now_ms: now,
    };
    let result = match transport {
        Transport::Streamable => state.gateway.handle_streamable_http(request).await,
        Transport::SseConnect => state.gateway.handle_legacy_sse_connect(request).await,
        Transport::SseMessage(session) => {
            let session = session
                .ok_or_else(|| ApiError::validation("session query parameter is required"))?;
            state
                .gateway
                .handle_legacy_sse_message(request, &session)
                .await
        }
    };
    result.map_err(ApiError::from_agent_plane)
}

/// `POST /mcp/bundles/{bundle}`: curated Bundle endpoint (owned first, then a uniquely granted foreign Bundle).
pub async fn bundle(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    respond(dispatch_bundle(&state, None, &slug, method, headers, body).await)
}

/// `POST /mcp/u/{username}/bundles/{bundle}`: Bundle pinned to its owner.
pub async fn bundle_user(
    State(state): State<AppState>,
    Path((username, slug)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    respond(dispatch_bundle(&state, Some(&username), &slug, method, headers, body).await)
}

async fn dispatch_bundle(
    state: &AppState,
    username: Option<&str>,
    slug: &str,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<McpHttpResponse> {
    let now = now_ms();
    let route = match username {
        Some(_) => AgentRoute::UserMcpBundle,
        None => AgentRoute::McpBundle,
    };
    let verified = authenticate_agent(state, &headers, route, now).await?;
    let agent = verified.agent;
    let not_found = || ApiError::not_found("MCP bundle not found");
    // Bundle slugs are unique per owner. `/mcp/u/{username}/bundles/{slug}` pins the
    // owner; `/mcp/bundles/{slug}` resolves the Agent owner's own Bundle first, then a
    // globally unique foreign one (ambiguous slugs look missing, never `409`).
    let bundle = match username {
        Some(username) => {
            let owner = state
                .store
                .get_user_by_username(username)
                .await?
                .filter(|user| user.disabled_at.is_none())
                .ok_or_else(not_found)?;
            state
                .store
                .get_bundle_by_owner_slug(&owner.id, slug)
                .await?
                .ok_or_else(not_found)?
        }
        None => match state
            .store
            .get_bundle_by_owner_slug(&agent.owner_user_id, slug)
            .await?
        {
            Some(bundle) => bundle,
            None => match state.store.get_bundle_by_slug(slug).await {
                Ok(Some(bundle)) => bundle,
                Ok(None) | Err(MastError::Conflict(_)) => return Err(not_found()),
                Err(other) => return Err(other.into()),
            },
        },
    };
    // Foreign Bundles are visible only when the Agent holds at least one active
    // Grant on a bundled Service; otherwise they look exactly like missing ones.
    if bundle.owner_user_id != agent.owner_user_id
        && !agent_has_bundle_grant(state, &agent, &bundle, now).await?
    {
        return Err(not_found());
    }
    state
        .bundle_gateway
        .handle_bundle_http(BundleHttpRequest {
            agent,
            bundle,
            method,
            headers,
            body,
            now_ms: now,
        })
        .await
        .map_err(ApiError::from_agent_plane)
}

async fn agent_has_bundle_grant(
    state: &AppState,
    agent: &Agent,
    bundle: &Bundle,
    now: i64,
) -> ApiResult<bool> {
    use mast_store::{ServiceRepo, VaultRepo};
    for entry in state.store.list_bundle_services(&bundle.id).await? {
        let Some(service) = state.store.get_service_by_id(&entry.service_id).await? else {
            continue;
        };
        let Some(vault) = state.store.get_vault_by_id(&service.vault_id).await? else {
            continue;
        };
        if mast_access::agent::active_grant(&*state.store, agent, &vault, &service, now)
            .await?
            .is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn respond(result: ApiResult<McpHttpResponse>) -> Response {
    let response = match result {
        Ok(response) => response,
        Err(error) => return error.into_response(),
    };
    let body = match response.body {
        McpResponseBody::Bytes(bytes) => Body::from(bytes),
        McpResponseBody::Stream(stream) => Body::from_stream(
            stream.map(|chunk| chunk.map_err(|e| std::io::Error::other(e.api_code()))),
        ),
    };
    let mut out = Response::new(body);
    *out.status_mut() = response.status;
    *out.headers_mut() = response.headers;
    out
}
