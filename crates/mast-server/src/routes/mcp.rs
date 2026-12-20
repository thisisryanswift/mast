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
use http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use http::{HeaderMap, HeaderValue, Method};
use mast_core::*;
use mast_crypto::{parse_agent_token_prefix, verify_agent_token};
use mast_mcp::{McpHttpRequest, McpHttpResponse, McpResponseBody};
use mast_store::{AgentRepo, AuditRepo, ServiceRepo, UserRepo, VaultRepo};
use serde_json::json;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

#[derive(Clone, Copy)]
enum Transport {
    Streamable,
    SseConnect,
    SseMessage,
}

struct Target {
    username: Option<String>,
    vault: String,
    service: String,
}

impl Target {
    fn endpoint_path(&self) -> String {
        match &self.username {
            Some(user) => format!("/mcp/u/{user}/{}/{}", self.vault, self.service),
            None => format!("/mcp/{}/{}", self.vault, self.service),
        }
    }
}

pub async fn streamable(
    State(state): State<AppState>,
    Path((vault, service)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let target = Target {
        username: None,
        vault,
        service,
    };
    handle(
        state,
        target,
        Transport::Streamable,
        method,
        headers,
        body,
        None,
    )
    .await
}

pub async fn streamable_user(
    State(state): State<AppState>,
    Path((username, vault, service)): Path<(String, String, String)>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let target = Target {
        username: Some(username),
        vault,
        service,
    };
    handle(
        state,
        target,
        Transport::Streamable,
        method,
        headers,
        body,
        None,
    )
    .await
}

pub async fn sse(
    State(state): State<AppState>,
    Path((vault, service)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let target = Target {
        username: None,
        vault,
        service,
    };
    handle(
        state,
        target,
        Transport::SseConnect,
        method,
        headers,
        Bytes::new(),
        None,
    )
    .await
}

pub async fn sse_user(
    State(state): State<AppState>,
    Path((username, vault, service)): Path<(String, String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let target = Target {
        username: Some(username),
        vault,
        service,
    };
    handle(
        state,
        target,
        Transport::SseConnect,
        method,
        headers,
        Bytes::new(),
        None,
    )
    .await
}

pub async fn messages(
    State(state): State<AppState>,
    Path((vault, service)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let target = Target {
        username: None,
        vault,
        service,
    };
    let session = query.get("session").cloned();
    handle(
        state,
        target,
        Transport::SseMessage,
        method,
        headers,
        body,
        session,
    )
    .await
}

pub async fn messages_user(
    State(state): State<AppState>,
    Path((username, vault, service)): Path<(String, String, String)>,
    Query(query): Query<HashMap<String, String>>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let target = Target {
        username: Some(username),
        vault,
        service,
    };
    let session = query.get("session").cloned();
    handle(
        state,
        target,
        Transport::SseMessage,
        method,
        headers,
        body,
        session,
    )
    .await
}

async fn handle(
    state: AppState,
    target: Target,
    transport: Transport,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
    session: Option<String>,
) -> Response {
    match dispatch(&state, &target, transport, method, headers, body, session).await {
        Ok(response) => into_axum(response),
        Err(error) => error.into_response(),
    }
}

async fn dispatch(
    state: &AppState,
    target: &Target,
    transport: Transport,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
    session: Option<String>,
) -> ApiResult<McpHttpResponse> {
    let now = now_ms();
    let agent = authenticate_agent(state, &headers, &target.endpoint_path(), now).await?;
    let (vault, service) = resolve_target(state, &agent, target).await?;
    // Slice 1-2: an Agent may only reach Services in Vaults its owner controls.
    // Cross-user targets are indistinguishable from missing ones.
    if agent.owner_user_id != vault.owner_user_id {
        return Err(ApiError::not_found("MCP service not found"));
    }
    let request = McpHttpRequest {
        method,
        service_id: service.id.clone(),
        endpoint_path: target.endpoint_path(),
        headers,
        body,
        now_ms: now,
    };
    let result = match transport {
        Transport::Streamable => state.gateway.handle_streamable_http(request).await,
        Transport::SseConnect => state.gateway.handle_legacy_sse_connect(request).await,
        Transport::SseMessage => {
            let session = session
                .ok_or_else(|| ApiError::validation("session query parameter is required"))?;
            state
                .gateway
                .handle_legacy_sse_message(request, &session)
                .await
        }
    };
    result.map_err(ApiError::from)
}

/// Fail-closed opaque token check (architecture §4.2). The gateway re-verifies.
async fn authenticate_agent(
    state: &AppState,
    headers: &HeaderMap,
    path: &str,
    now: i64,
) -> ApiResult<Agent> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let token = values
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim().to_owned());
    let duplicate = values.next().is_some();
    let (reason, agent_id) = match token.filter(|_| !duplicate) {
        None => ("missing or malformed bearer token", None),
        Some(token) => match parse_agent_token_prefix(&token) {
            None => ("malformed agent token", None),
            Some(prefix) => match state.store.get_agent_token_by_prefix(&prefix).await? {
                None => ("unknown agent token", None),
                Some(row) if !verify_agent_token(&token, &row.token_hash) => {
                    ("invalid agent token", None)
                }
                Some(row) if row.revoked_at.is_some() => {
                    ("revoked agent token", Some(row.agent_id))
                }
                Some(row) if row.expires_at.is_some_and(|e| e <= now) => {
                    ("expired agent token", Some(row.agent_id))
                }
                Some(row) => match state.store.get_agent_by_id(&row.agent_id).await? {
                    Some(agent) if agent.disabled_at.is_none() => {
                        state
                            .store
                            .touch_agent_token_last_used(&row.id, now)
                            .await?;
                        return Ok(agent);
                    }
                    _ => ("agent disabled or missing", Some(row.agent_id)),
                },
            },
        },
    };
    let owner = match &agent_id {
        Some(id) => state
            .store
            .get_agent_by_id(id)
            .await?
            .map(|a| a.owner_user_id),
        None => None,
    };
    state
        .store
        .append_audit_event(NewAuditEvent {
            id: AuditEventId::new(),
            occurred_at: now,
            event_type: "auth.denied".into(),
            actor_kind: ActorKind::Agent,
            actor_id: agent_id.map(|id| id.to_string()),
            owner_user_id: owner,
            vault_id: None,
            service_id: None,
            credential_id: None,
            capability: None,
            decision: AuditDecision::Deny,
            reason: reason.into(),
            sanitized_meta_json: json!({ "path": path }).to_string(),
        })
        .await?;
    Err(ApiError::unauthorized("Valid Agent token required"))
}

async fn resolve_target(
    state: &AppState,
    agent: &Agent,
    target: &Target,
) -> ApiResult<(Vault, Service)> {
    let not_found = || ApiError::not_found("MCP service not found");
    let vault = match &target.username {
        Some(username) => {
            let user = state
                .store
                .get_user_by_username(username)
                .await?
                .ok_or_else(not_found)?;
            state
                .store
                .get_vault_by_owner_slug(&user.id, &target.vault)
                .await?
                .ok_or_else(not_found)?
        }
        None => match state
            .store
            .get_vault_by_owner_slug(&agent.owner_user_id, &target.vault)
            .await?
        {
            Some(vault) => vault,
            None => match state.store.find_unique_vault_by_slug(&target.vault).await {
                Ok(Some(vault)) => vault,
                Ok(None) => return Err(not_found()),
                Err(MastError::Conflict(_)) => {
                    return Err(ApiError::conflict(
                        "Vault slug is ambiguous; use /mcp/u/{username}/{vault}/{service}",
                    ));
                }
                Err(error) => return Err(error.into()),
            },
        },
    };
    let service = state
        .store
        .get_service_by_vault_slug(&vault.id, &target.service)
        .await?
        .ok_or_else(not_found)?;
    Ok((vault, service))
}

fn into_axum(response: McpHttpResponse) -> Response {
    let body = match response.body {
        McpResponseBody::Bytes(bytes) => Body::from(bytes),
        McpResponseBody::Stream(stream) => Body::from_stream(
            stream.map(|chunk| chunk.map_err(|e| std::io::Error::other(e.api_code()))),
        ),
    };
    let mut out = Response::new(body);
    *out.status_mut() = response.status;
    *out.headers_mut() = response.headers;
    if response.status == http::StatusCode::UNAUTHORIZED {
        out.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"mast\""),
        );
    }
    out
}

/// `401` responses for the MCP plane advertise the Bearer scheme.
pub fn with_bearer_challenge(mut response: Response) -> Response {
    if response.status() == http::StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"mast\""),
        );
    }
    response
}
