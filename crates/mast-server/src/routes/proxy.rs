//! Agent-plane outbound HTTP reverse proxy (`/proxy/...`, architecture §8).
//!
//! The Agent is authenticated fail-closed before any Vault/Service resolution.
//! The raw, un-normalized request path is taken from the original URI so that
//! percent-encoded traversal sequences (`%2e%2e`) reach
//! `mast_broker::canonicalize_request_path` intact. The caller's `Authorization`
//! header is never forwarded; the broker injects the stored Credential.

use std::collections::HashMap;

use axum::body::{Body, Bytes};
use axum::extract::{OriginalUri, Path, State};
use axum::response::{IntoResponse, Response};
use http::header::WWW_AUTHENTICATE;
use http::{HeaderMap, Method};
use mast_broker::BrokerHttpRequest;
use mast_core::*;

use super::agent_auth::{AgentTarget, authenticate_agent, resolve_agent_target};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// Largest request body accepted on the proxy plane (matches the broker limit).
pub const MAX_PROXY_BODY: usize = 16 * 1024 * 1024;

/// Handles `/proxy/{vault}/{service}[/{*path}]` and
/// `/proxy/u/{username}/{vault}/{service}[/{*path}]`.
pub async fn handle(
    State(state): State<AppState>,
    Path(params): Path<HashMap<String, String>>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match dispatch(&state, &params, &uri, method, headers, body).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

async fn dispatch(
    state: &AppState,
    params: &HashMap<String, String>,
    uri: &http::Uri,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let now = now_ms();
    let username = params.get("username").map(String::as_str);
    let (Some(vault_slug), Some(service_slug)) = (params.get("vault"), params.get("service"))
    else {
        return Err(ApiError::not_found("Proxy service not found"));
    };
    let endpoint = match username {
        Some(user) => format!("/proxy/u/{user}/{vault_slug}/{service_slug}"),
        None => format!("/proxy/{vault_slug}/{service_slug}"),
    };
    let agent = authenticate_agent(state, &headers, &endpoint, now).await?;
    let (_vault, service) = resolve_agent_target(
        state,
        &agent,
        &AgentTarget {
            username,
            vault: vault_slug,
            service: service_slug,
        },
        "Proxy service not found",
        now,
    )
    .await?;
    let raw_path = raw_suffix(uri.path(), username.is_some());
    let response = state
        .http_broker
        .broker_http_stream(BrokerHttpRequest {
            agent_id: agent.id.clone(),
            service_id: service.id.clone(),
            method,
            raw_path,
            query: uri.query().map(str::to_owned),
            headers,
            body,
            now_ms: now,
        })
        .await
        .map_err(ApiError::from_agent_plane)?;
    let mut out = Response::new(Body::new(response.body));
    *out.status_mut() = response.status;
    *out.headers_mut() = response.headers;
    // The Agent holds no upstream Credential, so it cannot answer an upstream's challenge. It
    // would take one for MAST rejecting its own token.
    out.headers_mut().remove(WWW_AUTHENTICATE);
    Ok(out)
}

/// The raw path after `/proxy/[u/{username}/]{vault}/{service}`, always starting with `/`.
fn raw_suffix(path: &str, with_username: bool) -> String {
    // Leading "" + "proxy" (+ "u" + username) + vault + service.
    let prefix_segments = if with_username { 6 } else { 4 };
    match path.splitn(prefix_segments + 1, '/').nth(prefix_segments) {
        Some(rest) => format!("/{rest}"),
        None => "/".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::raw_suffix;

    #[test]
    fn raw_suffix_preserves_encoded_traversal() {
        assert_eq!(raw_suffix("/proxy/v/s", false), "/");
        assert_eq!(raw_suffix("/proxy/v/s/", false), "/");
        assert_eq!(
            raw_suffix("/proxy/v/s/api/%2e%2e/admin", false),
            "/api/%2e%2e/admin"
        );
        assert_eq!(
            raw_suffix("/proxy/u/alice/v/s/api/v1/widgets", true),
            "/api/v1/widgets"
        );
    }
}
