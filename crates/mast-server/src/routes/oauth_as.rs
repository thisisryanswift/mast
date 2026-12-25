//! Inbound OAuth 2.1 Authorization Server for OAuth-only MCP clients (architecture §9).
//!
//! RFC 8414 / RFC 9728 metadata, RFC 7591 public-client registration, and the
//! Authorization Code grant with mandatory PKCE `S256`. A human approves the client
//! on a consent page and binds it to one of their Agents; the token endpoint then
//! mints a real, revocable, hashed `mast_ag_...` Agent token (24h).

use std::collections::HashMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::response::{Html, IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::header::{ACCEPT, CACHE_CONTROL, CONTENT_TYPE, LOCATION, ORIGIN, PRAGMA};
use http::{HeaderMap, HeaderValue, StatusCode};
use mast_core::*;
use mast_crypto::generate_agent_token;
use mast_store::{AgentRepo, AuditRepo, InboundOAuthRepo};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::auth::{AuthUser, authenticate, check_csrf};
use crate::demo::html_escape;
use crate::error::ApiError;
use crate::state::AppState;
use crate::vault_keys::audit_user;

const CODE_TTL_MS: i64 = 5 * 60 * 1000;
const TOKEN_TTL_MS: i64 = 86_400_000;
const MAX_REDIRECT_URIS: usize = 10;

/// `GET /.well-known/oauth-authorization-server` (RFC 8414).
pub async fn as_metadata(State(state): State<AppState>) -> Json<Value> {
    let base = &state.public_base_url;
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth2/authorize"),
        "token_endpoint": format!("{base}/oauth2/token"),
        "registration_endpoint": format!("{base}/oauth2/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
    }))
}

/// `GET /.well-known/oauth-protected-resource` (RFC 9728).
pub async fn resource_metadata(State(state): State<AppState>) -> Json<Value> {
    let base = &state.public_base_url;
    Json(json!({
        "resource": base,
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
    }))
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    let mut response = (
        status,
        Json(json!({ "error": error, "error_description": description })),
    )
        .into_response();
    no_store(response.headers_mut());
    response
}

fn no_store(headers: &mut HeaderMap) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d == "localhost",
        None => false,
    }
}

fn valid_redirect_uri(raw: &str) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    let scheme_ok = match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => is_loopback_host(&url),
        _ => false,
    };
    scheme_ok
        && raw.len() <= 2048
        && url.fragment().is_none()
        && !raw.contains('#')
        && url.username().is_empty()
        && url.password().is_none()
}

/// Parses either a JSON or an `application/x-www-form-urlencoded` body.
fn parse_body(headers: &HeaderMap, body: &Bytes) -> Option<HashMap<String, Value>> {
    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if content_type.starts_with("application/json") {
        match serde_json::from_slice::<Value>(body).ok()? {
            Value::Object(map) => Some(map.into_iter().collect()),
            _ => None,
        }
    } else {
        Some(
            url::form_urlencoded::parse(body)
                .map(|(k, v)| (k.into_owned(), Value::String(v.into_owned())))
                .collect(),
        )
    }
}

fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().starts_with("application/json"))
}

fn field<'a>(map: &'a HashMap<String, Value>, name: &str) -> Option<&'a str> {
    map.get(name).and_then(Value::as_str)
}

#[derive(Deserialize)]
pub struct RegisterBody {
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
}

/// `POST /oauth2/register` (RFC 7591, public clients only).
pub async fn register(State(state): State<AppState>, body: Bytes) -> Response {
    let now = now_ms();
    if state
        .auth_limiter
        .check_and_record("oauth2:register", now)
        .is_err()
    {
        return oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            "Too many registrations; try again later",
        );
    }
    let Ok(body) = serde_json::from_slice::<RegisterBody>(&body) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "Body must be JSON client metadata",
        );
    };
    let client_name = body.client_name.unwrap_or_default().trim().to_owned();
    if client_name.is_empty()
        || client_name.chars().count() > 128
        || client_name.chars().any(char::is_control)
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "client_name must be 1-128 characters",
        );
    }
    if body.redirect_uris.is_empty()
        || body.redirect_uris.len() > MAX_REDIRECT_URIS
        || !body.redirect_uris.iter().all(|u| valid_redirect_uri(u))
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must be https:// or loopback http:// URIs without fragments",
        );
    }
    let mut raw = [0u8; 24];
    OsRng.fill_bytes(&mut raw);
    let client_id = format!("mast_oc_{}", URL_SAFE_NO_PAD.encode(raw));
    let client = InboundOAuthClient {
        id: InboundOAuthClientId::new(),
        client_id: client_id.clone(),
        client_name: client_name.clone(),
        redirect_uris_json: json!(body.redirect_uris).to_string(),
        created_at: now,
    };
    if state
        .store
        .create_inbound_oauth_client(&client)
        .await
        .is_err()
    {
        return ApiError::internal().into_response();
    }
    let _ = state
        .store
        .append_audit_event(NewAuditEvent {
            id: AuditEventId::new(),
            occurred_at: now,
            event_type: "oauth.inbound_client_registered".into(),
            actor_kind: ActorKind::System,
            actor_id: None,
            owner_user_id: None,
            vault_id: None,
            service_id: None,
            credential_id: None,
            capability: None,
            decision: AuditDecision::Info,
            reason: "inbound OAuth client registered".into(),
            sanitized_meta_json: json!({ "client_id": client_id, "client_name": client_name })
                .to_string(),
        })
        .await;
    (
        StatusCode::CREATED,
        Json(json!({
            "client_id": client_id,
            "client_name": client_name,
            "redirect_uris": body.redirect_uris,
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
        })),
    )
        .into_response()
}

/// Validated authorization request parameters.
struct AuthorizeParams {
    client: InboundOAuthClient,
    redirect_uri: String,
    code_challenge: String,
    state: Option<String>,
    scope: Option<String>,
}

async fn validate_authorize(
    state: &AppState,
    params: &HashMap<String, Value>,
) -> Result<AuthorizeParams, &'static str> {
    let client_id = field(params, "client_id").ok_or("client_id is required")?;
    let client = state
        .store
        .get_inbound_oauth_client(client_id)
        .await
        .ok()
        .flatten()
        .ok_or("unknown client_id")?;
    let redirect_uri = field(params, "redirect_uri").ok_or("redirect_uri is required")?;
    let registered: Vec<String> =
        serde_json::from_str(&client.redirect_uris_json).unwrap_or_default();
    if !registered.iter().any(|u| u == redirect_uri) {
        return Err("redirect_uri does not match a registered URI");
    }
    if field(params, "response_type").is_some_and(|t| t != "code") {
        return Err("response_type must be code");
    }
    let challenge = field(params, "code_challenge").unwrap_or_default();
    if !(43..=128).contains(&challenge.len())
        || !challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
    {
        return Err("code_challenge must be 43-128 characters");
    }
    if field(params, "code_challenge_method") != Some("S256") {
        return Err("code_challenge_method must be S256");
    }
    let state_param = field(params, "state").map(str::to_owned);
    if state_param.as_ref().is_some_and(|s| s.len() > 1024) {
        return Err("state is too long");
    }
    Ok(AuthorizeParams {
        redirect_uri: redirect_uri.to_owned(),
        code_challenge: challenge.to_owned(),
        state: state_param,
        scope: field(params, "scope").map(|s| s.chars().take(512).collect()),
        client,
    })
}

/// Session-bound anti-CSRF token for the consent form (never derivable without the cookie).
fn consent_csrf_token(auth: &AuthUser) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"mast-oauth-consent-v1\0");
    hasher.update(&auth.session.token_hash);
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Chromium applies `form-action` to the redirect answering a form POST, so the page must
/// also allow the client's registered redirect origin.
fn consent_page_headers(response: &mut Response, redirect_uri: &str) {
    let origin = Url::parse(redirect_uri)
        .map(|url| url.origin().ascii_serialization())
        // A host may legally contain `;`, which would start a new CSP directive.
        .ok()
        .filter(|origin| {
            origin
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b":/.-_[]".contains(&b))
        })
        .unwrap_or_default();
    let policy = format!(
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' {origin}; frame-ancestors 'none'; base-uri 'none'"
    );
    let headers = response.headers_mut();
    if let Ok(policy) = HeaderValue::from_str(&policy) {
        headers.insert(http::header::CONTENT_SECURITY_POLICY, policy);
    }
    no_store(headers);
}

/// `GET /oauth2/authorize`: consent page (or `302 /login?next=...` without a session).
pub async fn authorize_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    uri: http::Uri,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let params: HashMap<String, Value> = query
        .into_iter()
        .map(|(k, v)| (k, Value::String(v)))
        .collect();
    if field(&params, "response_type") != Some("code") {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_response_type",
            "response_type must be code",
        );
    }
    let request = match validate_authorize(&state, &params).await {
        Ok(request) => request,
        Err(description) => {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", description);
        }
    };
    let auth = match authenticate(&headers, &state).await {
        Ok(Some(auth)) => auth,
        Ok(None) => {
            let next = uri
                .path_and_query()
                .map(|pq| pq.as_str().to_owned())
                .unwrap_or_else(|| "/oauth2/authorize".into());
            let encoded: String = url::form_urlencoded::byte_serialize(next.as_bytes()).collect();
            let mut response = StatusCode::FOUND.into_response();
            if let Ok(value) = HeaderValue::from_str(&format!("/login?next={encoded}")) {
                response.headers_mut().insert(LOCATION, value);
            }
            return response;
        }
        Err(error) => return error.into_response(),
    };
    let agents = match state.store.list_agents_for_user(&auth.user.id).await {
        Ok(agents) => agents
            .into_iter()
            .filter(|a| a.disabled_at.is_none())
            .collect::<Vec<_>>(),
        Err(error) => return ApiError::from(error).into_response(),
    };
    let hidden = |name: &str, value: &str| {
        format!(
            r#"<input type="hidden" name="{name}" value="{}">"#,
            html_escape(value)
        )
    };
    let options = if agents.is_empty() {
        "<p>You have no active Agents. Create an Agent in MAST first.</p>".to_owned()
    } else {
        agents
            .iter()
            .enumerate()
            .map(|(i, agent)| {
                format!(
                    r#"<label><input type="radio" name="agent_id" value="{}"{}> {} <code>{}</code></label><br>"#,
                    html_escape(agent.id.as_str()),
                    if i == 0 { " checked" } else { "" },
                    html_escape(&agent.display_name),
                    html_escape(&agent.slug),
                )
            })
            .collect()
    };
    let redirect_host = Url::parse(&request.redirect_uri)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default();
    let page = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Authorize {client} · MAST</title>
<style>body{{font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;color:#111}}.card{{border:1px solid #ddd;border-radius:.75rem;padding:1.5rem}}button{{padding:.5rem 1rem;border-radius:.5rem;border:1px solid #333;background:#111;color:#fff;cursor:pointer}}code{{font-size:.85em}}</style></head>
<body><div class="card"><h1>Authorize client</h1>
<p><strong>{client}</strong> wants to act as one of your Agents through MAST.</p>
<p>It will receive a revocable Agent token (24 hours). The token can only reach Services the chosen Agent already has Grants for. You will be redirected to <code>{host}</code>.</p>
<form method="post" action="/oauth2/authorize">{fields}
<fieldset><legend>Act as Agent</legend>{options}</fieldset><p><button type="submit"{disabled}>Approve</button></p></form>
<p><a href="/agents">Cancel</a></p></div></body></html>"#,
        client = html_escape(&request.client.client_name),
        host = html_escape(&redirect_host),
        fields = [
            hidden("client_id", &request.client.client_id),
            hidden("redirect_uri", &request.redirect_uri),
            hidden("code_challenge", &request.code_challenge),
            hidden("code_challenge_method", "S256"),
            hidden("response_type", "code"),
            hidden("state", request.state.as_deref().unwrap_or("")),
            hidden("scope", request.scope.as_deref().unwrap_or("")),
            hidden("csrf_token", &consent_csrf_token(&auth)),
        ]
        .concat(),
        options = options,
        disabled = if agents.is_empty() { " disabled" } else { "" },
    );
    let mut response = Html(page).into_response();
    consent_page_headers(&mut response, &request.redirect_uri);
    response
}

/// `POST /oauth2/authorize`: human approval binding the client to an owned Agent.
pub async fn authorize_decision(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(auth) = authenticate(&headers, &state).await.ok().flatten() else {
        return ApiError::unauthorized("Authentication required").into_response();
    };
    if let Err(error) = crate::auth::require_step_up(&auth, state.step_up_window_ms) {
        return error.into_response();
    }
    let Some(params) = parse_body(&headers, &body) else {
        return ApiError::validation("Invalid request body").into_response();
    };
    // CSRF: JSON fetches carry `X-MAST-CSRF: 1`; HTML forms carry the session-bound
    // token. Either way, cross-origin / cross-site requests are refused.
    let csrf_ok = if headers.contains_key(crate::auth::CSRF_HEADER) {
        check_csrf(&state, &headers).is_ok()
    } else {
        let origin_ok = headers.get(ORIGIN).is_none_or(|origin| {
            let origin = origin.to_str().unwrap_or_default();
            state
                .allowed_origins
                .iter()
                .any(|allowed| allowed == origin)
        });
        let site_ok = headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .is_none_or(|site| site != "cross-site");
        let token_ok = field(&params, "csrf_token").is_some_and(|token| {
            constant_time_eq(token.as_bytes(), consent_csrf_token(&auth).as_bytes())
        });
        origin_ok && site_ok && token_ok
    };
    if !csrf_ok {
        return ApiError::forbidden("CSRF validation failed").into_response();
    }
    let request = match validate_authorize(&state, &params).await {
        Ok(request) => request,
        Err(description) => return ApiError::validation(description).into_response(),
    };
    let agent_id = field(&params, "agent_id").unwrap_or_default();
    let agent = match state.store.get_agent_by_id(&AgentId::from(agent_id)).await {
        Ok(Some(agent)) if agent.owner_user_id == auth.user.id && agent.disabled_at.is_none() => {
            agent
        }
        Ok(_) => return ApiError::not_found("Agent not found").into_response(),
        Err(error) => return ApiError::from(error).into_response(),
    };
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let code = SecretString::new(URL_SAFE_NO_PAD.encode(raw));
    raw.fill(0);
    let now = now_ms();
    let record = InboundOAuthCode {
        code_hash: Sha256::digest(code.expose_secret().as_bytes()).to_vec(),
        client_id: request.client.client_id.clone(),
        agent_id: agent.id.clone(),
        user_id: auth.user.id.clone(),
        redirect_uri: request.redirect_uri.clone(),
        code_challenge: request.code_challenge.clone(),
        expires_at: now + CODE_TTL_MS,
        created_at: now,
    };
    if let Err(error) = state.store.create_inbound_oauth_code(&record).await {
        return ApiError::from(error).into_response();
    }
    if let Err(error) = audit_user(
        &*state.store,
        &auth.user.id,
        "oauth.inbound_authorized",
        AuditDecision::Info,
        "inbound OAuth client authorized for Agent",
        None,
        None,
        json!({ "client_id": request.client.client_id, "agent_id": agent.id }),
    )
    .await
    {
        return ApiError::from(error).into_response();
    }
    let Ok(mut redirect) = Url::parse(&request.redirect_uri) else {
        return ApiError::internal().into_response();
    };
    redirect
        .query_pairs_mut()
        .append_pair("code", code.expose_secret());
    if let Some(state_param) = request.state.as_deref().filter(|s| !s.is_empty()) {
        redirect.query_pairs_mut().append_pair("state", state_param);
    }
    let wants_json = is_json(&headers)
        || headers
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("application/json"));
    let mut response = if wants_json {
        Json(json!({ "redirect_to": redirect.as_str() })).into_response()
    } else {
        let mut response = StatusCode::SEE_OTHER.into_response();
        if let Ok(value) = HeaderValue::from_str(redirect.as_str()) {
            response.headers_mut().insert(LOCATION, value);
        }
        response
    };
    no_store(response.headers_mut());
    response
}

/// `POST /oauth2/token` (`authorization_code` + PKCE `S256`).
pub async fn token(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let invalid_grant =
        |description: &str| oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", description);
    let Some(params) = parse_body(&headers, &body) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "Invalid body");
    };
    if field(&params, "grant_type") != Some("authorization_code") {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "grant_type must be authorization_code",
        );
    }
    let (Some(code), Some(client_id), Some(redirect_uri), Some(verifier)) = (
        field(&params, "code"),
        field(&params, "client_id"),
        field(&params, "redirect_uri"),
        field(&params, "code_verifier"),
    ) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "code, client_id, redirect_uri, and code_verifier are required",
        );
    };
    let now = now_ms();
    let code_hash = Sha256::digest(code.as_bytes()).to_vec();
    // Single use: the code is consumed before any further check.
    let record = match state
        .store
        .consume_inbound_oauth_code(&code_hash, now)
        .await
    {
        Ok(Some(record)) => record,
        Ok(None) => return invalid_grant("Invalid, expired, or used authorization code"),
        Err(error) => return ApiError::from(error).into_response(),
    };
    if !constant_time_eq(record.client_id.as_bytes(), client_id.as_bytes())
        || record.redirect_uri != redirect_uri
    {
        return invalid_grant("client_id or redirect_uri mismatch");
    }
    if !(43..=128).contains(&verifier.len()) {
        return invalid_grant("Invalid code_verifier");
    }
    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    if !constant_time_eq(computed.as_bytes(), record.code_challenge.as_bytes()) {
        return invalid_grant("PKCE verification failed");
    }
    let agent = match state.store.get_agent_by_id(&record.agent_id).await {
        Ok(Some(agent)) if agent.disabled_at.is_none() => agent,
        Ok(_) => return invalid_grant("Agent is no longer available"),
        Err(error) => return ApiError::from(error).into_response(),
    };
    let client_name = match state
        .store
        .get_inbound_oauth_client(&record.client_id)
        .await
    {
        Ok(Some(client)) => client.client_name,
        Ok(None) => return invalid_grant("Unknown client"),
        Err(error) => return ApiError::from(error).into_response(),
    };
    let generated = generate_agent_token();
    let label: String = format!("oauth:{client_name}").chars().take(64).collect();
    let token = AgentToken {
        id: AgentTokenId::new(),
        agent_id: agent.id.clone(),
        label,
        token_prefix: generated.prefix.clone(),
        token_hash: generated.hash.clone(),
        expires_at: Some(now + TOKEN_TTL_MS),
        revoked_at: None,
        last_used_at: None,
        created_at: now,
    };
    if let Err(error) = state.store.create_agent_token(&token).await {
        return ApiError::from(error).into_response();
    }
    if let Err(error) = audit_user(
        &*state.store,
        &record.user_id,
        "oauth.inbound_token_issued",
        AuditDecision::Info,
        "inbound OAuth Agent token issued",
        None,
        None,
        json!({
            "client_id": record.client_id,
            "agent_id": agent.id,
            "token_id": token.id,
            "token_prefix": token.token_prefix,
        }),
    )
    .await
    {
        return ApiError::from(error).into_response();
    }
    let mut response = Json(json!({
        "access_token": generated.plaintext.expose_secret(),
        "token_type": "Bearer",
        "expires_in": TOKEN_TTL_MS / 1000,
    }))
    .into_response();
    no_store(response.headers_mut());
    response
}
