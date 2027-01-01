//! Inbound OAuth 2.1 Authorization Server for OAuth-only MCP clients (architecture §9).
//!
//! RFC 8414 / RFC 9728 metadata, public clients that register (RFC 7591) or are known by
//! their Client ID Metadata Document ([`crate::cimd`]), and the Authorization Code grant
//! with mandatory PKCE `S256`. A human approves the client
//! on a consent page and binds it to one of their Agents; the token endpoint then
//! mints a real, revocable, hashed `mast_ag_...` Agent token (24h).

use std::collections::HashMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::response::{Html, IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::header::{
    ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, LOCATION, ORIGIN, PRAGMA, WWW_AUTHENTICATE,
};
use http::{HeaderMap, HeaderValue, StatusCode};
use mast_core::*;
use mast_crypto::{Key256, derive_subkey, generate_agent_token};
use mast_store::{AgentRepo, InboundOAuthRepo};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::auth::{AuthUser, authenticate, check_csrf};
use crate::cimd::{ClientIdUrl, MAX_CLIENT_ID};
use crate::demo::html_escape;
use crate::error::ApiError;
use crate::state::AppState;

const CODE_TTL_MS: i64 = 5 * 60 * 1000;
const TOKEN_TTL_MS: i64 = 86_400_000;
/// How long a consent page can be answered.
const CONSENT_TTL_MS: i64 = 60 * 60 * 1000;
const MAX_REDIRECT_URIS: usize = 10;
pub(crate) const MAX_CLIENT_NAME: usize = 128;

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
        "client_id_metadata_document_supported": true,
        "authorization_response_iss_parameter_supported": true,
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

pub(crate) fn valid_redirect_uris(uris: &[String]) -> bool {
    (1..=MAX_REDIRECT_URIS).contains(&uris.len()) && uris.iter().all(|uri| valid_redirect_uri(uri))
}

pub(crate) fn valid_client_name(name: &str) -> bool {
    (1..=MAX_CLIENT_NAME).contains(&name.chars().count()) && !name.chars().any(char::is_control)
}

/// Splits a plain HTTP redirect URI on a loopback IP literal into that literal and
/// everything after its port. `localhost` does not qualify: it may resolve elsewhere.
fn loopback_ip_redirect(uri: &str) -> Option<(&str, &str)> {
    let rest = uri.strip_prefix("http://")?;
    let ip = ["127.0.0.1", "[::1]"]
        .into_iter()
        .find(|ip| rest.starts_with(ip))?;
    let rest = &rest[ip.len()..];
    let rest = match rest.strip_prefix(':') {
        Some(port) => {
            let end = port
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(port.len());
            port[..end].parse::<u16>().ok()?;
            &port[end..]
        }
        None => rest,
    };
    (rest.is_empty() || rest.starts_with(['/', '?'])).then_some((ip, rest))
}

/// Exact string comparison, except that a native app may listen on any port of the loopback
/// IP address it registered (RFC 8252 section 7.3).
fn redirect_uri_matches(registered: &str, requested: &str) -> bool {
    registered == requested
        || loopback_ip_redirect(registered)
            .is_some_and(|expected| loopback_ip_redirect(requested) == Some(expected))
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
    if !valid_client_name(&client_name) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "client_name must be 1-128 characters",
        );
    }
    if !valid_redirect_uris(&body.redirect_uris) {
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
        client_kind: InboundOAuthClientKind::Dcr,
        cached_until: None,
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

/// Authorization request parameters that are well-formed. Whether the client exists and may
/// use `redirect_uri` is not known yet.
struct AuthorizeParams {
    client_id: String,
    /// Set if `client_id` is a metadata document URL.
    client_url: Option<ClientIdUrl>,
    redirect_uri: String,
    code_challenge: String,
    state: Option<String>,
    scope: Option<String>,
}

impl AuthorizeParams {
    /// Uses neither the network nor the store, so it is safe before authentication.
    fn parse(params: &HashMap<String, Value>) -> Result<Self, &'static str> {
        let client_id = field(params, "client_id")
            .filter(|id| !id.is_empty())
            .ok_or("client_id is required")?;
        if client_id.len() > MAX_CLIENT_ID {
            return Err("client_id is too long");
        }
        let client_url = ClientIdUrl::parse(client_id)?;
        let redirect_uri = field(params, "redirect_uri").ok_or("redirect_uri is required")?;
        if !valid_redirect_uri(redirect_uri) {
            return Err("redirect_uri is invalid");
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
        let state = field(params, "state").map(str::to_owned);
        if state.as_ref().is_some_and(|s| s.len() > 1024) {
            return Err("state is too long");
        }
        Ok(Self {
            client_id: client_id.to_owned(),
            client_url,
            redirect_uri: redirect_uri.to_owned(),
            code_challenge: challenge.to_owned(),
            state,
            scope: field(params, "scope").map(|s| s.chars().take(512).collect()),
        })
    }

    /// The client if it is in the store, without fetching anything.
    async fn stored_client(&self, state: &AppState) -> MastResult<Option<InboundOAuthClient>> {
        let kind = match self.client_url {
            Some(_) => InboundOAuthClientKind::Cimd,
            None => InboundOAuthClientKind::Dcr,
        };
        let client = state
            .store
            .get_inbound_oauth_client(&self.client_id)
            .await?;
        Ok(client.filter(|client| client.client_kind == kind))
    }

    /// The client to show for consent. Fetches its metadata document if there is no fresh
    /// copy, which is why only an authenticated User gets here.
    async fn current_client(
        &self,
        state: &AppState,
        auth: &AuthUser,
    ) -> Result<InboundOAuthClient, Response> {
        let stored = self
            .stored_client(state)
            .await
            .map_err(|error| ApiError::from(error).into_response())?;
        let Some(url) = &self.client_url else {
            return stored.ok_or_else(|| {
                oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "unknown client_id",
                )
            });
        };
        let now = now_ms();
        if let Some(client) = stored.filter(|c| c.cached_until.is_some_and(|until| until > now)) {
            return Ok(client);
        }
        if state
            .auth_limiter
            .check_and_record(&format!("oauth2:cimd:{}", auth.user.id), now)
            .is_err()
        {
            return Err(oauth_error(
                StatusCode::TOO_MANY_REQUESTS,
                "temporarily_unavailable",
                "Too many client metadata requests; try again later",
            ));
        }
        let client = state.cimd.fetch(url).await.map_err(|description| {
            oauth_error(StatusCode::BAD_REQUEST, "invalid_client", description)
        })?;
        if client.cached_until.is_some() {
            state
                .store
                .upsert_inbound_oauth_client(&client)
                .await
                .map_err(|error| ApiError::from(error).into_response())?;
        }
        Ok(client)
    }

    fn redirect_allowed(&self, client: &InboundOAuthClient) -> bool {
        serde_json::from_str::<Vec<String>>(&client.redirect_uris_json)
            .unwrap_or_default()
            .iter()
            .any(|registered| redirect_uri_matches(registered, &self.redirect_uri))
    }
}

/// Names the subkey of the host key that signs consents.
const CONSENT_KEY_INFO: &[u8] = b"mast.v1.oauth-as.consent-hmac";

const REDIRECT_MISMATCH: &str = "redirect_uri does not match a registered URI";

/// Everything the consent page showed that the User's approval stands for, signed into the
/// form's `csrf_token`. For a metadata document client the form is the only record of it.
struct Consent<'a> {
    session_hash: &'a [u8],
    client_name: &'a str,
    request: &'a AuthorizeParams,
    expires_at: i64,
}

impl Consent<'_> {
    fn message(&self) -> Vec<u8> {
        let mut message = b"mast-oauth-consent-v3\0".to_vec();
        for part in [
            self.session_hash,
            self.request.client_id.as_bytes(),
            self.client_name.as_bytes(),
            self.request.redirect_uri.as_bytes(),
            self.request.code_challenge.as_bytes(),
            &self.expires_at.to_be_bytes(),
        ] {
            message.extend((part.len() as u64).to_be_bytes());
            message.extend(part);
        }
        message
    }

    /// Signs with a subkey: the host key itself seals Vault Keys and other secrets.
    fn sign(&self, host_key: &Key256) -> String {
        let key = derive_subkey(host_key, CONSENT_KEY_INFO);
        URL_SAFE_NO_PAD.encode(mast_jit::hmac_sha512(key.as_bytes(), &self.message()))
    }

    fn verify(&self, host_key: &Key256, token: &str, now: i64) -> bool {
        constant_time_eq(token.as_bytes(), self.sign(host_key).as_bytes()) && self.expires_at > now
    }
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

const CONSENT_STYLES: &str = r#"
:root{color-scheme:light dark;--bg:#f3ede0;--surface:#faf6ec;--surface-2:#ebe3d2;--fg:#17191b;--muted:#554f44;--border:#c8bea8;--border-strong:#8b816e;--accent:#24425c;--accent-fg:#faf6ec;--ask:#9c6718;--ask-ink:#74490b;--deny:#a43434;--deny-ink:#912a2a}
@media(prefers-color-scheme:dark){:root{--bg:#0d0f12;--surface:#1d2128;--surface-2:#282e38;--fg:#f7f8fa;--muted:#b4bcc8;--border:#303743;--border-strong:#4b5566;--accent:#f0ede6;--accent-fg:#111317;--ask:#d8a552;--ask-ink:#efc272;--deny:#e06262;--deny-ink:#f7a59f}}
*{box-sizing:border-box}
body{margin:0;min-height:100dvh;background:var(--bg);color:var(--fg);font:15px/1.55 "IBM Plex Sans",system-ui,-apple-system,sans-serif;display:flex;align-items:center;justify-content:center;padding:1.5rem 1rem}
main{width:100%;max-width:30rem}
.plate{background:var(--surface);border:1px solid var(--border);border-radius:2px;box-shadow:0 0 0 3px var(--surface),0 0 0 4px var(--border-strong);padding:1.5rem}
.eyebrow{margin:0 0 .35rem;font-size:.75rem;font-weight:600;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
h1{margin:0;font:400 2rem/1.1 "Instrument Serif",Georgia,serif;letter-spacing:-.01em}
.sub{margin:.5rem 0 1rem;font-size:.85rem;color:var(--muted)}
p{margin:0 0 .85rem}
code{font:500 .85em/1.4 "IBM Plex Mono",ui-monospace,monospace;overflow-wrap:anywhere;word-break:break-word}
bdi{overflow-wrap:anywhere;word-break:break-word}
.note{margin:0 0 1rem;padding:.7rem .85rem;border:1px solid color-mix(in srgb,var(--ask) 45%,transparent);background:color-mix(in srgb,var(--ask) 11%,transparent);color:var(--ask-ink);border-radius:2px;font-size:.85rem}
.note.danger{border-color:color-mix(in srgb,var(--deny) 45%,transparent);background:color-mix(in srgb,var(--deny) 11%,transparent);color:var(--deny-ink)}
fieldset{margin:1rem 0 1.25rem;padding:0;border:0}
legend{padding:0;margin:0 0 .5rem;font-size:.75rem;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}
.agents{display:flex;flex-direction:column;gap:.45rem}
.agent{display:flex;align-items:center;gap:.65rem;min-height:44px;padding:.55rem .75rem;border:1px solid var(--border);border-radius:2px;background:var(--bg);cursor:pointer}
.agent:hover{border-color:var(--border-strong)}
.agent:has(input:checked){border-color:var(--accent);background:var(--surface-2)}
.agent input{margin:0;width:16px;height:16px;flex:none;accent-color:var(--accent)}
.agent-meta{min-width:0;display:flex;flex-wrap:wrap;align-items:baseline;gap:.2rem .5rem}
.agent-slug{color:var(--muted);font-size:.8rem}
.actions{display:flex;flex-wrap:wrap;gap:.6rem;margin-top:1.15rem}
button,a.btn{display:inline-flex;align-items:center;justify-content:center;min-height:44px;padding:.55rem 1.05rem;border-radius:2px;font:500 .9rem/1 inherit;text-decoration:none;cursor:pointer}
button.primary,a.btn.primary{flex:1 1 9rem;background:var(--accent);color:var(--accent-fg);border:1px solid var(--accent)}
button.primary:disabled{opacity:.5;cursor:not-allowed}
button.secondary,a.btn.secondary{flex:1 1 7rem;background:var(--surface-2);color:var(--fg);border:1px solid var(--border-strong)}
a{color:var(--fg);text-underline-offset:.2em}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.foot{margin:1rem 0 0;text-align:center;font-size:.75rem;color:var(--muted)}
"#;

fn wants_json_response(headers: &HeaderMap) -> bool {
    is_json(headers)
        || headers
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("application/json"))
}

fn consent_error_html(
    status: StatusCode,
    title: &str,
    message: &str,
    action: Option<(&str, &str)>,
) -> Response {
    let action_html = match action {
        Some((href, label)) => format!(
            r#"<div class="actions"><a class="btn primary" href="{}">{}</a><a class="btn secondary" href="/agents">Back to MAST</a></div>"#,
            html_escape(href),
            html_escape(label),
        ),
        None => {
            r#"<div class="actions"><a class="btn secondary" href="/agents">Back to MAST</a></div>"#
                .to_owned()
        }
    };
    let page = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{title} · MAST</title><style>{styles}</style></head><body><main><div class="plate"><p class="eyebrow">MAST OAuth 2.1</p><h1>{title}</h1><div class="note danger" style="margin-top:1rem">{message}</div>{action}</div><p class="foot">Managed Access, Secrets, and Trust · self-hosted capability broker</p></main></body></html>"#,
        title = html_escape(title),
        message = html_escape(message),
        styles = CONSENT_STYLES,
        action = action_html,
    );
    let mut response = (status, Html(page)).into_response();
    consent_page_headers(&mut response, "");
    response
}

fn authorize_query_from_params(request: &AuthorizeParams) -> String {
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    q.append_pair("response_type", "code")
        .append_pair("client_id", &request.client_id)
        .append_pair("redirect_uri", &request.redirect_uri)
        .append_pair("code_challenge", &request.code_challenge)
        .append_pair("code_challenge_method", "S256");
    if let Some(state) = request.state.as_deref().filter(|s| !s.is_empty()) {
        q.append_pair("state", state);
    }
    if let Some(scope) = request.scope.as_deref().filter(|s| !s.is_empty()) {
        q.append_pair("scope", scope);
    }
    format!("/oauth2/authorize?{}", q.finish())
}

fn redirect_with_next(route: &str, next: &str) -> Response {
    let encoded: String = url::form_urlencoded::byte_serialize(next.as_bytes()).collect();
    let mut response = StatusCode::FOUND.into_response();
    if let Ok(value) = HeaderValue::from_str(&format!("{route}?next={encoded}")) {
        response.headers_mut().insert(LOCATION, value);
    }
    no_store(response.headers_mut());
    response
}

/// `GET /oauth2/authorize`: consent page (or `302 /login?next=...` without a session,
/// or `302 /step-up?next=...` when step-up has expired). A request without a valid stepped-up
/// session never causes an outbound request.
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
    let request = match AuthorizeParams::parse(&params) {
        Ok(request) => request,
        Err(description) => {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", description);
        }
    };
    let next = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/oauth2/authorize".into());
    let auth = match authenticate(&headers, &state).await {
        Ok(Some(auth)) => auth,
        Ok(None) => return redirect_with_next("/login", &next),
        Err(error) => return error.into_response(),
    };
    if crate::auth::require_step_up(&auth, state.step_up_window_ms).is_err() {
        return redirect_with_next("/step-up", &next);
    }
    let client = match request.current_client(&state, &auth).await {
        Ok(client) => client,
        Err(response) => return response,
    };
    if !request.redirect_allowed(&client) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            REDIRECT_MISMATCH,
        );
    }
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
    let single_agent = agents.len() == 1;
    let options = if agents.is_empty() {
        r#"<p class="sub">You have no active Agents. <a href="/agents">Create an Agent in MAST</a> first, then retry this authorization.</p>"#.to_owned()
    } else {
        let items: String = agents
            .iter()
            .map(|agent| {
                format!(
                    r#"<label class="agent"><input type="radio" name="agent_id" value="{}" required{}><span class="agent-meta"><strong>{}</strong><code class="agent-slug">{}</code></span></label>"#,
                    html_escape(agent.id.as_str()),
                    if single_agent { " checked" } else { "" },
                    html_escape(&agent.display_name),
                    html_escape(&agent.slug),
                )
            })
            .collect();
        format!(r#"<div class="agents">{items}</div>"#)
    };
    let redirect_url = Url::parse(&request.redirect_uri).ok();
    let redirect_host = redirect_url
        .as_ref()
        .and_then(|u| u.host_str())
        .unwrap_or_default();
    let mut notes = String::new();
    // The client chose its own name. Only the host of its ID has been verified.
    if let Some(url) = &request.client_url {
        notes += &format!(
            r#"<div class="note">Application identity: <strong><code>{}</code></strong> (<code>{}</code>). Approve only if you trust this site.</div>"#,
            html_escape(url.host()),
            html_escape(&client.client_id),
        );
    }
    if redirect_url.as_ref().is_some_and(is_loopback_host) {
        notes += r#"<div class="note"><strong>Redirects to this computer.</strong> MAST cannot verify which local app receives the token. Approve only if you just started this from an app you trust.</div>"#;
    }
    let consent = Consent {
        session_hash: &auth.session.token_hash,
        client_name: &client.client_name,
        request: &request,
        expires_at: now_ms() + CONSENT_TTL_MS,
    };
    let page = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Authorize {client} · MAST</title>
<style>{styles}</style></head>
<body><main><div class="plate"><p class="eyebrow">MAST OAuth 2.1</p><h1>Authorize MCP application</h1>
<p class="sub">Signed in as <code>@{username}</code></p>
<p><strong><bdi>{client}</bdi></strong> wants to act as one of your Agents through MAST.</p>
<p class="sub">It will receive a revocable Agent token (24 hours) limited to Services the chosen Agent already has Grants for, then redirect to <code>{host}</code>.</p>
{notes}
<form method="post" action="/oauth2/authorize">{fields}
<fieldset><legend>Act as Agent</legend>{options}</fieldset>
<div class="actions"><button type="submit" name="decision" value="approve" class="primary"{disabled}>Approve</button><button type="submit" name="decision" value="deny" class="secondary" formnovalidate>Deny</button></div></form>
</div><p class="foot">Managed Access, Secrets, and Trust · self-hosted capability broker</p></main></body></html>"#,
        styles = CONSENT_STYLES,
        username = html_escape(&auth.user.username),
        client = html_escape(&client.client_name),
        host = html_escape(redirect_host),
        fields = [
            hidden("client_id", &client.client_id),
            hidden("redirect_uri", &request.redirect_uri),
            hidden("code_challenge", &request.code_challenge),
            hidden("code_challenge_method", "S256"),
            hidden("response_type", "code"),
            hidden("state", request.state.as_deref().unwrap_or("")),
            hidden("scope", request.scope.as_deref().unwrap_or("")),
            hidden("client_name", &client.client_name),
            hidden("consent_expires_at", &consent.expires_at.to_string()),
            hidden("csrf_token", &consent.sign(&state.host_key)),
        ]
        .concat(),
        options = options,
        disabled = if agents.is_empty() { " disabled" } else { "" },
    );
    let mut response = Html(page).into_response();
    consent_page_headers(&mut response, &request.redirect_uri);
    response
}

/// `POST /oauth2/authorize`: human approval (or denial) binding the client to an owned Agent.
pub async fn authorize_decision(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let wants_json = wants_json_response(&headers);
    let fail = |api_err: ApiError, title: &str, action: Option<(&str, &str)>| -> Response {
        if wants_json {
            api_err.into_response()
        } else {
            consent_error_html(api_err.status, title, &api_err.message, action)
        }
    };
    let Some(auth) = authenticate(&headers, &state).await.ok().flatten() else {
        return fail(
            ApiError::unauthorized("Authentication required"),
            "Sign in required",
            Some(("/login", "Sign in to MAST")),
        );
    };
    let Some(params) = parse_body(&headers, &body) else {
        return fail(
            ApiError::validation("Invalid request body"),
            "Invalid request",
            None,
        );
    };
    // CSRF: JSON fetches carry `X-MAST-CSRF: 1`; HTML forms carry the consent token,
    // checked below. Either way, cross-origin / cross-site requests are refused.
    let has_csrf_header = headers.contains_key(crate::auth::CSRF_HEADER);
    let csrf_ok = if has_csrf_header {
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
        origin_ok && site_ok && field(&params, "csrf_token").is_some()
    };
    if !csrf_ok {
        return fail(
            ApiError::forbidden("CSRF validation failed"),
            "Authorization blocked",
            None,
        );
    }
    let request = match AuthorizeParams::parse(&params) {
        Ok(request) => request,
        Err(description) => {
            return fail(ApiError::validation(description), "Invalid request", None);
        }
    };
    let registered = match request.client_url {
        // Neither fetched nor looked up: the form carries what the User saw, and the page
        // was only shown for a redirect URI that the document allowed.
        Some(_) => None,
        None => match request.stored_client(&state).await {
            Ok(Some(client)) if request.redirect_allowed(&client) => Some(client),
            Ok(Some(_)) => {
                return fail(
                    ApiError::validation(REDIRECT_MISMATCH),
                    "Invalid redirect",
                    None,
                );
            }
            Ok(None) => {
                return fail(
                    ApiError::validation("unknown client_id"),
                    "Unknown application",
                    None,
                );
            }
            Err(error) => return fail(ApiError::from(error), "Authorization error", None),
        },
    };
    let client_name = match &registered {
        Some(client) => &client.client_name,
        None => field(&params, "client_name").unwrap_or_default(),
    };
    let consent = Consent {
        session_hash: &auth.session.token_hash,
        client_name,
        request: &request,
        expires_at: field(&params, "consent_expires_at")
            .and_then(|at| at.parse().ok())
            .unwrap_or_default(),
    };
    let token = field(&params, "csrf_token").unwrap_or_default();
    // A registered client cannot change, so its JSON callers need no consent token.
    if !(consent.verify(&state.host_key, token, now_ms())
        || (has_csrf_header && registered.is_some()))
    {
        let retry_href = authorize_query_from_params(&request);
        return fail(
            ApiError::forbidden(
                "Consent has expired or does not match this request; restart the authorization",
            ),
            "Authorization expired",
            Some((&retry_href, "Restart authorization")),
        );
    }
    let decision = field(&params, "decision").unwrap_or("approve");
    if decision == "deny" {
        let Ok(mut redirect) = Url::parse(&request.redirect_uri) else {
            return fail(ApiError::internal(), "Authorization error", None);
        };
        redirect
            .query_pairs_mut()
            .append_pair("error", "access_denied");
        if let Some(state_param) = request.state.as_deref().filter(|s| !s.is_empty()) {
            redirect.query_pairs_mut().append_pair("state", state_param);
        }
        redirect
            .query_pairs_mut()
            .append_pair("iss", &state.public_base_url);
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
        return response;
    }
    if let Err(error) = crate::auth::require_step_up(&auth, state.step_up_window_ms) {
        let next = authorize_query_from_params(&request);
        let encoded: String = url::form_urlencoded::byte_serialize(next.as_bytes()).collect();
        let step_up_href = format!("/step-up?next={encoded}");
        return fail(
            error,
            "Step-up verification required",
            Some((&step_up_href, "Verify identity & continue")),
        );
    }
    let agent_id = field(&params, "agent_id").unwrap_or_default();
    let agent = match state.store.get_agent_by_id(&AgentId::from(agent_id)).await {
        Ok(Some(agent)) if agent.owner_user_id == auth.user.id && agent.disabled_at.is_none() => {
            agent
        }
        Ok(_) => {
            let retry_href = authorize_query_from_params(&request);
            return fail(
                ApiError::not_found("Select an active Agent to authorize"),
                "Agent required",
                Some((&retry_href, "Choose an Agent")),
            );
        }
        Err(error) => return fail(ApiError::from(error), "Authorization error", None),
    };
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let code = SecretString::new(URL_SAFE_NO_PAD.encode(raw));
    raw.fill(0);
    let now = now_ms();
    let record = InboundOAuthCode {
        code_hash: Sha256::digest(code.expose_secret().as_bytes()).to_vec(),
        client_id: request.client_id.clone(),
        client_name: client_name.to_owned(),
        agent_id: agent.id.clone(),
        user_id: auth.user.id.clone(),
        redirect_uri: request.redirect_uri.clone(),
        code_challenge: request.code_challenge.clone(),
        expires_at: now + CODE_TTL_MS,
        created_at: now,
    };
    let created = match &registered {
        Some(_) => state.store.create_inbound_oauth_code(&record).await,
        None => {
            state
                .store
                .create_inbound_oauth_document_code(&record)
                .await
        }
    };
    if let Err(error) = created {
        return fail(ApiError::from(error), "Authorization error", None);
    }
    let Ok(mut redirect) = Url::parse(&request.redirect_uri) else {
        return fail(ApiError::internal(), "Authorization error", None);
    };
    redirect
        .query_pairs_mut()
        .append_pair("code", code.expose_secret());
    if let Some(state_param) = request.state.as_deref().filter(|s| !s.is_empty()) {
        redirect.query_pairs_mut().append_pair("state", state_param);
    }
    // RFC 9207: lets a client of several authorization servers tell their responses apart.
    redirect
        .query_pairs_mut()
        .append_pair("iss", &state.public_base_url);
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

/// Refuses a client that authenticates. Every client here is public, so ignoring its
/// credentials would let it believe that they were checked.
fn refuse_client_authentication(
    headers: &HeaderMap,
    params: &HashMap<String, Value>,
) -> Result<(), Response> {
    let refuse = |status| {
        oauth_error(
            status,
            "invalid_client",
            "Clients are public; send client_id without client authentication",
        )
    };
    if headers.contains_key(AUTHORIZATION) {
        // RFC 6749 section 5.2 wants a 401, which needs a challenge.
        let mut response = refuse(StatusCode::UNAUTHORIZED);
        response.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"mast-oauth2\""),
        );
        return Err(response);
    }
    // An empty parameter counts as omitted (RFC 6749 section 3.2).
    let sent = |name: &&str| {
        params
            .get(*name)
            .is_some_and(|value| !value.is_null() && value.as_str() != Some(""))
    };
    let names = ["client_secret", "client_assertion", "client_assertion_type"];
    if names.iter().any(sent) {
        return Err(refuse(StatusCode::BAD_REQUEST));
    }
    Ok(())
}

/// `POST /oauth2/token` (`authorization_code` + PKCE `S256`).
pub async fn token(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let invalid_grant =
        |description: &str| oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", description);
    let Some(params) = parse_body(&headers, &body) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "Invalid body");
    };
    if let Err(response) = refuse_client_authentication(&headers, &params) {
        return response;
    }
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
    let generated = generate_agent_token();
    let label: String = format!("oauth:{}", record.client_name)
        .chars()
        .take(64)
        .collect();
    let token = AgentToken {
        id: AgentTokenId::new(),
        agent_id: record.agent_id.clone(),
        label,
        token_prefix: generated.prefix.clone(),
        token_hash: generated.hash.clone(),
        expires_at: Some(now + TOKEN_TTL_MS),
        revoked_at: None,
        last_used_at: None,
        created_at: now,
    };
    let issued = state.store.issue_agent_token_if_enabled(&token, &record);
    match issued.await {
        Ok(true) => {}
        Ok(false) => return invalid_grant("Agent is no longer available"),
        Err(error) => return ApiError::from(error).into_response(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_consent_stands_only_for_what_was_shown_and_expires() {
        let request = |client_id: &str, redirect_uri: &str, challenge: &str| {
            let params = [
                ("client_id", client_id),
                ("redirect_uri", redirect_uri),
                ("code_challenge", challenge),
                ("code_challenge_method", "S256"),
            ];
            let params = params.map(|(name, value)| (name.to_owned(), json!(value)));
            AuthorizeParams::parse(&params.into()).unwrap()
        };
        let (id, uri) = ("https://app.test/client.json", "https://app.test/cb");
        let (a, b) = ("a".repeat(43), "b".repeat(43));
        let shown = request(id, uri, &a);
        let consent = |request, client_name, session_hash, expires_at| Consent {
            session_hash,
            client_name,
            request,
            expires_at,
        };
        let (key, other_key) = (Key256::from_bytes([1; 32]), Key256::from_bytes([2; 32]));
        let token = consent(&shown, "App", b"session", 100).sign(&key);
        let valid = consent(&shown, "App", b"session", 100);
        assert!(valid.verify(&key, &token, 99));
        assert!(!valid.verify(&key, &token, 100), "expired");
        assert!(!valid.verify(&other_key, &token, 99));
        assert!(!valid.verify(&key, "", 99));
        // What is signed is authenticated by the consent subkey, and not by the host key.
        let signed = URL_SAFE_NO_PAD.decode(&token).unwrap();
        let message = valid.message();
        let subkey = derive_subkey(&key, b"mast.v1.oauth-as.consent-hmac");
        assert_eq!(signed, mast_jit::hmac_sha512(subkey.as_bytes(), &message));
        assert_ne!(signed, mast_jit::hmac_sha512(key.as_bytes(), &message));
        for other in [
            consent(
                &request("https://b.test/client.json", uri, &a),
                "App",
                b"session",
                100,
            ),
            consent(
                &request(id, "https://app.test/b", &a),
                "App",
                b"session",
                100,
            ),
            consent(&request(id, uri, &b), "App", b"session", 100),
            consent(&shown, "Apq", b"session", 100),
            consent(&shown, "App", b"sessiom", 100),
            consent(&shown, "App", b"session", 101),
        ] {
            assert!(!other.verify(&key, &token, 99));
        }
    }

    #[test]
    fn only_loopback_ip_redirects_may_change_port() {
        for (registered, requested) in [
            ("http://127.0.0.1/cb", "http://127.0.0.1:51004/cb"),
            ("http://127.0.0.1:1234/cb", "http://127.0.0.1:51004/cb"),
            ("http://127.0.0.1:1234/cb", "http://127.0.0.1/cb"),
            ("http://[::1]:1234/cb?a=1", "http://[::1]:51004/cb?a=1"),
            ("https://app.test/cb", "https://app.test/cb"),
            ("http://localhost:1/cb", "http://localhost:1/cb"),
        ] {
            assert!(redirect_uri_matches(registered, requested), "{requested}");
        }
        for (registered, requested) in [
            ("https://app.test/cb", "https://app.test:8443/cb"),
            ("https://127.0.0.1:1/cb", "https://127.0.0.1:2/cb"),
            ("http://localhost:1/cb", "http://localhost:2/cb"),
            ("http://localhost:1/cb", "http://127.0.0.1:1/cb"),
            ("http://127.0.0.1:1/cb", "http://[::1]:1/cb"),
            ("http://127.0.0.1:1/cb", "http://127.0.0.2:1/cb"),
            ("http://127.0.0.1:1/cb", "https://127.0.0.1:1/cb"),
            ("http://127.0.0.1:1/cb", "http://127.0.0.1:2/other"),
            ("http://127.0.0.1:1/cb", "http://127.0.0.1:2/cb?x=1"),
            ("http://127.0.0.1:1/cb", "http://127.0.0.1:2/cb/"),
            ("http://127.0.0.1:1/cb", "http://127.0.0.1:99999/cb"),
            ("http://127.0.0.1:1/cb", "http://127.0.0.1:/cb"),
            ("http://127.0.0.1", "http://127.0.0.1.evil.test"),
            ("http://127.0.0.1:1/cb", "http://127.0.0.1:2@evil.test/cb"),
        ] {
            assert!(!redirect_uri_matches(registered, requested), "{requested}");
        }
    }
}
