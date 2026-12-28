//! Optional OIDC SSO for the human plane (architecture §9).
//!
//! Authorization Code + PKCE (`S256`) with `state` and `nonce`. The identity is read
//! from the provider's `userinfo_endpoint` using the access token from the token
//! exchange (redirects disabled, PQ-capable TLS provider). Users are resolved
//! fail-closed: an existing link by `(issuer, sub)`, else a *verified* email that
//! matches an existing User. Uninvited identities are never auto-provisioned.

use std::collections::HashMap;
use std::time::Duration;

use axum::Json;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::header::{COOKIE, HOST, LOCATION, SET_COOKIE};
use http::{HeaderMap, HeaderValue, StatusCode};
use mast_core::*;
use mast_egress::{EgressPolicy, EgressTimeouts};
use mast_store::{AuditRepo, OidcRepo, UserRepo};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::auth::create_session_with_method;
use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, OidcProviderConfig};
use crate::vault_keys::audit_user;

const MAX_OIDC_RESPONSE: usize = 64 * 1024;
const OIDC_TIMEOUT: Duration = Duration::from_secs(15);
const OIDC_STATE_COOKIE: &str = "mast_oidc_state";

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn oidc_state_cookie(value: &str, max_age: u64, secure: bool) -> Option<HeaderValue> {
    let mut header = format!(
        "{OIDC_STATE_COOKIE}={value}; HttpOnly; SameSite=Lax; Path=/api/v1/auth/oidc/callback; Max-Age={max_age}"
    );
    if secure {
        header.push_str("; Secure");
    }
    HeaderValue::from_str(&header).ok()
}

fn read_oidc_state_cookie(headers: &HeaderMap) -> Option<String> {
    for raw in headers.get_all(COOKIE) {
        let Ok(text) = raw.to_str() else {
            continue;
        };
        for part in text.split(';') {
            let trimmed = part.trim();
            if let Some(value) = trimmed.strip_prefix("mast_oidc_state=") {
                return Some(value.to_owned());
            }
        }
    }
    None
}

/// `GET /api/v1/auth/oidc/providers`.
pub async fn providers(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "providers": state
            .oidc_providers
            .iter()
            .map(|p| json!({ "id": p.id, "display_name": p.display_name }))
            .collect::<Vec<_>>(),
    }))
}

fn random_b64(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    let out = URL_SAFE_NO_PAD.encode(&buf);
    buf.fill(0);
    out
}

pub fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// HTTPS required; plain HTTP only on loopback when the provider explicitly allows it.
fn provider_url(provider: &OidcProviderConfig, raw: &str) -> ApiResult<Url> {
    let url = Url::parse(raw).map_err(|_| ApiError::internal())?;
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d == "localhost",
        None => false,
    };
    let allowed = match url.scheme() {
        "https" => true,
        "http" => provider.allow_loopback_http && loopback,
        _ => false,
    };
    if !allowed || !url.username().is_empty() || url.password().is_some() {
        tracing::warn!(provider = %provider.id, "OIDC provider endpoint rejected by URL policy");
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "internal_error",
            "OIDC provider endpoint is not allowed",
        ));
    }
    Ok(url)
}

fn redirect(location: &str) -> Response {
    let mut response = StatusCode::FOUND.into_response();
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(LOCATION, value);
    }
    response
}

/// Where the IdP returns to. On a loopback address this is `localhost`, like every page opened
/// in a browser, because the cookies of a login do not carry over between host names.
pub fn callback_url(state: &AppState) -> String {
    format!("{}/api/v1/auth/oidc/callback", state.browser_base_url)
}

/// Whether the browser came by a numeric loopback address, although `localhost` is the one to
/// use.
fn is_on_numeric_alias(state: &AppState, headers: &HeaderMap) -> bool {
    let host = headers
        .get(HOST)
        .and_then(|host| host.to_str().ok())
        .and_then(|host| Url::parse(&format!("http://{host}")).ok());
    let numeric_loopback = match host.as_ref().and_then(Url::host) {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    numeric_loopback && state.browser_base_url != state.public_base_url
}

#[derive(Deserialize)]
pub struct LoginQuery {
    provider: Option<String>,
}

/// `GET /api/v1/auth/oidc/login?provider=<id>` → `302` to the IdP, or first to itself on
/// `localhost`.
pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> ApiResult<Response> {
    let provider = query
        .provider
        .as_deref()
        .and_then(|id| state.oidc_providers.iter().find(|p| p.id == id))
        .ok_or_else(|| ApiError::not_found("OIDC provider not found"))?;
    if is_on_numeric_alias(&state, &headers) {
        // Start over on the origin of the callback, so that it gets the cookie set below.
        let mut url = Url::parse(&format!(
            "{}/api/v1/auth/oidc/login",
            state.browser_base_url
        ))
        .map_err(|_| ApiError::internal())?;
        url.query_pairs_mut().append_pair("provider", &provider.id);
        return Ok(redirect(url.as_str()));
    }
    let mut url = provider_url(provider, &provider.authorization_endpoint)?;
    let nonce = random_b64(32);
    let verifier = SecretString::new(random_b64(32));
    let challenge = pkce_challenge(verifier.expose_secret());
    let (oidc_state, browser_token) =
        state.insert_oidc_state(&provider.id, nonce.clone(), verifier);
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &provider.client_id)
        .append_pair("redirect_uri", &callback_url(&state))
        .append_pair("scope", &provider.scopes.join(" "))
        .append_pair("state", &oidc_state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    let mut response = redirect(url.as_str());
    if let Some(cookie) = oidc_state_cookie(&browser_token, 300, state.cookie_secure) {
        response.headers_mut().append(SET_COOKIE, cookie);
    }
    Ok(response)
}

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(deserialize_with = "deserialize_secret")]
    access_token: SecretString,
    #[serde(default)]
    id_token: Option<String>,
}

fn deserialize_secret<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<SecretString, D::Error> {
    String::deserialize(deserializer).map(SecretString::new)
}

async fn bounded_json<T: serde::de::DeserializeOwned>(response: reqwest::Response) -> Option<T> {
    if !response.status().is_success() {
        return None;
    }
    if response
        .content_length()
        .is_some_and(|len| len > MAX_OIDC_RESPONSE as u64)
    {
        return None;
    }
    let mut response = response;
    let mut body = Vec::new();
    while let Ok(Some(chunk)) = response.chunk().await {
        if body.len() + chunk.len() > MAX_OIDC_RESPONSE {
            body.fill(0);
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    let parsed = serde_json::from_slice(&body).ok();
    body.fill(0);
    parsed
}

struct OidcIdentityClaims {
    subject: String,
    email: Option<String>,
    email_verified: bool,
}

fn validate_id_token_claims(
    id_token: &str,
    provider: &OidcProviderConfig,
    expected_nonce: &str,
    expected_sub: &str,
) -> bool {
    let mut parts = id_token.split('.');
    let (_header, Some(payload_b64), Some(_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Ok(raw) = URL_SAFE_NO_PAD.decode(payload_b64) else {
        return false;
    };
    let Ok(claims) = serde_json::from_slice::<Value>(&raw) else {
        return false;
    };
    let iss_ok = claims["iss"]
        .as_str()
        .is_some_and(|iss| iss.trim_end_matches('/') == provider.issuer.trim_end_matches('/'));
    let aud_ok = match &claims["aud"] {
        Value::String(aud) => aud == &provider.client_id,
        Value::Array(arr) => arr.iter().any(|v| v.as_str() == Some(&provider.client_id)),
        _ => false,
    };
    let nonce_ok = claims["nonce"]
        .as_str()
        .is_some_and(|n| constant_time_eq(n.as_bytes(), expected_nonce.as_bytes()));
    let exp_ok = claims["exp"]
        .as_i64()
        .is_some_and(|exp| exp * 1000 > now_ms());
    let sub_ok = claims["sub"]
        .as_str()
        .is_some_and(|sub| sub == expected_sub);
    iss_ok && aud_ok && nonce_ok && exp_ok && sub_ok
}

async fn fetch_identity(
    state: &AppState,
    provider: &OidcProviderConfig,
    code: &str,
    verifier: &SecretString,
    expected_nonce: &str,
) -> Option<OidcIdentityClaims> {
    let token_url = provider_url(provider, &provider.token_endpoint).ok()?;
    let userinfo_url = provider_url(provider, &provider.userinfo_endpoint).ok()?;
    let policy = EgressPolicy::new(Vec::new(), provider.allow_loopback_http);
    let timeouts = EgressTimeouts {
        total: Some(OIDC_TIMEOUT),
        ..EgressTimeouts::default()
    };
    let client = state.oidc_egress.client(&policy, timeouts).ok()?;
    let redirect_uri = callback_url(state);
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri.as_str()),
        ("client_id", provider.client_id.as_str()),
        ("code_verifier", verifier.expose_secret()),
    ];
    if let Some(secret) = &provider.client_secret {
        form.push(("client_secret", secret.expose_secret()));
    }
    let response = client
        .post(token_url)
        .ok()?
        .header("Accept", "application/json")
        .form(&form)
        .send()
        .await
        .ok()?;
    let tokens: TokenResponse = bounded_json(response).await?;
    if tokens.access_token.is_empty() {
        return None;
    }
    let response = client
        .get(userinfo_url)
        .ok()?
        .bearer_auth(tokens.access_token.expose_secret())
        .header("Accept", "application/json")
        .send()
        .await
        .ok()?;
    let info: Value = bounded_json(response).await?;
    let subject = info["sub"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 255)?;
    if let Some(id_token) = tokens.id_token.as_deref()
        && !validate_id_token_claims(id_token, provider, expected_nonce, subject)
    {
        return None;
    }
    let email_verified = match &info["email_verified"] {
        Value::Bool(b) => *b,
        Value::String(s) => s == "true",
        _ => false,
    };
    Some(OidcIdentityClaims {
        subject: subject.to_owned(),
        email: info["email"]
            .as_str()
            .map(|e| e.trim().to_owned())
            .filter(|e| !e.is_empty() && e.len() <= 254),
        email_verified,
    })
}

async fn audit_denied(state: &AppState, provider_id: &str, reason: &str) {
    let _ = state
        .store
        .append_audit_event(NewAuditEvent {
            id: AuditEventId::new(),
            occurred_at: now_ms(),
            event_type: "auth.denied".into(),
            actor_kind: ActorKind::User,
            actor_id: None,
            owner_user_id: None,
            vault_id: None,
            service_id: None,
            credential_id: None,
            capability: None,
            decision: AuditDecision::Deny,
            reason: reason.into(),
            sanitized_meta_json: json!({ "method": "oidc", "provider": provider_id }).to_string(),
        })
        .await;
}

/// `GET /api/v1/auth/oidc/callback?code=...&state=...`.
pub async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let mut response = match complete(&state, &headers, &query).await {
        Ok(response) => response,
        Err(reason) => redirect(&format!("/login?oidc={reason}")),
    };
    if let Some(clear) = oidc_state_cookie("", 0, state.cookie_secure) {
        response.headers_mut().append(SET_COOKIE, clear);
    }
    response
}

async fn complete(
    state: &AppState,
    headers: &HeaderMap,
    query: &HashMap<String, String>,
) -> Result<Response, &'static str> {
    let pending = query
        .get("state")
        .and_then(|s| state.take_oidc_state(s))
        .ok_or("error")?;
    let cookie_ok = read_oidc_state_cookie(headers).is_some_and(|cookie_val| {
        constant_time_eq(cookie_val.as_bytes(), pending.browser_token.as_bytes())
    });
    if !cookie_ok {
        audit_denied(
            state,
            &pending.provider_id,
            "OIDC callback browser binding cookie missing or mismatched",
        )
        .await;
        return Err("error");
    }
    let provider = state
        .oidc_providers
        .iter()
        .find(|p| p.id == pending.provider_id)
        .ok_or("error")?;
    if query.contains_key("error") {
        audit_denied(state, &provider.id, "identity provider refused the login").await;
        return Err("error");
    }
    let code = query
        .get("code")
        .filter(|c| !c.is_empty() && c.len() <= 4096)
        .ok_or("error")?;
    let Some(claims) = fetch_identity(
        state,
        provider,
        code,
        &pending.code_verifier,
        &pending.nonce,
    )
    .await
    else {
        tracing::warn!(provider = %provider.id, "OIDC code exchange or userinfo failed");
        audit_denied(state, &provider.id, "OIDC code exchange failed").await;
        return Err("error");
    };
    let user = match resolve_user(state, provider, &claims).await {
        Ok(Some(user)) => user,
        Ok(None) => {
            audit_denied(state, &provider.id, "OIDC identity is not linked to a User").await;
            return Err("unlinked");
        }
        Err(_) => return Err("error"),
    };
    let (_, cookie) = create_session_with_method(state, &user, "oidc")
        .await
        .map_err(|_| "error")?;
    audit_user(
        &*state.store,
        &user.id,
        "auth.oidc_login",
        AuditDecision::Info,
        "OIDC SSO login",
        None,
        None,
        json!({ "method": "oidc", "provider": provider.id }),
    )
    .await
    .map_err(|_| "error")?;
    let mut response = redirect("/vaults");
    response.headers_mut().append(SET_COOKIE, cookie);
    Ok(response)
}

async fn resolve_user(
    state: &AppState,
    provider: &OidcProviderConfig,
    claims: &OidcIdentityClaims,
) -> MastResult<Option<User>> {
    if let Some(identity) = state
        .store
        .get_oidc_identity(&provider.issuer, &claims.subject)
        .await?
    {
        return Ok(state
            .store
            .get_user_by_id(&identity.user_id)
            .await?
            .filter(|u| u.disabled_at.is_none()));
    }
    if !provider.allow_email_linking {
        return Ok(None);
    }
    let Some(email) = claims.email.as_deref().filter(|_| claims.email_verified) else {
        return Ok(None);
    };
    let Some(user) = state.store.list_users().await?.into_iter().find(|u| {
        u.disabled_at.is_none()
            && u.email
                .as_deref()
                .is_some_and(|known| known.eq_ignore_ascii_case(email))
    }) else {
        return Ok(None);
    };
    state
        .store
        .upsert_oidc_identity(&OidcIdentity {
            id: OidcIdentityId::new(),
            user_id: user.id.clone(),
            provider_id: provider.issuer.clone(),
            subject: claims.subject.clone(),
            email: Some(email.to_owned()),
            created_at: now_ms(),
        })
        .await?;
    Ok(Some(user))
}
