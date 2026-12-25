//! Services, upstream Credentials, OAuth 2.1 enrollment, and tool catalog sync.

use std::collections::{BTreeMap, HashMap};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use http::StatusCode;
use mast_broker::{GenericLoginPayload, HttpServiceConfig, canonicalize_request_path};
use mast_core::*;
use mast_mcp::{
    OAuth21ClientSecretPayload, OAuthCallbackMode, ServiceCredentialGuard, StaticSecretPayload,
};
use mast_store::{CredentialRepo, OAuthFlowRepo, ServiceRepo, UserRepo};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use super::{
    ApiJson, editable_service, member_service, require_vault_editor, require_vault_member,
};
use crate::auth::{AuthUser, require_step_up};
use crate::dto::{service_dto, tool_dto};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::vault_keys::{audit_user, validate_slug};

pub async fn list(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(vault_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let (vault, _) = require_vault_member(&state, &auth, &vault_id).await?;
    let mut services = Vec::new();
    for service in state.store.list_services_for_vault(&vault.id).await? {
        services.push(service_dto(&*state.store, &vault, &service).await?);
    }
    Ok(Json(json!({ "services": services })))
}

#[derive(Deserialize)]
pub struct StaticSecretBody {
    header_name: Option<String>,
    value: String,
    /// Separate encrypted cookie value (`http_upstream` only) injected under
    /// `proxy_config.cookie_name` alongside a header/placeholder secret.
    cookie_value: Option<String>,
}

#[derive(Deserialize)]
pub struct OAuthClientBody {
    client_id: String,
    client_secret: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
    authorize_url: Option<String>,
    token_url: Option<String>,
}

/// `http_upstream` injection & egress settings persisted in `service.config_json`.
/// Both the Web UI names (`header_prefix`, `allowed_cidrs`) and the broker names
/// (`inject_prefix`, `allow_cidrs`) are accepted.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfigBody {
    header_prefix: Option<String>,
    inject_prefix: Option<String>,
    inject_header: Option<String>,
    inject_suffix: Option<String>,
    cookie_name: Option<String>,
    placeholder: Option<String>,
    allowed_cidrs: Option<Vec<String>>,
    allow_cidrs: Option<Vec<String>>,
    allowed_hosts: Option<Vec<String>>,
    allow_loopback: Option<bool>,
    allow_set_cookie: Option<bool>,
    path_prefix: Option<String>,
}

/// `proxy_config.path_prefix`: empty, or a `/`-rooted literal (optional trailing `*`)
/// of at most 256 characters with no `..` segments or control characters.
fn validate_path_prefix(raw: Option<String>) -> ApiResult<Option<String>> {
    let Some(prefix) = raw.map(|p| p.trim().to_owned()).filter(|p| !p.is_empty()) else {
        return Ok(None);
    };
    if prefix.len() > 256
        || !prefix.starts_with('/')
        || prefix.contains("..")
        || prefix
            .chars()
            .any(|c| c.is_control() || c == '?' || c == '#')
        // The broker re-canonicalizes this on every request, and one Service it cannot
        // parse would fail routing for the whole Vault.
        || canonicalize_request_path(prefix.strip_suffix('*').unwrap_or(&prefix)).is_err()
    {
        return Err(ApiError::validation(
            "proxy_config.path_prefix must be a valid URL path starting with '/', be at most 256 characters, and not contain '..'",
        ));
    }
    Ok(Some(prefix))
}

/// Generic login item. Moved straight into a zeroizing [`GenericLoginPayload`].
#[derive(Deserialize)]
pub struct GenericLoginBody {
    username: String,
    password: String,
    url: Option<String>,
    notes: Option<String>,
    #[serde(default)]
    custom_fields: BTreeMap<String, String>,
    allow_break_glass_checkout: Option<bool>,
}

impl GenericLoginBody {
    fn into_payload(self, allow_break_glass_checkout: bool) -> ApiResult<GenericLoginPayload> {
        let payload = GenericLoginPayload {
            username: self.username,
            password: self.password,
            url: self.url.filter(|u| !u.trim().is_empty()),
            notes: self.notes.filter(|n| !n.trim().is_empty()),
            custom_fields: self.custom_fields,
            allow_break_glass_checkout,
        };
        if payload.password.is_empty() {
            return Err(ApiError::validation("generic_login.password is required"));
        }
        if payload.username.len() > 1024
            || payload.password.len() > 16 * 1024
            || payload.custom_fields.len() > 64
        {
            return Err(ApiError::validation("generic_login is too large"));
        }
        Ok(payload)
    }
}

#[derive(Deserialize)]
pub struct CreateBody {
    slug: String,
    display_name: String,
    service_kind: String,
    upstream_url: Option<String>,
    mcp_transport: Option<String>,
    auth_mode: String,
    audit_redaction_mode: Option<String>,
    static_secret: Option<StaticSecretBody>,
    oauth_client: Option<OAuthClientBody>,
    proxy_config: Option<ProxyConfigBody>,
    generic_login: Option<GenericLoginBody>,
    #[serde(default)]
    generate_ssh_ca: bool,
}

/// `ssh_target` endpoints: `ssh://host[:port]` without credentials or path.
fn parse_ssh_url(raw: &str) -> ApiResult<String> {
    let url = Url::parse(raw.trim())
        .map_err(|_| ApiError::validation("upstream_url is not a valid URL"))?;
    if url.scheme() != "ssh"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ApiError::validation(
            "ssh_target upstream_url must be ssh://host[:port] without credentials",
        ));
    }
    Ok(url.to_string())
}

fn parse_service_url(kind: ServiceKind, raw: &str) -> ApiResult<String> {
    if kind == ServiceKind::SshTarget && raw.trim_start().starts_with("ssh:") {
        parse_ssh_url(raw)
    } else {
        parse_upstream_url(raw)
    }
}

fn upstream_is_loopback(upstream_url: Option<&str>) -> bool {
    upstream_url
        .and_then(|raw| Url::parse(raw).ok())
        .is_some_and(|url| is_loopback(&url))
}

fn valid_cidr(raw: &str) -> bool {
    let Some((addr, prefix)) = raw.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match addr.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => prefix <= 32,
        Ok(std::net::IpAddr::V6(_)) => prefix <= 128,
        Err(_) => false,
    }
}

fn clean_opt(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

/// Builds the persisted `HttpServiceConfig` from the create request.
fn build_http_config(
    proxy: ProxyConfigBody,
    static_header: Option<&str>,
    allow_break_glass_checkout: bool,
    upstream_url: Option<&str>,
) -> ApiResult<HttpServiceConfig> {
    let allow_cidrs: Vec<String> = proxy
        .allowed_cidrs
        .or(proxy.allow_cidrs)
        .unwrap_or_default()
        .into_iter()
        .map(|c| c.trim().to_owned())
        .filter(|c| !c.is_empty())
        .collect();
    if allow_cidrs.len() > 64 || allow_cidrs.iter().any(|c| !valid_cidr(c)) {
        return Err(ApiError::validation(
            "proxy_config.allowed_cidrs must be valid CIDR blocks",
        ));
    }
    let allowed_hosts: Vec<String> = proxy
        .allowed_hosts
        .unwrap_or_default()
        .into_iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    if allowed_hosts.len() > 64
        || allowed_hosts.iter().any(|h| {
            h.len() > 253
                || !h
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-.*:[]".contains(&b))
        })
    {
        return Err(ApiError::validation(
            "proxy_config.allowed_hosts is invalid",
        ));
    }
    let inject_header = clean_opt(proxy.inject_header)
        .or_else(|| static_header.map(str::to_owned))
        .map(|h| h.to_ascii_lowercase());
    if inject_header
        .as_deref()
        .is_some_and(|h| http::HeaderName::from_bytes(h.as_bytes()).is_err())
    {
        return Err(ApiError::validation("inject header name is invalid"));
    }
    let placeholder = clean_opt(proxy.placeholder);
    if placeholder.as_ref().is_some_and(|p| p.len() > 256) {
        return Err(ApiError::validation(
            "proxy_config.placeholder must be 1-256 characters",
        ));
    }
    let prefix = proxy.header_prefix.or(proxy.inject_prefix);
    for value in [&prefix, &proxy.inject_suffix].into_iter().flatten() {
        if value.len() > 256 || value.chars().any(char::is_control) {
            return Err(ApiError::validation("inject prefix/suffix is invalid"));
        }
    }
    let allow_loopback = proxy
        .allow_loopback
        .unwrap_or_else(|| upstream_is_loopback(upstream_url));
    let path_prefix = validate_path_prefix(proxy.path_prefix)?;
    Ok(HttpServiceConfig {
        allowed_hosts,
        path_prefix,
        inject_header,
        inject_prefix: prefix.filter(|p| !p.is_empty()),
        inject_suffix: proxy.inject_suffix.filter(|p| !p.is_empty()),
        cookie_name: clean_opt(proxy.cookie_name),
        placeholder,
        allow_cidrs,
        allow_loopback,
        allow_break_glass_checkout,
        allow_set_cookie: proxy.allow_set_cookie.unwrap_or(false),
    })
}

fn supported_auth_mode(kind: ServiceKind, mode: AuthMode) -> bool {
    match kind {
        ServiceKind::McpRemote => matches!(
            mode,
            AuthMode::Oauth21 | AuthMode::StaticBearer | AuthMode::StaticHeader | AuthMode::None
        ),
        ServiceKind::HttpUpstream => matches!(
            mode,
            AuthMode::StaticBearer
                | AuthMode::StaticHeader
                | AuthMode::HttpBasic
                | AuthMode::Oauth21
                | AuthMode::None
        ),
        ServiceKind::SshTarget => matches!(mode, AuthMode::SshCa | AuthMode::None),
        ServiceKind::GenericSecret => matches!(mode, AuthMode::HttpBasic | AuthMode::None),
    }
}

fn parse_upstream_url(raw: &str) -> ApiResult<String> {
    let url = Url::parse(raw.trim())
        .map_err(|_| ApiError::validation("upstream_url is not a valid URL"))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(ApiError::validation(
            "upstream_url must be an https URL (or http on loopback) without credentials",
        ));
    }
    if url.scheme() == "http" && !is_loopback(&url) {
        return Err(ApiError::validation(
            "non-loopback upstream_url must use https",
        ));
    }
    Ok(url.to_string())
}

pub async fn create(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(vault_id): Path<String>,
    ApiJson(body): ApiJson<CreateBody>,
) -> ApiResult<Response> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let vault = require_vault_editor(&state, &auth, &vault_id).await?;
    let slug = body.slug.trim();
    validate_slug("service slug", slug)?;
    if body.display_name.trim().is_empty() {
        return Err(ApiError::validation("display_name is required"));
    }
    let service_kind = ServiceKind::parse(&body.service_kind)
        .ok_or_else(|| ApiError::validation("unsupported service_kind"))?;
    let auth_mode = AuthMode::parse(&body.auth_mode)
        .ok_or_else(|| ApiError::validation("unsupported auth_mode"))?;
    let audit_redaction_mode = match body.audit_redaction_mode.as_deref() {
        None => AuditRedactionMode::TruncatedScrubbed,
        Some(raw) => AuditRedactionMode::parse(raw)
            .ok_or_else(|| ApiError::validation("unsupported audit_redaction_mode"))?,
    };
    let upstream_url = body
        .upstream_url
        .as_deref()
        .filter(|u| !u.trim().is_empty())
        .map(|raw| parse_service_url(service_kind, raw))
        .transpose()?;
    let mcp_transport = match (service_kind, body.mcp_transport.as_deref()) {
        (ServiceKind::McpRemote, None) => Some(McpTransport::Auto),
        (_, None) => None,
        (_, Some(raw)) => Some(
            McpTransport::parse(raw)
                .ok_or_else(|| ApiError::validation("unsupported mcp_transport"))?,
        ),
    };
    match service_kind {
        ServiceKind::McpRemote if upstream_url.is_none() => {
            return Err(ApiError::validation(
                "mcp_remote services require upstream_url",
            ));
        }
        ServiceKind::HttpUpstream if upstream_url.is_none() => {
            return Err(ApiError::validation(
                "http_upstream services require upstream_url",
            ));
        }
        _ => {}
    }
    if !supported_auth_mode(service_kind, auth_mode) {
        return Err(ApiError::validation(
            "auth_mode is not supported for this service_kind",
        ));
    }
    let static_header = body
        .static_secret
        .as_ref()
        .and_then(|s| s.header_name.as_deref())
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_owned);
    match auth_mode {
        AuthMode::StaticBearer | AuthMode::StaticHeader => {
            body.static_secret
                .as_ref()
                .filter(|s| !s.value.is_empty())
                .ok_or_else(|| {
                    ApiError::validation("static_secret.value is required for static auth")
                })?;
            let proxy_header = body
                .proxy_config
                .as_ref()
                .and_then(|p| p.inject_header.as_deref())
                .is_some_and(|h| !h.trim().is_empty());
            if auth_mode == AuthMode::StaticHeader
                && static_header.is_none()
                && !(service_kind == ServiceKind::HttpUpstream && proxy_header)
            {
                return Err(ApiError::validation(
                    "static_secret.header_name is required for static_header",
                ));
            }
        }
        AuthMode::HttpBasic if body.generic_login.is_none() => {
            return Err(ApiError::validation(
                "generic_login is required for http_basic",
            ));
        }
        _ => {}
    }
    if body.generic_login.is_some()
        && !matches!(
            service_kind,
            ServiceKind::GenericSecret | ServiceKind::HttpUpstream
        )
    {
        return Err(ApiError::validation(
            "generic_login is only supported for generic_secret and http_upstream services",
        ));
    }
    if body.generate_ssh_ca && service_kind != ServiceKind::SshTarget {
        return Err(ApiError::validation(
            "generate_ssh_ca is only supported for ssh_target services",
        ));
    }
    if body.proxy_config.is_some()
        && !matches!(
            service_kind,
            ServiceKind::HttpUpstream | ServiceKind::GenericSecret
        )
    {
        return Err(ApiError::validation(
            "proxy_config is only supported for http_upstream and generic_secret services",
        ));
    }
    let needs_credential = body.static_secret.is_some()
        || body.oauth_client.is_some()
        || body.generic_login.is_some()
        || body.generate_ssh_ca;
    if needs_credential && !state.is_vault_unlocked(&vault) {
        return Err(ApiError::vault_locked(
            "Unlock the vault before storing credentials",
        ));
    }
    let allow_break_glass = body
        .generic_login
        .as_ref()
        .and_then(|g| g.allow_break_glass_checkout)
        .unwrap_or(false);
    let config_json = match service_kind {
        ServiceKind::HttpUpstream | ServiceKind::GenericSecret => {
            let config = build_http_config(
                body.proxy_config.unwrap_or_default(),
                static_header.as_deref(),
                allow_break_glass,
                upstream_url.as_deref(),
            )?;
            if auth.user.role != UserRole::Admin
                && (!config.allow_cidrs.is_empty() || config.allow_loopback)
            {
                return Err(ApiError::forbidden(
                    "Private or loopback egress overrides require an administrator",
                ));
            }
            serde_json::to_string(&config).map_err(|_| ApiError::internal())?
        }
        _ => {
            if auth.user.role != UserRole::Admin && upstream_is_loopback(upstream_url.as_deref()) {
                return Err(ApiError::forbidden(
                    "Loopback upstream URLs require an administrator",
                ));
            }
            "{}".to_owned()
        }
    };

    let now = now_ms();
    let service = Service {
        id: ServiceId::new(),
        vault_id: vault.id.clone(),
        slug: slug.to_owned(),
        display_name: body.display_name.trim().to_owned(),
        service_kind,
        upstream_url,
        mcp_transport,
        auth_mode,
        config_json,
        audit_redaction_mode,
        discovered_tools_json: None,
        tools_synced_at: None,
        enabled: true,
        created_at: now,
        updated_at: now,
    };
    state.store.create_service(&service).await?;
    let stored = store_initial_credentials(
        &state,
        &service,
        InitialCredentials {
            static_secret: body.static_secret,
            oauth_client: body.oauth_client,
            generic_login: body.generic_login,
            generate_ssh_ca: body.generate_ssh_ca,
            allow_break_glass,
        },
    )
    .await;
    let ssh_ca_public_key = match stored {
        Ok(key) => key,
        Err(error) => {
            let _ = state.store.delete_service(&service.id).await;
            return Err(error);
        }
    };
    audit_user(
        &*state.store,
        &auth.user.id,
        "service.created",
        AuditDecision::Info,
        "service created",
        Some(&vault.id),
        Some(&service.id),
        json!({
            "slug": service.slug,
            "service_kind": service.service_kind.as_str(),
            "auth_mode": service.auth_mode.as_str(),
            "ssh_ca_generated": ssh_ca_public_key.is_some(),
        }),
    )
    .await?;
    let dto = service_dto(&*state.store, &vault, &service).await?;
    let mut out = json!({ "service": dto });
    if let Some(key) = ssh_ca_public_key {
        out["ssh_ca_public_key"] = Value::String(key);
    }
    Ok((StatusCode::CREATED, Json(out)).into_response())
}

struct InitialCredentials {
    static_secret: Option<StaticSecretBody>,
    oauth_client: Option<OAuthClientBody>,
    generic_login: Option<GenericLoginBody>,
    generate_ssh_ca: bool,
    allow_break_glass: bool,
}

/// Stores the initial Credentials; returns the generated SSH CA public key, if any.
async fn store_initial_credentials(
    state: &AppState,
    service: &Service,
    creds: InitialCredentials,
) -> ApiResult<Option<String>> {
    let now = now_ms();
    if let Some(secret) = creds.static_secret {
        let guard = state.oauth.lock_service_credentials(&service.id).await;
        store_static_secret(state, &guard, service, secret, now).await?;
    }
    if let Some(login) = creds.generic_login {
        let payload = login.into_payload(creds.allow_break_glass)?;
        state
            .secret_broker
            .store_generic_login(service, &payload, now)
            .await?;
    }
    store_oauth_client(state, service, creds.oauth_client, now).await?;
    if creds.generate_ssh_ca {
        return Ok(Some(
            state.ssh_broker.generate_and_store_ca(service, now).await?,
        ));
    }
    Ok(None)
}

async fn store_static_secret(
    state: &AppState,
    guard: &ServiceCredentialGuard,
    service: &Service,
    secret: StaticSecretBody,
    now: i64,
) -> ApiResult<()> {
    if secret.value.is_empty() {
        return Err(ApiError::validation("static_secret.value is required"));
    }
    let header_name = secret
        .header_name
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty());
    let cookie_value = secret.cookie_value.filter(|c| !c.is_empty());
    if let Some(cookie) = &cookie_value {
        if service.service_kind != ServiceKind::HttpUpstream {
            return Err(ApiError::validation(
                "static_secret.cookie_value is only supported for http_upstream services",
            ));
        }
        if cookie.len() > 16 * 1024 || cookie.chars().any(|c| c.is_control() || c == ';') {
            return Err(ApiError::validation(
                "static_secret.cookie_value is invalid",
            ));
        }
    }
    match (service.service_kind, service.auth_mode) {
        (ServiceKind::McpRemote, AuthMode::StaticBearer | AuthMode::StaticHeader) => {
            if service.auth_mode == AuthMode::StaticHeader && header_name.is_none() {
                return Err(ApiError::validation(
                    "static_secret.header_name is required for static_header",
                ));
            }
            state
                .oauth
                .store_credential_locked(
                    guard,
                    service,
                    CredentialKind::StaticSecret,
                    &StaticSecretPayload {
                        header_name,
                        value: secret.value,
                    },
                    None,
                    now,
                )
                .await?;
        }
        (
            ServiceKind::HttpUpstream,
            AuthMode::StaticBearer | AuthMode::StaticHeader | AuthMode::None,
        ) => {
            state
                .http_broker
                .store_static_secret(
                    service,
                    &mast_broker::StaticSecretPayload {
                        header_name,
                        value: secret.value,
                        cookie_value,
                    },
                    now,
                )
                .await?;
        }
        _ => {
            return Err(ApiError::validation(
                "static_secret is not supported for this service",
            ));
        }
    }
    Ok(())
}

async fn store_oauth_client(
    state: &AppState,
    service: &Service,
    oauth_client: Option<OAuthClientBody>,
    now: i64,
) -> ApiResult<()> {
    if let Some(client) = oauth_client
        && service.auth_mode == AuthMode::Oauth21
    {
        if client.client_id.trim().is_empty() {
            return Err(ApiError::validation("oauth_client.client_id is required"));
        }
        let (authorization_endpoint, token_endpoint, issuer) =
            match (client.authorize_url.clone(), client.token_url.clone()) {
                (Some(authorize), Some(token)) => (authorize, token, None),
                _ => {
                    let upstream = service.upstream_url.as_deref().ok_or_else(|| {
                        ApiError::validation("upstream_url is required for OAuth discovery")
                    })?;
                    let metadata = state.oauth.discover_metadata(upstream).await?;
                    (
                        client
                            .authorize_url
                            .clone()
                            .unwrap_or(metadata.authorization_endpoint.clone()),
                        client
                            .token_url
                            .clone()
                            .unwrap_or(metadata.token_endpoint.clone()),
                        Some(metadata.issuer.clone()),
                    )
                }
            };
        state
            .oauth
            .store_credential(
                service,
                CredentialKind::Oauth21Client,
                &OAuth21ClientSecretPayload {
                    client_id: client.client_id.trim().to_owned(),
                    client_secret: client.client_secret.clone().filter(|s| !s.is_empty()),
                    authorization_endpoint,
                    token_endpoint,
                    issuer,
                    scopes: client.scopes.clone(),
                },
                None,
                now,
            )
            .await?;
    }
    Ok(())
}

pub async fn get(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let (vault, service) = member_service(&state, &auth, &id).await?;
    Ok(Json(
        json!({ "service": service_dto(&*state.store, &vault, &service).await? }),
    ))
}

#[derive(Deserialize)]
pub struct PatchBody {
    display_name: Option<String>,
    upstream_url: Option<String>,
    mcp_transport: Option<String>,
    audit_redaction_mode: Option<String>,
    enabled: Option<bool>,
}

pub async fn patch(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<PatchBody>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    // Authorize first so strangers cannot hold the lock, then re-read under it.
    let (_, service) = editable_service(&state, &auth, &id).await?;
    let _guard = state.oauth.lock_service_credentials(&service.id).await;
    let (vault, mut service) = editable_service(&state, &auth, &id).await?;
    if let Some(name) = body.display_name {
        if name.trim().is_empty() {
            return Err(ApiError::validation("display_name cannot be empty"));
        }
        service.display_name = name.trim().to_owned();
    }
    let mut endpoint_changed = false;
    if let Some(url) = body.upstream_url {
        let parsed = parse_upstream_url(&url)?;
        if upstream_is_loopback(Some(&parsed)) && auth.user.role != UserRole::Admin {
            return Err(ApiError::forbidden(
                "Loopback upstream URLs require an administrator",
            ));
        }
        if service.upstream_url.as_deref() != Some(parsed.as_str()) {
            endpoint_changed = true;
            service.upstream_url = Some(parsed);
        }
    }
    if let Some(raw) = body.mcp_transport {
        service.mcp_transport = Some(
            McpTransport::parse(&raw)
                .ok_or_else(|| ApiError::validation("unsupported mcp_transport"))?,
        );
    }
    if let Some(raw) = body.audit_redaction_mode {
        service.audit_redaction_mode = AuditRedactionMode::parse(&raw)
            .ok_or_else(|| ApiError::validation("unsupported audit_redaction_mode"))?;
    }
    if let Some(enabled) = body.enabled {
        service.enabled = enabled;
    }
    let now = now_ms();
    service.updated_at = now;
    if endpoint_changed {
        // Delete bound credentials BEFORE persisting the new upstream_url so a
        // concurrent broker request can never send old tokens to the redirected host.
        state
            .store
            .delete_credentials_for_service(&service.id)
            .await?;
        state
            .store
            .update_service_discovered_tools(&service.id, None, now)
            .await?;
        service.discovered_tools_json = None;
        service.tools_synced_at = None;
    }
    state.store.update_service(&service).await?;
    audit_user(
        &*state.store,
        &auth.user.id,
        "service.updated",
        AuditDecision::Info,
        if endpoint_changed {
            "service endpoint changed; bound credentials invalidated"
        } else {
            "service updated"
        },
        Some(&vault.id),
        Some(&service.id),
        json!({ "enabled": service.enabled, "credentials_invalidated": endpoint_changed }),
    )
    .await?;
    Ok(Json(
        json!({ "service": service_dto(&*state.store, &vault, &service).await? }),
    ))
}

pub async fn delete(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let (vault, service) = editable_service(&state, &auth, &id).await?;
    state.store.delete_service(&service.id).await?;
    audit_user(
        &*state.store,
        &auth.user.id,
        "service.deleted",
        AuditDecision::Info,
        "service deleted",
        Some(&vault.id),
        Some(&service.id),
        json!({ "slug": service.slug }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct OAuthStartBody {
    callback_mode: OAuthCallbackMode,
    custom_redirect_uri: Option<String>,
    #[serde(default)]
    scopes: Vec<String>,
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d == "localhost",
        None => false,
    }
}

pub async fn oauth_start(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<OAuthStartBody>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let (_, service) = editable_service(&state, &auth, &id).await?;
    let public = Url::parse(&state.public_base_url).map_err(|_| ApiError::internal())?;
    let callback = format!("{}/oauth/callback", state.public_base_url);
    // Plain-HTTP loopback deployments (local demos) cannot use the HTTPS callback
    // contract; register the same `/oauth/callback` URL through the loopback-only
    // redirect path instead. `GET /oauth/callback` completes either flow.
    let (mode, custom) = match body.callback_mode {
        OAuthCallbackMode::ServerCallback if public.scheme() == "https" => {
            (OAuthCallbackMode::ServerCallback, None)
        }
        OAuthCallbackMode::ServerCallback if is_loopback(&public) => {
            (OAuthCallbackMode::PasteRedirect, Some(callback.clone()))
        }
        OAuthCallbackMode::ServerCallback => {
            return Err(ApiError::validation(
                "server_callback requires an HTTPS public URL; use paste_redirect",
            ));
        }
        OAuthCallbackMode::PasteRedirect => (
            OAuthCallbackMode::PasteRedirect,
            body.custom_redirect_uri.clone(),
        ),
    };
    let started = state
        .oauth
        .start_oauth_flow(
            &service,
            &auth.user.id,
            mode,
            &state.public_base_url,
            custom.as_deref(),
            &body.scopes,
        )
        .await?;
    Ok(Json(json!({
        "state": started.state,
        "authorize_url": started.authorize_url,
        "redirect_uri": started.redirect_uri,
        "callback_mode": body.callback_mode,
        "expires_at": started.expires_at,
    })))
}

/// Best-effort catalog sync after enrollment; failures are logged, not surfaced.
async fn sync_best_effort(state: &AppState, service_id: &ServiceId) -> usize {
    let Ok(Some(service)) = state.store.get_service_by_id(service_id).await else {
        return 0;
    };
    match state.gateway.sync_service_tools(&service, now_ms()).await {
        Ok(tools) => tools.len(),
        Err(error) => {
            tracing::warn!(service_id = %service.id, %error, "tool sync after OAuth failed");
            0
        }
    }
}

#[derive(Deserialize)]
pub struct PasteBody {
    state: String,
    pasted_redirect_url: String,
}

pub async fn oauth_paste_redirect(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<PasteBody>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let (vault, service) = editable_service(&state, &auth, &id).await?;
    let completed = state
        .oauth
        .complete_paste_redirect_for_service(
            &service.id,
            &auth.user.id,
            &body.state,
            body.pasted_redirect_url.trim(),
            now_ms(),
        )
        .await?;
    let tools = sync_best_effort(&state, &service.id).await;
    audit_user(
        &*state.store,
        &auth.user.id,
        "service.oauth_connected",
        AuditDecision::Info,
        "upstream OAuth 2.1 connected (paste redirect)",
        Some(&vault.id),
        Some(&service.id),
        json!({ "credential_id": completed.credential_id, "tools_discovered": tools }),
    )
    .await?;
    let service = state
        .store
        .get_service_by_id(&service.id)
        .await?
        .ok_or_else(|| ApiError::not_found("Service not found"))?;
    Ok(Json(json!({
        "service": service_dto(&*state.store, &vault, &service).await?,
        "oauth_connected": true,
        "tools_discovered": tools,
    })))
}

pub async fn oauth_callback(
    State(state): State<AppState>,
    headers: http::HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    // Resolve target vault slug before consuming the flow so errors can return the user
    // to the exact Vault's Services page.
    let pending_info = match query.get("state") {
        Some(flow_state) => match state.store.get_oauth_flow(flow_state).await {
            Ok(Some(flow)) => {
                let vault_slug = match state.store.get_service_by_id(&flow.service_id).await {
                    Ok(Some(svc)) => owned_vault_by_id(&state, &svc.vault_id)
                        .await
                        .map(|v| v.slug),
                    _ => None,
                };
                Some((flow.initiated_by_user, vault_slug))
            }
            _ => None,
        },
        None => None,
    };
    let error_redirect = |reason: &str| {
        if let Some((_, Some(slug))) = &pending_info {
            Redirect::to(&format!(
                "/vaults/{slug}/services?oauth=error&reason={reason}"
            ))
            .into_response()
        } else {
            Redirect::to(&format!("/vaults?oauth=error&reason={reason}")).into_response()
        }
    };
    // If a browser session is present, verify it matches the initiating User.
    if let (Some((initiator_id, _)), Some(token)) = (
        &pending_info,
        crate::auth::session_token_from_headers(&headers),
    ) && let Ok(Some(session)) = state
        .store
        .get_session_by_hash(&crate::auth::hash_token(&token), now_ms())
        .await
        && &session.user_id != initiator_id
    {
        return error_redirect("forbidden");
    }
    if query.contains_key("error") {
        return error_redirect("provider_refused");
    }
    let (Some(flow_state), Some(code)) = (query.get("state"), query.get("code")) else {
        return error_redirect("missing_code");
    };
    let completed = match state
        .oauth
        .complete_oauth_callback(
            flow_state,
            code,
            query.get("iss").map(String::as_str),
            now_ms(),
        )
        .await
    {
        Ok(completed) => completed,
        Err(error) => {
            tracing::warn!(code = error.api_code(), "OAuth callback failed: {error}");
            return error_redirect(error.api_code());
        }
    };
    let tools = sync_best_effort(&state, &completed.service.id).await;
    let vault = match owned_vault_by_id(&state, &completed.service.vault_id).await {
        Some(vault) => vault,
        None => return Redirect::to("/vaults?oauth=connected").into_response(),
    };
    let actor = pending_info
        .as_ref()
        .map(|(initiator_id, _)| initiator_id)
        .unwrap_or(&vault.owner_user_id);
    let _ = audit_user(
        &*state.store,
        actor,
        "service.oauth_connected",
        AuditDecision::Info,
        "upstream OAuth 2.1 connected (server callback)",
        Some(&vault.id),
        Some(&completed.service.id),
        json!({ "credential_id": completed.credential_id, "tools_discovered": tools }),
    )
    .await;
    Redirect::to(&format!(
        "/vaults/{}/services?oauth=connected&service={}",
        vault.slug, completed.service.slug
    ))
    .into_response()
}

async fn owned_vault_by_id(state: &AppState, id: &VaultId) -> Option<Vault> {
    use mast_store::VaultRepo;
    state.store.get_vault_by_id(id).await.ok().flatten()
}

pub async fn tools_sync(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let (vault, service) = editable_service(&state, &auth, &id).await?;
    let tools = state.gateway.sync_service_tools(&service, now_ms()).await?;
    audit_user(
        &*state.store,
        &auth.user.id,
        "service.tools_synced",
        AuditDecision::Info,
        "upstream tool catalog synced",
        Some(&vault.id),
        Some(&service.id),
        json!({ "tool_count": tools.len() }),
    )
    .await?;
    let service = state
        .store
        .get_service_by_id(&service.id)
        .await?
        .ok_or_else(|| ApiError::not_found("Service not found"))?;
    Ok(Json(json!({
        "service": service_dto(&*state.store, &vault, &service).await?,
        "tools": tools.iter().map(tool_dto).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
pub struct RotateBody {
    static_secret: Option<StaticSecretBody>,
    generic_login: Option<GenericLoginBody>,
    #[serde(default)]
    generate_ssh_ca: bool,
}

/// `PUT /api/v1/services/{id}/credential`: replaces the Service's stored Credential
/// (static secret, generic login, or a freshly generated OpenSSH CA key).
pub async fn rotate_credential(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<RotateBody>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let (_, requested) = editable_service(&state, &auth, &id).await?;
    let guard = state.oauth.lock_service_credentials(&requested.id).await;
    let (vault, mut service) = editable_service(&state, &auth, &id).await?;
    if service.upstream_url != requested.upstream_url {
        // The caller entered this secret for the previous endpoint.
        return Err(ApiError::conflict(
            "Service endpoint changed while storing the credential; review it and retry",
        ));
    }
    if body.static_secret.is_none() && body.generic_login.is_none() && !body.generate_ssh_ca {
        return Err(ApiError::validation(
            "one of static_secret, generic_login, or generate_ssh_ca is required",
        ));
    }
    if body.generate_ssh_ca && service.service_kind != ServiceKind::SshTarget {
        return Err(ApiError::validation(
            "generate_ssh_ca is only supported for ssh_target services",
        ));
    }
    if body.generic_login.is_some()
        && !matches!(
            service.service_kind,
            ServiceKind::GenericSecret | ServiceKind::HttpUpstream
        )
    {
        return Err(ApiError::validation(
            "generic_login is only supported for generic_secret and http_upstream services",
        ));
    }
    if !state.is_vault_unlocked(&vault) {
        return Err(ApiError::vault_locked(
            "Unlock the vault before storing credentials",
        ));
    }
    let now = now_ms();
    let mut rotated = Vec::new();
    let mut config: Value =
        serde_json::from_str(&service.config_json).unwrap_or_else(|_| json!({}));
    if !config.is_object() {
        config = json!({});
    }
    let mut config_changed = false;
    if let Some(secret) = body.static_secret {
        if service.service_kind == ServiceKind::HttpUpstream
            && let Some(header) = secret
                .header_name
                .as_deref()
                .map(str::trim)
                .filter(|h| !h.is_empty())
        {
            if http::HeaderName::from_bytes(header.as_bytes()).is_err() {
                return Err(ApiError::validation("static_secret.header_name is invalid"));
            }
            config["inject_header"] = Value::String(header.to_ascii_lowercase());
            config_changed = true;
        }
        store_static_secret(&state, &guard, &service, secret, now).await?;
        rotated.push("static_secret");
    }
    if let Some(login) = body.generic_login {
        // An omitted opt-in keeps the Service's current checkout setting.
        let allow = match login.allow_break_glass_checkout {
            Some(value) => {
                config["allow_break_glass_checkout"] = Value::Bool(value);
                config_changed = true;
                value
            }
            None => config["allow_break_glass_checkout"]
                .as_bool()
                .unwrap_or(false),
        };
        let payload = login.into_payload(allow)?;
        state
            .secret_broker
            .store_generic_login(&service, &payload, now)
            .await?;
        rotated.push("generic_login");
    }
    let ssh_ca_public_key = if body.generate_ssh_ca {
        rotated.push("ssh_ca");
        Some(
            state
                .ssh_broker
                .generate_and_store_ca(&service, now)
                .await?,
        )
    } else {
        None
    };
    if config_changed {
        service.config_json = config.to_string();
        service.updated_at = now;
        state.store.update_service(&service).await?;
    }
    audit_user(
        &*state.store,
        &auth.user.id,
        "credential.rotated",
        AuditDecision::Info,
        "service credential rotated",
        Some(&vault.id),
        Some(&service.id),
        json!({ "rotated": rotated }),
    )
    .await?;
    let mut out = json!({ "service": service_dto(&*state.store, &vault, &service).await? });
    if let Some(key) = ssh_ca_public_key {
        out["ssh_ca_public_key"] = Value::String(key);
    }
    Ok(Json(out))
}

/// `GET /api/v1/ca/cert`: the MITM CONNECT proxy's public Root CA (PEM), or `404`.
pub async fn ca_cert(State(state): State<AppState>) -> ApiResult<Response> {
    let ca = state
        .mitm_ca
        .as_ref()
        .ok_or_else(|| ApiError::not_found("MITM proxy is not enabled"))?;
    Ok((
        [
            (
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/x-pem-file"),
            ),
            (
                http::header::CONTENT_DISPOSITION,
                http::HeaderValue::from_static("attachment; filename=\"mast-proxy-ca.pem\""),
            ),
        ],
        ca.cert_pem().to_owned(),
    )
        .into_response())
}
