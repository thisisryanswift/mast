//! Services, upstream Credentials, OAuth 2.1 enrollment, and tool catalog sync.

use std::collections::{BTreeMap, HashMap};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use http::StatusCode;
use mast_broker::{GenericLoginPayload, HttpServiceConfig, canonicalize_request_path};
use mast_core::*;
use mast_egress::{EgressPolicy, embedded_ipv4};
use mast_mcp::{
    ClientMetadataDocument, OAuth21ClientSecretPayload, OAuthCallbackMode, OAuthFlowOptions,
    ServiceCredentialGuard, StaticSecretPayload, service_egress_policy, static_client_scopes,
};
use mast_store::{CredentialInvalidation, OAuthFlowRepo, ServicePatch, ServiceRepo, UserRepo};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use super::{
    ApiJson, editable_service, member_service, require_vault_editor, require_vault_member,
};
use crate::auth::{AuthUser, require_step_up};
use crate::dto::{discovered_tools, service_dto, tool_dto};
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
        services.push(service_dto(&state, &vault, &service).await?);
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
    /// On PATCH, when `client_secret` is omitted and `preserve_client_secret` is true,
    /// carry forward the currently stored `Oauth21Client` secret instead of clearing it.
    #[serde(default)]
    preserve_client_secret: bool,
    #[serde(default)]
    scopes: Vec<String>,
    authorize_url: Option<String>,
    token_url: Option<String>,
    issuer: Option<String>,
    token_auth_method: Option<String>,
}

impl OAuthClientBody {
    /// Whether this names exactly the saved endpoints, so that using it neither runs
    /// discovery nor contacts anything new.
    fn keeps_endpoints(&self, saved: &OAuth21ClientSecretPayload) -> bool {
        let same = |raw: &Option<String>, saved: Option<&str>| {
            let raw = raw.as_deref().map(str::trim).filter(|raw| !raw.is_empty());
            let normalized = raw.and_then(|raw| Url::parse(raw).ok()).map(String::from);
            raw.is_some() == normalized.is_some()
                && (normalized.as_deref() == saved || raw == saved)
        };
        same(&self.authorize_url, Some(&saved.authorization_endpoint))
            && same(&self.token_url, Some(&saved.token_endpoint))
            && same(&self.issuer, saved.issuer.as_deref())
    }
}

fn parse_oauth_token_auth_method(raw: Option<&str>) -> ApiResult<bool> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("post") | Some("client_secret_post") => Ok(false),
        Some("basic") | Some("client_secret_basic") => Ok(true),
        Some(_) => Err(ApiError::validation(
            "oauth_client.token_auth_method must be 'post' or 'basic'",
        )),
    }
}

fn validate_oauth_url(field: &str, raw: &str) -> ApiResult<String> {
    let url = Url::parse(raw.trim())
        .map_err(|_| ApiError::validation(format!("{field} is not a valid URL")))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(ApiError::validation(format!(
            "{field} must be an http(s) URL without credentials or fragment"
        )));
    }
    Ok(url.to_string())
}

/// `http_upstream` injection & egress settings persisted in `service.config_json`.
/// `mcp_remote` accepts the egress settings only.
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

/// Accepts exactly what the egress guard can parse later.
fn clean_cidrs(raw: Vec<String>) -> ApiResult<Vec<String>> {
    let cidrs: Vec<String> = raw
        .into_iter()
        .map(|c| c.trim().to_owned())
        .filter(|c| !c.is_empty())
        .collect();
    if cidrs.len() > 64 || EgressPolicy::parse(&cidrs, false).is_err() {
        return Err(ApiError::validation(
            "proxy_config.allowed_cidrs must be valid CIDR blocks",
        ));
    }
    Ok(cidrs)
}

/// The whole `config_json` of an `mcp_remote` Service, read by
/// [`mast_mcp::service_egress_policy`].
#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct McpEgressConfig {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    allow_cidrs: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    allow_loopback: bool,
}

impl McpEgressConfig {
    fn from_service(service: &Service) -> ApiResult<Self> {
        serde_json::from_str(&service.config_json).map_err(|_| ApiError::internal())
    }

    /// Applies a request's `proxy_config`, of which MCP Services support only egress.
    fn merge(self, patch: ProxyConfigBody) -> ApiResult<Self> {
        let ProxyConfigBody {
            allowed_cidrs,
            allow_cidrs,
            allow_loopback,
            header_prefix: None,
            inject_prefix: None,
            inject_header: None,
            inject_suffix: None,
            cookie_name: None,
            placeholder: None,
            allowed_hosts: None,
            allow_set_cookie: None,
            path_prefix: None,
        } = patch
        else {
            return Err(ApiError::validation(
                "mcp_remote services support only allowed_cidrs and allow_loopback in proxy_config",
            ));
        };
        Ok(Self {
            allow_cidrs: match allowed_cidrs.or(allow_cidrs) {
                Some(raw) => clean_cidrs(raw)?,
                None => self.allow_cidrs,
            },
            allow_loopback: allow_loopback.unwrap_or(self.allow_loopback),
        })
    }

    fn has_overrides(&self) -> bool {
        self.allow_loopback || !self.allow_cidrs.is_empty()
    }
}

fn require_egress_admin(auth: &AuthUser, has_overrides: bool) -> ApiResult<()> {
    if has_overrides && auth.user.role != UserRole::Admin {
        return Err(ApiError::forbidden(
            "Private or loopback egress overrides require an administrator",
        ));
    }
    Ok(())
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
    let allow_cidrs = clean_cidrs(
        proxy
            .allowed_cidrs
            .or(proxy.allow_cidrs)
            .unwrap_or_default(),
    )?;
    let allowed_hosts: Vec<String> = proxy
        .allowed_hosts
        .unwrap_or_default()
        .into_iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    if allowed_hosts.len() > 64
        || allowed_hosts
            .iter()
            .any(|h| !mast_broker::is_valid_allowed_host_pattern(h))
    {
        return Err(ApiError::validation(
            "proxy_config.allowed_hosts entries must be valid hostnames, IPs, or *.domain.tld wildcards",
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
            ServiceKind::HttpUpstream | ServiceKind::GenericSecret | ServiceKind::McpRemote
        )
    {
        return Err(ApiError::validation(
            "proxy_config is not supported for ssh_target services",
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
            require_egress_admin(
                &auth,
                !config.allow_cidrs.is_empty() || config.allow_loopback,
            )?;
            serde_json::to_string(&config).map_err(|_| ApiError::internal())?
        }
        ServiceKind::McpRemote | ServiceKind::SshTarget => {
            require_loopback_admin(&auth, upstream_url.as_deref())?;
            if service_kind == ServiceKind::SshTarget {
                "{}".to_owned()
            } else {
                let config = McpEgressConfig {
                    allow_cidrs: Vec::new(),
                    allow_loopback: upstream_is_loopback(upstream_url.as_deref()),
                }
                .merge(body.proxy_config.unwrap_or_default())?;
                require_egress_admin(&auth, config.has_overrides())?;
                serde_json::to_string(&config).map_err(|_| ApiError::internal())?
            }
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
    let dto = service_dto(&state, &vault, &service).await?;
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
    if let Some(client) = creds.oauth_client {
        let guard = state.oauth.lock_service_credentials(&service.id).await;
        store_oauth_client(state, &guard, service, client, now).await?;
    }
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

async fn prepare_oauth_client(
    state: &AppState,
    service: &Service,
    client: OAuthClientBody,
    existing_client: Option<&OAuth21ClientSecretPayload>,
) -> ApiResult<OAuth21ClientSecretPayload> {
    if service.auth_mode != AuthMode::Oauth21 {
        return Err(ApiError::validation(
            "oauth_client is only supported for auth_mode = oauth21",
        ));
    }
    let client_id = client.client_id.trim().to_owned();
    if client_id.is_empty() {
        return Err(ApiError::validation("oauth_client.client_id is required"));
    }
    let scopes = static_client_scopes(&client.scopes)?;
    let basic_auth = parse_oauth_token_auth_method(client.token_auth_method.as_deref())?;
    let explicit_authorize = match client.authorize_url.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            Some(validate_oauth_url("oauth_client.authorize_url", raw)?)
        }
        _ => None,
    };
    let explicit_token = match client.token_url.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Some(validate_oauth_url("oauth_client.token_url", raw)?),
        _ => None,
    };
    let explicit_issuer = match client.issuer.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Some(validate_oauth_url("oauth_client.issuer", raw)?),
        _ => None,
    };
    let (authorization_endpoint, token_endpoint, issuer) =
        match (explicit_authorize, explicit_token) {
            (Some(authorize), Some(token)) => (authorize, token, explicit_issuer),
            (authorize_opt, token_opt) => {
                let upstream = service.upstream_url.as_deref().ok_or_else(|| {
                    ApiError::validation("upstream_url is required for OAuth discovery")
                })?;
                let metadata = state
                    .oauth
                    .discover_metadata(upstream, &service_egress_policy(service)?)
                    .await?;
                (
                    authorize_opt.unwrap_or(metadata.authorization_endpoint.clone()),
                    token_opt.unwrap_or(metadata.token_endpoint.clone()),
                    explicit_issuer.or(Some(metadata.issuer.clone())),
                )
            }
        };
    let client_secret = match client.client_secret.filter(|s| !s.is_empty()) {
        Some(secret) => Some(secret),
        None if client.preserve_client_secret => {
            let Some(prev) = existing_client else {
                return Err(ApiError::validation(
                    "Cannot preserve client_secret without an existing static OAuth client on the same upstream",
                ));
            };
            if prev.client_id != client_id || prev.token_endpoint != token_endpoint {
                return Err(ApiError::validation(
                    "Cannot preserve existing client_secret when client_id or token_url changes; provide a new client_secret or omit preserve_client_secret",
                ));
            }
            prev.client_secret.clone()
        }
        None => None,
    };
    if basic_auth && client_secret.is_none() {
        return Err(ApiError::validation(
            "oauth_client.token_auth_method 'basic' requires client_secret",
        ));
    }
    Ok(OAuth21ClientSecretPayload {
        client_id,
        client_secret,
        authorization_endpoint,
        token_endpoint,
        issuer,
        scopes,
        basic_auth,
    })
}

async fn store_oauth_client(
    state: &AppState,
    guard: &ServiceCredentialGuard,
    service: &Service,
    client: OAuthClientBody,
    now: i64,
) -> ApiResult<()> {
    let payload = prepare_oauth_client(state, service, client, None).await?;
    state
        .oauth
        .store_credential_locked(
            guard,
            service,
            CredentialKind::Oauth21Client,
            &payload,
            None,
            now,
        )
        .await?;
    Ok(())
}

/// Applies partial `proxy_config` updates onto an existing `HttpServiceConfig`.
fn merge_http_config(
    existing: HttpServiceConfig,
    patch: ProxyConfigBody,
) -> ApiResult<HttpServiceConfig> {
    let allow_cidrs = match patch.allowed_cidrs.or(patch.allow_cidrs) {
        Some(list) => clean_cidrs(list)?,
        None => existing.allow_cidrs,
    };
    let allowed_hosts = match patch.allowed_hosts {
        Some(list) => {
            let cleaned: Vec<String> = list
                .into_iter()
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty())
                .collect();
            if cleaned.len() > 64
                || cleaned
                    .iter()
                    .any(|h| !mast_broker::is_valid_allowed_host_pattern(h))
            {
                return Err(ApiError::validation(
                    "proxy_config.allowed_hosts entries must be valid hostnames, IPs, or *.domain.tld wildcards",
                ));
            }
            cleaned
        }
        None => existing.allowed_hosts,
    };
    let inject_header = match patch.inject_header {
        Some(raw) => {
            let cleaned = clean_opt(Some(raw)).map(|h| h.to_ascii_lowercase());
            if cleaned
                .as_deref()
                .is_some_and(|h| http::HeaderName::from_bytes(h.as_bytes()).is_err())
            {
                return Err(ApiError::validation("inject header name is invalid"));
            }
            cleaned
        }
        None => existing.inject_header,
    };
    let inject_prefix = match patch.header_prefix.or(patch.inject_prefix) {
        Some(value) => {
            if value.len() > 256 || value.chars().any(char::is_control) {
                return Err(ApiError::validation("inject prefix/suffix is invalid"));
            }
            (!value.is_empty()).then_some(value)
        }
        None => existing.inject_prefix,
    };
    let inject_suffix = match patch.inject_suffix {
        Some(value) => {
            if value.len() > 256 || value.chars().any(char::is_control) {
                return Err(ApiError::validation("inject prefix/suffix is invalid"));
            }
            (!value.is_empty()).then_some(value)
        }
        None => existing.inject_suffix,
    };
    let cookie_name = match patch.cookie_name {
        Some(raw) => clean_opt(Some(raw)),
        None => existing.cookie_name,
    };
    let placeholder = match patch.placeholder {
        Some(raw) => {
            let cleaned = clean_opt(Some(raw));
            if cleaned.as_ref().is_some_and(|p| p.len() > 256) {
                return Err(ApiError::validation(
                    "proxy_config.placeholder must be 1-256 characters",
                ));
            }
            cleaned
        }
        None => existing.placeholder,
    };
    let path_prefix = match patch.path_prefix {
        Some(raw) => validate_path_prefix(Some(raw))?,
        None => existing.path_prefix,
    };
    Ok(HttpServiceConfig {
        allowed_hosts,
        path_prefix,
        inject_header,
        inject_prefix,
        inject_suffix,
        cookie_name,
        placeholder,
        allow_cidrs,
        allow_loopback: patch.allow_loopback.unwrap_or(existing.allow_loopback),
        allow_break_glass_checkout: existing.allow_break_glass_checkout,
        allow_set_cookie: patch.allow_set_cookie.unwrap_or(existing.allow_set_cookie),
    })
}

pub async fn get(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let (vault, service) = member_service(&state, &auth, &id).await?;
    Ok(Json(
        json!({ "service": service_dto(&state, &vault, &service).await? }),
    ))
}

#[derive(Deserialize)]
pub struct PatchBody {
    display_name: Option<String>,
    upstream_url: Option<String>,
    mcp_transport: Option<String>,
    audit_redaction_mode: Option<String>,
    enabled: Option<bool>,
    proxy_config: Option<ProxyConfigBody>,
    oauth_client: Option<OAuthClientBody>,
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
    let guard = state.oauth.lock_service_credentials(&service.id).await;
    let (vault, mut service) = editable_service(&state, &auth, &id).await?;
    // The Admin opened private addresses for these endpoints, not for any an editor picks.
    // Judged by the saved settings, before this request changes or contacts anything.
    let endpoints_locked = auth.user.role != UserRole::Admin
        && service_egress_policy(&service).map_or(true, |policy| policy.has_overrides());
    if endpoints_locked && let Some(client) = &body.oauth_client {
        let saved = state
            .oauth
            .read_oauth_client_locked(&guard, &service)
            .await?;
        require_egress_admin(
            &auth,
            !saved.is_some_and(|saved| client.keeps_endpoints(&saved)),
        )?;
    }
    if let Some(name) = body.display_name {
        if name.trim().is_empty() {
            return Err(ApiError::validation("display_name cannot be empty"));
        }
        service.display_name = name.trim().to_owned();
    }
    let mut url_changed = false;
    if let Some(url) = body.upstream_url {
        let parsed = parse_upstream_url(&url)?;
        require_loopback_admin(&auth, Some(&parsed))?;
        if service.upstream_url.as_deref() != Some(parsed.as_str()) {
            require_egress_admin(&auth, endpoints_locked)?;
            url_changed = true;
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
    let proxy_config_updated = body.proxy_config.is_some();
    let mut hosts_widened = false;
    if let Some(proxy_patch) = body.proxy_config {
        if service.service_kind == ServiceKind::McpRemote {
            let merged = McpEgressConfig::from_service(&service)?.merge(proxy_patch)?;
            require_egress_admin(&auth, merged.has_overrides())?;
            service.config_json =
                serde_json::to_string(&merged).map_err(|_| ApiError::internal())?;
        } else {
            if service.service_kind != ServiceKind::HttpUpstream {
                return Err(ApiError::validation(
                    "proxy_config is only supported for http_upstream and mcp_remote services",
                ));
            }
            let existing: HttpServiceConfig =
                serde_json::from_str(&service.config_json).unwrap_or_default();
            let prev_hosts: std::collections::HashSet<String> = if existing.allowed_hosts.is_empty()
            {
                service
                    .upstream_url
                    .as_deref()
                    .and_then(|u| Url::parse(u).ok())
                    .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
                    .into_iter()
                    .collect()
            } else {
                existing
                    .allowed_hosts
                    .iter()
                    .map(|h| h.trim().to_ascii_lowercase())
                    .collect()
            };
            let merged = merge_http_config(existing, proxy_patch)?;
            require_egress_admin(
                &auth,
                !merged.allow_cidrs.is_empty() || merged.allow_loopback,
            )?;
            let next_hosts: Vec<String> = if merged.allowed_hosts.is_empty() {
                service
                    .upstream_url
                    .as_deref()
                    .and_then(|u| Url::parse(u).ok())
                    .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
                    .into_iter()
                    .collect()
            } else {
                merged
                    .allowed_hosts
                    .iter()
                    .map(|h| h.trim().to_ascii_lowercase())
                    .collect()
            };
            // Expanding allowed_hosts adds new egress targets; invalidate pre-existing
            // access/refresh tokens or static secrets so they cannot be redirected to newly
            // added hosts (while preserving any static OAuth client registration unless the
            // upstream URL itself changed).
            if next_hosts.iter().any(|h| !prev_hosts.contains(h)) {
                hosts_widened = true;
            }
            service.config_json =
                serde_json::to_string(&merged).map_err(|_| ApiError::internal())?;
        }
    }
    let now = now_ms();
    let replacement_credential = match body.oauth_client {
        Some(client) => {
            state.keyring.get(&vault.id)?;
            let existing_client = if !url_changed
                && client.preserve_client_secret
                && client.client_secret.as_deref().is_none_or(str::is_empty)
            {
                state
                    .oauth
                    .read_oauth_client_locked(&guard, &service)
                    .await?
            } else {
                None
            };
            let payload =
                prepare_oauth_client(&state, &service, client, existing_client.as_ref()).await?;
            Some(state.oauth.seal_credential_locked(
                &guard,
                &service,
                CredentialKind::Oauth21Client,
                &payload,
                None,
                now,
            )?)
        }
        None => None,
    };
    let oauth_client_updated = replacement_credential.is_some();
    let invalidation = if url_changed {
        CredentialInvalidation::All
    } else if hosts_widened || oauth_client_updated {
        CredentialInvalidation::TokensOnly
    } else {
        CredentialInvalidation::None
    };
    let endpoint_changed = invalidation != CredentialInvalidation::None;
    service.updated_at = now;
    if endpoint_changed {
        service.discovered_tools_json = None;
        service.tools_synced_at = None;
    }
    state
        .store
        .apply_service_patch(ServicePatch {
            service: service.clone(),
            invalidation,
            clear_oauth_flows: endpoint_changed,
            expire_approvals_and_leases: url_changed || hosts_widened,
            clear_discovered_tools: endpoint_changed,
            replacement_credential,
        })
        .await?;
    audit_user(
        &*state.store,
        &auth.user.id,
        "service.updated",
        AuditDecision::Info,
        if endpoint_changed {
            "service endpoint or OAuth client changed; bound credentials invalidated"
        } else {
            "service updated"
        },
        Some(&vault.id),
        Some(&service.id),
        json!({
            "enabled": service.enabled,
            "credentials_invalidated": endpoint_changed,
            "proxy_config_updated": proxy_config_updated,
            "oauth_client_updated": oauth_client_updated,
        }),
    )
    .await?;
    Ok(Json(
        json!({ "service": service_dto(&state, &vault, &service).await? }),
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
    #[serde(default, deserialize_with = "present_scopes")]
    scopes: Option<Vec<String>>,
    #[serde(default)]
    prefer_dcr: bool,
}

/// Refuses an explicit `null`, which would otherwise look like an omitted field and select
/// the default scopes.
fn present_scopes<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::deserialize(deserializer).map(Some)
}

/// Scopes to offer in the scope picker. Saves nothing. `sensitive_scopes` is guidance for the
/// User: neither this endpoint nor the picker limits what an Agent may do.
pub async fn oauth_metadata(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let (_, service) = editable_service(&state, &auth, &id).await?;
    if service.auth_mode != AuthMode::Oauth21 {
        return Err(ApiError::validation(
            "OAuth metadata is only available for auth_mode = oauth21",
        ));
    }
    let options = state.oauth.scope_options(&service).await?;
    let sensitive: Vec<&String> = options
        .supported
        .iter()
        .filter(|scope| mast_policy::is_sensitive_scope(scope))
        .collect();
    let mut body = json!({
        "scopes_supported": options.supported,
        "configured_scopes": options.configured,
        "configured_scopes_truncated": options.configured_truncated,
        "sensitive_scopes": sensitive,
    });
    if let Some(reason) = options.discovery_error {
        body["discovery_error"] = json!(reason);
    }
    Ok(Json(body))
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d == "localhost",
        None => false,
    }
}

/// Stricter than [`is_loopback`], which also decides where plain HTTP is acceptable: covers
/// IPv4 loopback written inside an IPv6 address and every name RFC 6761 maps to loopback.
fn require_loopback_admin(auth: &AuthUser, upstream_url: Option<&str>) -> ApiResult<()> {
    let Some(url) = upstream_url.and_then(|raw| Url::parse(raw).ok()) else {
        return Ok(());
    };
    let loopback = is_loopback(&url)
        || match url.host() {
            Some(url::Host::Ipv6(ip)) => embedded_ipv4(ip).iter().any(|ip| ip.is_loopback()),
            Some(url::Host::Domain(d)) => {
                let d = d.trim_end_matches('.');
                d == "localhost" || d.ends_with(".localhost")
            }
            _ => false,
        };
    if loopback && auth.user.role != UserRole::Admin {
        return Err(ApiError::forbidden(
            "Loopback upstream URLs require an administrator",
        ));
    }
    Ok(())
}

pub async fn oauth_start(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<OAuthStartBody>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let (_, service) = editable_service(&state, &auth, &id).await?;
    // Omitting `scopes` asks for the default, which can be everything. An empty choice must not.
    if body.scopes.as_ref().is_some_and(Vec::is_empty) {
        return Err(ApiError::validation(
            "scopes must name at least one scope; omit it for the provider default",
        ));
    }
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
            OAuthFlowOptions {
                callback_mode: mode,
                public_base_url: &state.public_base_url,
                custom_redirect_uri: custom.as_deref(),
                scopes: body.scopes.as_deref().unwrap_or_default(),
                prefer_dcr: body.prefer_dcr,
            },
        )
        .await?;
    Ok(Json(json!({
        "state": started.state,
        "authorize_url": started.authorize_url,
        "redirect_uri": started.redirect_uri,
        "callback_mode": body.callback_mode,
        "registration_method": started.registration_method,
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

/// `GET /oauth/client-metadata.json`: the document that identifies MAST to upstream
/// authorization servers. Public by design, and absent where none could fetch it.
pub async fn oauth_client_metadata(State(state): State<AppState>) -> Response {
    match ClientMetadataDocument::new(&state.public_base_url) {
        Some(document) => (
            [(http::header::CACHE_CONTROL, "public, max-age=3600")],
            Json(document),
        )
            .into_response(),
        None => ApiError::not_found("Client metadata document not found").into_response(),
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
        "service": service_dto(&state, &vault, &service).await?,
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
    let before = discovered_tools(&service);
    let tools = state.gateway.sync_service_tools(&service, now_ms()).await?;
    let changes = catalog_changes(&before, &tools);
    audit_user(
        &*state.store,
        &auth.user.id,
        "service.tools_synced",
        AuditDecision::Info,
        "upstream tool catalog synced",
        Some(&vault.id),
        Some(&service.id),
        json!({ "tool_count": tools.len(), "changes": changes }),
    )
    .await?;
    let service = state
        .store
        .get_service_by_id(&service.id)
        .await?
        .ok_or_else(|| ApiError::not_found("Service not found"))?;
    Ok(Json(json!({
        "service": service_dto(&state, &vault, &service).await?,
        "tools": tools.iter().map(tool_dto).collect::<Vec<_>>(),
        "changes": changes,
    })))
}

/// Names of tools a sync added, removed, or changed (description, schema or annotations). A
/// rule for a changed tool still applies, so this is the only record that it now does
/// something else. Each list is cut at 200 names; `truncated` says so.
fn catalog_changes(before: &[DiscoveredTool], after: &[DiscoveredTool]) -> Value {
    const MAX_NAMES: usize = 200;
    fn by_name(tools: &[DiscoveredTool]) -> HashMap<&str, &DiscoveredTool> {
        tools.iter().map(|t| (t.name.as_str(), t)).collect()
    }
    let (old, new) = (by_name(before), by_name(after));
    let mut truncated = false;
    let mut names = |tools: &[DiscoveredTool], keep: &dyn Fn(&DiscoveredTool) -> bool| {
        let mut names: Vec<_> = tools
            .iter()
            .filter(|tool| keep(tool))
            .map(|tool| tool.name.clone())
            .collect();
        truncated |= names.len() > MAX_NAMES;
        names.truncate(MAX_NAMES);
        names
    };
    let added = names(after, &|tool| !old.contains_key(tool.name.as_str()));
    let removed = names(before, &|tool| !new.contains_key(tool.name.as_str()));
    let changed = names(after, &|tool| {
        old.get(tool.name.as_str())
            .is_some_and(|previous| *previous != tool)
    });
    json!({ "added": added, "removed": removed, "changed": changed, "truncated": truncated })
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
    let mut out = json!({ "service": service_dto(&state, &vault, &service).await? });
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
