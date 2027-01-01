//! Services, upstream Credentials, OAuth 2.1 enrollment, and tool catalog sync.

use std::collections::{BTreeMap, HashMap};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use http::StatusCode;
use mast_access::credential::CredentialGuard;
use mast_broker::GenericLoginPayload;
use mast_core::*;
use mast_mcp::{ClientMetadataDocument, OAuthCallbackMode, OAuthFlowOptions, StaticSecretPayload};
use mast_store::{OAuthFlowRepo, ServiceRepo, UserRepo};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use super::{
    ApiJson, editable_service, member_service, require_vault_editor, require_vault_member,
};
use crate::auth::{AuthUser, require_step_up};
use crate::dto::{discovered_tools, service_dto, tool_dto};
use crate::error::{ApiError, ApiResult};
use crate::service_config::{
    self, InjectionDefaults, ProxyConfigBody, is_loopback, parse_upstream_url,
};
use crate::service_edit::{self, EditBody, EditImpact};
use crate::state::AppState;
use crate::static_oauth_client::OAuthClientBody;
use crate::vault_keys::validate_slug;

pub async fn list(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(vault_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let (vault, _) = require_vault_member(&state, &auth, &vault_id).await?;
    let mut services = Vec::new();
    for service in state.store.list_services_for_vault(&vault.id).await? {
        services.push(service_dto(&state, &auth.user.id, &vault, &service).await?);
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

pub async fn create(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(vault_id): Path<String>,
    ApiJson(body): ApiJson<CreateBody>,
) -> ApiResult<Response> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let vault = require_vault_editor(&state, &auth, &vault_id).await?;
    if let Some(client) = &body.oauth_client {
        client.require_savable()?;
    }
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
                .is_some_and(ProxyConfigBody::names_header);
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
    let config_json = service_config::initial(
        &auth,
        service_kind,
        upstream_url.as_deref(),
        body.proxy_config,
        InjectionDefaults {
            static_header,
            allow_break_glass_checkout: allow_break_glass,
        },
    )?;

    let now = now_ms();
    let mut service = Service {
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
    let (ssh_ca_public_key, oauth_fingerprint) = match stored {
        Ok(res) => res,
        Err(error) => {
            let _ = state.store.delete_service(&service.id).await;
            return Err(error);
        }
    };
    if let Some(fp) = oauth_fingerprint {
        if let Err(error) = service_config::set_oauth_client_fingerprint(&mut service, Some(fp)) {
            let _ = state.store.delete_service(&service.id).await;
            return Err(error);
        }
        if let Err(error) = state.store.update_service(&service).await {
            let _ = state.store.delete_service(&service.id).await;
            return Err(error.into());
        }
    }
    state
        .audit(AuditRecord::ServiceCreated {
            actor: &auth.user.id,
            service: &service,
            ssh_ca_generated: ssh_ca_public_key.is_some(),
        })
        .await?;
    let dto = service_dto(&state, &auth.user.id, &vault, &service).await?;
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

/// Stores the initial Credentials; returns `(ssh_ca_public_key, oauth_client_fingerprint)`.
async fn store_initial_credentials(
    state: &AppState,
    service: &Service,
    creds: InitialCredentials,
) -> ApiResult<(Option<String>, Option<String>)> {
    let now = now_ms();
    let guard = state.credentials.lock(&service.id).await;
    if let Some(secret) = creds.static_secret {
        store_static_secret(state, &guard, service, secret, now).await?;
    }
    if let Some(login) = creds.generic_login {
        let payload = login.into_payload(creds.allow_break_glass)?;
        state
            .secret_broker
            .store_generic_login(&guard, service, &payload, now)
            .await?;
    }
    let oauth_fingerprint = if let Some(client) = creds.oauth_client {
        Some(store_oauth_client(state, &guard, service, client, now).await?)
    } else {
        None
    };
    let ssh_ca = if creds.generate_ssh_ca {
        Some(
            state
                .ssh_broker
                .generate_and_store_ca(&guard, service, now)
                .await?,
        )
    } else {
        None
    };
    Ok((ssh_ca, oauth_fingerprint))
}

async fn store_static_secret(
    state: &AppState,
    guard: &CredentialGuard,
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
                .credentials
                .store(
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
                    guard,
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
    guard: &CredentialGuard,
    service: &Service,
    client: OAuthClientBody,
    now: i64,
) -> ApiResult<String> {
    let payload = client.check(service, None)?.resolve(state, service).await?;
    let fingerprint = oauth_client_identity_fingerprint(
        &payload.client_id,
        &payload.authorization_endpoint,
        &payload.token_endpoint,
        payload.issuer.as_deref(),
        &payload.scopes,
        payload.basic_auth,
        payload
            .client_secret
            .as_deref()
            .is_some_and(|s| !s.is_empty()),
    );
    state
        .credentials
        .store(
            guard,
            service,
            CredentialKind::Oauth21Client,
            &payload,
            None,
            now,
        )
        .await?;
    Ok(fingerprint)
}

pub async fn get(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let (vault, service) = member_service(&state, &auth, &id).await?;
    Ok(Json(
        json!({ "service": service_dto(&state, &auth.user.id, &vault, &service).await? }),
    ))
}

pub async fn patch(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<EditBody>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    // Authorize first so strangers cannot hold the lock, then re-read under it.
    let (_, service) = editable_service(&state, &auth, &id).await?;
    body.require_savable()?;
    let guard = state.credentials.lock(&service.id).await;
    let (vault, service) = editable_service(&state, &auth, &id).await?;
    let snapshot = service_edit::snapshot(&state, &service.id).await?;
    let plan = service_edit::plan(&state, &auth, snapshot, body)?;
    let service = plan.save(&state, &auth, &guard).await?;
    Ok(Json(
        json!({ "service": service_dto(&state, &auth.user.id, &vault, &service).await? }),
    ))
}

/// What [`patch`] would do with the same body. Read-only, so it needs no step-up.
pub async fn edit_preview(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<EditBody>,
) -> ApiResult<Json<EditImpact>> {
    let (_, service) = editable_service(&state, &auth, &id).await?;
    let snapshot = service_edit::snapshot(&state, &service.id).await?;
    let plan = service_edit::plan(&state, &auth, snapshot, body)?;
    Ok(Json(plan.impact(&state)?))
}

pub async fn delete(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let (_, service) = editable_service(&state, &auth, &id).await?;
    state.store.delete_service(&service.id).await?;
    state
        .audit(AuditRecord::ServiceDeleted {
            actor: &auth.user.id,
            service: &service,
        })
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
    state
        .audit(AuditRecord::ServiceOAuthConnected {
            actor: &auth.user.id,
            service: &service,
            credential: &completed.credential_id,
            tools_discovered: tools,
            via: OAuthCallback::PasteRedirect,
        })
        .await?;
    let service = state
        .store
        .get_service_by_id(&service.id)
        .await?
        .ok_or_else(|| ApiError::not_found("Service not found"))?;
    Ok(Json(json!({
        "service": service_dto(&state, &auth.user.id, &vault, &service).await?,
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
    let _ = state
        .audit(AuditRecord::ServiceOAuthConnected {
            actor,
            service: &completed.service,
            credential: &completed.credential_id,
            tools_discovered: tools,
            via: OAuthCallback::Server,
        })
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
    state
        .audit(AuditRecord::ServiceToolsSynced {
            actor: &auth.user.id,
            service: &service,
            tool_count: tools.len(),
            changes: &changes,
        })
        .await?;
    let service = state
        .store
        .get_service_by_id(&service.id)
        .await?
        .ok_or_else(|| ApiError::not_found("Service not found"))?;
    Ok(Json(json!({
        "service": service_dto(&state, &auth.user.id, &vault, &service).await?,
        "tools": tools.iter().map(tool_dto).collect::<Vec<_>>(),
        "changes": changes,
    })))
}

/// Names of tools a sync added, removed, or changed (description, schema or annotations). A
/// rule for a changed tool still applies, so this is the only record that it now does
/// something else. Each list is cut at 200 names; `truncated` says so.
fn catalog_changes(before: &[DiscoveredTool], after: &[DiscoveredTool]) -> CatalogChanges {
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
    CatalogChanges {
        added,
        removed,
        changed,
        truncated,
    }
}

#[derive(Deserialize)]
pub struct RotateBody {
    static_secret: Option<StaticSecretBody>,
    generic_login: Option<GenericLoginBody>,
    #[serde(default)]
    generate_ssh_ca: bool,
    /// Optional [`service_revision`] guard: refuses with `409 conflict` if the Service changed.
    expected_service_revision: Option<String>,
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
    let guard = state.credentials.lock(&requested.id).await;
    let (vault, mut service) = editable_service(&state, &auth, &id).await?;
    if body
        .expected_service_revision
        .as_deref()
        .is_some_and(|expected| expected != service_revision(&service))
    {
        return Err(ApiError::conflict(
            "Service changed since this credential rotation was prepared; review it and retry",
        ));
    }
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
        rotated.push(RotatedCredential::StaticSecret);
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
            .store_generic_login(&guard, &service, &payload, now)
            .await?;
        rotated.push(RotatedCredential::GenericLogin);
    }
    let ssh_ca_public_key = if body.generate_ssh_ca {
        rotated.push(RotatedCredential::SshCa);
        Some(
            state
                .ssh_broker
                .generate_and_store_ca(&guard, &service, now)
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
    state
        .audit(AuditRecord::CredentialRotated {
            actor: &auth.user.id,
            service: &service,
            rotated: &rotated,
        })
        .await?;
    let mut out = json!({ "service": service_dto(&state, &auth.user.id, &vault, &service).await? });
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
