//! Services, upstream Credentials, OAuth 2.1 enrollment, and tool catalog sync.

use std::collections::{BTreeMap, HashMap};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use http::StatusCode;
use mast_access::credential::CredentialGuard;
use mast_broker::{GenericLoginPayload, SshCaSecretPayload};
use mast_core::*;
use mast_mcp::{
    ClientMetadataDocument, OAuth21ClientSecretPayload, OAuthCallbackMode, OAuthFlowOptions,
    StaticSecretPayload, service_egress_policy,
};
use mast_store::{CredentialRotation, NewService, OAuthFlowRepo, ServiceRepo, UserRepo};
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
    self, InjectionDefaults, ProxyConfigBody, is_loopback, parse_upstream_url, reaches_loopback,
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
    let allow_break_glass = body
        .generic_login
        .as_ref()
        .and_then(|g| g.allow_break_glass_checkout)
        .unwrap_or(false);
    let generic_login = body
        .generic_login
        .map(|login| login.into_payload(allow_break_glass))
        .transpose()?;
    let credentials = CheckedCredentials::check(
        service_kind,
        auth_mode,
        body.static_secret,
        generic_login,
        body.generate_ssh_ca,
    )?;
    if needs_credential && !state.is_vault_unlocked(&vault) {
        return Err(ApiError::vault_locked(
            "Unlock the vault before storing credentials",
        ));
    }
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
    // Discovery can take long, so it is done before anything is locked or written.
    let oauth_client = match body.oauth_client {
        Some(client) => Some(
            client
                .check(&service, None)?
                .resolve(&state, &service)
                .await?,
        ),
        None => None,
    };
    if let Some(client) = &oauth_client {
        let fingerprint = oauth_client_fingerprint(client);
        service_config::set_oauth_client_fingerprint(&mut service, Some(fingerprint))?;
    }
    let guard = state.credentials.lock(&service.id).await;
    let SealedCredentials {
        mut credentials,
        ssh_ca_public_key,
    } = credentials.seal(&state, &guard, &service, now)?;
    if let Some(client) = &oauth_client {
        let kind = CredentialKind::Oauth21Client;
        credentials.push(
            state
                .credentials
                .seal(&guard, &service, kind, client, None, now)?,
        );
    }
    let requires_admin = reaches_loopback(service.upstream_url.as_deref())
        || service_egress_policy(&service).map_or(true, |policy| policy.has_overrides());
    state
        .store
        .create_service_with_credentials(NewService {
            actor: auth.user.id.clone(),
            requires_admin,
            service: service.clone(),
            credentials,
        })
        .await?;
    let dto = service_dto(&state, &auth.user.id, &vault, &service).await?;
    let mut out = json!({ "service": dto });
    if let Some(key) = ssh_ca_public_key {
        out["ssh_ca_public_key"] = Value::String(key);
    }
    Ok((StatusCode::CREATED, Json(out)).into_response())
}

/// Credentials of one request that fit the Service they are for. Nothing is written until all of
/// them are checked and sealed.
struct CheckedCredentials {
    static_secret: Option<CheckedStaticSecret>,
    generic_login: Option<GenericLoginPayload>,
    generate_ssh_ca: bool,
}

/// The MCP gateway and the HTTP broker each have their own form of it.
enum CheckedStaticSecret {
    Mcp(StaticSecretPayload),
    Http(mast_broker::StaticSecretPayload),
}

struct SealedCredentials {
    credentials: Vec<Credential>,
    /// Of the SSH CA, if one was generated.
    ssh_ca_public_key: Option<String>,
}

impl CheckedCredentials {
    fn check(
        service_kind: ServiceKind,
        auth_mode: AuthMode,
        static_secret: Option<StaticSecretBody>,
        generic_login: Option<GenericLoginPayload>,
        generate_ssh_ca: bool,
    ) -> ApiResult<Self> {
        if generate_ssh_ca && service_kind != ServiceKind::SshTarget {
            return Err(ApiError::validation(
                "generate_ssh_ca is only supported for ssh_target services",
            ));
        }
        if generic_login.is_some()
            && !matches!(
                service_kind,
                ServiceKind::GenericSecret | ServiceKind::HttpUpstream
            )
        {
            return Err(ApiError::validation(
                "generic_login is only supported for generic_secret and http_upstream services",
            ));
        }
        Ok(Self {
            static_secret: static_secret
                .map(|secret| check_static_secret(service_kind, auth_mode, secret))
                .transpose()?,
            generic_login,
            generate_ssh_ca,
        })
    }

    fn seal(
        self,
        state: &AppState,
        guard: &CredentialGuard,
        service: &Service,
        now: i64,
    ) -> ApiResult<SealedCredentials> {
        let slots = &state.credentials;
        let mut credentials = Vec::new();
        if let Some(secret) = &self.static_secret {
            let kind = CredentialKind::StaticSecret;
            credentials.push(match secret {
                CheckedStaticSecret::Mcp(payload) => {
                    slots.seal(guard, service, kind, payload, None, now)?
                }
                CheckedStaticSecret::Http(payload) => {
                    slots.seal(guard, service, kind, payload, None, now)?
                }
            });
        }
        if let Some(login) = &self.generic_login {
            let kind = CredentialKind::GenericLogin;
            credentials.push(slots.seal(guard, service, kind, login, None, now)?);
        }
        let mut ssh_ca_public_key = None;
        if self.generate_ssh_ca {
            let ca = SshCaSecretPayload::generate()?;
            let kind = CredentialKind::SshCaKey;
            credentials.push(slots.seal(guard, service, kind, &ca, None, now)?);
            ssh_ca_public_key = Some(ca.public_key_openssh.clone());
        }
        Ok(SealedCredentials {
            credentials,
            ssh_ca_public_key,
        })
    }
}

fn check_static_secret(
    service_kind: ServiceKind,
    auth_mode: AuthMode,
    secret: StaticSecretBody,
) -> ApiResult<CheckedStaticSecret> {
    if secret.value.is_empty() {
        return Err(ApiError::validation("static_secret.value is required"));
    }
    let header_name = secret
        .header_name
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty());
    if let Some(header) = &header_name
        && http::HeaderName::from_bytes(header.as_bytes()).is_err()
    {
        return Err(ApiError::validation("static_secret.header_name is invalid"));
    }
    let cookie_value = secret.cookie_value.filter(|c| !c.is_empty());
    if let Some(cookie) = &cookie_value {
        if service_kind != ServiceKind::HttpUpstream {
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
    match (service_kind, auth_mode) {
        (ServiceKind::McpRemote, AuthMode::StaticHeader) if header_name.is_none() => Err(
            ApiError::validation("static_secret.header_name is required for static_header"),
        ),
        (ServiceKind::McpRemote, AuthMode::StaticBearer | AuthMode::StaticHeader) => {
            Ok(CheckedStaticSecret::Mcp(StaticSecretPayload {
                header_name,
                value: secret.value,
            }))
        }
        (
            ServiceKind::HttpUpstream,
            AuthMode::StaticBearer | AuthMode::StaticHeader | AuthMode::None,
        ) => Ok(CheckedStaticSecret::Http(
            mast_broker::StaticSecretPayload {
                header_name,
                value: secret.value,
                cookie_value,
            },
        )),
        _ => Err(ApiError::validation(
            "static_secret is not supported for this service",
        )),
    }
}

/// What [`service_revision`] covers of a static OAuth client.
pub(crate) fn oauth_client_fingerprint(client: &OAuth21ClientSecretPayload) -> String {
    oauth_client_identity_fingerprint(
        &client.client_id,
        &client.authorization_endpoint,
        &client.token_endpoint,
        client.issuer.as_deref(),
        &client.scopes,
        client.basic_auth,
        client
            .client_secret
            .as_deref()
            .is_some_and(|s| !s.is_empty()),
    )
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
    state
        .store
        .delete_service_with_audit(&service.id, &auth.user.id, now_ms())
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
    // Not atomic yet: `OAuthConnections` has stored the Credential, and this needs the tool count.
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
    // Not atomic yet, as in `oauth_paste_redirect`.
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
    // Not atomic yet: `McpGateway` has stored the catalog.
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
    let (vault, service) = editable_service(&state, &auth, &id).await?;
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
    // Everything is checked before anything is sealed or written, so that a refused request
    // never replaces half of the Credentials.
    let stored_config = serde_json::from_str::<Value>(&service.config_json)
        .ok()
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    let mut config = stored_config.clone();
    if service.service_kind == ServiceKind::HttpUpstream
        && let Some(header) = body
            .static_secret
            .as_ref()
            .and_then(|secret| secret.header_name.as_deref())
            .map(str::trim)
            .filter(|h| !h.is_empty())
    {
        config["inject_header"] = Value::String(header.to_ascii_lowercase());
    }
    let generic_login = match body.generic_login {
        Some(login) => {
            // An omitted opt-in keeps the Service's current checkout setting.
            if let Some(allow) = login.allow_break_glass_checkout {
                config["allow_break_glass_checkout"] = Value::Bool(allow);
            }
            let allow = config["allow_break_glass_checkout"]
                .as_bool()
                .unwrap_or(false);
            Some(login.into_payload(allow)?)
        }
        None => None,
    };
    let credentials = CheckedCredentials::check(
        service.service_kind,
        service.auth_mode,
        body.static_secret,
        generic_login,
        body.generate_ssh_ca,
    )?;
    if !state.is_vault_unlocked(&vault) {
        return Err(ApiError::vault_locked(
            "Unlock the vault before storing credentials",
        ));
    }
    let now = now_ms();
    let SealedCredentials {
        credentials,
        ssh_ca_public_key,
    } = credentials.seal(&state, &guard, &service, now)?;
    let service = state
        .store
        .rotate_credentials(CredentialRotation {
            actor: auth.user.id.clone(),
            expected_service_revision: body.expected_service_revision,
            service,
            config_json: (config != stored_config).then(|| config.to_string()),
            credentials,
            now_ms: now,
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
