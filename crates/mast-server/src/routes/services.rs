//! Services, upstream Credentials, OAuth 2.1 enrollment, and tool catalog sync.

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use http::StatusCode;
use mast_core::*;
use mast_mcp::{OAuth21ClientSecretPayload, OAuthCallbackMode, StaticSecretPayload};
use mast_store::{CredentialRepo, OAuthFlowRepo, ServiceRepo, UserRepo};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use super::{ApiJson, owned_service, owned_vault};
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
    let vault = owned_vault(&state, &auth, &vault_id).await?;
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
    let vault = owned_vault(&state, &auth, &vault_id).await?;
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
        .map(parse_upstream_url)
        .transpose()?;
    let mcp_transport = match (service_kind, body.mcp_transport.as_deref()) {
        (ServiceKind::McpRemote, None) => Some(McpTransport::Auto),
        (_, None) => None,
        (_, Some(raw)) => Some(
            McpTransport::parse(raw)
                .ok_or_else(|| ApiError::validation("unsupported mcp_transport"))?,
        ),
    };
    if service_kind == ServiceKind::McpRemote && upstream_url.is_none() {
        return Err(ApiError::validation(
            "mcp_remote services require upstream_url",
        ));
    }
    match auth_mode {
        AuthMode::StaticBearer | AuthMode::StaticHeader => {
            let secret = body
                .static_secret
                .as_ref()
                .filter(|s| !s.value.is_empty())
                .ok_or_else(|| {
                    ApiError::validation("static_secret.value is required for static auth")
                })?;
            if auth_mode == AuthMode::StaticHeader
                && secret
                    .header_name
                    .as_deref()
                    .is_none_or(|h| h.trim().is_empty())
            {
                return Err(ApiError::validation(
                    "static_secret.header_name is required for static_header",
                ));
            }
        }
        AuthMode::Oauth21 | AuthMode::None => {}
        _ => {
            return Err(ApiError::validation(
                "auth_mode is not supported for this service yet",
            ));
        }
    }
    let needs_credential = body.static_secret.is_some() || body.oauth_client.is_some();
    if needs_credential && !state.is_vault_unlocked(&vault) {
        return Err(ApiError::vault_locked(
            "Unlock the vault before storing credentials",
        ));
    }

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
        config_json: "{}".into(),
        audit_redaction_mode,
        discovered_tools_json: None,
        tools_synced_at: None,
        enabled: true,
        created_at: now,
        updated_at: now,
    };
    state.store.create_service(&service).await?;
    if let Err(error) =
        store_initial_credentials(&state, &service, body.static_secret, body.oauth_client).await
    {
        let _ = state.store.delete_service(&service.id).await;
        return Err(error);
    }
    audit_user(
        &*state.store,
        &auth.user.id,
        "service.created",
        AuditDecision::Info,
        "service created",
        Some(&vault.id),
        Some(&service.id),
        json!({ "slug": service.slug, "auth_mode": service.auth_mode.as_str() }),
    )
    .await?;
    let dto = service_dto(&*state.store, &vault, &service).await?;
    Ok((StatusCode::CREATED, Json(json!({ "service": dto }))).into_response())
}

async fn store_initial_credentials(
    state: &AppState,
    service: &Service,
    static_secret: Option<StaticSecretBody>,
    oauth_client: Option<OAuthClientBody>,
) -> ApiResult<()> {
    let now = now_ms();
    if let Some(secret) = static_secret
        && matches!(
            service.auth_mode,
            AuthMode::StaticBearer | AuthMode::StaticHeader
        )
    {
        state
            .oauth
            .store_credential(
                service,
                CredentialKind::StaticSecret,
                &StaticSecretPayload {
                    header_name: secret.header_name.map(|h| h.trim().to_ascii_lowercase()),
                    value: secret.value,
                },
                None,
                now,
            )
            .await?;
    }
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
    let (vault, service) = owned_service(&state, &auth, &id).await?;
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
    let (vault, mut service) = owned_service(&state, &auth, &id).await?;
    if let Some(name) = body.display_name {
        if name.trim().is_empty() {
            return Err(ApiError::validation("display_name cannot be empty"));
        }
        service.display_name = name.trim().to_owned();
    }
    let mut endpoint_changed = false;
    if let Some(url) = body.upstream_url {
        let parsed = parse_upstream_url(&url)?;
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
    state.store.update_service(&service).await?;
    if endpoint_changed {
        // Endpoint change invalidates bound credentials & cached tools so old tokens
        // can never be sent to a redirected upstream.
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
    let (vault, service) = owned_service(&state, &auth, &id).await?;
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
    let (_, service) = owned_service(&state, &auth, &id).await?;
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
    let (vault, service) = owned_service(&state, &auth, &id).await?;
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
            Redirect::to(&format!("/vaults/{slug}/services?oauth=error&reason={reason}"))
                .into_response()
        } else {
            Redirect::to(&format!("/vaults?oauth=error&reason={reason}")).into_response()
        }
    };
    // If a browser session is present, verify it matches the initiating User.
    if let (Some((initiator_id, _)), Some(token)) =
        (&pending_info, crate::auth::session_token_from_headers(&headers))
        && let Ok(Some(session)) = state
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
    let _ = audit_user(
        &*state.store,
        &vault.owner_user_id,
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
    let (vault, service) = owned_service(&state, &auth, &id).await?;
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
