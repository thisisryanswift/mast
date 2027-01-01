//! Curated MCP Bundles (Slice 4): one MCP endpoint aggregating several owned
//! `mcp_remote` Services under `<tool_prefix>__<tool>` names.

use std::collections::HashSet;

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use mast_core::*;
use mast_store::{BundleRepo, ServiceRepo, VaultRepo};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{ApiJson, JsonObject, double_option, member_service};
use crate::auth::{AuthUser, require_step_up};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::vault_keys::validate_slug;

async fn bundle_dto(state: &AppState, bundle: &Bundle) -> ApiResult<Value> {
    let mut entries = state.store.list_bundle_services(&bundle.id).await?;
    entries.sort_by(|a, b| (a.position, &a.tool_prefix).cmp(&(b.position, &b.tool_prefix)));
    let mut services = Vec::new();
    for entry in entries {
        let service = state.store.get_service_by_id(&entry.service_id).await?;
        let vault = match &service {
            Some(service) => state.store.get_vault_by_id(&service.vault_id).await?,
            None => None,
        };
        services.push(json!({
            "service_id": entry.service_id,
            "vault_slug": vault.map(|v| v.slug).unwrap_or_default(),
            "service_slug": service.map(|s| s.slug).unwrap_or_default(),
            "tool_prefix": entry.tool_prefix,
        }));
    }
    Ok(json!({
        "id": bundle.id,
        "owner_user_id": bundle.owner_user_id,
        "slug": bundle.slug,
        "display_name": bundle.display_name,
        "description": bundle.description,
        "mcp_endpoint_path": format!("/mcp/bundles/{}", bundle.slug),
        "services": services,
        "created_at": bundle.created_at,
    }))
}

async fn owned_bundle(state: &AppState, auth: &AuthUser, id: &str) -> ApiResult<Bundle> {
    state
        .store
        .get_bundle_by_id(&BundleId::from(id))
        .await?
        .filter(|bundle| bundle.owner_user_id == auth.user.id)
        .ok_or_else(|| ApiError::not_found("Bundle not found"))
}

#[derive(Deserialize)]
pub struct ServiceInput {
    service_id: String,
    tool_prefix: String,
}

fn valid_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix.len() <= 64
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && !prefix.contains("__")
        && !prefix.ends_with('_')
}

/// Validates the entries and checks the caller owns every (`mcp_remote`) Service.
async fn build_services(
    state: &AppState,
    auth: &AuthUser,
    bundle_id: &BundleId,
    inputs: Vec<ServiceInput>,
) -> ApiResult<Vec<BundleService>> {
    if inputs.is_empty() || inputs.len() > 32 {
        return Err(ApiError::validation("services must list 1-32 Services"));
    }
    let now = now_ms();
    let mut prefixes = HashSet::new();
    let mut service_ids = HashSet::new();
    let mut out = Vec::with_capacity(inputs.len());
    for (position, input) in inputs.into_iter().enumerate() {
        let prefix = input.tool_prefix.trim().to_owned();
        if !valid_prefix(&prefix) {
            return Err(ApiError::validation(
                "tool_prefix must be 1-64 letters, digits, '-' or '_', without '__' or a trailing '_'",
            ));
        }
        if !prefixes.insert(prefix.clone()) {
            return Err(ApiError::validation(
                "tool_prefix must be unique within a Bundle",
            ));
        }
        let (_, service) = member_service(state, auth, input.service_id.trim()).await?;
        if service.service_kind != ServiceKind::McpRemote {
            return Err(ApiError::validation(
                "Bundles can only include mcp_remote Services",
            ));
        }
        if !service_ids.insert(service.id.clone()) {
            return Err(ApiError::validation(
                "a Service can appear only once per Bundle",
            ));
        }
        out.push(BundleService {
            id: BundleServiceId::new(),
            bundle_id: bundle_id.clone(),
            service_id: service.id,
            tool_prefix: prefix,
            position: position as i64,
            created_at: now,
        });
    }
    Ok(out)
}

pub(super) fn validate_display_name(name: &str) -> ApiResult<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 128 {
        return Err(ApiError::validation(
            "display_name must be 1-128 characters",
        ));
    }
    Ok(name.to_owned())
}

pub(super) fn validate_description(description: Option<String>) -> ApiResult<String> {
    let description = description.unwrap_or_default().trim().to_owned();
    if description.chars().count() > 1024 {
        return Err(ApiError::validation(
            "description must be at most 1024 characters",
        ));
    }
    Ok(description)
}

/// Of a `PATCH`, where `null` is no way to clear it: an empty one is.
pub(super) fn require_description(description: Option<String>) -> ApiResult<String> {
    if description.is_none() {
        return Err(ApiError::validation("description must be a string"));
    }
    validate_description(description)
}

/// `GET /api/v1/bundles`.
pub async fn list(State(state): State<AppState>, auth: AuthUser) -> ApiResult<Json<Value>> {
    let mut bundles = Vec::new();
    for bundle in state.store.list_bundles_for_user(&auth.user.id).await? {
        bundles.push(bundle_dto(&state, &bundle).await?);
    }
    Ok(Json(json!({ "bundles": bundles })))
}

#[derive(Deserialize)]
pub struct CreateBody {
    slug: String,
    display_name: String,
    description: Option<String>,
    services: Vec<ServiceInput>,
}

/// `POST /api/v1/bundles` (step-up).
pub async fn create(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<CreateBody>,
) -> ApiResult<Response> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let slug = body.slug.trim().to_owned();
    validate_slug("bundle slug", &slug)?;
    let now = now_ms();
    let bundle = Bundle {
        id: BundleId::new(),
        owner_user_id: auth.user.id.clone(),
        slug,
        display_name: validate_display_name(&body.display_name)?,
        description: validate_description(body.description)?,
        created_at: now,
        updated_at: now,
    };
    let services = build_services(&state, &auth, &bundle.id, body.services).await?;
    state
        .store
        .create_bundle(&bundle, &services)
        .await
        .map_err(|error| match error {
            MastError::Conflict(_) => ApiError::conflict("A Bundle with this slug already exists"),
            other => other.into(),
        })?;
    state
        .audit(AuditRecord::BundleCreated {
            bundle: &bundle,
            service_count: services.len(),
        })
        .await?;
    let dto = bundle_dto(&state, &bundle).await?;
    Ok((StatusCode::CREATED, Json(json!({ "bundle": dto }))).into_response())
}

/// An explicit `null` is refused for every field.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchBody {
    #[serde(default, deserialize_with = "double_option")]
    display_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    description: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    services: Option<Option<Vec<ServiceInput>>>,
}

/// `PATCH /api/v1/bundles/{id}` (step-up).
pub async fn patch(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(JsonObject(body)): ApiJson<JsonObject<PatchBody>>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let mut bundle = owned_bundle(&state, &auth, &id).await?;
    if body.display_name.is_none() && body.description.is_none() && body.services.is_none() {
        return Err(ApiError::validation("provide at least one field to update"));
    }
    if let Some(name) = body.display_name {
        bundle.display_name = validate_display_name(name.as_deref().unwrap_or_default())?;
    }
    if let Some(description) = body.description {
        bundle.description = require_description(description)?;
    }
    let services = match body.services {
        Some(inputs) => {
            // `null` lists as little as an empty list does.
            let inputs = inputs.unwrap_or_default();
            Some(build_services(&state, &auth, &bundle.id, inputs).await?)
        }
        None => None,
    };
    bundle.updated_at = now_ms();
    state
        .store
        .update_bundle(&bundle, services.as_deref())
        .await?;
    state
        .audit(AuditRecord::BundleUpdated {
            bundle: &bundle,
            services_replaced: services.is_some(),
        })
        .await?;
    Ok(Json(
        json!({ "bundle": bundle_dto(&state, &bundle).await? }),
    ))
}

/// `DELETE /api/v1/bundles/{id}` (step-up).
pub async fn delete(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let bundle = owned_bundle(&state, &auth, &id).await?;
    state.store.delete_bundle(&bundle.id).await?;
    state
        .audit(AuditRecord::BundleDeleted { bundle: &bundle })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
