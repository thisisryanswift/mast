//! Agents and their opaque Bearer tokens.

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use mast_core::*;
use mast_crypto::generate_agent_token;
use mast_store::{AgentPatch, AgentRepo};
use serde::Deserialize;
use serde_json::{Value, json};

use super::bundles::{validate_description, validate_display_name};
use super::{ApiJson, owned_agent};
use crate::auth::{AuthUser, require_step_up};
use crate::dto::{agent_dto, token_dto};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::vault_keys::validate_slug;

pub async fn list(State(state): State<AppState>, auth: AuthUser) -> ApiResult<Json<Value>> {
    let mut agents = Vec::new();
    for agent in state.store.list_agents_for_user(&auth.user.id).await? {
        agents.push(agent_dto(&*state.store, &agent).await?);
    }
    Ok(Json(json!({ "agents": agents })))
}

#[derive(Deserialize)]
pub struct CreateBody {
    slug: String,
    display_name: String,
    #[serde(default)]
    description: String,
}

pub async fn create(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<CreateBody>,
) -> ApiResult<Response> {
    let slug = body.slug.trim();
    validate_slug("agent slug", slug)?;
    if body.display_name.trim().is_empty() {
        return Err(ApiError::validation("display_name is required"));
    }
    let now = now_ms();
    let agent = Agent {
        id: AgentId::new(),
        owner_user_id: auth.user.id.clone(),
        slug: slug.to_owned(),
        display_name: body.display_name.trim().to_owned(),
        description: body.description.trim().to_owned(),
        disabled_at: None,
        created_at: now,
        updated_at: now,
    };
    state.store.create_agent(&agent).await?;
    state
        .audit(AuditRecord::AgentCreated {
            actor: &auth.user.id,
            agent: &agent,
        })
        .await?;
    let dto = agent_dto(&*state.store, &agent).await?;
    Ok((StatusCode::CREATED, Json(json!({ "agent": dto }))).into_response())
}

#[derive(Deserialize)]
pub struct PatchBody {
    display_name: Option<String>,
    description: Option<String>,
    disabled: Option<bool>,
}

/// `PATCH /api/v1/agents/{id}` (step-up). The slug is part of the Agent's identity and stays.
pub async fn patch(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<PatchBody>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let agent = owned_agent(&state, &auth, &id).await?;
    if body.display_name.is_none() && body.description.is_none() && body.disabled.is_none() {
        return Err(ApiError::validation("provide at least one field to update"));
    }
    let patch = AgentPatch {
        display_name: body
            .display_name
            .as_deref()
            .map(validate_display_name)
            .transpose()?,
        description: body
            .description
            .map(|description| validate_description(Some(description)))
            .transpose()?,
        disabled: body.disabled,
    };
    let (agent, disabled_changed) = state.store.update_agent(&agent.id, patch, now_ms()).await?;
    state
        .audit(AuditRecord::AgentUpdated {
            actor: &auth.user.id,
            agent: &agent,
            disabled_changed,
        })
        .await?;
    Ok(Json(
        json!({ "agent": agent_dto(&*state.store, &agent).await? }),
    ))
}

pub async fn delete(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let agent = owned_agent(&state, &auth, &id).await?;
    state.store.delete_agent(&agent.id).await?;
    state
        .audit(AuditRecord::AgentDeleted {
            actor: &auth.user.id,
            agent: &agent,
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct MintBody {
    label: String,
    expires_at: Option<i64>,
}

pub async fn mint_token(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<MintBody>,
) -> ApiResult<Response> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let agent = owned_agent(&state, &auth, &id).await?;
    let label = body.label.trim();
    if label.is_empty() || label.len() > 64 {
        return Err(ApiError::validation("label must be 1-64 characters"));
    }
    let now = now_ms();
    if body.expires_at.is_some_and(|e| e <= now) {
        return Err(ApiError::validation("expires_at must be in the future"));
    }
    let generated = generate_agent_token();
    let token = AgentToken {
        id: AgentTokenId::new(),
        agent_id: agent.id.clone(),
        label: label.to_owned(),
        token_prefix: generated.prefix.clone(),
        token_hash: generated.hash.clone(),
        expires_at: body.expires_at,
        revoked_at: None,
        last_used_at: None,
        created_at: now,
    };
    state.store.create_agent_token(&token).await?;
    state
        .audit(AuditRecord::AgentTokenCreated {
            actor: &auth.user.id,
            token: &token,
        })
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "token": token_dto(&token),
            "plaintext_token": generated.plaintext.expose_secret(),
        })),
    )
        .into_response())
}

pub async fn revoke_token(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((id, token_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let agent = owned_agent(&state, &auth, &id).await?;
    let token = state
        .store
        .list_tokens_for_agent(&agent.id)
        .await?
        .into_iter()
        .find(|t| t.id.as_str() == token_id)
        .ok_or_else(|| ApiError::not_found("Agent token not found"))?;
    state.store.revoke_agent_token(&token.id, now_ms()).await?;
    state
        .audit(AuditRecord::AgentTokenRevoked {
            actor: &auth.user.id,
            token: &token,
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
