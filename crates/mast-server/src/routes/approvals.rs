//! JIT Approval inbox and decisions (Slice 2), including one-step Unlock + Approve.

use axum::Json;
use axum::extract::{Path, Query, State};
use mast_core::*;
use mast_jit::{DecideInput, DecisionAction};
use mast_store::ApprovalRepo;
use serde::Deserialize;
use serde_json::{Value, json};

use super::ApiJson;
use crate::auth::{AuthUser, require_step_up};
use crate::dto::approval_dto;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

const DEFAULT_LEASE_TTL_SECONDS: i64 = 900;

#[derive(Deserialize)]
pub struct ListQuery {
    status: Option<String>,
}

pub async fn list(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(query): Query<ListQuery>,
) -> ApiResult<Json<Value>> {
    let wanted = query
        .status
        .filter(|s| !s.is_empty())
        .map(|s| {
            ApprovalStatus::parse(&s).ok_or_else(|| ApiError::validation("unknown approval status"))
        })
        .transpose()?;
    let mut approvals = Vec::new();
    for approval in state
        .store
        .list_approval_requests_for_approver(&auth.user.id, None)
        .await?
    {
        let dto = approval_dto(&state, &approval).await?;
        if wanted.is_none_or(|w| dto["status"] == w.as_str()) {
            approvals.push(dto);
        }
    }
    Ok(Json(json!({ "approvals": approvals })))
}

async fn owned_approval(state: &AppState, auth: &AuthUser, id: &str) -> ApiResult<ApprovalRequest> {
    state
        .store
        .get_approval_request(&ApprovalRequestId::from(id))
        .await?
        .filter(|a| a.approver_user_id == auth.user.id)
        .ok_or_else(|| ApiError::not_found("Approval request not found"))
}

pub async fn get(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let approval = owned_approval(&state, &auth, &id).await?;
    Ok(Json(
        json!({ "approval": approval_dto(&state, &approval).await? }),
    ))
}

#[derive(Deserialize)]
pub struct DecideBody {
    decision: String,
    lease_ttl_seconds: Option<i64>,
    vault_master_password: Option<String>,
}

pub async fn decide(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<DecideBody>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.jit_step_up_window_ms)?;
    let approval = owned_approval(&state, &auth, &id).await?;
    let decision = match body.decision.as_str() {
        "approve_once" => DecisionAction::ApproveOnce,
        "approve_lease" => DecisionAction::ApproveLease {
            ttl_seconds: body.lease_ttl_seconds.unwrap_or(DEFAULT_LEASE_TTL_SECONDS),
        },
        "promote_allow" => DecisionAction::PromoteAllow,
        "deny" => DecisionAction::Deny,
        _ => {
            return Err(ApiError::validation(
                "decision must be approve_once, approve_lease, promote_allow, or deny",
            ));
        }
    };
    let output = state
        .jit
        .decide_approval(
            DecideInput {
                approval_id: approval.id,
                approver_user_id: auth.user.id.clone(),
                decision,
                vault_master_password: body
                    .vault_master_password
                    .filter(|p| !p.is_empty())
                    .map(SecretString::new),
            },
            now_ms(),
        )
        .await
        .map_err(|error| match error {
            MastError::VaultLocked(message) => ApiError::vault_locked(message),
            MastError::Crypto(_) | MastError::Unauthorized(_) => {
                ApiError::forbidden("Invalid vault master password")
            }
            other => other.into(),
        })?;
    let mut response = json!({ "approval": approval_dto(&state, &output.approval).await? });
    if let Some(lease_id) = output.lease_id {
        response["lease_id"] = lease_id.to_string().into();
    }
    if output.vault_unlocked {
        response["vault_unlocked"] = true.into();
    }
    Ok(Json(response))
}
