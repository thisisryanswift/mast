//! JIT Approval inbox and decisions (Slice 2), including one-step Unlock + Approve.

use std::convert::Infallible;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::sse::{Event, KeepAlive, Sse};
use futures::Stream;
use mast_core::*;
use mast_jit::{ApprovalStreamEvent, DecideInput, DecisionAction};
use mast_store::{ApprovalRepo, ServiceRepo};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::broadcast::error::RecvError;

use super::{ApiJson, role_on_vault};
use crate::auth::{AuthUser, require_step_up};
use crate::dto::approval_dto;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::vault_keys::audit_user;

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

/// An Approval Request the caller may view and decide: strictly any current
/// `owner`/`editor` of the Service's Vault (ADR-0006). Others get `403`/`404`.
async fn owned_approval(state: &AppState, auth: &AuthUser, id: &str) -> ApiResult<ApprovalRequest> {
    let not_found = || ApiError::not_found("Approval request not found");
    let approval = state
        .store
        .get_approval_request(&ApprovalRequestId::from(id))
        .await?
        .ok_or_else(not_found)?;
    let service = state
        .store
        .get_service_by_id(&approval.service_id)
        .await?
        .ok_or_else(not_found)?;
    match role_on_vault(state, &auth.user.id, &service.vault_id).await? {
        Some(role) if role.can_approve() => Ok(approval),
        Some(_) => Err(ApiError::forbidden(
            "Vault owner or editor role required to decide Approval Requests",
        )),
        None => Err(not_found()),
    }
}

async fn approval_vault(state: &AppState, approval: &ApprovalRequest) -> ApiResult<Option<Vault>> {
    use mast_store::VaultRepo;
    let Some(service) = state.store.get_service_by_id(&approval.service_id).await? else {
        return Ok(None);
    };
    Ok(state.store.get_vault_by_id(&service.vault_id).await?)
}

async fn pending_count(state: &AppState, user_id: &UserId) -> MastResult<usize> {
    let now = now_ms();
    Ok(state
        .store
        .list_approval_requests_for_approver(user_id, Some(ApprovalStatus::Pending))
        .await?
        .iter()
        .filter(|a| a.expires_at > now)
        .count())
}

async fn pending_event(
    state: &AppState,
    user_id: &UserId,
    source: Option<&ApprovalStreamEvent>,
) -> Event {
    let count = pending_count(state, user_id).await.unwrap_or_else(|error| {
        tracing::warn!(%error, "approval stream count failed");
        0
    });
    let mut payload = json!({ "pending_count": count, "action": "sync" });
    if let Some(event) = source {
        payload["approval_id"] = json!(event.approval_id);
        payload["action"] = json!(event.action.as_str());
    }
    Event::default()
        .event("pending_changed")
        .data(payload.to_string())
}

/// `GET /api/v1/approvals/stream`: live `pending_changed` events for the caller.
///
/// Emits an initial snapshot (`action: "sync"`), then one event per created/decided
/// Approval Request the caller may decide, revalidating the caller's session on every
/// tick so logged-out or expired sessions disconnect immediately.
pub async fn stream(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.jit.subscribe_stream();
    let user_id = auth.user.id.clone();
    let session_hash = auth.session.token_hash.clone();
    let stream = futures::stream::unfold(
        (state, user_id, session_hash, rx, true),
        |(state, user_id, session_hash, mut rx, first)| async move {
            use mast_store::UserRepo;
            let session_alive = state
                .store
                .get_session_by_hash(&session_hash, now_ms())
                .await
                .ok()
                .flatten()
                .is_some();
            if !session_alive {
                return None;
            }
            if first {
                let event = pending_event(&state, &user_id, None).await;
                return Some((Ok(event), (state, user_id, session_hash, rx, false)));
            }
            loop {
                match tokio::time::timeout(Duration::from_secs(15), rx.recv()).await {
                    Ok(Ok(event)) if event.approver_user_ids.contains(&user_id) => {
                        let still_alive = state
                            .store
                            .get_session_by_hash(&session_hash, now_ms())
                            .await
                            .ok()
                            .flatten()
                            .is_some();
                        if !still_alive {
                            return None;
                        }
                        let out = pending_event(&state, &user_id, Some(&event)).await;
                        return Some((Ok(out), (state, user_id, session_hash, rx, false)));
                    }
                    Ok(Ok(_)) => continue,
                    // Missed events: resynchronize the count.
                    Ok(Err(RecvError::Lagged(_))) => {
                        let out = pending_event(&state, &user_id, None).await;
                        return Some((Ok(out), (state, user_id, session_hash, rx, false)));
                    }
                    Ok(Err(RecvError::Closed)) => return None,
                    // Periodic session revalidation & keepalive check.
                    Err(_) => {
                        let still_alive = state
                            .store
                            .get_session_by_hash(&session_hash, now_ms())
                            .await
                            .ok()
                            .flatten()
                            .is_some();
                        if !still_alive {
                            return None;
                        }
                    }
                }
            }
        },
    );
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keepalive"),
    )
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
    let password = body
        .vault_master_password
        .filter(|p| !p.is_empty())
        .map(SecretString::new);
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
    // Delegate Unlock & Approve directly to JitCoordinator so the unwrapped Vault Key
    // stays private until the atomic approval decision commits (never published to the
    // global keyring on a failed or raced decision).
    let decided = state
        .jit
        .decide_approval(
            DecideInput {
                approval_id: approval.id.clone(),
                approver_user_id: auth.user.id.clone(),
                decision,
                vault_master_password: password,
            },
            now_ms(),
        )
        .await;
    let output = decided.map_err(|error| match error {
        MastError::VaultLocked(message) => ApiError::vault_locked(message),
        MastError::Crypto(_) | MastError::Unauthorized(_) => {
            ApiError::forbidden("Invalid vault password")
        }
        other => other.into(),
    })?;
    if output.vault_unlocked
        && let Some(vault) = approval_vault(&state, &output.approval).await?
    {
        audit_user(
            &*state.store,
            &auth.user.id,
            "vault.unlocked",
            AuditDecision::Info,
            "vault unlocked during approval",
            Some(&vault.id),
            Some(&approval.service_id),
            json!({ "approval_id": approval.id, "slug": vault.slug }),
        )
        .await?;
    }
    let mut response = json!({ "approval": approval_dto(&state, &output.approval).await? });
    if let Some(lease_id) = output.lease_id {
        response["lease_id"] = lease_id.to_string().into();
    }
    if output.vault_unlocked {
        response["vault_unlocked"] = true.into();
    }
    Ok(Json(response))
}
