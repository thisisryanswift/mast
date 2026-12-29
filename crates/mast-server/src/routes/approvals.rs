//! JIT Approval inbox and decisions (Slice 2), including one-step Unlock + Approve.

use std::convert::Infallible;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::header::CACHE_CONTROL;
use axum::http::{HeaderMap, HeaderName};
use axum::response::sse::{Event, KeepAlive, Sse};
use futures::Stream;
use mast_access::agent::bearer_token;
use mast_core::*;
use mast_jit::{ApprovalStreamEvent, DecideInput, DecideOutput, DecisionAction, DecisionVia};
use mast_store::{
    ApprovalActionTokenRepo, ApprovalDisplay, ApprovalListFilter, ApprovalRepo, AuditRepo, UserRepo,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::broadcast::error::RecvError;

use super::{ApiJson, role_on_vault};
use crate::auth::{AuthUser, require_step_up};
use crate::dto::{CallView, approval_dto, decision_receipt_dto};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

const DEFAULT_LEASE_TTL_SECONDS: i64 = 900;

const DEFAULT_LIST_LIMIT: u32 = 200;
const MAX_LIST_LIMIT: u32 = 500;
/// How much sealed data one list may open, whether or not that succeeds. An envelope is about
/// 3.6 times as large as the call in it, so this is some 4 MiB of exact arguments, and any
/// single request fits.
const MAX_LISTED_SEALED_BYTES: i64 = 15_000_000;

/// Responses that can contain the exact arguments of a call must not outlive it anywhere.
type Private = ([(HeaderName, &'static str); 1], Json<Value>);

fn private(body: Value) -> Private {
    ([(CACHE_CONTROL, "private, no-store")], Json(body))
}

#[derive(Deserialize)]
pub struct ListQuery {
    status: Option<String>,
    /// `summary` leaves out all exact arguments.
    view: Option<String>,
    limit: Option<u32>,
    before: Option<String>,
}

pub async fn list(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(query): Query<ListQuery>,
) -> ApiResult<Private> {
    let status = query
        .status
        .filter(|s| !s.is_empty())
        .map(|s| {
            ApprovalStatus::parse(&s).ok_or_else(|| ApiError::validation("unknown approval status"))
        })
        .transpose()?;
    let mut budget = match query.view.as_deref() {
        None | Some("" | "full") => MAX_LISTED_SEALED_BYTES,
        Some("summary") => 0,
        Some(_) => return Err(ApiError::validation("view must be full or summary")),
    };
    let limit = query
        .limit
        .unwrap_or(DEFAULT_LIST_LIMIT)
        .clamp(1, MAX_LIST_LIMIT);
    let now = now_ms();
    let filter = ApprovalListFilter {
        status,
        now_ms: now,
        before: query
            .before
            .filter(|id| !id.is_empty())
            .map(ApprovalRequestId::from),
        limit,
    };
    let summaries = state
        .store
        .list_approvals_for_approver(&auth.user.id, &filter)
        .await?;
    let next_before = (summaries.len() == limit as usize)
        .then(|| summaries.last().map(|s| s.request.id.clone()))
        .flatten();
    let mut approvals = Vec::with_capacity(summaries.len());
    for summary in summaries {
        let sealed = summary.sealed_bytes;
        let mut request = summary.request;
        let mut call = CallView::Omitted {
            stored: sealed.is_some(),
        };
        let pending = request.status == ApprovalStatus::Pending && request.expires_at > now;
        if pending && let Some(sealed) = sealed {
            // Once one does not fit, the rest is left out, too.
            budget -= sealed;
            if budget >= 0 {
                // Everything below comes from this one row. It may have been decided since the
                // list was made.
                let Some(full) = state.store.get_approval_request(&request.id).await? else {
                    continue;
                };
                request = full;
                if request.status != ApprovalStatus::Pending {
                    if status.is_some() {
                        continue;
                    }
                    call = CallView::Omitted {
                        stored: request.full_args_enc.is_some(),
                    };
                } else {
                    call = CallView::open(&state, &request);
                }
            }
        }
        approvals.push(approval_dto(&state, &request, &summary.display, call)?);
    }
    let pending = state
        .store
        .pending_approvals_overview(&auth.user.id, now_ms())
        .await?;
    Ok(private(json!({
        "approvals": approvals,
        "next_before": next_before,
        "total_pending": pending.count,
        "earliest_pending_expires_at": pending.earliest_expires_at,
    })))
}

/// An Approval Request the caller may view and decide: strictly any current
/// `owner`/`editor` of the Service's Vault (ADR-0006). Others get `403`/`404`.
async fn owned_approval(
    state: &AppState,
    auth: &AuthUser,
    id: &str,
) -> ApiResult<(ApprovalRequest, ApprovalDisplay)> {
    let not_found = || ApiError::not_found("Approval request not found");
    let id = ApprovalRequestId::from(id);
    let summary = state
        .store
        .get_approval_summary(&id)
        .await?
        .ok_or_else(not_found)?;
    match role_on_vault(state, &auth.user.id, &summary.display.vault_id).await? {
        Some(role) if role.can_approve() => {
            let approval = state.store.get_approval_request(&id).await?;
            Ok((approval.ok_or_else(not_found)?, summary.display))
        }
        Some(_) => Err(ApiError::forbidden(
            "Vault owner or editor role required to decide Approval Requests",
        )),
        None => Err(not_found()),
    }
}

async fn pending_event(
    state: &AppState,
    user_id: &UserId,
    source: Option<&ApprovalStreamEvent>,
) -> Event {
    let pending = state
        .store
        .pending_approvals_overview(user_id, now_ms())
        .await;
    let count = pending
        .map(|pending| pending.count)
        .unwrap_or_else(|error| {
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
) -> ApiResult<Private> {
    let (approval, display) = owned_approval(&state, &auth, &id).await?;
    let call = CallView::open(&state, &approval);
    let dto = approval_dto(&state, &approval, &display, call)?;
    Ok(private(json!({ "approval": dto })))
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
) -> ApiResult<Private> {
    require_step_up(&auth, state.jit_step_up_window_ms)?;
    let (approval, display) = owned_approval(&state, &auth, &id).await?;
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
                via: DecisionVia::Session,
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
    let call = CallView::open(&state, &output.approval);
    let dto = approval_dto(&state, &output.approval, &display, call)?;
    Ok(decision_response(dto, &output))
}

fn decision_response(approval: Value, output: &DecideOutput) -> Private {
    let mut response = json!({ "approval": approval });
    if let Some(lease_id) = &output.lease_id {
        response["lease_id"] = lease_id.to_string().into();
    }
    if output.vault_unlocked {
        response["vault_unlocked"] = true.into();
    }
    private(response)
}

/// `POST /api/v1/approvals/quick-decide`: redeems a single-use `mast_act_...` token from a
/// notification button. The token fixes the User, the request, and the decision; the
/// request body is ignored. A token is spent even if its decision is then refused.
pub async fn quick_decide(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Private> {
    let now = now_ms();
    // Bound unauthenticated admission before touching SQLite or the serialized audit writer.
    state.auth_limiter.check_and_record("quick_decide", now)?;
    let hash = bearer_token(&headers)
        .and_then(|token| mast_crypto::hash_action_token(token.expose_secret()));
    let Some(hash) = hash else {
        return deny_quick(&state, None, "missing or malformed action token").await;
    };
    let Some(token) = state
        .store
        .consume_approval_action_token(&hash, now)
        .await?
    else {
        return deny_quick(&state, None, "unknown, used, or expired action token").await;
    };
    let user_enabled = state
        .store
        .get_user_by_id(&token.user_id)
        .await?
        .is_some_and(|user| user.disabled_at.is_none());
    if !user_enabled {
        return deny_quick(&state, Some(&token), "user is disabled").await;
    }
    let matches_request = state
        .store
        .get_approval_summary(&token.approval_request_id)
        .await?
        .is_some_and(|a| a.request.call_hash == token.call_hash);
    if !matches_request {
        return deny_quick(
            &state,
            Some(&token),
            "action token does not match its request",
        )
        .await;
    }

    let decided = state
        .jit
        .decide_approval(
            DecideInput {
                approval_id: token.approval_request_id.clone(),
                approver_user_id: token.user_id.clone(),
                decision: match token.action {
                    QuickDecisionAction::ApproveOnce => DecisionAction::ApproveOnce,
                    QuickDecisionAction::Deny => DecisionAction::Deny,
                },
                via: DecisionVia::QuickAction,
                vault_master_password: None,
            },
            now,
        )
        .await;
    match decided {
        // The decision's transaction already invalidated every sibling token.
        Ok(output) => Ok(decision_response(
            decision_receipt_dto(&output.approval),
            &output,
        )),
        Err(error) => {
            audit_quick_denied(&state, Some(&token), error.api_code()).await?;
            Err(match error {
                MastError::VaultLocked(_) => {
                    ApiError::vault_locked("Vault is locked; open MAST to unlock and approve")
                }
                other => other.into(),
            })
        }
    }
}

async fn deny_quick(
    state: &AppState,
    token: Option<&ApprovalActionToken>,
    reason: &str,
) -> ApiResult<Private> {
    audit_quick_denied(state, token, reason).await?;
    Err(ApiError::unauthorized("Invalid or expired action token"))
}

async fn audit_quick_denied(
    state: &AppState,
    token: Option<&ApprovalActionToken>,
    reason: &str,
) -> ApiResult<()> {
    let user_id = token.map(|t| t.user_id.clone());
    state
        .store
        .append_audit_event(NewAuditEvent {
            id: AuditEventId::new(),
            occurred_at: now_ms(),
            event_type: "approval.quick_decide_denied".into(),
            actor_kind: ActorKind::User,
            actor_id: user_id.as_ref().map(UserId::to_string),
            owner_user_id: user_id,
            vault_id: None,
            service_id: None,
            credential_id: None,
            capability: None,
            decision: AuditDecision::Deny,
            reason: reason.into(),
            sanitized_meta_json: json!({
                "via": "quick_action",
                "approval_id": token.map(|t| &t.approval_request_id),
                "action": token.map(|t| t.action.as_str()),
            })
            .to_string(),
        })
        .await?;
    Ok(())
}
