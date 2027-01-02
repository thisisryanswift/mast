//! JIT Approval inbox and decisions (Slice 2), including one-step Unlock + Approve.

use std::collections::HashMap;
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
use mast_jit::{
    ApprovalProofChallenge, ApprovalStreamEvent, DecideInput, DecideOutput, DecisionAction,
    DecisionVia, PASSKEY_PROOF_WINDOW_MS, VerifiedPasskeyApproval, seal_approval_proof,
};
use mast_store::{
    ApprovalActionTokenRepo, ApprovalDisplay, ApprovalListFilter, ApprovalRepo, GrantRepo,
    ServiceRepo, UserRepo,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::broadcast::error::RecvError;
use webauthn_rs::prelude::PublicKeyCredential;

use super::{ApiJson, role_on_vault};
use crate::auth::{AuthUser, require_step_up};
use crate::dto::{CallView, approval_dto, decision_receipt_dto, effective_pending_approval_mode};
use crate::error::{ApiError, ApiResult};
use crate::passkey_proof::{
    build_request_options, service_proof_audience, verify_passkey_approval_assertion,
};
use crate::state::{AppState, ChallengeKind};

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
    let summary_view = match query.view.as_deref() {
        None | Some("" | "full") => false,
        Some("summary") => true,
        Some(_) => return Err(ApiError::validation("view must be full or summary")),
    };
    let mut budget = MAX_LISTED_SEALED_BYTES;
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
    let mut grant_cache = HashMap::new();
    let mut approvals = Vec::with_capacity(summaries.len());
    for summary in summaries {
        let sealed = summary.sealed_bytes;
        let mut request = summary.request;
        let mut call = CallView::Omitted {
            stored: sealed.is_some(),
        };
        let pending = request.status == ApprovalStatus::Pending && request.expires_at > now;
        if !summary_view
            && pending
            && let Some(sealed) = sealed
        {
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
        let effective_mode = resolve_pending_approval_mode(
            &state,
            &mut grant_cache,
            &mut budget,
            &request,
            sealed,
            &call,
            now,
        )
        .await?;
        approvals.push(approval_dto(
            &state,
            &request,
            &summary.display,
            call,
            effective_mode,
        )?);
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

async fn resolve_pending_approval_mode(
    state: &AppState,
    cache: &mut HashMap<GrantId, (Option<Grant>, Vec<PolicyRule>)>,
    mode_open_budget: &mut i64,
    request: &ApprovalRequest,
    sealed_bytes: Option<i64>,
    call: &CallView,
    now_ms: i64,
) -> ApiResult<Option<ApprovalMode>> {
    if request.status != ApprovalStatus::Pending || request.expires_at <= now_ms {
        return Ok(None);
    }
    let (grant, rules) = match cache.entry(request.grant_id.clone()) {
        std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
        std::collections::hash_map::Entry::Vacant(entry) => {
            let grant = state.store.get_grant_by_id(&request.grant_id).await?;
            let rules = if grant.is_some() {
                state.store.list_policy_rules(&request.grant_id).await?
            } else {
                Vec::new()
            };
            entry.insert((grant, rules))
        }
    };
    let mut internal_opened = None;
    if matches!(call, CallView::Omitted { stored: true })
        && grant.as_ref().is_some_and(|g| {
            rules.iter().any(|rule| {
                rule.grant_id == g.id
                    && rule.effect == PolicyEffect::Ask
                    && rule.constraints_json.trim() != "{}"
                    && rule.approval_mode > request.approval_mode
                    && (mast_policy::capability_matches(&rule.capability, &request.capability)
                        || (request.capability.starts_with("resource:")
                            && (rule.capability.starts_with("resource:")
                                || !rule.capability.contains(':'))))
            })
        })
    {
        let cost = sealed_bytes.unwrap_or_else(|| {
            request.full_args_enc.as_ref().map_or(0, |b| {
                i64::try_from(b.expose_secret().len()).unwrap_or(i64::MAX)
            })
        });
        *mode_open_budget -= cost;
        if *mode_open_budget >= 0 {
            let opened = if request.full_args_enc.is_some() {
                CallView::open(state, request)
            } else if let Some(full) = state.store.get_approval_request(&request.id).await?
                && full.status == ApprovalStatus::Pending
                && full.expires_at > now_ms
            {
                CallView::open(state, &full)
            } else {
                CallView::Omitted { stored: false }
            };
            if let CallView::Exact(exact_call) = opened {
                internal_opened = Some(exact_call);
            }
        }
    }
    let exact = match (call, &internal_opened) {
        (CallView::Exact(exact_call), _) | (_, Some(exact_call)) => {
            Some((exact_call.capability.as_str(), exact_call.args.value()))
        }
        (CallView::Omitted { .. } | CallView::IntegrityError, None) => None,
    };
    Ok(Some(effective_pending_approval_mode(
        request.approval_mode,
        grant.as_ref(),
        rules,
        exact,
        &request.capability,
        now_ms,
    )))
}

pub async fn get(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Private> {
    let (approval, display) = owned_approval(&state, &auth, &id).await?;
    let call = CallView::open(&state, &approval);
    let mut grant_cache = HashMap::new();
    let mut mode_open_budget = MAX_LISTED_SEALED_BYTES;
    let effective_mode = resolve_pending_approval_mode(
        &state,
        &mut grant_cache,
        &mut mode_open_budget,
        &approval,
        None,
        &call,
        now_ms(),
    )
    .await?;
    let dto = approval_dto(&state, &approval, &display, call, effective_mode)?;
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
    // Denying is the fail-closed safety brake (like Panic Lock), so it requires an
    // authenticated session, CSRF, and approver RBAC without extra step-up friction.
    if !matches!(decision, DecisionAction::Deny) {
        require_step_up(&auth, state.jit_step_up_window_ms)?;
    }
    let (approval, display) = owned_approval(&state, &auth, &id).await?;
    let password = body
        .vault_master_password
        .filter(|p| !p.is_empty())
        .map(SecretString::new);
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
                passkey_approval: None,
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
    let dto = approval_dto(&state, &output.approval, &display, call, None)?;
    Ok(decision_response(dto, &output))
}

/// `POST /api/v1/approvals/{id}/passkey-approve/start`: begins a fresh per-request WebAuthn
/// Passkey assertion (`userVerification: "required"`) whose challenge deterministically signs the
/// exact Approval Request (`mast.approval-proof.v1`).
pub async fn passkey_approve_start(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Private> {
    let (approval, _display) = owned_approval(&state, &auth, &id).await?;
    let now = now_ms();
    if approval.status != ApprovalStatus::Pending || approval.expires_at <= now {
        return Err(ApiError::conflict(
            "Approval request already decided or expired",
        ));
    }
    let grant = state
        .store
        .get_grant_by_id(&approval.grant_id)
        .await?
        .ok_or_else(|| ApiError::not_found("Grant not found"))?;
    if grant.revoked_at.is_some() || grant.expires_at.is_some_and(|e| e <= now) {
        return Err(ApiError::forbidden("Grant is no longer active"));
    }
    let service = state
        .store
        .get_service_by_id(&approval.service_id)
        .await?
        .ok_or_else(|| ApiError::not_found("Service not found"))?;
    if !service.enabled {
        return Err(MastError::ServiceDisabled("Service is disabled".into()).into());
    }
    let aud = service_proof_audience(&service)?;
    let CallView::Exact(exact_call) = CallView::open(&state, &approval) else {
        return Err(ApiError::conflict(
            "The exact arguments of this request are unavailable; deny it and have the Agent retry",
        ));
    };
    let (rows, passkeys) = super::passkeys::load_passkeys(&state, &auth.user.id).await?;
    if passkeys.is_empty() {
        return Err(ApiError::validation(
            "No passkeys are registered for this account",
        ));
    }
    let proof_expires_at = now.saturating_add(PASSKEY_PROOF_WINDOW_MS);
    let challenge = ApprovalProofChallenge::new(
        aud,
        &approval.id,
        proof_expires_at,
        exact_call.capability,
        &approval.call_hash,
    );
    let expected_challenge = challenge.challenge_sha256();
    let public_key = build_request_options(
        &state.webauthn,
        &state.rp_id,
        &passkeys,
        &expected_challenge,
    )?;
    let challenge_id = state.insert_challenge(ChallengeKind::ApprovalProof {
        user_id: auth.user.id,
        session_id: auth.session.id,
        approval_id: approval.id,
        challenge: challenge.clone(),
        expected_challenge,
        passkeys: rows,
    })?;
    Ok(private(json!({
        "challenge_id": challenge_id,
        "publicKey": public_key,
        "proof_challenge": challenge,
    })))
}

#[derive(Deserialize)]
pub struct PasskeyApproveFinishBody {
    challenge_id: String,
    credential: PublicKeyCredential,
    vault_master_password: Option<String>,
}

/// `POST /api/v1/approvals/{id}/passkey-approve/finish`: verifies the fresh WebAuthn Passkey
/// assertion (`UP=1`, `UV=1`, deterministic challenge match, registered credential, COSE signature),
/// seals the single-use `X-MAST-Approval-Proof`, and commits the decision + Audit Event atomically.
pub async fn passkey_approve_finish(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<PasskeyApproveFinishBody>,
) -> ApiResult<Private> {
    let challenge_id = body.challenge_id.trim();
    if challenge_id.is_empty() {
        return Err(ApiError::validation("challenge_id is required"));
    }
    let Some(ChallengeKind::ApprovalProof {
        user_id,
        session_id,
        approval_id,
        challenge,
        expected_challenge,
        passkeys,
    }) = state.take_challenge(challenge_id)
    else {
        return Err(ApiError::unauthorized(
            "Unknown or expired passkey challenge",
        ));
    };
    if user_id != auth.user.id || session_id != auth.session.id || approval_id.as_str() != id {
        return Err(ApiError::unauthorized(
            "Unknown or expired passkey challenge",
        ));
    }
    let (approval, display) = owned_approval(&state, &auth, &id).await?;
    let (encoded_proof, passkey_use) = verify_passkey_approval_assertion(
        &state,
        &auth.user.id,
        &challenge,
        &expected_challenge,
        passkeys,
        &body.credential,
    )
    .await?;
    let approval_proof_enc = seal_approval_proof(
        &state.host_key,
        &approval.id,
        &approval.call_hash,
        &challenge.aud,
        challenge.expires_at,
        &encoded_proof,
    )?;
    let password = body
        .vault_master_password
        .filter(|p| !p.is_empty())
        .map(SecretString::new);
    let now = now_ms();
    let decided = state
        .jit
        .decide_approval(
            DecideInput {
                approval_id: approval.id.clone(),
                approver_user_id: auth.user.id.clone(),
                decision: DecisionAction::ApproveOnce,
                via: DecisionVia::PasskeyProof,
                vault_master_password: password,
                passkey_approval: Some(VerifiedPasskeyApproval {
                    approval_proof_enc,
                    expires_at: challenge.expires_at,
                    passkey_use,
                }),
            },
            now,
        )
        .await;
    let output = decided.map_err(|error| match error {
        MastError::VaultLocked(message) => ApiError::vault_locked(message),
        MastError::Crypto(_) => ApiError::forbidden("Invalid vault password"),
        MastError::Unauthorized(msg) if msg.contains("vault password") => {
            ApiError::forbidden("Invalid vault password")
        }
        MastError::Unauthorized(_) => ApiError::unauthorized("Passkey verification failed"),
        other => other.into(),
    })?;
    let call = CallView::open(&state, &output.approval);
    let dto = approval_dto(
        &state,
        &output.approval,
        &display,
        call,
        Some(output.approval.approval_mode.max(ApprovalMode::OncePasskey)),
    )?;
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
                passkey_approval: None,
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
    reason: &'static str,
) -> ApiResult<Private> {
    audit_quick_denied(state, token, reason).await?;
    Err(ApiError::unauthorized("Invalid or expired action token"))
}

async fn audit_quick_denied(
    state: &AppState,
    token: Option<&ApprovalActionToken>,
    reason: &'static str,
) -> ApiResult<()> {
    state
        .audit(AuditRecord::QuickDecisionDenied { token, reason })
        .await?;
    Ok(())
}
