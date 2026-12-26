//! Agent-facing Service endpoints under `/api/v1/services/{id}/...`:
//! OpenSSH CA public key + certificate signing, and generic-login break-glass checkout.
//!
//! These are mounted outside the browser CSRF middleware: they authenticate with an
//! Agent Bearer token (never cookies), except `ssh/ca-pubkey`, which also accepts the
//! owning human session for the read-only public key.

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, StatusCode};
use mast_broker::SshSignRequest;
use mast_core::*;
use mast_jit::{JitOutcome, JitRequestInput};
use mast_policy::{PolicyDecision, PolicyInput, evaluate_policy};
use mast_store::{ApprovalRepo, GrantRepo};
use serde::Deserialize;
use serde_json::{Value, json};

use super::agent_auth::{authenticate_agent, granted_service_by_id, has_bearer};
use super::{ApiJson, member_service};
use crate::auth::authenticate;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

const SSH_MIN_TTL: u64 = 60;
const SSH_MAX_TTL: u64 = 900;
const CHECKOUT_CAPABILITY: &str = "secret:checkout";

/// `GET /api/v1/services/{id}/ssh/ca-pubkey`: owning human session OR granted Agent.
pub async fn ca_pubkey(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let service = if has_bearer(&headers) {
        let now = now_ms();
        let path = format!("/api/v1/services/{id}/ssh/ca-pubkey");
        let agent = authenticate_agent(&state, &headers, &path, now).await?;
        granted_service_by_id(&state, &agent, &id, now).await?.1
    } else {
        let auth = authenticate(&headers, &state)
            .await?
            .ok_or_else(|| ApiError::unauthorized("Authentication required"))?;
        member_service(&state, &auth, &id).await?.1
    };
    if service.service_kind != ServiceKind::SshTarget {
        return Err(ApiError::not_found("SSH CA not found"));
    }
    let key = state
        .ssh_broker
        .get_ca_public_key(&service)
        .await
        .map_err(|error| match error {
            // A missing CA key is not an authentication failure.
            MastError::Unauthorized(_) => ApiError::not_found("SSH CA not found"),
            other => other.into(),
        })?;
    Ok(Json(
        json!({ "service_id": service.id, "ca_public_key": key }),
    ))
}

/// `POST /api/v1/services/{id}/ssh/sign`: mint a short-lived OpenSSH user certificate.
pub async fn sign(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(mut body): ApiJson<SshSignRequest>,
) -> ApiResult<Json<Value>> {
    let now = now_ms();
    let path = format!("/api/v1/services/{id}/ssh/sign");
    let agent = authenticate_agent(&state, &headers, &path, now).await?;
    let (vault, service, grant) = granted_service_by_id(&state, &agent, &id, now).await?;
    body.ttl_seconds = Some(
        body.ttl_seconds
            .unwrap_or(300)
            .clamp(SSH_MIN_TTL, SSH_MAX_TTL),
    );
    let signed = state
        .ssh_broker
        .sign_user_certificate(&agent, &vault, &service, &grant, body, now)
        .await
        .map_err(broker_error)?;
    Ok(Json(
        serde_json::to_value(signed).map_err(|_| ApiError::internal())?,
    ))
}

#[derive(Deserialize)]
pub struct CheckoutBody {
    reason: String,
}

/// `POST /api/v1/services/{id}/secret/checkout`: break-glass raw generic-login checkout.
///
/// Disabled unless the Service opted in. Policy `secret:checkout` must resolve to
/// `allow`, or `ask` approved by the Vault owner (inline or via a matching Lease).
pub async fn checkout(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CheckoutBody>,
) -> ApiResult<Response> {
    let now = now_ms();
    let path = format!("/api/v1/services/{id}/secret/checkout");
    let agent = authenticate_agent(&state, &headers, &path, now).await?;
    let (vault, service, grant) = granted_service_by_id(&state, &agent, &id, now).await?;
    let reason = body.reason;
    let checkout = |approved: bool| {
        let state = state.clone();
        let (agent, vault, service, grant, reason) = (
            agent.clone(),
            vault.clone(),
            service.clone(),
            grant.clone(),
            reason.clone(),
        );
        async move {
            let result = state
                .secret_broker
                .checkout_break_glass(
                    &agent,
                    &vault,
                    &service,
                    &grant,
                    &reason,
                    approved,
                    now_ms(),
                )
                .await
                .map_err(broker_error)?;
            let value = serde_json::to_value(&result).map_err(|_| ApiError::internal())?;
            ApiResult::Ok((StatusCode::OK, Json(value)).into_response())
        }
    };
    let config: Value = serde_json::from_str(&service.config_json).unwrap_or(Value::Null);
    let enabled = config["allow_break_glass_checkout"].as_bool() == Some(true);
    if !enabled
        || reason.trim().is_empty()
        || reason.len() > 4096
        || reason.chars().any(char::is_control)
    {
        // The broker re-checks, audits the refusal, and fails closed (403 / 422)
        // before any approval request or notification is created.
        return checkout(false).await;
    }
    let args = json!({ "reason": reason });
    let rules = state.store.list_policy_rules(&grant.id).await?;
    let decision = evaluate_policy(PolicyInput {
        grant: Some(&grant),
        rules: &rules,
        active_lease: None,
        capability: CHECKOUT_CAPABILITY,
        args: &args,
        now_ms: now,
    });
    match decision {
        PolicyDecision::Allow { .. } | PolicyDecision::Deny { .. } => checkout(false).await,
        PolicyDecision::Ask { .. } => {
            let call_hash = compute_call_hash(
                agent.id.as_str(),
                service.id.as_str(),
                CHECKOUT_CAPABILITY,
                &args,
            );
            let has_lease = state
                .store
                .list_active_leases(&grant.id, CHECKOUT_CAPABILITY, now)
                .await?
                .iter()
                .any(|lease| {
                    lease
                        .call_hash
                        .as_deref()
                        .is_none_or(|hash| hash == call_hash.as_slice())
                });
            if has_lease {
                // The broker atomically consumes the matching Lease.
                return checkout(false).await;
            }
            // Never persist or broadcast raw caller-controlled checkout reasons
            // (which could contain secret material); bind approval to the exact
            // call via `call_hash_override` instead.
            let outcome = state
                .jit
                .request_approval(
                    JitRequestInput {
                        grant: grant.clone(),
                        agent: agent.clone(),
                        service: service.clone(),
                        vault: vault.clone(),
                        capability: CHECKOUT_CAPABILITY.into(),
                        args: json!({ "reason_length": reason.len() }),
                        call_hash_override: Some(call_hash),
                    },
                    now,
                )
                .await?;
            match outcome {
                JitOutcome::ApprovedInline { .. } => {
                    // The hold can last a minute: the token may have lapsed meanwhile. The
                    // broker re-checks everything else, but never sees the token.
                    let current = authenticate_agent(&state, &headers, &path, now_ms()).await?;
                    if current.id != agent.id {
                        return Err(ApiError::unauthorized("Valid Agent token required"));
                    }
                    checkout(true).await
                }
                JitOutcome::PendingTicket {
                    approval_id,
                    review_path,
                    expires_at,
                    retry_hint,
                } => Ok((
                    StatusCode::ACCEPTED,
                    Json(json!({
                        "status": "pending_approval",
                        "approval_id": approval_id,
                        "review_path": review_path,
                        "expires_at": expires_at,
                        "retry_hint": retry_hint,
                    })),
                )
                    .into_response()),
                JitOutcome::Denied { .. } => Err(ApiError::forbidden("Checkout denied")),
                JitOutcome::RateLimited { reason } => Err(ApiError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limited",
                    reason,
                )),
            }
        }
    }
}

/// Broker refusals map onto the API envelope. A missing Credential is reported as a
/// `404` rather than an Agent authentication failure.
fn broker_error(error: MastError) -> ApiError {
    match error {
        MastError::Unauthorized(message) if message.contains("Credential") => {
            ApiError::not_found("Credential not found")
        }
        other => other.into(),
    }
}
