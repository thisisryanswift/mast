//! Audit log viewer and SHA-512 hash-chain verification.

use axum::Json;
use axum::extract::{Query, State};
use mast_core::*;
use mast_crypto::verify_audit_chain;
use mast_store::{AuditListFilter, AuditRepo};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::AuthUser;
use crate::dto::audit_dto;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

const DEFAULT_LIMIT: u32 = 100;

#[derive(Deserialize)]
pub struct ListQuery {
    limit: Option<u32>,
    before_seq: Option<i64>,
    decision: Option<String>,
    service_id: Option<String>,
    agent_id: Option<String>,
}

pub async fn list(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(query): Query<ListQuery>,
) -> ApiResult<Json<Value>> {
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, 1000);
    let filter = AuditListFilter {
        limit: Some(limit),
        before_seq: query.before_seq,
        decision: query
            .decision
            .filter(|d| !d.is_empty())
            .map(|d| {
                AuditDecision::parse(&d).ok_or_else(|| ApiError::validation("unknown decision"))
            })
            .transpose()?,
        service_id: query
            .service_id
            .filter(|s| !s.is_empty())
            .map(ServiceId::from),
        actor_id: query.agent_id.filter(|s| !s.is_empty()),
        // Admins see the whole instance log; members see only their own events.
        owner_user_id: (auth.user.role != UserRole::Admin).then(|| auth.user.id.clone()),
    };
    let events = state.store.list_audit_events(&filter).await?;
    let next_before_seq = (events.len() == limit as usize)
        .then(|| events.last().map(|e| e.seq))
        .flatten();
    Ok(Json(json!({
        "events": events.iter().map(audit_dto).collect::<Vec<_>>(),
        "next_before_seq": next_before_seq,
    })))
}

pub async fn verify(State(state): State<AppState>, _auth: AuthUser) -> ApiResult<Json<Value>> {
    let events = state.store.list_all_audit_events_ordered().await?;
    let report = verify_audit_chain(&events);
    Ok(Json(json!({
        "valid": report.valid,
        "checked_count": report.checked_count,
        "first_invalid_seq": report.first_invalid_seq,
        "head_hash_hex": report.head_hash_hex,
    })))
}
