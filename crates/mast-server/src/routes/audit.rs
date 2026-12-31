//! Audit log viewer and SHA-512 hash-chain verification.

use axum::Json;
use axum::extract::{Query, State};
use mast_core::*;
use mast_crypto::{AuditChainVerifier, AuditVerificationReport};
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
    event_type: Option<String>,
    exclude_event_types: Option<String>,
}

fn event_types(input: Option<String>) -> ApiResult<Vec<String>> {
    let mut types = Vec::new();
    if let Some(input) = input {
        for name in input.split(',') {
            if types.len() == 32
                || !(1..=128).contains(&name.len())
                || !name
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
            {
                return Err(ApiError::validation(
                    "expected 1 to 32 comma-separated event types of 1 to 128 characters [a-z0-9._-]",
                ));
            }
            types.push(name.to_owned());
        }
    }
    Ok(types)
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
        event_types: event_types(query.event_type)?,
        exclude_event_types: event_types(query.exclude_event_types)?,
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

#[derive(serde::Serialize)]
pub struct StoreAuditVerification {
    #[serde(flatten)]
    pub report: AuditVerificationReport,
    pub checkpoint_seq: Option<i64>,
    pub checkpoint_hash_hex: Option<String>,
}

/// Both the management API and offline CLI verify just the live segment.
pub async fn verify_store_audit_chain(store: &dyn AuditRepo) -> MastResult<StoreAuditVerification> {
    let checkpoint = store.latest_audit_checkpoint().await?;
    let checkpoint_seq = checkpoint.as_ref().map(|cp| cp.seq);
    let checkpoint_hash_hex = checkpoint.as_ref().map(|cp| hex::encode(&cp.event_hash));
    let mut cursor = checkpoint_seq.unwrap_or(0);
    let mut verifier = match checkpoint {
        Some(cp) => AuditChainVerifier::from_checkpoint(cp.seq, cp.event_hash)?,
        None => AuditChainVerifier::from_genesis(),
    };
    let report = if let Some(seq) = store.min_audit_seq().await?.filter(|seq| *seq <= cursor) {
        // A keyset scan alone would skip a reinserted archived row.
        AuditVerificationReport {
            valid: false,
            checked_count: 1,
            first_invalid_seq: Some(seq),
            head_hash_hex: None,
        }
    } else {
        'pages: loop {
            let events = store.list_audit_events_after_seq(cursor, 1000).await?;
            if events.is_empty() {
                break;
            }
            for event in events {
                if !verifier.push(&event) {
                    break 'pages;
                }
                cursor = event.seq;
            }
        }
        verifier.finish()
    };
    Ok(StoreAuditVerification {
        report,
        checkpoint_seq,
        checkpoint_hash_hex,
    })
}

pub async fn verify(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ApiResult<Json<StoreAuditVerification>> {
    Ok(Json(verify_store_audit_chain(state.store.as_ref()).await?))
}
