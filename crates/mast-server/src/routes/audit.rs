//! Audit log viewer and SHA-512 hash-chain verification.

use std::collections::HashSet;

use axum::Json;
use axum::extract::{Query, State};
use mast_core::*;
use mast_store::{AgentRepo, AuditListFilter, AuditRepo};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::audit_verify::{StoreAuditVerification, verify_store_audit_chain};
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
    agent_token_id: Option<String>,
    event_type: Option<String>,
    exclude_event_types: Option<String>,
}

fn parse_agent_token_id(input: Option<String>) -> ApiResult<Option<AgentTokenId>> {
    let Some(raw) = input else {
        return Ok(None);
    };
    if raw.is_empty()
        || raw.len() > 128
        || raw.starts_with(AGENT_TOKEN_PREFIX)
        || !raw.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(ApiError::validation(
            "expected agent_token_id of 1 to 128 non-whitespace ASCII characters (token ID, not bearer secret)",
        ));
    }
    Ok(Some(AgentTokenId::from(raw)))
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
    let is_admin = auth.user.role == UserRole::Admin;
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
        agent_token_id: parse_agent_token_id(query.agent_token_id)?,
        // Admins see the whole instance log; members see only their own events.
        owner_user_id: (!is_admin).then(|| auth.user.id.clone()),
    };
    let events = state.store.list_audit_events(&filter).await?;
    let owned_agents: Option<HashSet<String>> = if is_admin {
        None
    } else {
        Some(
            state
                .store
                .list_agents_for_user(&auth.user.id)
                .await?
                .into_iter()
                .map(|a| a.id.to_string())
                .collect(),
        )
    };
    let next_before_seq = (events.len() == limit as usize)
        .then(|| events.last().map(|e| e.seq))
        .flatten();
    Ok(Json(json!({
        "events": events
            .iter()
            .map(|event| {
                let include_token = match &owned_agents {
                    None => true,
                    Some(owned) => {
                        event.actor_kind == ActorKind::Agent
                            && event
                                .actor_id
                                .as_deref()
                                .is_some_and(|id| owned.contains(id))
                    }
                };
                audit_dto(event, include_token)
            })
            .collect::<Vec<_>>(),
        "next_before_seq": next_before_seq,
    })))
}

pub async fn verify(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ApiResult<Json<StoreAuditVerification>> {
    Ok(Json(verify_store_audit_chain(state.store.as_ref()).await?))
}
