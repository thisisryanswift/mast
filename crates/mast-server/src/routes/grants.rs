//! Grants and 3-state Policy Rules.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use mast_core::*;
use mast_policy::{MAX_CAPABILITY_BYTES, validate_constraints_json};
use mast_store::{
    AgentRepo, GrantListFilter, GrantPolicyUpdate, GrantRepo, ServiceRepo, VaultRepo,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{ApiJson, can_manage_grant_for, manageable_grant, service_with_role};
use crate::auth::{AuthUser, require_step_up};
use crate::dto::{ToolNames, grant_dto, grant_dto_with};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::vault_keys::{audit_user, user_audit_event};

/// Bounds one policy save, which holds the write lock and audits every rule.
const MAX_RULES_PER_GRANT: usize = 2000;

#[derive(Deserialize)]
pub struct ListQuery {
    agent_id: Option<String>,
    service_id: Option<String>,
}

pub async fn list(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(query): Query<ListQuery>,
) -> ApiResult<Json<Value>> {
    let filter = GrantListFilter {
        agent_id: query.agent_id.filter(|s| !s.is_empty()).map(AgentId::from),
        service_id: query
            .service_id
            .filter(|s| !s.is_empty())
            .map(ServiceId::from),
        vault_id: None,
    };
    // Grants on Vaults the caller owns plus inbound Grants on the caller's own Agents.
    let mut found = state
        .store
        .list_grants_for_user(&auth.user.id, &filter)
        .await?;
    // Plus every Grant on Shared Vaults where the caller is `owner`/`editor`.
    for (vault, role) in state.store.list_vaults_for_member(&auth.user.id).await? {
        if !role.can_grant_any_agent() || vault.owner_user_id == auth.user.id {
            continue;
        }
        let shared = GrantListFilter {
            vault_id: Some(vault.id.clone()),
            ..filter.clone()
        };
        found.extend(
            state
                .store
                .list_grants_for_user(&vault.owner_user_id, &shared)
                .await?,
        );
    }
    let mut seen = std::collections::HashSet::new();
    found.retain(|grant| seen.insert(grant.id.clone()));
    found.sort_by(|a, b| (a.created_at, a.id.as_str()).cmp(&(b.created_at, b.id.as_str())));
    let mut grants = Vec::new();
    let mut tool_names = ToolNames::default();
    for grant in found {
        grants.push(grant_dto_with(&*state.store, &grant, &auth.user.id, &mut tool_names).await?);
    }
    Ok(Json(json!({ "grants": grants })))
}

#[derive(Deserialize)]
pub struct RuleInput {
    capability: String,
    effect: String,
    #[serde(default)]
    constraints: Option<Map<String, Value>>,
    /// Copies the stored constraints of this existing Policy Rule byte for byte, so a client
    /// that did not edit them cannot corrupt them (JavaScript rounds large integers).
    #[serde(default)]
    constraints_from: Option<String>,
    priority: Option<i64>,
}

fn build_rules(
    grant_id: &GrantId,
    inputs: Vec<RuleInput>,
    existing: &[PolicyRule],
) -> ApiResult<Vec<PolicyRule>> {
    if inputs.len() > MAX_RULES_PER_GRANT {
        return Err(ApiError::validation(format!(
            "a Grant may hold at most {MAX_RULES_PER_GRANT} Policy Rules (got {})",
            inputs.len()
        )));
    }
    let now = now_ms();
    inputs
        .into_iter()
        .enumerate()
        .map(|(index, input)| {
            // Debug formatting escapes control and bidi characters in the name.
            let shown: String = input.capability.chars().take(80).collect();
            let invalid = |problem: String| {
                ApiError::validation(format!("rules[{index}] ({shown:?}): {problem}"))
                    .with_details(json!({ "rule_index": index }))
            };
            let capability = input.capability;
            if capability.trim() != capability {
                // Trimming would save a rule for a different capability.
                return Err(invalid(
                    "capability must not start or end with whitespace".into(),
                ));
            }
            if capability.is_empty() || capability.len() > MAX_CAPABILITY_BYTES {
                return Err(invalid(format!(
                    "capability must be 1-{MAX_CAPABILITY_BYTES} bytes (got {})",
                    capability.len()
                )));
            }
            let effect = PolicyEffect::parse(&input.effect)
                .ok_or_else(|| invalid("effect must be allow, ask, or deny".into()))?;
            let constraints_json = match (input.constraints, input.constraints_from) {
                (Some(_), Some(_)) => {
                    return Err(invalid(
                        "use either constraints or constraints_from, not both".into(),
                    ));
                }
                (None, Some(id)) => existing
                    .iter()
                    .find(|rule| rule.id.as_str() == id)
                    .map(|rule| rule.constraints_json.clone())
                    .ok_or_else(|| {
                        ApiError::conflict(format!(
                            "rules[{index}]: constraints_from names a Policy Rule that is no \
                             longer on this Grant; reload and retry"
                        ))
                    })?,
                (constraints, None) => Value::Object(constraints.unwrap_or_default()).to_string(),
            };
            validate_constraints_json(&constraints_json)
                .map_err(|problem| invalid(format!("invalid constraints: {problem}")))?;
            Ok(PolicyRule {
                id: PolicyRuleId::new(),
                grant_id: grant_id.clone(),
                capability,
                effect,
                constraints_json,
                priority: input.priority.unwrap_or(100),
                created_at: now,
                updated_at: now,
            })
        })
        .collect()
}

fn audited_rules(rules: &[PolicyRule]) -> Value {
    rules
        .iter()
        .map(|r| json!({ "capability": r.capability, "effect": r.effect.as_str() }))
        .collect()
}

#[derive(Deserialize)]
pub struct CreateBody {
    agent_id: String,
    service_id: String,
    unknown_tool_action: Option<String>,
    max_pending_approvals: Option<i64>,
    deny_cooldown_seconds: Option<i64>,
    rules: Option<Vec<RuleInput>>,
}

fn parse_unknown(raw: &str) -> ApiResult<UnknownToolAction> {
    UnknownToolAction::parse(raw)
        .ok_or_else(|| ApiError::validation("unknown_tool_action must be deny or ask"))
}

fn validate_limits(max_pending: i64, cooldown: i64) -> ApiResult<()> {
    if !(1..=100).contains(&max_pending) {
        return Err(ApiError::validation("max_pending_approvals must be 1-100"));
    }
    if !(0..=86_400).contains(&cooldown) {
        return Err(ApiError::validation(
            "deny_cooldown_seconds must be 0-86400",
        ));
    }
    Ok(())
}

pub async fn create(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<CreateBody>,
) -> ApiResult<Response> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let (vault, service, role) = service_with_role(&state, &auth, body.service_id.trim()).await?;
    // Opt-in cross-user Grants: an `owner`/`editor` of the Service's Vault may grant
    // ANY active Agent, including other Users' Agents; a plain `member` only their own.
    // Disabled or missing Agents are refused.
    let agent = state
        .store
        .get_agent_by_id(&AgentId::from(body.agent_id.trim()))
        .await?
        .filter(|agent| agent.disabled_at.is_none())
        .ok_or_else(|| ApiError::not_found("Agent not found"))?;
    if !can_manage_grant_for(role, &agent, &auth.user.id) {
        return Err(ApiError::forbidden(
            "Vault members may only grant their own Agents",
        ));
    }
    let now = now_ms();
    let grant = Grant {
        id: GrantId::new(),
        agent_id: agent.id.clone(),
        service_id: service.id.clone(),
        granted_by_user_id: auth.user.id.clone(),
        unknown_tool_action: body
            .unknown_tool_action
            .as_deref()
            .map(parse_unknown)
            .transpose()?
            .unwrap_or(UnknownToolAction::Deny),
        max_pending_approvals: body.max_pending_approvals.unwrap_or(3),
        deny_cooldown_seconds: body.deny_cooldown_seconds.unwrap_or(300),
        expires_at: None,
        revoked_at: None,
        created_at: now,
        updated_at: now,
    };
    validate_limits(grant.max_pending_approvals, grant.deny_cooldown_seconds)?;
    let rules = build_rules(&grant.id, body.rules.unwrap_or_default(), &[])?;
    let event = user_audit_event(
        &auth.user.id,
        "grant.created",
        AuditDecision::Info,
        "grant created",
        Some(&vault.id),
        Some(&service.id),
        json!({
            "grant_id": grant.id,
            "agent_id": agent.id,
            "cross_user": agent.owner_user_id != auth.user.id,
            "unknown_tool_action": grant.unknown_tool_action.as_str(),
            "rule_count": rules.len(),
            "rules": audited_rules(&rules),
        }),
    );
    state
        .store
        .create_grant_with_rules(&grant, &rules, event)
        .await?;
    let dto = grant_dto(&*state.store, &grant, &auth.user.id).await?;
    Ok((StatusCode::CREATED, Json(json!({ "grant": dto }))).into_response())
}

#[derive(Deserialize)]
pub struct PatchBody {
    unknown_tool_action: Option<String>,
    max_pending_approvals: Option<i64>,
    deny_cooldown_seconds: Option<i64>,
    revoked: Option<bool>,
}

pub async fn patch(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<PatchBody>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let (_, mut grant) = manageable_grant(&state, &auth, &id).await?;
    if let Some(raw) = body.unknown_tool_action {
        grant.unknown_tool_action = parse_unknown(&raw)?;
    }
    if let Some(max) = body.max_pending_approvals {
        grant.max_pending_approvals = max;
    }
    if let Some(cooldown) = body.deny_cooldown_seconds {
        grant.deny_cooldown_seconds = cooldown;
    }
    validate_limits(grant.max_pending_approvals, grant.deny_cooldown_seconds)?;
    let now = now_ms();
    let revoking = matches!(body.revoked, Some(true));
    match body.revoked {
        Some(true) if grant.revoked_at.is_none() => grant.revoked_at = Some(now),
        Some(false) => grant.revoked_at = None,
        _ => {}
    }
    grant.updated_at = now;
    state.store.update_grant(&grant).await?;
    if revoking {
        let _ = mast_store::ApprovalRepo::revoke_leases_for_grant(&*state.store, &grant.id, now)
            .await?;
    }
    let vault_id = state
        .store
        .get_service_by_id(&grant.service_id)
        .await?
        .map(|s| s.vault_id);
    audit_user(
        &*state.store,
        &auth.user.id,
        "grant.updated",
        AuditDecision::Info,
        "grant updated",
        vault_id.as_ref(),
        Some(&grant.service_id),
        json!({ "grant_id": grant.id, "revoked": grant.revoked_at.is_some() }),
    )
    .await?;
    Ok(Json(
        json!({ "grant": grant_dto(&*state.store, &grant, &auth.user.id).await? }),
    ))
}

#[derive(Deserialize)]
pub struct RulesBody {
    rules: Vec<RuleInput>,
    unknown_tool_action: Option<String>,
    max_pending_approvals: Option<i64>,
    deny_cooldown_seconds: Option<i64>,
    expected_rule_ids: Option<Vec<String>>,
}

/// Saves settings and Policy Rules in one transaction. Never restores a revoked Grant.
pub async fn put_rules(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<RulesBody>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let (vault, grant) = manageable_grant(&state, &auth, &id).await?;
    let unknown_tool_action = body
        .unknown_tool_action
        .as_deref()
        .map(parse_unknown)
        .transpose()?;
    validate_limits(
        body.max_pending_approvals
            .unwrap_or(grant.max_pending_approvals),
        body.deny_cooldown_seconds
            .unwrap_or(grant.deny_cooldown_seconds),
    )?;
    let existing = state.store.list_policy_rules(&grant.id).await?;
    let rules = build_rules(&grant.id, body.rules, &existing)?;
    let audit_event = user_audit_event(
        &auth.user.id,
        "grant.rules_replaced",
        AuditDecision::Info,
        "policy rules replaced",
        Some(&vault.id),
        Some(&grant.service_id),
        json!({
            "grant_id": grant.id,
            "unknown_tool_action": unknown_tool_action
                .unwrap_or(grant.unknown_tool_action)
                .as_str(),
            "rules": audited_rules(&rules),
        }),
    );
    let grant = state
        .store
        .save_grant_policy(GrantPolicyUpdate {
            grant_id: grant.id,
            unknown_tool_action,
            max_pending_approvals: body.max_pending_approvals,
            deny_cooldown_seconds: body.deny_cooldown_seconds,
            rules,
            expected_rule_ids: body
                .expected_rule_ids
                .map(|ids| ids.into_iter().map(PolicyRuleId::from).collect()),
            audit_event,
            now_ms: now_ms(),
        })
        .await?;
    Ok(Json(
        json!({ "grant": grant_dto(&*state.store, &grant, &auth.user.id).await? }),
    ))
}

pub async fn delete(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let (_, grant) = manageable_grant(&state, &auth, &id).await?;
    let vault_id = state
        .store
        .get_service_by_id(&grant.service_id)
        .await?
        .map(|s| s.vault_id);
    state.store.delete_grant(&grant.id).await?;
    audit_user(
        &*state.store,
        &auth.user.id,
        "grant.deleted",
        AuditDecision::Info,
        "grant deleted",
        vault_id.as_ref(),
        Some(&grant.service_id),
        json!({ "grant_id": grant.id }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
