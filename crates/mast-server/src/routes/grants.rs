//! Grants and 3-state Policy Rules.

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use mast_core::*;
use mast_policy::{MAX_CAPABILITY_BYTES, validate_constraints_json};
use mast_store::{
    AgentRepo, GrantExpectation, GrantListFilter, GrantRepo, GrantWrite, NewGrant, RuleConstraints,
    RuleDraft,
};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Value, json};

use super::{
    ApiJson, JsonObject, can_manage_grant_for, manageable_grant, non_null, service_with_role,
};
use crate::auth::{AuthUser, require_step_up};
use crate::dto::{ToolNames, grant_dto, grant_dto_with};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// Bounds one policy save, which holds the write lock and audits every rule.
const MAX_RULES_PER_GRANT: usize = 2000;
/// Priorities survive a round trip through a JavaScript number.
const MAX_PRIORITY: i64 = (1 << 53) - 1;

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
    // Grants on Vaults the caller owns or edits, plus every Grant of their own Agents.
    let found = state
        .store
        .list_grants_for_user(&auth.user.id, &filter)
        .await?;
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
    #[serde(default, deserialize_with = "non_null")]
    approval_mode: Option<String>,
    /// Kept as text: parsing it here would round integers beyond 64 bits unnoticed.
    #[serde(default)]
    constraints: Option<Box<RawValue>>,
    /// The same object as JSON text, for clients that cannot represent its numbers.
    #[serde(default)]
    constraints_json: Option<String>,
    /// Copies the stored constraints of this existing Policy Rule byte for byte.
    #[serde(default)]
    constraints_from: Option<String>,
    priority: Option<i64>,
}

/// Validates rules as sent. `existing` are the rules `constraints_from` may refer to; the
/// store resolves the reference again under the write lock.
pub fn draft_rules(inputs: Vec<RuleInput>, existing: &[PolicyRule]) -> ApiResult<Vec<RuleDraft>> {
    if inputs.len() > MAX_RULES_PER_GRANT {
        return Err(ApiError::validation(format!(
            "a Grant may hold at most {MAX_RULES_PER_GRANT} Policy Rules (got {})",
            inputs.len()
        )));
    }
    let by_id: HashMap<_, _> = existing
        .iter()
        .map(|rule| (rule.id.as_str(), rule))
        .collect();
    // Constraints never change under an ID, so each referenced rule is checked once.
    let mut checked: HashMap<String, Result<(), String>> = HashMap::new();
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
            let approval_mode = match input.approval_mode.as_deref() {
                None => ApprovalMode::Any,
                Some(raw) => ApprovalMode::parse(raw).ok_or_else(|| {
                    invalid("approval_mode must be any, once, or once_passkey".into())
                })?,
            };
            if effect != PolicyEffect::Ask && approval_mode != ApprovalMode::Any {
                return Err(invalid(
                    "approval_mode other than any is only valid when effect is ask".into(),
                ));
            }
            let priority = input.priority.unwrap_or(100);
            if !(-MAX_PRIORITY..=MAX_PRIORITY).contains(&priority) {
                return Err(invalid("priority must be within ±(2^53 - 1)".into()));
            }
            let text = match (
                input.constraints,
                input.constraints_json,
                input.constraints_from,
            ) {
                (None, None, None) => "{}".to_owned(),
                (Some(raw), None, None) => raw.get().to_owned(),
                (None, Some(text), None) => text,
                (None, None, Some(id)) => {
                    let check = checked.entry(id.clone()).or_insert_with(|| {
                        by_id.get(id.as_str()).map_or(Ok(()), |rule| {
                            validate_constraints_json(&rule.constraints_json)
                        })
                    });
                    check
                        .clone()
                        .map_err(|problem| invalid(format!("invalid constraints: {problem}")))?;
                    return Ok(RuleDraft {
                        capability,
                        effect,
                        approval_mode,
                        constraints: RuleConstraints::CopyOf(id.into()),
                        priority,
                    });
                }
                _ => {
                    return Err(invalid(
                        "use only one of constraints, constraints_json and constraints_from".into(),
                    ));
                }
            };
            validate_constraints_json(&text)
                .map_err(|problem| invalid(format!("invalid constraints: {problem}")))?;
            // Validated as exactly representable, so this only drops formatting.
            let constraints = serde_json::from_str::<Value>(&text)
                .map_err(|_| invalid("constraints are not valid JSON".into()))?
                .to_string();
            Ok(RuleDraft {
                capability,
                effect,
                approval_mode,
                constraints: RuleConstraints::Json(constraints),
                priority,
            })
        })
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
    expected_service_revision: Option<String>,
}

pub fn parse_unknown(raw: &str) -> ApiResult<UnknownToolAction> {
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
    let (_, service, role) = service_with_role(&state, &auth, body.service_id.trim()).await?;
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
    let rules = draft_rules(body.rules.unwrap_or_default(), &[])?;
    state
        .store
        .create_grant_policy(NewGrant {
            grant: grant.clone(),
            rules,
            expected_service_revision: body.expected_service_revision,
        })
        .await?;
    let dto = grant_dto(&*state.store, &grant, &auth.user.id).await?;
    Ok((StatusCode::CREATED, Json(json!({ "grant": dto }))).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchBody {
    #[serde(default, deserialize_with = "non_null")]
    unknown_tool_action: Option<String>,
    #[serde(default, deserialize_with = "non_null")]
    max_pending_approvals: Option<i64>,
    #[serde(default, deserialize_with = "non_null")]
    deny_cooldown_seconds: Option<i64>,
    /// `false` restores the Grant and requires both expected revisions.
    #[serde(default, deserialize_with = "non_null")]
    revoked: Option<bool>,
    #[serde(default, deserialize_with = "non_null")]
    expected_grant_revision: Option<String>,
    #[serde(default, deserialize_with = "non_null")]
    expected_service_revision: Option<String>,
}

/// Changes only the fields sent, leaving a concurrent change to the others alone.
pub async fn patch(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(JsonObject(body)): ApiJson<JsonObject<PatchBody>>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let (_, grant) = manageable_grant(&state, &auth, &id).await?;
    let settings = Settings {
        unknown_tool_action: body.unknown_tool_action,
        max_pending_approvals: body.max_pending_approvals,
        deny_cooldown_seconds: body.deny_cooldown_seconds,
    };
    let expected = GrantExpectation {
        grant_revision: body.expected_grant_revision,
        service_revision: body.expected_service_revision,
        ..GrantExpectation::default()
    };
    let write = settings.write(
        &auth,
        &grant,
        GrantEdit::Settings,
        None,
        body.revoked,
        expected,
    )?;
    save(&state, &auth, write).await
}

struct Settings {
    unknown_tool_action: Option<String>,
    max_pending_approvals: Option<i64>,
    deny_cooldown_seconds: Option<i64>,
}

impl Settings {
    fn write(
        self,
        auth: &AuthUser,
        grant: &Grant,
        edit: GrantEdit,
        rules: Option<Vec<RuleDraft>>,
        revoked: Option<bool>,
        expected: GrantExpectation,
    ) -> ApiResult<GrantWrite> {
        validate_limits(
            self.max_pending_approvals
                .unwrap_or(grant.max_pending_approvals),
            self.deny_cooldown_seconds
                .unwrap_or(grant.deny_cooldown_seconds),
        )?;
        Ok(GrantWrite {
            actor: auth.user.id.clone(),
            grant_id: grant.id.clone(),
            unknown_tool_action: self
                .unknown_tool_action
                .as_deref()
                .map(parse_unknown)
                .transpose()?,
            max_pending_approvals: self.max_pending_approvals,
            deny_cooldown_seconds: self.deny_cooldown_seconds,
            rules,
            revoked,
            expected,
            edit,
            now_ms: now_ms(),
        })
    }
}

async fn save(state: &AppState, auth: &AuthUser, write: GrantWrite) -> ApiResult<Json<Value>> {
    let grant = state.store.write_grant_policy(write).await?;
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
    expected_grant_revision: Option<String>,
    expected_service_revision: Option<String>,
    /// Refuse with `409` if the Grant is revoked or expired when the write commits.
    #[serde(default)]
    require_active: bool,
    /// Also restore the revoked Grant that `expected_grant_revision` identifies, on the
    /// Service that `expected_service_revision` identifies.
    #[serde(default)]
    restore: bool,
}

/// Saves settings and Policy Rules in one transaction. A revoked Grant stays revoked unless
/// the request asks to restore exactly the revoked state it was planned against.
pub async fn put_rules(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<RulesBody>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let (_, grant) = manageable_grant(&state, &auth, &id).await?;
    if body.restore && body.require_active {
        return Err(ApiError::validation(
            "restore and require_active cannot be combined",
        ));
    }
    let existing = state.store.list_policy_rules(&grant.id).await?;
    let rules = draft_rules(body.rules, &existing)?;
    let settings = Settings {
        unknown_tool_action: body.unknown_tool_action,
        max_pending_approvals: body.max_pending_approvals,
        deny_cooldown_seconds: body.deny_cooldown_seconds,
    };
    let expected = GrantExpectation {
        rule_ids: body
            .expected_rule_ids
            .map(|ids| ids.into_iter().map(PolicyRuleId::from).collect()),
        grant_revision: body.expected_grant_revision,
        service_revision: body.expected_service_revision,
        active: body.require_active,
    };
    let revoked = body.restore.then_some(false);
    let write = settings.write(
        &auth,
        &grant,
        GrantEdit::Rules,
        Some(rules),
        revoked,
        expected,
    )?;
    save(&state, &auth, write).await
}

pub async fn delete(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let (_, grant) = manageable_grant(&state, &auth, &id).await?;
    state
        .store
        .delete_grant_with_audit(&grant.id, &auth.user.id, now_ms())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
