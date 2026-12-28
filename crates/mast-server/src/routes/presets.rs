//! Reviewing a policy before it is saved: Grant Preset suggestions, and what a draft changes.

use axum::Json;
use axum::extract::{Path, Query, State};
use mast_core::*;
use mast_policy::{
    GrantPreset, HTTP_READ_ONLY_RULES, PolicyIndex, PolicyView, assess_tool, compare_policies,
};
use mast_store::{GrantRepo, MAX_POLICY_BYTES, resolve_rules};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::grants::{RuleInput, draft_rules, parse_unknown};
use super::{ApiJson, manageable_grant, member_service};
use crate::auth::AuthUser;
use crate::dto::tool_dto;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct PresetsQuery {
    /// Refuse with `422` unless the Service supports this preset.
    preset: Option<String>,
    /// Also report what the saved policy of this Grant does with each tool.
    grant_id: Option<String>,
}

/// A Grant on `service` the caller may manage, with its rules.
async fn grant_on(
    state: &AppState,
    auth: &AuthUser,
    service: &Service,
    grant_id: Option<&str>,
) -> ApiResult<Option<(Grant, Vec<PolicyRule>)>> {
    let Some(grant_id) = grant_id else {
        return Ok(None);
    };
    let (_, grant) = manageable_grant(state, auth, grant_id).await?;
    if grant.service_id != service.id {
        return Err(ApiError::not_found("Grant not found"));
    }
    let rules = state.store.list_policy_rules(&grant.id).await?;
    Ok(Some((grant, rules)))
}

/// Reads only the cached catalog, so it works while the Vault is locked and never contacts
/// the upstream. It suggests rules; saving them is a separate, step-up protected request.
pub async fn get(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    Query(query): Query<PresetsQuery>,
) -> ApiResult<Json<Value>> {
    let (_, service) = member_service(&state, &auth, &id).await?;
    let supported = GrantPreset::supported_by(service.service_kind)?;
    if let Some(raw) = query.preset {
        GrantPreset::parse(&raw)
            .ok_or_else(|| ApiError::validation("preset must be read_only, read_ask, or ask_all"))?
            .require_supported_by(service.service_kind)?;
    }
    let saved = grant_on(&state, &auth, &service, query.grant_id.as_deref()).await?;
    let mut out = json!({
        "service_kind": service.service_kind.as_str(),
        "service_revision": service_revision(&service),
        "tools_synced_at": service.tools_synced_at,
        "has_annotations": false,
        "supported_presets": supported,
        "unknown_tool_action": UnknownToolAction::Deny.as_str(),
        "tools": [],
    });
    if let Some((grant, rules)) = &saved {
        out["grant_revision"] = json!(grant_revision(grant, rules));
    }
    if service.service_kind == ServiceKind::HttpUpstream {
        out["read_only"] = HTTP_READ_ONLY_RULES
            .iter()
            .map(|(capability, effect)| {
                json!({ "capability": capability, "effect": effect.as_str() })
            })
            .collect();
        return Ok(Json(out));
    }

    let index = saved
        .as_ref()
        .map(|(grant, rules)| PolicyIndex::new(grant.unknown_tool_action, rules));
    let tools: Vec<DiscoveredTool> = match service.discovered_tools_json.as_deref() {
        // Treating an unreadable catalog as empty would invite replacing rules with nothing.
        Some(raw) => serde_json::from_str(raw).map_err(|_| {
            ApiError::validation("The cached tool catalog is unreadable; sync tools first")
        })?,
        None => Vec::new(),
    };
    out["has_annotations"] = json!(tools.iter().any(|tool| tool.annotations.is_some()));
    out["tools"] = tools
        .iter()
        .map(|tool| {
            let assessment = assess_tool(tool);
            let mut value = tool_dto(tool);
            if let Some(object) = value.as_object_mut() {
                object.remove("input_schema");
            }
            value["category"] = json!(assessment.category);
            value["source"] = json!(assessment.source);
            value["flags"] = json!(assessment.flags);
            value["supported"] = json!(assessment.supported());
            value["effects"] = GrantPreset::ALL
                .iter()
                .map(|preset| {
                    let effect = assessment.effect(*preset).map(|effect| effect.as_str());
                    (preset.as_str().to_owned(), json!(effect))
                })
                .collect::<Map<_, _>>()
                .into();
            if let Some(index) = &index {
                value["access"] = json!(index.access(&tool.name));
            }
            value
        })
        .collect();
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct PreviewBody {
    /// The Grant the draft would replace. Omit it for a new Grant.
    grant_id: Option<String>,
    unknown_tool_action: Option<String>,
    rules: Vec<RuleInput>,
}

/// Evaluates a whole draft with the real matcher and compares it to the saved policy, as if
/// the Grant were active. Saves nothing.
pub async fn preview(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<PreviewBody>,
) -> ApiResult<Json<Value>> {
    let (_, service) = member_service(&state, &auth, &id).await?;
    let saved = grant_on(&state, &auth, &service, body.grant_id.as_deref()).await?;
    let current = saved.as_ref().map_or(&[][..], |(_, rules)| rules);
    let unknown = match body.unknown_tool_action.as_deref() {
        Some(raw) => parse_unknown(raw)?,
        None => saved
            .as_ref()
            .map_or(UnknownToolAction::Deny, |(grant, _)| {
                grant.unknown_tool_action
            }),
    };
    let grant_id = saved
        .as_ref()
        .map_or_else(GrantId::new, |(grant, _)| grant.id.clone());
    let drafts = draft_rules(body.rules, current)?;
    let draft = resolve_rules(&grant_id, drafts, current, MAX_POLICY_BYTES, now_ms())?;
    let catalog = service
        .discovered_tools_json
        .as_deref()
        .map(serde_json::from_str::<Vec<DiscoveredTool>>);
    let mut out = json!({
        "service_revision": service_revision(&service),
        "grant_revision": saved.as_ref().map(|(grant, rules)| grant_revision(grant, rules)),
        "grant_status": saved.as_ref().map(|(grant, _)| grant.status(now_ms()).as_str()),
        // Rules are compared either way, but tools only if they are known.
        "catalog": match &catalog {
            None => "missing",
            Some(Err(_)) => "unreadable",
            Some(Ok(_)) => "ready",
        },
    });
    let tools = catalog.and_then(Result::ok).unwrap_or_default();
    let kind = service.service_kind;
    // Up to 2000 tools against 2000 patterns, twice.
    let diff = tokio::task::spawn_blocking(move || {
        let before = saved.as_ref().map(|(grant, rules)| PolicyView {
            unknown: grant.unknown_tool_action,
            rules,
        });
        let after = PolicyView {
            unknown,
            rules: &draft,
        };
        compare_policies(kind, before, after, tools.iter().map(|t| t.name.as_str()))
    })
    .await
    .map_err(|_| ApiError::internal())?;
    if let (Some(out), Value::Object(diff)) = (out.as_object_mut(), json!(diff)) {
        out.extend(diff);
    }
    Ok(Json(out))
}
