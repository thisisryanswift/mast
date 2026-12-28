//! Grant Preset suggestions for one Service.

use axum::Json;
use axum::extract::{Path, Query, State};
use mast_core::*;
use mast_policy::{GrantPreset, HTTP_READ_ONLY_RULES, assess_tool, covering_rule};
use mast_store::GrantRepo;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{manageable_grant, member_service};
use crate::auth::AuthUser;
use crate::dto::tool_dto;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct PresetsQuery {
    /// Refuse with `422` unless the Service supports this preset.
    preset: Option<String>,
    /// Also report which saved Policy Rule on this Grant decides each tool.
    grant_id: Option<String>,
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
    let mut out = json!({
        "service_kind": service.service_kind.as_str(),
        "tools_synced_at": service.tools_synced_at,
        "has_annotations": false,
        "supported_presets": supported,
        "unknown_tool_action": UnknownToolAction::Deny.as_str(),
        "tools": [],
    });
    if service.service_kind == ServiceKind::HttpUpstream {
        out["read_only"] = HTTP_READ_ONLY_RULES
            .iter()
            .map(|(capability, effect)| {
                json!({ "capability": capability, "effect": effect.as_str() })
            })
            .collect();
        return Ok(Json(out));
    }

    let saved_rules = match query.grant_id {
        Some(grant_id) => {
            let (_, grant) = manageable_grant(&state, &auth, &grant_id).await?;
            if grant.service_id != service.id {
                return Err(ApiError::not_found("Grant not found"));
            }
            Some(state.store.list_policy_rules(&grant.id).await?)
        }
        None => None,
    };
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
            if let Some(rules) = &saved_rules {
                // `null` means `unknown_tool_action` decides.
                value["decided_by"] = covering_rule(rules, &tool.name).map_or(
                    Value::Null,
                    |rule| json!({ "capability": rule.capability, "effect": rule.effect.as_str() }),
                );
            }
            value
        })
        .collect();
    Ok(Json(out))
}
