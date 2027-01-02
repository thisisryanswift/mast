//! Reviewing a policy before it is saved: Grant Preset suggestions, and what a draft changes.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use http::header::CONTENT_TYPE;
use mast_core::*;
use mast_policy::{
    DestructiveMode, GrantPreset, HTTP_READ_ONLY_RULES, Limits, PolicyAccess, PolicyView,
    TooExpensive, assess_tool, compare_policies, escape_capability, json_text_len, preset_effect,
};
use mast_store::{GrantRepo, MAX_POLICY_BYTES, resolve_rules};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::sync::Semaphore;

use super::grants::{RuleInput, draft_rules, parse_unknown};
use super::{ApiJson, manageable_grant, member_service};
use crate::auth::AuthUser;
use crate::dto::tool_dto;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// How long a request waits for one of the evaluation slots.
const EVALUATION_WAIT: Duration = Duration::from_secs(5);

/// Writer that stops serialization as soon as the compact JSON would exceed `limit` bytes.
struct CappedWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl CappedWriter {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
        }
    }
}

impl io::Write for CappedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            return Err(io::Error::other(TooExpensive));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialize_capped(value: &Value, limit: usize) -> ApiResult<Vec<u8>> {
    let mut writer = CappedWriter::new(limit);
    serde_json::to_writer(&mut writer, value).map_err(|error| {
        if error.is_io() {
            too_expensive(TooExpensive)
        } else {
            ApiError::internal()
        }
    })?;
    Ok(writer.buf)
}

/// Runs `evaluate` off the async workers, a few at a time, and returns its result as JSON that
/// is also written there: a large result takes a while to build and to serialize.
async fn evaluated(
    slots: &Arc<Semaphore>,
    wait: Duration,
    response_limit: usize,
    evaluate: impl FnOnce() -> ApiResult<Value> + Send + 'static,
) -> ApiResult<Response> {
    let busy = || {
        ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many policies are being evaluated; try again shortly",
        )
    };
    let slot = tokio::time::timeout(wait, slots.clone().acquire_owned())
        .await
        .map_err(|_| busy())?
        .map_err(|_| ApiError::internal())?;
    let body = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        serialize_capped(&evaluate()?, response_limit)
    })
    .await
    .map_err(|_| ApiError::internal())??;
    Ok(([(CONTENT_TYPE, "application/json")], body).into_response())
}

fn too_expensive(error: TooExpensive) -> ApiError {
    ApiError::validation(error.to_string())
}

#[derive(Deserialize)]
pub struct PresetsQuery {
    /// Refuse with `422` unless the Service supports this preset.
    preset: Option<String>,
    /// Destructive-tool handling (`deny` default, or `ask` for `read_ask` / curated MCP presets).
    destructive: Option<String>,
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
) -> ApiResult<Response> {
    let (_, service) = member_service(&state, &auth, &id).await?;
    let supported = GrantPreset::supported_by(service.service_kind)?;
    let destructive = match query.destructive.as_deref() {
        Some(raw) => DestructiveMode::parse(raw)
            .ok_or_else(|| ApiError::validation("destructive must be deny or ask"))?,
        None => DestructiveMode::Deny,
    };
    if destructive == DestructiveMode::Ask && service.service_kind != ServiceKind::McpRemote {
        return Err(ApiError::validation(
            "destructive=ask is supported for mcp_remote Services only",
        ));
    }
    if let Some(raw) = query.preset {
        let preset = GrantPreset::parse(&raw).ok_or_else(|| {
            ApiError::validation(
                "preset must be read_only, read_ask, ask_all, github, slack, google_workspace, or todoist",
            )
        })?;
        preset.require_supported_by(service.service_kind)?;
        if destructive == DestructiveMode::Ask && !preset.supports_destructive_mode() {
            return Err(ApiError::validation(format!(
                "destructive=ask cannot be used with {}; use read_ask or a curated Service preset",
                preset.as_str()
            )));
        }
    }
    let saved = grant_on(&state, &auth, &service, query.grant_id.as_deref()).await?;
    let limits = Limits::default();
    evaluated(
        &state.evaluation_slots,
        EVALUATION_WAIT,
        limits.response_bytes,
        move || describe_presets(&service, supported, destructive, saved, limits),
    )
    .await
}

fn describe_presets(
    service: &Service,
    supported: &[GrantPreset],
    destructive: DestructiveMode,
    saved: Option<(Grant, Vec<PolicyRule>)>,
    mut limits: Limits,
) -> ApiResult<Value> {
    limits.reserve(512).map_err(too_expensive)?;
    let mut out = json!({
        "service_kind": service.service_kind.as_str(),
        "service_revision": service_revision(service),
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
        return Ok(out);
    }

    let tools: Vec<DiscoveredTool> = match service.discovered_tools_json.as_deref() {
        // Treating an unreadable catalog as empty would invite replacing rules with nothing.
        Some(raw) => serde_json::from_str(raw).map_err(|_| {
            ApiError::validation("The cached tool catalog is unreadable; sync tools first")
        })?,
        None => Vec::new(),
    };
    for tool in &tools {
        // The name appears once by itself and once escaped as a capability.
        let escaped = escape_capability(&tool.name);
        let text = json_text_len(&tool.name)
            + json_text_len(&escaped)
            + tool.description.as_deref().map_or(0, json_text_len);
        limits.reserve(768 + text).map_err(too_expensive)?;
    }
    let mut access = Vec::new().into_iter();
    if let Some((grant, rules)) = &saved {
        let view = PolicyView {
            unknown: grant.unknown_tool_action,
            rules,
        };
        let names = tools.iter().map(|tool| tool.name.as_str());
        let described = PolicyAccess::describe(view, names, &mut limits).map_err(too_expensive)?;
        out["rules"] = json!(described.rules);
        access = described.tools.into_iter();
    }
    out["destructive"] = json!(destructive.as_str());
    out["has_annotations"] = json!(tools.iter().any(|tool| tool.annotations.is_some()));
    out["tools"] = tools
        .into_iter()
        .map(|mut tool| {
            let assessment = assess_tool(&tool);
            tool.input_schema = None;
            let mut value = tool_dto(&tool);
            value["category"] = json!(assessment.category);
            value["source"] = json!(assessment.source);
            value["flags"] = json!(assessment.flags);
            value["supported"] = json!(assessment.supported());
            value["effects"] = GrantPreset::ALL
                .iter()
                .map(|preset| {
                    let effect = preset_effect(&tool, &assessment, *preset, destructive)
                        .map(|effect| effect.as_str());
                    (preset.as_str().to_owned(), json!(effect))
                })
                .collect::<Map<_, _>>()
                .into();
            if let Some(access) = access.next() {
                value["access"] = json!(access);
            }
            value
        })
        .collect();
    Ok(out)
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
) -> ApiResult<Response> {
    let (_, service) = member_service(&state, &auth, &id).await?;
    let saved = grant_on(&state, &auth, &service, body.grant_id.as_deref()).await?;
    let limits = Limits::default();
    evaluated(
        &state.evaluation_slots,
        EVALUATION_WAIT,
        limits.response_bytes,
        move || preview_draft(&service, saved, body, limits),
    )
    .await
}

fn preview_draft(
    service: &Service,
    saved: Option<(Grant, Vec<PolicyRule>)>,
    body: PreviewBody,
    limits: Limits,
) -> ApiResult<Value> {
    let current = saved.as_ref().map_or(&[][..], |(_, rules)| rules);
    let before = saved.as_ref().map(|(grant, rules)| PolicyView {
        unknown: grant.unknown_tool_action,
        rules,
    });
    let unknown = match body.unknown_tool_action.as_deref() {
        Some(raw) => parse_unknown(raw)?,
        None => before.map_or(UnknownToolAction::Deny, |view| view.unknown),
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
        "service_revision": service_revision(service),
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
    let after = PolicyView {
        unknown,
        rules: &draft,
    };
    let names = tools.iter().map(|tool| tool.name.as_str());
    let diff = compare_policies(service.service_kind, before, after, names, limits)
        .map_err(too_expensive)?;
    if let (Some(out), Value::Object(diff)) = (out.as_object_mut(), json!(diff)) {
        out.extend(diff);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service(tools: usize) -> Service {
        let tools: Vec<_> = (0..tools)
            .map(|i| json!({"name": format!("tool_{i:03}"), "description": "Does things"}))
            .collect();
        Service {
            id: ServiceId::new(),
            vault_id: VaultId::new(),
            slug: "tools".into(),
            display_name: "Tools".into(),
            service_kind: ServiceKind::McpRemote,
            upstream_url: Some("https://mcp.example.test/mcp".into()),
            mcp_transport: None,
            auth_mode: AuthMode::None,
            config_json: "{}".into(),
            audit_redaction_mode: AuditRedactionMode::KeysOnly,
            discovered_tools_json: Some(json!(tools).to_string()),
            tools_synced_at: Some(1),
            enabled: true,
            created_at: 0,
            updated_at: 0,
        }
    }

    /// Conditional patterns that all cover every tool.
    fn draft(rules: usize) -> PreviewBody {
        let rules: Vec<_> = (0..rules)
            .map(|i| {
                json!({"capability": "tool_*", "effect": "allow",
                       "constraints": {"arg_equals": {"id": i}}})
            })
            .collect();
        serde_json::from_value(json!({ "rules": rules })).unwrap()
    }

    #[test]
    fn a_realistic_preview_is_small_and_an_amplified_one_is_refused() {
        let preview = |rules, limits| preview_draft(&service(160), None, draft(rules), limits);
        let size = |value: &Value| serde_json::to_vec(value).unwrap().len();
        let (few, many) = (
            preview(3, Limits::default()).unwrap(),
            preview(100, Limits::default()).unwrap(),
        );
        assert_eq!(many["tools"][159]["after"]["conditional_count"], 100);
        // More rules add rows to one table, not descriptions to every tool.
        assert!(size(&many) - size(&few) < 100 * 200, "{}", size(&many));

        for limits in [
            Limits {
                response_bytes: 50_000,
                ..Limits::default()
            },
            Limits {
                work: 5_000,
                ..Limits::default()
            },
        ] {
            let error = preview(100, limits).unwrap_err();
            assert_eq!(error.status, StatusCode::UNPROCESSABLE_ENTITY);
            assert!(error.message.contains("too large to evaluate"));
        }
        let error = preview(2000, Limits::default()).unwrap_err();
        assert_eq!(error.status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[test]
    fn presets_stay_within_their_response_limit() {
        let describe = |response_bytes| {
            let limits = Limits {
                response_bytes,
                ..Limits::default()
            };
            describe_presets(
                &service(160),
                &GrantPreset::ALL,
                DestructiveMode::Deny,
                None,
                limits,
            )
        };
        let written = serde_json::to_vec(&describe(8 << 20).unwrap())
            .unwrap()
            .len();
        assert_eq!(
            describe(written / 2).unwrap_err().status,
            StatusCode::UNPROCESSABLE_ENTITY
        );

        // Escaped metacharacters expand 2x-3x in JSON; both estimation and capped serialization
        // must respect the exact byte limit.
        let mut starred = service(1);
        starred.discovered_tools_json =
            Some(json!([{"name": "*".repeat(5_000), "description": ""}]).to_string());
        let ok = describe_presets(
            &starred,
            &GrantPreset::ALL,
            DestructiveMode::Deny,
            None,
            Limits::default(),
        )
        .unwrap();
        let actual = serialize_capped(&ok, 8 << 20).unwrap().len();
        assert_eq!(
            describe_presets(
                &starred,
                &GrantPreset::ALL,
                DestructiveMode::Deny,
                None,
                Limits {
                    response_bytes: actual,
                    ..Limits::default()
                },
            )
            .unwrap_err()
            .status,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(
            preview_draft(
                &starred,
                None,
                serde_json::from_value(json!({"rules": [{"capability": "*", "effect": "allow"}]}))
                    .unwrap(),
                Limits {
                    response_bytes: 17_000,
                    ..Limits::default()
                },
            )
            .unwrap_err()
            .status,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    #[tokio::test]
    async fn only_so_many_evaluations_run_at_once() {
        let slots = Arc::new(Semaphore::new(1));
        let held = slots.clone().acquire_owned().await.unwrap();
        let run = || {
            evaluated(&slots, Duration::from_millis(20), 8 << 20, || {
                Ok(json!({"ok": true}))
            })
        };
        let refused = run().await.unwrap_err();
        assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
        drop(held);
        let response = run().await.unwrap();
        assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
        assert_eq!(slots.available_permits(), 1);
        // A failed evaluation gives its slot back too.
        let failed = evaluated(&slots, Duration::from_millis(20), 8 << 20, || {
            Err(ApiError::validation("no"))
        });
        assert!(failed.await.is_err());
        assert_eq!(slots.available_permits(), 1);
        // Final serialization also enforces the byte cap and returns 422.
        let capped = evaluated(&slots, Duration::from_millis(20), 8, || {
            Ok(json!({"too_big": "0123456789"}))
        });
        assert_eq!(
            capped.await.unwrap_err().status,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        assert_eq!(slots.available_permits(), 1);
    }
}
