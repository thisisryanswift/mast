//! Notification Channels (ntfy, Matrix, Slack, signed webhook).

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use mast_core::*;
use mast_jit::{
    ChannelConfig, ChannelEgress, decrypt_channel_config, encrypt_channel_config,
    parse_matrix_room_url, test_channel,
};
use mast_store::NotificationRepo;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::ApiJson;
use crate::auth::{AuthUser, require_step_up};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

fn channel_dto(state: &AppState, channel: &NotificationChannel) -> Value {
    let (preview, allow_quick_actions, egress, has_secret, public_config) =
        decrypt_channel_config(&state.host_key, channel)
            .map(|config| {
                (
                    config.target_preview().to_string(),
                    config.allows_quick_actions(),
                    config.egress().clone(),
                    config.has_secret(),
                    config.public_config(),
                )
            })
            .unwrap_or_else(|_| {
                (
                    "[unreadable]".into(),
                    false,
                    ChannelEgress::default(),
                    false,
                    json!({}),
                )
            });
    json!({
        "id": channel.id,
        "kind": channel.kind.as_str(),
        "display_name": channel.display_name,
        "target_preview": preview,
        "enabled": channel.enabled,
        "allow_quick_actions": allow_quick_actions,
        "allowed_cidrs": egress.allow_cidrs,
        "allow_loopback": egress.allow_loopback,
        "has_secret": has_secret,
        "config": public_config,
        "created_at": channel.created_at,
        "updated_at": channel.updated_at,
    })
}

fn rename(object: &mut Map<String, Value>, from: &str, to: &str) {
    if let Some(value) = object.remove(from)
        && !object.contains_key(to)
    {
        object.insert(to.into(), value);
    }
}

/// Accepts both the Web UI field names and the `mast_jit::ChannelConfig` names.
///
/// UI → canonical: ntfy `server_url`/`access_token` → `base_url`/`bearer_token`;
/// matrix `homeserver_url` + `room_id` → client-server send `webhook_url`;
/// webhook `hmac_secret` → `signing_secret`. Empty strings are treated as absent.
pub fn normalize_channel_config(kind: NotificationChannelKind, config: &Value) -> ApiResult<Value> {
    let mut object = config
        .as_object()
        .cloned()
        .ok_or_else(|| ApiError::validation("config must be an object"))?;
    object.retain(|_, value| !matches!(value, Value::Null) && value.as_str() != Some(""));
    for value in object.values_mut() {
        if let Some(s) = value.as_str() {
            *value = Value::String(s.trim().to_owned());
        }
    }
    rename(&mut object, "allowed_cidrs", "allow_cidrs");
    match kind {
        NotificationChannelKind::Ntfy => {
            rename(&mut object, "server_url", "base_url");
            rename(&mut object, "access_token", "bearer_token");
            rename(&mut object, "token", "bearer_token");
            if let Some(Value::String(priority)) = object.get("priority").cloned() {
                let parsed: u8 = priority
                    .parse()
                    .map_err(|_| ApiError::validation("ntfy priority must be 1-5"))?;
                object.insert("priority".into(), parsed.into());
            }
            if let Some(Value::String(tags)) = object.get("tags").cloned() {
                let tags: Vec<Value> = tags
                    .split(',')
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(|t| Value::String(t.into()))
                    .collect();
                object.insert("tags".into(), Value::Array(tags));
            }
        }
        NotificationChannelKind::Matrix => {
            if !object.contains_key("webhook_url")
                && let (Some(Value::String(home)), Some(Value::String(room))) =
                    (object.get("homeserver_url"), object.get("room_id"))
            {
                let room: String = url::form_urlencoded::byte_serialize(room.as_bytes()).collect();
                let url = format!(
                    "{}/_matrix/client/v3/rooms/{room}/send/m.room.message",
                    home.trim_end_matches('/')
                );
                object.insert("webhook_url".into(), url.into());
            }
            object.remove("homeserver_url");
            object.remove("room_id");
        }
        NotificationChannelKind::Slack => {
            rename(&mut object, "url", "webhook_url");
        }
        NotificationChannelKind::Webhook => {
            rename(&mut object, "hmac_secret", "signing_secret");
            rename(&mut object, "webhook_url", "url");
        }
    }
    Ok(Value::Object(object))
}

fn normalize_channel_config_patch(
    kind: NotificationChannelKind,
    existing: &ChannelConfig,
    patch: &Value,
) -> ApiResult<Map<String, Value>> {
    let mut object = patch
        .as_object()
        .cloned()
        .ok_or_else(|| ApiError::validation("config must be an object"))?;
    for value in object.values_mut() {
        if let Some(s) = value.as_str() {
            *value = Value::String(s.trim().to_owned());
        }
    }
    rename(&mut object, "allowed_cidrs", "allow_cidrs");
    match kind {
        NotificationChannelKind::Ntfy => {
            rename(&mut object, "server_url", "base_url");
            rename(&mut object, "access_token", "bearer_token");
            rename(&mut object, "token", "bearer_token");
            if let Some(Value::String(priority)) = object.get("priority").cloned() {
                if priority.is_empty() {
                    object.insert("priority".into(), Value::Null);
                } else {
                    let parsed: u8 = priority
                        .parse()
                        .map_err(|_| ApiError::validation("ntfy priority must be 1-5"))?;
                    object.insert("priority".into(), parsed.into());
                }
            }
            if let Some(Value::String(tags)) = object.get("tags").cloned() {
                let tags: Vec<Value> = tags
                    .split(',')
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(|t| Value::String(t.into()))
                    .collect();
                object.insert("tags".into(), Value::Array(tags));
            }
        }
        NotificationChannelKind::Matrix => {
            let has_home = object.contains_key("homeserver_url");
            let has_room = object.contains_key("room_id");
            if (has_home || has_room) && object.contains_key("webhook_url") {
                return Err(ApiError::validation(
                    "Specify either webhook_url or homeserver_url/room_id, not both",
                ));
            }
            if has_home || has_room {
                let existing_parts = parse_matrix_room_url(existing.endpoint_url());
                let home = match object.remove("homeserver_url") {
                    Some(v) => v
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .ok_or_else(|| {
                            ApiError::validation("homeserver_url must be a non-empty string")
                        })?,
                    None => existing_parts
                        .as_ref()
                        .map(|(h, _)| h.clone())
                        .ok_or_else(|| {
                            ApiError::validation(
                                "homeserver_url is required when updating room_id on a custom Matrix URL",
                            )
                        })?,
                };
                let room = match object.remove("room_id") {
                    Some(v) => v
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .ok_or_else(|| {
                            ApiError::validation("room_id must be a non-empty string")
                        })?,
                    None => existing_parts
                        .as_ref()
                        .map(|(_, r)| r.clone())
                        .ok_or_else(|| {
                            ApiError::validation(
                                "room_id is required when updating homeserver_url on a custom Matrix URL",
                            )
                        })?,
                };
                let encoded_room: String =
                    url::form_urlencoded::byte_serialize(room.as_bytes()).collect();
                let url = format!(
                    "{}/_matrix/client/v3/rooms/{encoded_room}/send/m.room.message",
                    home.trim_end_matches('/')
                );
                object.insert("webhook_url".into(), url.into());
            }
        }
        NotificationChannelKind::Slack => {
            rename(&mut object, "url", "webhook_url");
        }
        NotificationChannelKind::Webhook => {
            rename(&mut object, "hmac_secret", "signing_secret");
            rename(&mut object, "webhook_url", "url");
        }
    }
    Ok(object)
}

pub async fn list(State(state): State<AppState>, auth: AuthUser) -> ApiResult<Json<Value>> {
    let channels = state
        .store
        .list_notification_channels_for_user(&auth.user.id)
        .await?;
    Ok(Json(json!({
        "channels": channels.iter().map(|c| channel_dto(&state, c)).collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
pub struct CreateBody {
    kind: String,
    display_name: String,
    config: Value,
    enabled: Option<bool>,
}

pub async fn create(
    State(state): State<AppState>,
    auth: AuthUser,
    ApiJson(body): ApiJson<CreateBody>,
) -> ApiResult<Response> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let kind = NotificationChannelKind::parse(&body.kind)
        .ok_or_else(|| ApiError::validation("kind must be ntfy, matrix, slack, or webhook"))?;
    if body.display_name.trim().is_empty() {
        return Err(ApiError::validation("display_name is required"));
    }
    let normalized = normalize_channel_config(kind, &body.config)?;
    let config = ChannelConfig::from_kind_and_json(kind, &normalized)?;
    if auth.user.role != UserRole::Admin && config.egress() != &ChannelEgress::default() {
        return Err(ApiError::forbidden(
            "Private or loopback egress overrides require an administrator",
        ));
    }
    config.check_target()?;
    let allowed_cidrs = config.egress().networks()?;
    if config.allows_quick_actions() && !mast_jit::is_quick_action_safe_url(&state.public_base_url)
    {
        return Err(ApiError::validation(
            "Quick actions require MAST public_base_url to use HTTPS (or loopback for local testing)",
        ));
    }
    let now = now_ms();
    let id = NotificationChannelId::new();
    let channel = NotificationChannel {
        config_enc: encrypt_channel_config(&state.host_key, &id, &auth.user.id, &config)?,
        id,
        user_id: auth.user.id.clone(),
        kind,
        display_name: body.display_name.trim().to_owned(),
        enabled: body.enabled.unwrap_or(true),
        created_at: now,
        updated_at: now,
    };
    state.store.create_notification_channel(&channel).await?;
    state
        .audit(AuditRecord::ChannelCreated {
            channel: &channel,
            target: &config.target_preview(),
            allow_quick_actions: config.allows_quick_actions(),
            allowed_cidrs: &allowed_cidrs,
            allow_loopback: config.egress().allow_loopback,
        })
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "channel": channel_dto(&state, &channel) })),
    )
        .into_response())
}

async fn owned_channel(
    state: &AppState,
    auth: &AuthUser,
    id: &str,
) -> ApiResult<NotificationChannel> {
    state
        .store
        .get_notification_channel(&NotificationChannelId::from(id))
        .await?
        .filter(|c| c.user_id == auth.user.id)
        .ok_or_else(|| ApiError::not_found("Notification channel not found"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchBody {
    display_name: Option<String>,
    enabled: Option<bool>,
    config: Option<Value>,
}

pub async fn update(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<PatchBody>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    if body.display_name.is_none() && body.enabled.is_none() && body.config.is_none() {
        return Err(ApiError::validation("At least one field must be provided"));
    }
    if let Some(ref name) = body.display_name
        && name.trim().is_empty()
    {
        return Err(ApiError::validation("display_name cannot be empty"));
    }

    let mut channel = owned_channel(&state, &auth, &id).await?;
    let existing = decrypt_channel_config(&state.host_key, &channel)?;

    let (next_config, secret_updated) = match &body.config {
        Some(raw_patch) => {
            let patch = normalize_channel_config_patch(channel.kind, &existing, raw_patch)?;
            if patch.is_empty() && body.display_name.is_none() && body.enabled.is_none() {
                return Err(ApiError::validation("At least one field must be provided"));
            }
            let (merged, secret_updated) = existing.merge_patch(&patch)?;
            if auth.user.role != UserRole::Admin {
                if merged.egress() != existing.egress() {
                    return Err(ApiError::forbidden(
                        "Private or loopback egress overrides require an administrator",
                    ));
                }
                if existing.egress() != &ChannelEgress::default()
                    && merged.endpoint_url() != existing.endpoint_url()
                {
                    return Err(ApiError::forbidden(
                        "Changing the target URL of a channel with private or loopback egress overrides requires an administrator",
                    ));
                }
            }
            merged.check_target()?;
            if merged.allows_quick_actions()
                && !mast_jit::is_quick_action_safe_url(&state.public_base_url)
            {
                return Err(ApiError::validation(
                    "Quick actions require MAST public_base_url to use HTTPS (or loopback for local testing)",
                ));
            }
            (merged, secret_updated)
        }
        None => (existing, false),
    };

    let allowed_cidrs = next_config.egress().networks()?;
    if let Some(name) = body.display_name {
        channel.display_name = name.trim().to_owned();
    }
    if let Some(enabled) = body.enabled {
        channel.enabled = enabled;
    }
    if body.config.is_some() {
        channel.config_enc =
            encrypt_channel_config(&state.host_key, &channel.id, &auth.user.id, &next_config)?;
    }
    channel.updated_at = now_ms();

    if !state.store.update_notification_channel(&channel).await? {
        return Err(ApiError::not_found("Notification channel not found"));
    }
    state
        .audit(AuditRecord::ChannelUpdated {
            channel: &channel,
            target: &next_config.target_preview(),
            allow_quick_actions: next_config.allows_quick_actions(),
            allowed_cidrs: &allowed_cidrs,
            allow_loopback: next_config.egress().allow_loopback,
            secret_updated,
        })
        .await?;
    Ok(Json(json!({ "channel": channel_dto(&state, &channel) })))
}

pub async fn delete(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let channel = owned_channel(&state, &auth, &id).await?;
    state.store.delete_notification_channel(&channel.id).await?;
    state
        .audit(AuditRecord::ChannelDeleted { channel: &channel })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn test(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let channel = owned_channel(&state, &auth, &id).await?;
    let config = decrypt_channel_config(&state.host_key, &channel)?;
    let result = test_channel(&*state.dispatcher, &config, &state.public_base_url).await;
    Ok(Json(
        json!({ "delivered": result.delivered, "detail": result.detail }),
    ))
}
