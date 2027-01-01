//! Notification Channels (ntfy, Matrix, Slack, signed webhook).

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use mast_core::*;
use mast_jit::{
    ChannelConfig, ChannelEgress, MATRIX_ROOMS_PATH, decrypt_channel_config,
    encrypt_channel_config, parse_matrix_room_url, test_channel,
};
use mast_store::{ChannelUpdate, NewChannel, NotificationRepo};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use url::Url;

use super::{ApiJson, JsonObject, double_option};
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
                let url = matrix_room_url(home, room);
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

/// The send URL of a Matrix room on the homeserver `home`.
fn matrix_room_url(home: &str, room: &str) -> String {
    format!("{}{}", home.trim_end_matches('/'), matrix_room_path(room))
}

fn matrix_room_path(room: &str) -> String {
    let room: String = url::form_urlencoded::byte_serialize(room.as_bytes()).collect();
    format!("{MATRIX_ROOMS_PATH}{room}/send/m.room.message")
}

/// The standard room URL `existing` for another room. Keeps the rest of it: the User cannot see
/// whether it has user information or a query, so would not know that they are gone.
fn replace_matrix_room(existing: &str, room: &str) -> Option<String> {
    let (_, current) = parse_matrix_room_url(existing)?;
    if current == room {
        return Some(existing.to_owned());
    }
    let mut url = Url::parse(existing).ok()?;
    let (base, _) = url.path().split_once(MATRIX_ROOMS_PATH)?;
    let path = format!("{base}{}", matrix_room_path(room));
    url.set_path(&path);
    Some(url.into())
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
            if object.contains_key("webhook_url")
                && (object.contains_key("homeserver_url") || object.contains_key("room_id"))
            {
                return Err(ApiError::validation(
                    "Specify either webhook_url or homeserver_url/room_id, not both",
                ));
            }
            let mut take = |key: &str| -> ApiResult<Option<String>> {
                let Some(value) = object.remove(key) else {
                    return Ok(None);
                };
                let text = value.as_str().filter(|text| !text.is_empty());
                let text = text.ok_or_else(|| {
                    ApiError::validation(format!("{key} must be a non-empty string"))
                })?;
                Ok(Some(text.to_owned()))
            };
            let (home, room) = (take("homeserver_url")?, take("room_id")?);
            let existing = existing.endpoint_url();
            let url = match (home, room) {
                (None, None) => None,
                (Some(home), Some(room)) => Some(matrix_room_url(&home, &room)),
                (Some(home), None) => {
                    let (_, room) = parse_matrix_room_url(existing).ok_or_else(|| {
                        ApiError::validation(
                            "room_id is required when updating homeserver_url on a custom Matrix URL",
                        )
                    })?;
                    Some(matrix_room_url(&home, &room))
                }
                (None, Some(room)) => {
                    Some(replace_matrix_room(existing, &room).ok_or_else(|| {
                        ApiError::validation(
                            "homeserver_url is required when updating room_id on a custom Matrix URL",
                        )
                    })?)
                }
            };
            if let Some(url) = url {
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
    let requires_admin = config.egress() != &ChannelEgress::default();
    if requires_admin && auth.user.role != UserRole::Admin {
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
    let audit_event = AuditRecord::ChannelCreated {
        channel: &channel,
        target: &config.target_preview(),
        allow_quick_actions: config.allows_quick_actions(),
        allowed_cidrs: &allowed_cidrs,
        allow_loopback: config.egress().allow_loopback,
    }
    .at(now);
    state
        .store
        .create_notification_channel_with_audit(NewChannel {
            channel: channel.clone(),
            requires_admin,
            audit_event,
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

/// An explicit `null` is refused for every field.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchBody {
    #[serde(default, deserialize_with = "double_option")]
    display_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    enabled: Option<Option<bool>>,
    #[serde(default, deserialize_with = "double_option")]
    config: Option<Option<Value>>,
}

pub async fn update(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    ApiJson(JsonObject(body)): ApiJson<JsonObject<PatchBody>>,
) -> ApiResult<Json<Value>> {
    require_step_up(&auth, state.step_up_window_ms)?;
    if body.display_name.is_none() && body.enabled.is_none() && body.config.is_none() {
        return Err(ApiError::validation("At least one field must be provided"));
    }
    let display_name = body
        .display_name
        .map(|name| {
            name.map(|name| name.trim().to_owned())
                .filter(|name| !name.is_empty())
                .ok_or_else(|| ApiError::validation("display_name cannot be empty"))
        })
        .transpose()?;
    let enabled = body
        .enabled
        .map(|enabled| enabled.ok_or_else(|| ApiError::validation("enabled must be true or false")))
        .transpose()?;
    let config = body.config.map(Option::unwrap_or_default);

    let stored = owned_channel(&state, &auth, &id).await?;
    let mut channel = stored.clone();
    let existing = decrypt_channel_config(&state.host_key, &channel)?;

    let (next_config, secret_updated, requires_admin) = match &config {
        Some(raw_patch) => {
            let patch = normalize_channel_config_patch(channel.kind, &existing, raw_patch)?;
            if patch.is_empty() && display_name.is_none() && enabled.is_none() {
                return Err(ApiError::validation("At least one field must be provided"));
            }
            let (merged, secret_updated) = existing.merge_patch(&patch)?;
            let egress_changed = merged.egress() != existing.egress();
            // An Admin opened private addresses for this target, not for any the owner picks.
            let opened_target_changed = existing.egress() != &ChannelEgress::default()
                && existing.delivery_target_changed(&merged);
            if auth.user.role != UserRole::Admin {
                if egress_changed {
                    return Err(ApiError::forbidden(
                        "Private or loopback egress overrides require an administrator",
                    ));
                }
                if opened_target_changed {
                    return Err(ApiError::forbidden(
                        "Changing the target of a channel with private or loopback egress overrides requires an administrator",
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
            (
                merged,
                secret_updated,
                egress_changed || opened_target_changed,
            )
        }
        None => (existing, false, false),
    };

    let allowed_cidrs = next_config.egress().networks()?;
    if let Some(name) = display_name {
        channel.display_name = name;
    }
    if let Some(enabled) = enabled {
        channel.enabled = enabled;
    }
    if config.is_some() {
        channel.config_enc =
            encrypt_channel_config(&state.host_key, &channel.id, &auth.user.id, &next_config)?;
    }
    channel.updated_at = now_ms();

    let audit_event = AuditRecord::ChannelUpdated {
        channel: &channel,
        target: &next_config.target_preview(),
        allow_quick_actions: next_config.allows_quick_actions(),
        allowed_cidrs: &allowed_cidrs,
        allow_loopback: next_config.egress().allow_loopback,
        secret_updated,
    }
    .at(channel.updated_at);
    state
        .store
        .update_notification_channel_with_audit(ChannelUpdate {
            actor: auth.user.id.clone(),
            requires_admin,
            expected: stored,
            channel: channel.clone(),
            audit_event,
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
    let id = NotificationChannelId::from(id.as_str());
    let deleted = state
        .store
        .delete_notification_channel_with_audit(&id, &auth.user.id, now_ms())
        .await?;
    if !deleted {
        return Err(ApiError::not_found("Notification channel not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn test(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let channel = owned_channel(&state, &auth, &id).await?;
    let mut config = decrypt_channel_config(&state.host_key, &channel)?;
    config
        .revoke_stale_egress(&*state.store, &channel.user_id)
        .await?;
    let result = test_channel(&*state.dispatcher, &config, &state.public_base_url).await;
    Ok(Json(
        json!({ "delivered": result.delivered, "detail": result.detail }),
    ))
}
