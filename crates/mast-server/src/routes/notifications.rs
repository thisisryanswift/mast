//! Notification Channels (ntfy, Matrix, Slack, signed webhook).

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use mast_core::*;
use mast_jit::{
    ChannelConfig, ChannelEgress, decrypt_channel_config, encrypt_channel_config, test_channel,
};
use mast_store::NotificationRepo;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::ApiJson;
use crate::auth::{AuthUser, require_step_up};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::vault_keys::audit_user;

fn channel_dto(state: &AppState, channel: &NotificationChannel) -> Value {
    let (preview, allow_quick_actions, egress) = decrypt_channel_config(&state.host_key, channel)
        .map(|config| {
            (
                config.redacted_target_preview(),
                config.allows_quick_actions(),
                config.egress().clone(),
            )
        })
        .unwrap_or_else(|_| ("[unreadable]".into(), false, ChannelEgress::default()));
    json!({
        "id": channel.id,
        "kind": channel.kind.as_str(),
        "display_name": channel.display_name,
        "target_preview": preview,
        "enabled": channel.enabled,
        "allow_quick_actions": allow_quick_actions,
        "allowed_cidrs": egress.allow_cidrs,
        "allow_loopback": egress.allow_loopback,
        "created_at": channel.created_at,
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
    audit_user(
        &*state.store,
        &auth.user.id,
        "notification.channel_created",
        AuditDecision::Info,
        "notification channel created",
        None,
        None,
        json!({
            "channel_id": channel.id,
            "kind": kind.as_str(),
            "target": config.redacted_target_preview(),
            "allow_quick_actions": config.allows_quick_actions(),
            "allowed_cidrs": config.egress().allow_cidrs,
            "allow_loopback": config.egress().allow_loopback,
        }),
    )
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

pub async fn delete(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    require_step_up(&auth, state.step_up_window_ms)?;
    let channel = owned_channel(&state, &auth, &id).await?;
    state.store.delete_notification_channel(&channel.id).await?;
    audit_user(
        &*state.store,
        &auth.user.id,
        "notification.channel_deleted",
        AuditDecision::Info,
        "notification channel deleted",
        None,
        None,
        json!({ "channel_id": channel.id }),
    )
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
