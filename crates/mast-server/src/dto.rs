//! JSON DTOs from `docs/api-contract.md`. Never carry secret material.

use mast_core::*;
use mast_store::{AgentRepo, ServiceRepo, Store, VaultRepo};
use serde_json::{Value, json};

use crate::error::ApiResult;
use crate::state::AppState;

pub fn user_dto(user: &User) -> Value {
    json!({
        "id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "email": user.email,
        "role": user.role.as_str(),
        "created_at": user.created_at,
    })
}

pub fn passkey_dto(passkey: &UserPasskey) -> Value {
    json!({
        "id": passkey.id,
        "label": passkey.label,
        "cose_alg": passkey.cose_alg,
        "last_used_at": passkey.last_used_at,
        "created_at": passkey.created_at,
    })
}

pub async fn vault_dto(state: &AppState, vault: &Vault) -> ApiResult<Value> {
    let service_count = state.store.count_services_for_vault(&vault.id).await?;
    Ok(json!({
        "id": vault.id,
        "owner_user_id": vault.owner_user_id,
        "slug": vault.slug,
        "display_name": vault.display_name,
        "lock_policy": vault.lock_policy.as_str(),
        "auto_lock_seconds": vault.auto_lock_seconds,
        "unlocked": state.is_vault_unlocked(vault),
        "service_count": service_count,
        "kek_version": vault.kek_version,
        "created_at": vault.created_at,
    }))
}

pub fn discovered_tools(service: &Service) -> Vec<DiscoveredTool> {
    service
        .discovered_tools_json
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default()
}

pub fn tool_dto(tool: &DiscoveredTool) -> Value {
    let mut value = json!({ "name": tool.name, "description": tool.description });
    if let Some(schema) = &tool.input_schema {
        value["input_schema"] = schema.clone();
    }
    value
}

pub async fn service_dto<S: Store + ?Sized>(
    store: &S,
    vault: &Vault,
    service: &Service,
) -> ApiResult<Value> {
    let credentials = store.list_credentials_for_service(&service.id).await?;
    let has_credential = match service.auth_mode {
        AuthMode::Oauth21 => credentials
            .iter()
            .any(|c| c.credential_kind == CredentialKind::Oauth21Tokens),
        AuthMode::None => true,
        _ => !credentials.is_empty(),
    };
    let credential_expires_at = credentials
        .iter()
        .filter(|c| c.credential_kind != CredentialKind::Oauth21Client)
        .filter_map(|c| c.expires_at)
        .min();
    let cfg: Value = serde_json::from_str(&service.config_json).unwrap_or(Value::Null);
    let allow_break_glass_checkout = cfg["allow_break_glass_checkout"].as_bool().unwrap_or(false);
    let static_header_name = cfg["inject_header"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Ok(json!({
        "id": service.id,
        "vault_id": service.vault_id,
        "vault_slug": vault.slug,
        "slug": service.slug,
        "display_name": service.display_name,
        "service_kind": service.service_kind.as_str(),
        "upstream_url": service.upstream_url,
        "mcp_transport": service.mcp_transport.map(|t| t.as_str()),
        "auth_mode": service.auth_mode.as_str(),
        "audit_redaction_mode": service.audit_redaction_mode.as_str(),
        "has_credential": has_credential,
        "credential_expires_at": credential_expires_at,
        "allow_break_glass_checkout": allow_break_glass_checkout,
        "static_header_name": static_header_name,
        "mcp_endpoint_path": format!("/mcp/{}/{}", vault.slug, service.slug),
        "discovered_tools": discovered_tools(service).iter().map(tool_dto).collect::<Vec<_>>(),
        "tools_synced_at": service.tools_synced_at,
        "enabled": service.enabled,
        "created_at": service.created_at,
    }))
}

pub fn token_dto(token: &AgentToken) -> Value {
    json!({
        "id": token.id,
        "label": token.label,
        "token_prefix": token.token_prefix,
        "expires_at": token.expires_at,
        "revoked_at": token.revoked_at,
        "last_used_at": token.last_used_at,
        "created_at": token.created_at,
    })
}

pub async fn agent_dto<S: Store + ?Sized>(store: &S, agent: &Agent) -> ApiResult<Value> {
    let tokens = store.list_tokens_for_agent(&agent.id).await?;
    Ok(json!({
        "id": agent.id,
        "owner_user_id": agent.owner_user_id,
        "slug": agent.slug,
        "display_name": agent.display_name,
        "description": agent.description,
        "disabled_at": agent.disabled_at,
        "tokens": tokens.iter().map(token_dto).collect::<Vec<_>>(),
        "created_at": agent.created_at,
    }))
}

pub fn rule_dto(rule: &PolicyRule) -> Value {
    json!({
        "id": rule.id,
        "capability": rule.capability,
        "effect": rule.effect.as_str(),
        "constraints": serde_json::from_str::<Value>(&rule.constraints_json).unwrap_or_else(|_| json!({})),
        "priority": rule.priority,
    })
}

pub async fn grant_dto<S: Store + ?Sized>(store: &S, grant: &Grant) -> ApiResult<Value> {
    let rules = store.list_policy_rules(&grant.id).await?;
    let agent = store.get_agent_by_id(&grant.agent_id).await?;
    let service = store.get_service_by_id(&grant.service_id).await?;
    let vault = match &service {
        Some(service) => store.get_vault_by_id(&service.vault_id).await?,
        None => None,
    };
    Ok(json!({
        "id": grant.id,
        "agent_id": grant.agent_id,
        "agent_slug": agent.map(|a| a.slug).unwrap_or_default(),
        "service_id": grant.service_id,
        "service_slug": service.map(|s| s.slug).unwrap_or_default(),
        "vault_slug": vault.map(|v| v.slug).unwrap_or_default(),
        "unknown_tool_action": grant.unknown_tool_action.as_str(),
        "max_pending_approvals": grant.max_pending_approvals,
        "deny_cooldown_seconds": grant.deny_cooldown_seconds,
        "revoked_at": grant.revoked_at,
        "rules": rules.iter().map(rule_dto).collect::<Vec<_>>(),
        "created_at": grant.created_at,
    }))
}

pub async fn approval_dto(state: &AppState, approval: &ApprovalRequest) -> ApiResult<Value> {
    let store = &*state.store;
    let agent = store.get_agent_by_id(&approval.agent_id).await?;
    let service = store.get_service_by_id(&approval.service_id).await?;
    let vault = match &service {
        Some(service) => store.get_vault_by_id(&service.vault_id).await?,
        None => None,
    };
    let vault_locked = vault.as_ref().is_some_and(|v| !state.is_vault_unlocked(v));
    // Pending requests past their TTL are reported as expired.
    let status = if approval.status == ApprovalStatus::Pending && approval.expires_at <= now_ms() {
        ApprovalStatus::Expired
    } else {
        approval.status
    };
    Ok(json!({
        "id": approval.id,
        "grant_id": approval.grant_id,
        "agent_id": approval.agent_id,
        "agent_slug": agent.map(|a| a.slug).unwrap_or_default(),
        "service_id": approval.service_id,
        "service_slug": service.as_ref().map(|s| s.slug.clone()).unwrap_or_default(),
        "vault_id": vault.as_ref().map(|v| v.id.to_string()).unwrap_or_default(),
        "vault_slug": vault.as_ref().map(|v| v.slug.clone()).unwrap_or_default(),
        "vault_locked": vault_locked,
        "capability": approval.capability,
        "call_hash_hex": hex::encode(&approval.call_hash),
        "sanitized_args": serde_json::from_str::<Value>(&approval.sanitized_args_json).unwrap_or_else(|_| json!({})),
        "status": status.as_str(),
        "decision_scope": approval.decision_scope.map(|s| s.as_str()),
        "expires_at": approval.expires_at,
        "created_at": approval.created_at,
        "decided_at": approval.decided_at,
    }))
}

pub fn audit_dto(event: &AuditEvent) -> Value {
    json!({
        "seq": event.seq,
        "id": event.id,
        "occurred_at": event.occurred_at,
        "event_type": event.event_type,
        "actor_kind": event.actor_kind.as_str(),
        "actor_id": event.actor_id,
        "vault_id": event.vault_id,
        "service_id": event.service_id,
        "credential_id": event.credential_id,
        "capability": event.capability,
        "decision": event.decision.as_str(),
        "reason": event.reason,
        "sanitized_meta": serde_json::from_str::<Value>(&event.sanitized_meta_json).unwrap_or_else(|_| json!({})),
        "event_hash_hex": hex::encode(&event.event_hash),
    })
}
