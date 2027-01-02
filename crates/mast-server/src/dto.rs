//! JSON DTOs from `docs/api-contract.md`. Never carry secret material.

use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use mast_core::*;
use mast_jit::{ExactCall, open_call};
use mast_store::{ApprovalDisplay, CredentialRepo, ServiceRepo, Store, VaultMemberRepo};
use serde::Deserialize;
use serde_json::{Value, json};
use webauthn_rs::prelude::Passkey;

use crate::error::{ApiError, ApiResult};
use crate::routes::{can_manage_grant_for, can_modify_grant};
use crate::state::AppState;

pub fn user_dto(user: &User) -> Value {
    json!({
        "id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "email": user.email,
        "role": user.role.as_str(),
        "disabled_at": user.disabled_at,
        "created_at": user.created_at,
    })
}

/// Extracts the registered Passkey's X.509 `SubjectPublicKeyInfo` (SPKI) PEM public key so
/// operators can configure independent upstream `X-MAST-Approval-Proof` verifiers.
pub fn passkey_spki_pem(passkey_json: &str) -> Option<String> {
    let parsed: Passkey = serde_json::from_str(passkey_json).ok()?;
    let pem_bytes = parsed
        .get_public_key()
        .get_openssl_pkey()
        .ok()?
        .public_key_to_pem()
        .ok()?;
    String::from_utf8(pem_bytes)
        .ok()
        .map(|s| s.trim_end().to_owned())
}

pub fn passkey_dto(passkey: &UserPasskey, rp_id: &str) -> Value {
    json!({
        "id": passkey.id,
        "label": passkey.label,
        "credential_id": URL_SAFE_NO_PAD.encode(&passkey.credential_id),
        "rp_id": rp_id,
        "public_key_pem": passkey_spki_pem(&passkey.passkey_json),
        "cose_alg": passkey.cose_alg,
        "last_used_at": passkey.last_used_at,
        "created_at": passkey.created_at,
    })
}

/// `VaultDto` relative to `viewer` (`my_role` is the viewer's Vault Membership role).
pub async fn vault_dto(state: &AppState, vault: &Vault, viewer: &UserId) -> ApiResult<Value> {
    let service_count = state.store.count_services_for_vault(&vault.id).await?;
    let members = state.store.list_vault_members(&vault.id).await?;
    let my_role = members
        .iter()
        .find(|m| &m.user_id == viewer)
        .map(|m| m.role.as_str());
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
        "unmatched_host_policy": vault.unmatched_host_policy.as_str(),
        "my_role": my_role,
        "member_count": members.len(),
        "created_at": vault.created_at,
    }))
}

/// `VaultMemberDto` (`docs/api-contract.md` §11).
pub async fn vault_member_dto<S: Store + ?Sized>(
    store: &S,
    member: &VaultMember,
    wrappers: &[VaultKeyWrapper],
    kek_version: i64,
) -> ApiResult<Value> {
    let user = store.get_user_by_id(&member.user_id).await?;
    let has_pq_wrapper = wrappers.iter().any(|w| {
        w.wrapper_kind == WrapperKind::UserPqWrapped
            && w.kek_version == kek_version
            && w.user_id.as_ref() == Some(&member.user_id)
    });
    Ok(json!({
        "vault_id": member.vault_id,
        "user_id": member.user_id,
        "username": user.as_ref().map(|u| u.username.clone()).unwrap_or_default(),
        "display_name": user.as_ref().map(|u| u.display_name.clone()).unwrap_or_default(),
        "role": member.role.as_str(),
        "has_pq_wrapper": has_pq_wrapper,
        "created_at": member.created_at,
    }))
}

pub fn discovered_tools(service: &Service) -> Vec<DiscoveredTool> {
    service
        .discovered_tools_json
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default()
}

/// `capability` is the Policy Rule pattern matching only this tool. Clients send it verbatim:
/// a tool literally named `*` must never be saved as a wildcard rule. A tool that is not
/// `callable` shares its capability with an MCP prompt or resource, so rules for that
/// capability are not the tool's.
pub fn tool_dto(tool: &DiscoveredTool) -> Value {
    let mut value = json!({
        "name": tool.name,
        "capability": mast_policy::escape_capability(&tool.name),
        "description": tool.description,
        "callable": !mast_policy::is_reserved_tool_name(&tool.name),
    });
    if let Some(schema) = &tool.input_schema {
        value["input_schema"] = schema.clone();
    }
    if let Some(annotations) = &tool.annotations {
        value["annotations"] = json!(annotations);
    }
    value
}

/// Callable tool names per Service, parsed at most once per request. `None` when there is no
/// usable cached catalog, which is not the same as a catalog without gaps.
#[derive(Default)]
pub struct ToolNames(HashMap<ServiceId, Option<Arc<[String]>>>);

impl ToolNames {
    fn of(&mut self, service: &Service) -> Option<Arc<[String]>> {
        /// Skips descriptions and schemas, which dominate a catalog's size.
        #[derive(Deserialize)]
        struct NameOnly {
            name: String,
        }
        self.0
            .entry(service.id.clone())
            .or_insert_with(|| {
                let raw = service.discovered_tools_json.as_deref()?;
                let tools: Vec<NameOnly> = serde_json::from_str(raw).ok()?;
                Some(
                    tools
                        .into_iter()
                        .map(|tool| tool.name)
                        // MAST refuses to call these whatever the rules say.
                        .filter(|name| !mast_policy::is_reserved_tool_name(name))
                        .collect(),
                )
            })
            .clone()
    }
}

fn is_basic_scheme(s: &str) -> bool {
    let trimmed = s.trim_start();
    trimmed
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("basic"))
        && trimmed
            .as_bytes()
            .get(5)
            .is_none_or(|b| b.is_ascii_whitespace())
}

/// Masked last-4 identifier for an unlocked static API value of 16+ characters. Computed in RAM
/// only (never stored unencrypted, never emitted for Basic auth, passwords, OAuth tokens, SSH
/// keys, or short secrets).
fn static_token_hint(value: &str, inject_prefix: Option<&str>) -> Option<String> {
    if inject_prefix.is_some_and(is_basic_scheme) || is_basic_scheme(value) {
        return None;
    }
    let trimmed = value.trim();
    let count = trimmed.chars().count();
    if count < 16 {
        return None;
    }
    let tail: String = trimmed.chars().skip(count - 4).collect();
    if !tail.chars().all(|c| c.is_ascii_graphic()) {
        return None;
    }
    Some(format!("••••{tail}"))
}

fn active_credential_kind(service: &Service) -> Option<CredentialKind> {
    match service.service_kind {
        ServiceKind::SshTarget => Some(CredentialKind::SshCaKey),
        ServiceKind::GenericSecret => Some(CredentialKind::GenericLogin),
        ServiceKind::McpRemote | ServiceKind::HttpUpstream => match service.auth_mode {
            AuthMode::Oauth21 => Some(CredentialKind::Oauth21Tokens),
            AuthMode::StaticBearer | AuthMode::StaticHeader => Some(CredentialKind::StaticSecret),
            AuthMode::HttpBasic => Some(CredentialKind::GenericLogin),
            AuthMode::SshCa => Some(CredentialKind::SshCaKey),
            AuthMode::None => None,
        },
    }
}

/// The name that qualifies a Vault's paths for other Users. Without it, a path would name the
/// other User's own Vault of the same slug, so this fails instead.
async fn vault_owner_username<S: Store + ?Sized>(store: &S, vault: &Vault) -> ApiResult<String> {
    store
        .get_user_by_id(&vault.owner_user_id)
        .await?
        .map(|owner| owner.username)
        .filter(|username| !username.is_empty())
        .ok_or_else(ApiError::internal)
}

pub async fn service_dto(
    state: &AppState,
    viewer: &UserId,
    vault: &Vault,
    service: &Service,
) -> ApiResult<Value> {
    let store = &*state.store;
    let credentials = store.list_credentials_for_service(&service.id).await?;
    let has_oauth_client = credentials
        .iter()
        .any(|c| c.credential_kind == CredentialKind::Oauth21Client);
    let has_credential = match service.auth_mode {
        AuthMode::Oauth21 => credentials
            .iter()
            .any(|c| c.credential_kind == CredentialKind::Oauth21Tokens),
        AuthMode::None => true,
        _ => !credentials.is_empty(),
    };
    let oauth_client_meta = if has_oauth_client && state.is_vault_unlocked(vault) {
        state
            .oauth
            .read_oauth_client(service)
            .await
            .ok()
            .flatten()
            .map(|c| {
                // Safe non-secret metadata only; NEVER include client_secret.
                json!({
                    "client_id": c.client_id,
                    "has_client_secret": c.client_secret.as_deref().is_some_and(|s| !s.is_empty()),
                    "scopes": mast_mcp::split_scopes(&c.scopes),
                    "authorize_url": c.authorization_endpoint,
                    "token_url": c.token_endpoint,
                    "issuer": c.issuer,
                    "token_auth_method": if c.basic_auth { "basic" } else { "post" },
                })
            })
    } else {
        None
    };
    let has_refresh_token = if service.auth_mode == AuthMode::Oauth21
        && has_credential
        && state.is_vault_unlocked(vault)
    {
        state
            .oauth
            .has_oauth_refresh_token(service, has_oauth_client)
            .await
            .ok()
            .flatten()
    } else {
        None
    };
    let cfg: Value = serde_json::from_str(&service.config_json).unwrap_or(Value::Null);
    let inject_prefix = cfg["inject_prefix"].as_str();
    let credential_expires_at = credentials
        .iter()
        .filter(|c| c.credential_kind != CredentialKind::Oauth21Client)
        .filter_map(|c| c.expires_at)
        .min();
    let active_kind = active_credential_kind(service);
    let credential_updated_at = active_kind.and_then(|kind| {
        credentials
            .iter()
            .find(|c| c.credential_kind == kind)
            .map(|c| c.updated_at)
    });
    let credential_hint = if matches!(
        service.auth_mode,
        AuthMode::StaticBearer | AuthMode::StaticHeader
    ) && state.is_vault_unlocked(vault)
    {
        credentials
            .iter()
            .find(|c| c.credential_kind == CredentialKind::StaticSecret)
            .and_then(|cred| {
                state
                    .credentials
                    .peek_sealed::<mast_broker::http_proxy::StaticSecretPayload>(cred)
                    .ok()
            })
            .and_then(|payload| static_token_hint(&payload.value, inject_prefix))
    } else {
        None
    };
    let allow_break_glass_checkout = cfg["allow_break_glass_checkout"].as_bool().unwrap_or(false);
    let static_header_name = cfg["inject_header"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let allowed_hosts: Vec<String> = cfg["allowed_hosts"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let allowed_cidrs = cfg["allow_cidrs"].as_array().cloned().unwrap_or_default();
    let allow_loopback = cfg["allow_loopback"].as_bool().unwrap_or(false);
    let path_prefix = cfg["path_prefix"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mcp_endpoint_path = if vault.owner_user_id != *viewer {
        let owner_username = vault_owner_username(store, vault).await?;
        format!("/mcp/u/{owner_username}/{}/{}", vault.slug, service.slug)
    } else {
        format!("/mcp/{}/{}", vault.slug, service.slug)
    };
    let mut out = json!({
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
        "has_oauth_client": has_oauth_client,
        "credential_expires_at": credential_expires_at,
        "credential_updated_at": credential_updated_at,
        "allow_break_glass_checkout": allow_break_glass_checkout,
        "static_header_name": static_header_name,
        "allowed_hosts": allowed_hosts,
        "path_prefix": path_prefix,
        "allowed_cidrs": allowed_cidrs,
        "allow_loopback": allow_loopback,
        "mcp_endpoint_path": mcp_endpoint_path,
        "discovered_tools": discovered_tools(service).iter().map(tool_dto).collect::<Vec<_>>(),
        "tools_synced_at": service.tools_synced_at,
        "service_revision": service_revision(service),
        "enabled": service.enabled,
        "created_at": service.created_at,
    });
    if let Some(meta) = oauth_client_meta {
        out["oauth_client"] = meta;
    }
    if let Some(has_refresh) = has_refresh_token {
        out["has_refresh_token"] = json!(has_refresh);
    }
    if let Some(hint) = credential_hint {
        out["credential_hint"] = json!(hint);
    }
    Ok(out)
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
    // Unreadable constraints never match an Allow, so do not report them as unconstrained:
    // saving `{}` back would widen the rule. This placeholder is refused on save.
    let constraints = serde_json::from_str::<Value>(&rule.constraints_json)
        .ok()
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({ "unreadable_constraints": true }));
    json!({
        "id": rule.id,
        "capability": rule.capability,
        "effect": rule.effect.as_str(),
        "approval_mode": rule.approval_mode.as_str(),
        "constraints": constraints,
        // Exactly as stored: JavaScript would round large integers in `constraints`.
        "constraints_json": rule.constraints_json,
        "priority": rule.priority,
    })
}

/// `GrantDto` relative to `viewer`: `direction` is `self` when the viewer owns the
/// Agent and is a member of the Service's Vault, `inbound` when the viewer owns the
/// Agent but holds no membership on the Vault, and `outgoing` otherwise.
pub async fn grant_dto<S: Store + ?Sized>(
    store: &S,
    grant: &Grant,
    viewer: &UserId,
) -> ApiResult<Value> {
    grant_dto_with(store, grant, viewer, &mut ToolNames::default()).await
}

/// [`grant_dto`] sharing parsed tool catalogs between Grants on the same Service.
pub async fn grant_dto_with<S: Store + ?Sized>(
    store: &S,
    grant: &Grant,
    viewer: &UserId,
    tool_names: &mut ToolNames,
) -> ApiResult<Value> {
    let rules = store.list_policy_rules(&grant.id).await?;
    let agent = store.get_agent_by_id(&grant.agent_id).await?;
    let service = store.get_service_by_id(&grant.service_id).await?;
    let vault = match &service {
        Some(service) => store.get_vault_by_id(&service.vault_id).await?,
        None => None,
    };
    let owner_username = match &vault {
        Some(vault) => vault_owner_username(store, vault).await?,
        None => String::new(),
    };
    let membership = match &vault {
        Some(vault) => store.get_vault_member(&vault.id, viewer).await?,
        None => None,
    };
    // Only for a viewer who could act on it. An inbound viewer is not a Vault member and must
    // not learn what else the Service offers.
    let manageable = match (&membership, &agent) {
        (Some(member), Some(agent)) => {
            can_manage_grant_for(member.role, agent, viewer)
                && can_modify_grant(member.role, grant, viewer)
        }
        _ => false,
    };
    let unreviewed = match &service {
        Some(service) if manageable && service.service_kind == ServiceKind::McpRemote => {
            tool_names.of(service).map(|names| {
                let names = names.iter().map(String::as_str);
                json!(mast_policy::uncovered_tools(grant, &rules, names, now_ms()))
            })
        }
        _ => None,
    };
    let viewer_owns_agent = agent.as_ref().is_some_and(|a| &a.owner_user_id == viewer);
    let direction = match (viewer_owns_agent, membership.is_some()) {
        (true, true) => "self",
        (true, false) => "inbound",
        _ => "outgoing",
    };
    let mcp_endpoint_path = match (&vault, &service, &agent) {
        (Some(vault), Some(service), Some(agent)) => {
            let base = match service.service_kind {
                ServiceKind::McpRemote => "/mcp",
                ServiceKind::HttpUpstream => "/proxy",
                _ => "",
            };
            if base.is_empty() {
                String::new()
            } else if vault.owner_user_id != agent.owner_user_id {
                format!("{base}/u/{owner_username}/{}/{}", vault.slug, service.slug)
            } else {
                format!("{base}/{}/{}", vault.slug, service.slug)
            }
        }
        _ => String::new(),
    };
    let mut out = json!({
        "id": grant.id,
        "agent_id": grant.agent_id,
        "agent_slug": agent.map(|a| a.slug).unwrap_or_default(),
        "service_id": grant.service_id,
        "service_slug": service.map(|s| s.slug).unwrap_or_default(),
        "vault_slug": vault.map(|v| v.slug).unwrap_or_default(),
        "owner_username": owner_username,
        "direction": direction,
        "mcp_endpoint_path": mcp_endpoint_path,
        "unknown_tool_action": grant.unknown_tool_action.as_str(),
        "max_pending_approvals": grant.max_pending_approvals,
        "deny_cooldown_seconds": grant.deny_cooldown_seconds,
        "revoked_at": grant.revoked_at,
        "expires_at": grant.expires_at,
        "status": grant.status(now_ms()).as_str(),
        "manageable": manageable,
        "grant_revision": grant_revision(grant, &rules),
        "rules": rules.iter().map(rule_dto).collect::<Vec<_>>(),
        "created_at": grant.created_at,
    });
    if let Some(unreviewed) = unreviewed {
        out["unreviewed_tool_count"] = json!(unreviewed.as_array().map_or(0, Vec::len));
        out["unreviewed_tools"] = unreviewed;
    }
    Ok(out)
}

/// What an Approval Request says about its exact call. Only a signed-in User who may decide the
/// request may ever get [`CallView::Exact`].
pub enum CallView {
    Exact(ExactCall),
    /// Left out. It can be read elsewhere if it is `stored`.
    Omitted {
        stored: bool,
    },
    /// Stored, but it does not decrypt or does not match the call hash. The request can only be
    /// denied.
    IntegrityError,
}

impl CallView {
    /// Opens the exact call of `approval`. It is out of reach from its `expires_at` on, even if
    /// the sweep has not erased it yet.
    pub fn open(state: &AppState, approval: &ApprovalRequest) -> Self {
        if approval.expires_at <= now_ms() {
            return Self::Omitted { stored: false };
        }
        match open_call(&state.host_key, approval) {
            Ok(Some(call)) => Self::Exact(call),
            Ok(None) => Self::Omitted { stored: false },
            Err(error) => {
                tracing::error!(%error, "exact arguments withheld");
                Self::IntegrityError
            }
        }
    }
}

/// Computes the effective [`ApprovalMode`] reported for a live pending `ApprovalRequest`: the
/// stricter of its creation snapshot and the Grant's current matching Policy Rule (and at least
/// [`ApprovalMode::Once`] whenever any Ask rule covering the capability forbids broader Leases or
/// Allow promotion).
pub fn effective_pending_approval_mode(
    snapshot: ApprovalMode,
    grant: Option<&Grant>,
    rules: &[PolicyRule],
    exact: Option<(&str, &Value)>,
    fallback_capability: &str,
    now_ms: i64,
) -> ApprovalMode {
    let Some(grant) = grant else {
        return snapshot;
    };
    let forbids_broader = |cap: &str| {
        rules.iter().any(|rule| {
            rule.grant_id == grant.id
                && rule.effect == PolicyEffect::Ask
                && !rule.approval_mode.allows_broader_scope()
                && mast_policy::capability_matches(&rule.capability, cap)
        })
    };
    if let Some((capability, args)) = exact {
        let matched = mast_policy::effective_ask_mode(grant, rules, capability, args, now_ms);
        let scope_floor = if forbids_broader(capability) {
            ApprovalMode::Once
        } else {
            ApprovalMode::Any
        };
        snapshot.max(matched).max(scope_floor)
    } else {
        let unconditional_matched = mast_policy::effective_ask_mode(
            grant,
            rules,
            fallback_capability,
            &Value::Object(Default::default()),
            now_ms,
        );
        let conditional_max = rules
            .iter()
            .filter(|rule| {
                rule.grant_id == grant.id
                    && rule.effect == PolicyEffect::Ask
                    && rule.constraints_json.trim() != "{}"
                    && mast_policy::capability_matches(&rule.capability, fallback_capability)
            })
            .map(|rule| rule.approval_mode)
            .max()
            .unwrap_or(ApprovalMode::Any);
        let scope_floor = if forbids_broader(fallback_capability) {
            ApprovalMode::Once
        } else {
            ApprovalMode::Any
        };
        snapshot
            .max(unconditional_matched)
            .max(conditional_max)
            .max(scope_floor)
    }
}

pub fn approval_dto(
    state: &AppState,
    approval: &ApprovalRequest,
    display: &ApprovalDisplay,
    call: CallView,
    effective_approval_mode: Option<ApprovalMode>,
) -> ApiResult<Value> {
    let live = approval.expires_at > now_ms();
    // Pending requests past their TTL are reported as expired.
    let status = if approval.status == ApprovalStatus::Pending && !live {
        ApprovalStatus::Expired
    } else {
        approval.status
    };
    let integrity_error = matches!(call, CallView::IntegrityError);
    let mut full_args_available = false;
    let mut warnings = None;
    let (mut call_args, mut canonical_json) = (None, None);
    // Both were stored in a safe form, by the rules of that time.
    let safe_capability = mast_policy::rescrub_capability(&approval.capability);
    let summary = serde_json::from_str(&approval.sanitized_args_json).unwrap_or_else(|_| json!({}));
    let mut exact_capability = None;
    match call {
        CallView::Exact(call) if live => {
            full_args_available = true;
            warnings = Some(mast_policy::inspect_call(
                &call.capability,
                call.args.value(),
            ));
            let (value, json) = call
                .args
                .into_value_and_json()
                .map_err(|_| ApiError::internal())?;
            (call_args, canonical_json) = (Some(value), Some(json));
            exact_capability = Some(call.capability);
        }
        CallView::Omitted { stored } => full_args_available = stored && live,
        CallView::Exact(_) | CallView::IntegrityError => {}
    }
    Ok(json!({
        "id": approval.id,
        "grant_id": approval.grant_id,
        "agent_id": approval.agent_id,
        "agent_slug": display.agent_slug,
        "agent_token_id": approval.agent_token_id,
        "agent_token_prefix": approval.agent_token_prefix.as_deref().and_then(sanitize_token_prefix),
        "agent_token_label": approval.agent_token_label.as_deref().and_then(sanitize_token_label),
        "service_id": approval.service_id,
        "service_slug": display.service_slug,
        "vault_id": display.vault_id,
        "vault_slug": display.vault_slug,
        "vault_locked": !state.keyring.is_unlocked(&display.vault_id),
        "vault_lock_policy": display.vault_lock_policy.as_str(),
        "capability": exact_capability.as_ref().unwrap_or(&safe_capability),
        "safe_capability": safe_capability,
        "call_hash_hex": hex::encode(&approval.call_hash),
        "sanitized_args": mast_policy::rescrub_summary(&summary),
        "call_args": call_args,
        "call_args_canonical_json": canonical_json,
        "full_args_available": full_args_available,
        "integrity_error": integrity_error,
        "args_warnings": warnings,
        "approval_mode": effective_approval_mode.unwrap_or(approval.approval_mode).as_str(),
        "status": status.as_str(),
        "decision_scope": approval.decision_scope.map(|s| s.as_str()),
        "expires_at": approval.expires_at,
        "hold_until": state.jit.hold_until_ms(&approval.id),
        "created_at": approval.created_at,
        "decided_at": approval.decided_at,
    }))
}

/// What redeeming a notification button returns. Anyone who can read the alert can do that,
/// and must not learn more about the call than the alert said.
pub fn decision_receipt_dto(approval: &ApprovalRequest) -> Value {
    json!({
        "id": approval.id,
        "grant_id": approval.grant_id,
        "agent_id": approval.agent_id,
        "service_id": approval.service_id,
        "status": approval.status.as_str(),
        "decision_scope": approval.decision_scope.map(|s| s.as_str()),
        "expires_at": approval.expires_at,
        "created_at": approval.created_at,
        "decided_at": approval.decided_at,
    })
}

pub fn audit_dto(event: &AuditEvent, include_token_attribution: bool) -> Value {
    let (agent_token_id, agent_token_prefix, agent_token_label) = if include_token_attribution {
        (
            event.agent_token_id.as_ref(),
            event
                .agent_token_prefix
                .as_deref()
                .and_then(sanitize_token_prefix),
            event
                .agent_token_label
                .as_deref()
                .and_then(sanitize_token_label),
        )
    } else {
        (None, None, None)
    };
    json!({
        "seq": event.seq,
        "id": event.id,
        "occurred_at": event.occurred_at,
        "event_type": event.event_type,
        "actor_kind": event.actor_kind.as_str(),
        "actor_id": event.actor_id,
        "agent_token_id": agent_token_id,
        "agent_token_prefix": agent_token_prefix,
        "agent_token_label": agent_token_label,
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
