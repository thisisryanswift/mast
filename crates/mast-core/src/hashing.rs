use crate::call_args::canonical_call_json_string;
use crate::canonical::canonical_json_string;
use crate::domain::{Grant, NewAuditEvent, PolicyRule, Service};
use serde_json::{Value, json};
use sha2::{Digest, Sha512};

pub const AUDIT_HASH_LEN: usize = 64;
pub const AUDIT_GENESIS_PREV_HASH: [u8; AUDIT_HASH_LEN] = [0u8; AUDIT_HASH_LEN];

/// Computes the deterministic SHA-512 hash for an audit chain entry.
///
/// Formula (docs/architecture.md §2.3):
/// `SHA-512("mast-audit-v1\0" || seq || "\0" || prev_hash || "\0" || canonical_event_json)`
pub fn compute_audit_event_hash(seq: i64, prev_hash: &[u8], event: &NewAuditEvent) -> Vec<u8> {
    let meta_val: Value =
        serde_json::from_str(&event.sanitized_meta_json).unwrap_or_else(|_| json!({}));
    let mut payload = json!({
        "id": event.id.as_str(),
        "occurred_at": event.occurred_at,
        "event_type": event.event_type,
        "actor_kind": event.actor_kind.as_str(),
        "actor_id": event.actor_id,
        "owner_user_id": event.owner_user_id.as_ref().map(|v| v.as_str()),
        "vault_id": event.vault_id.as_ref().map(|v| v.as_str()),
        "service_id": event.service_id.as_ref().map(|v| v.as_str()),
        "credential_id": event.credential_id.as_ref().map(|v| v.as_str()),
        "capability": event.capability,
        "decision": event.decision.as_str(),
        "reason": event.reason,
        "sanitized_meta": meta_val,
    });
    if let Some(obj) = payload.as_object_mut() {
        if let Some(id) = &event.agent_token_id {
            obj.insert("agent_token_id".into(), json!(id.as_str()));
        }
        if let Some(prefix) = &event.agent_token_prefix {
            obj.insert("agent_token_prefix".into(), json!(prefix));
        }
        if let Some(label) = &event.agent_token_label {
            obj.insert("agent_token_label".into(), json!(label));
        }
    }
    let canonical = canonical_json_string(&payload);

    let mut hasher = Sha512::new();
    hasher.update(b"mast-audit-v1\0");
    hasher.update(seq.to_string().as_bytes());
    hasher.update(b"\0");
    hasher.update(prev_hash);
    hasher.update(b"\0");
    hasher.update(canonical.as_bytes());
    hasher.finalize().to_vec()
}

/// Computes the deterministic SHA-512 JIT call hash binding an approval to the exact operation.
///
/// Formula (docs/architecture.md §6):
/// `SHA-512("mast-call-v2\0" || agent_id || "\0" || service_id || "\0" || capability || "\0" || canonical_args_json)`
///
/// Version 1 did not tell `0`, `0.0` and `-0.0` apart. See [`crate::call_args`].
pub fn compute_call_hash(
    agent_id: &str,
    service_id: &str,
    capability: &str,
    args: &Value,
) -> Vec<u8> {
    hash_call(
        agent_id,
        service_id,
        capability,
        &canonical_call_json_string(args),
    )
}

/// [`compute_call_hash`] of arguments that are already in canonical form.
pub(crate) fn hash_call(
    agent_id: &str,
    service_id: &str,
    capability: &str,
    canonical_args: &str,
) -> Vec<u8> {
    let mut hasher = Sha512::new();
    hasher.update(b"mast-call-v2\0");
    hasher.update(agent_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(service_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(capability.as_bytes());
    hasher.update(b"\0");
    hasher.update(canonical_args.as_bytes());
    hasher.finalize().to_vec()
}

/// What a Lease stores instead of a capability that names a document. A `resource:<uri>` can
/// hold paths, queries and tokens, which must not outlive the Approval Request in plain text.
pub fn lease_capability_key(grant_id: &str, capability: &str) -> String {
    if !capability.starts_with("resource:") {
        return capability.to_owned();
    }
    let digest = Sha512::new()
        .chain_update(b"mast-lease-capability-v1\0")
        .chain_update(grant_id.as_bytes())
        .chain_update(b"\0")
        .chain_update(capability.as_bytes())
        .finalize();
    let hex: String = digest[..32].iter().map(|b| format!("{b:02x}")).collect();
    format!("resource:sha512:{hex}")
}

/// Opaque identity of everything that decides what a Grant permits: its settings, revocation,
/// expiry and rule set, including an empty one. Rule order does not matter. Clients send it
/// back to make a write conditional on the Grant they reviewed.
pub fn grant_revision(grant: &Grant, rules: &[PolicyRule]) -> String {
    let mut rules: Vec<_> = rules.iter().collect();
    rules.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    let rules: Vec<_> = rules
        .iter()
        .map(|r| {
            json!([
                r.id.as_str(),
                r.capability,
                r.effect.as_str(),
                r.approval_mode.as_str(),
                r.constraints_json,
                r.priority
            ])
        })
        .collect();
    revision(
        b"mast-grant-revision-v1\0",
        &json!([
            grant.id.as_str(),
            grant.unknown_tool_action.as_str(),
            grant.max_pending_approvals,
            grant.deny_cooldown_seconds,
            grant.expires_at,
            grant.revoked_at,
            rules,
        ]),
    )
}

/// Opaque identity of what a policy for this Service was reviewed against: where its calls go
/// and which tools it offers. Renaming the Service or re-syncing an identical catalog keeps it.
pub fn service_revision(service: &Service) -> String {
    revision(
        b"mast-service-revision-v1\0",
        &json!([
            service.id.as_str(),
            service.service_kind.as_str(),
            service.upstream_url,
            service.mcp_transport.map(|t| t.as_str()),
            service.auth_mode.as_str(),
            service.config_json,
            service.enabled,
            service.discovered_tools_json,
        ]),
    )
}

/// Non-secret identity digest of a Service's static OAuth 2.1 client registration. Stored inside
/// `service.config_json` so [`service_revision`] changes whenever the client identity, endpoints,
/// scopes, auth method, or presence of a client secret changes — without ever recording secret
/// material or requiring the Vault Key to compute `service_revision`.
pub fn oauth_client_identity_fingerprint(
    client_id: &str,
    authorization_endpoint: &str,
    token_endpoint: &str,
    issuer: Option<&str>,
    scopes: &[String],
    basic_auth: bool,
    has_client_secret: bool,
) -> String {
    revision(
        b"mast-oauth-client-identity-v1\0",
        &json!([
            client_id,
            authorization_endpoint,
            token_endpoint,
            issuer,
            scopes,
            basic_auth,
            has_client_secret,
        ]),
    )
}

/// Identifies a reviewed `mast grant set` plan, so it can be applied only if planning again
/// gives the same result.
pub fn grant_plan_digest(plan: &Value) -> String {
    revision(b"mast-grant-plan-v1\0", plan)
}

fn revision(domain: &[u8], content: &Value) -> String {
    let mut hasher = Sha512::new();
    hasher.update(domain);
    hasher.update(canonical_json_string(content).as_bytes());
    // 256 bits identify a state just as well as 512 and are easier to pass around.
    hasher.finalize()[..32]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ActorKind, AuditDecision, AuditEventId};

    #[test]
    fn call_hash_is_deterministic_across_json_key_orders() {
        let h1 = compute_call_hash("ag1", "svc1", "delete_dns", &json!({"b": 2, "a": 1}));
        let h2 = compute_call_hash("ag1", "svc1", "delete_dns", &json!({"a": 1, "b": 2}));
        let h3 = compute_call_hash("ag1", "svc1", "delete_dns", &json!({"a": 1, "b": 3}));
        assert_eq!(h1.len(), 64);
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
    }

    #[test]
    fn audit_hash_changes_when_seq_or_prev_hash_or_reason_changes() {
        let ev = NewAuditEvent {
            id: AuditEventId::from_string("01TEST"),
            occurred_at: 1_700_000_000_000,
            event_type: "mcp.tool_call".to_string(),
            actor_kind: ActorKind::Agent,
            actor_id: Some("ag1".to_string()),
            agent_token_id: None,
            agent_token_prefix: None,
            agent_token_label: None,
            owner_user_id: None,
            vault_id: None,
            service_id: None,
            credential_id: None,
            capability: Some("list_zones".to_string()),
            decision: AuditDecision::Allow,
            reason: "matched allow rule".to_string(),
            sanitized_meta_json: r#"{"b":2,"a":1}"#.to_string(),
        };
        let h1 = compute_audit_event_hash(1, &AUDIT_GENESIS_PREV_HASH, &ev);
        let h2 = compute_audit_event_hash(2, &AUDIT_GENESIS_PREV_HASH, &ev);
        assert_eq!(h1.len(), 64);
        assert_ne!(h1, h2);
    }
}
