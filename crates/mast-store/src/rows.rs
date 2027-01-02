//! Row → domain decoding. Unknown enum strings surface as `MastError::Storage`.

use mast_core::*;
use sqlx::Row;
use sqlx::sqlite::SqliteRow;

use crate::error::{corrupt, map_sqlx};
use crate::traits::{ApprovalDisplay, ApprovalSummary};

fn get<'r, T>(row: &'r SqliteRow, col: &str) -> MastResult<T>
where
    T: sqlx::Decode<'r, sqlx::Sqlite> + sqlx::Type<sqlx::Sqlite>,
{
    row.try_get(col).map_err(map_sqlx)
}

fn parse_enum<T>(row: &SqliteRow, col: &str, parse: fn(&str) -> Option<T>) -> MastResult<T> {
    let raw: String = get(row, col)?;
    parse(&raw).ok_or_else(|| corrupt(col, &raw))
}

fn parse_opt_enum<T>(
    row: &SqliteRow,
    col: &str,
    parse: fn(&str) -> Option<T>,
) -> MastResult<Option<T>> {
    let raw: Option<String> = get(row, col)?;
    raw.map(|r| parse(&r).ok_or_else(|| corrupt(col, &r)))
        .transpose()
}

fn id<T: From<String>>(row: &SqliteRow, col: &str) -> MastResult<T> {
    get::<String>(row, col).map(T::from)
}

fn opt_id<T: From<String>>(row: &SqliteRow, col: &str) -> MastResult<Option<T>> {
    get::<Option<String>>(row, col).map(|v| v.map(T::from))
}

fn flag(row: &SqliteRow, col: &str) -> MastResult<bool> {
    get::<i64>(row, col).map(|v| v != 0)
}

pub(crate) fn user(row: &SqliteRow) -> MastResult<User> {
    Ok(User {
        id: id(row, "id")?,
        username: get(row, "username")?,
        display_name: get(row, "display_name")?,
        email: get(row, "email")?,
        password_hash: get(row, "password_hash")?,
        role: parse_enum(row, "role", UserRole::parse)?,
        require_strong_auth: flag(row, "require_strong_auth")?,
        disabled_at: get(row, "disabled_at")?,
        created_at: get(row, "created_at")?,
        updated_at: get(row, "updated_at")?,
    })
}

pub(crate) fn passkey(row: &SqliteRow) -> MastResult<UserPasskey> {
    Ok(UserPasskey {
        id: id(row, "id")?,
        user_id: id(row, "user_id")?,
        label: get(row, "label")?,
        credential_id: get(row, "credential_id")?,
        cose_alg: get(row, "cose_alg")?,
        passkey_json: get(row, "passkey_json")?,
        last_used_at: get(row, "last_used_at")?,
        created_at: get(row, "created_at")?,
    })
}

pub(crate) fn session(row: &SqliteRow) -> MastResult<UserSession> {
    Ok(UserSession {
        id: id(row, "id")?,
        user_id: id(row, "user_id")?,
        token_hash: get(row, "token_hash")?,
        step_up_at: get(row, "step_up_at")?,
        step_up_method: get(row, "step_up_method")?,
        expires_at: get(row, "expires_at")?,
        created_at: get(row, "created_at")?,
    })
}

pub(crate) fn vault(row: &SqliteRow) -> MastResult<Vault> {
    Ok(Vault {
        id: id(row, "id")?,
        owner_user_id: id(row, "owner_user_id")?,
        slug: get(row, "slug")?,
        display_name: get(row, "display_name")?,
        lock_policy: parse_enum(row, "lock_policy", VaultLockPolicy::parse)?,
        auto_lock_seconds: get(row, "auto_lock_seconds")?,
        kek_version: get(row, "kek_version")?,
        unmatched_host_policy: parse_enum(
            row,
            "unmatched_host_policy",
            UnmatchedHostPolicy::parse,
        )?,
        created_at: get(row, "created_at")?,
        updated_at: get(row, "updated_at")?,
    })
}

pub(crate) fn vault_key_wrapper(row: &SqliteRow) -> MastResult<VaultKeyWrapper> {
    Ok(VaultKeyWrapper {
        id: id(row, "id")?,
        vault_id: id(row, "vault_id")?,
        user_id: opt_id(row, "user_id")?,
        wrapper_kind: parse_enum(row, "wrapper_kind", WrapperKind::parse)?,
        suite_id: parse_enum(row, "suite_id", CryptoSuiteId::parse)?,
        kek_version: get(row, "kek_version")?,
        kdf_params_json: get(row, "kdf_params_json")?,
        wrapped_vk: get(row, "wrapped_vk")?,
        created_at: get(row, "created_at")?,
    })
}

pub(crate) fn vault_member(row: &SqliteRow) -> MastResult<VaultMember> {
    Ok(VaultMember {
        vault_id: id(row, "vault_id")?,
        user_id: id(row, "user_id")?,
        role: parse_enum(row, "role", VaultMemberRole::parse)?,
        added_by_user_id: opt_id(row, "added_by_user_id")?,
        created_at: get(row, "created_at")?,
        updated_at: get(row, "updated_at")?,
    })
}

pub(crate) fn user_pq_key(row: &SqliteRow) -> MastResult<UserPqKey> {
    Ok(UserPqKey {
        user_id: id(row, "user_id")?,
        key_version: get(row, "key_version")?,
        suite_id: parse_enum(row, "suite_id", CryptoSuiteId::parse)?,
        public_key: get(row, "public_key")?,
        kdf_params_json: get(row, "kdf_params_json")?,
        encrypted_secret_key: get(row, "encrypted_secret_key")?,
        created_at: get(row, "created_at")?,
        updated_at: get(row, "updated_at")?,
    })
}

pub(crate) fn service(row: &SqliteRow) -> MastResult<Service> {
    Ok(Service {
        id: id(row, "id")?,
        vault_id: id(row, "vault_id")?,
        slug: get(row, "slug")?,
        display_name: get(row, "display_name")?,
        service_kind: parse_enum(row, "service_kind", ServiceKind::parse)?,
        upstream_url: get(row, "upstream_url")?,
        mcp_transport: parse_opt_enum(row, "mcp_transport", McpTransport::parse)?,
        auth_mode: parse_enum(row, "auth_mode", AuthMode::parse)?,
        config_json: get(row, "config_json")?,
        audit_redaction_mode: parse_enum(row, "audit_redaction_mode", AuditRedactionMode::parse)?,
        discovered_tools_json: get(row, "discovered_tools_json")?,
        tools_synced_at: get(row, "tools_synced_at")?,
        enabled: flag(row, "enabled")?,
        created_at: get(row, "created_at")?,
        updated_at: get(row, "updated_at")?,
    })
}

pub(crate) fn credential(row: &SqliteRow) -> MastResult<Credential> {
    Ok(Credential {
        id: id(row, "id")?,
        vault_id: id(row, "vault_id")?,
        service_id: id(row, "service_id")?,
        credential_kind: parse_enum(row, "credential_kind", CredentialKind::parse)?,
        suite_id: parse_enum(row, "suite_id", CryptoSuiteId::parse)?,
        key_version: get(row, "key_version")?,
        wrapped_dek: get(row, "wrapped_dek")?,
        ciphertext: get(row, "ciphertext")?,
        expires_at: get(row, "expires_at")?,
        created_at: get(row, "created_at")?,
        updated_at: get(row, "updated_at")?,
    })
}

/// The static OAuth client that a query joined to its Service as `client_*` columns, if any.
pub(crate) fn joined_oauth_client(
    row: &SqliteRow,
    service: &Service,
) -> MastResult<Option<Credential>> {
    let Some(id) = opt_id(row, "client_id")? else {
        return Ok(None);
    };
    Ok(Some(Credential {
        id,
        vault_id: self::id(row, "client_vault_id")?,
        service_id: service.id.clone(),
        credential_kind: CredentialKind::Oauth21Client,
        suite_id: parse_enum(row, "client_suite_id", CryptoSuiteId::parse)?,
        key_version: get(row, "client_key_version")?,
        wrapped_dek: get(row, "client_wrapped_dek")?,
        ciphertext: get(row, "client_ciphertext")?,
        expires_at: get(row, "client_expires_at")?,
        created_at: get(row, "client_created_at")?,
        updated_at: get(row, "client_updated_at")?,
    }))
}

pub(crate) fn oauth_flow(row: &SqliteRow) -> MastResult<OAuthPendingFlow> {
    Ok(OAuthPendingFlow {
        state: get(row, "state")?,
        service_id: id(row, "service_id")?,
        initiated_by_user: id(row, "initiated_by_user")?,
        pkce_verifier_enc: get(row, "pkce_verifier_enc")?,
        redirect_uri: get(row, "redirect_uri")?,
        issuer: get(row, "issuer")?,
        token_endpoint: get(row, "token_endpoint")?,
        client_id: get(row, "client_id")?,
        client_secret_enc: get(row, "client_secret_enc")?,
        expires_at: get(row, "expires_at")?,
        created_at: get(row, "created_at")?,
    })
}

pub(crate) fn agent(row: &SqliteRow) -> MastResult<Agent> {
    Ok(Agent {
        id: id(row, "id")?,
        owner_user_id: id(row, "owner_user_id")?,
        slug: get(row, "slug")?,
        display_name: get(row, "display_name")?,
        description: get(row, "description")?,
        disabled_at: get(row, "disabled_at")?,
        created_at: get(row, "created_at")?,
        updated_at: get(row, "updated_at")?,
    })
}

pub(crate) fn agent_token(row: &SqliteRow) -> MastResult<AgentToken> {
    Ok(AgentToken {
        id: id(row, "id")?,
        agent_id: id(row, "agent_id")?,
        label: get(row, "label")?,
        token_prefix: get(row, "token_prefix")?,
        token_hash: get(row, "token_hash")?,
        expires_at: get(row, "expires_at")?,
        revoked_at: get(row, "revoked_at")?,
        last_used_at: get(row, "last_used_at")?,
        created_at: get(row, "created_at")?,
    })
}

pub(crate) fn grant(row: &SqliteRow) -> MastResult<Grant> {
    Ok(Grant {
        id: id(row, "id")?,
        agent_id: id(row, "agent_id")?,
        service_id: id(row, "service_id")?,
        granted_by_user_id: id(row, "granted_by_user_id")?,
        unknown_tool_action: parse_enum(row, "unknown_tool_action", UnknownToolAction::parse)?,
        max_pending_approvals: get(row, "max_pending_approvals")?,
        deny_cooldown_seconds: get(row, "deny_cooldown_seconds")?,
        expires_at: get(row, "expires_at")?,
        revoked_at: get(row, "revoked_at")?,
        created_at: get(row, "created_at")?,
        updated_at: get(row, "updated_at")?,
    })
}

pub(crate) fn policy_rule(row: &SqliteRow) -> MastResult<PolicyRule> {
    Ok(PolicyRule {
        id: id(row, "id")?,
        grant_id: id(row, "grant_id")?,
        capability: get(row, "capability")?,
        effect: parse_enum(row, "effect", PolicyEffect::parse)?,
        approval_mode: parse_enum(row, "approval_mode", ApprovalMode::parse)?,
        constraints_json: get(row, "constraints_json")?,
        priority: get(row, "priority")?,
        created_at: get(row, "created_at")?,
        updated_at: get(row, "updated_at")?,
    })
}

pub(crate) fn approval_request(row: &SqliteRow) -> MastResult<ApprovalRequest> {
    Ok(ApprovalRequest {
        id: id(row, "id")?,
        grant_id: id(row, "grant_id")?,
        agent_id: id(row, "agent_id")?,
        agent_token_id: opt_id(row, "agent_token_id")?,
        agent_token_prefix: get(row, "agent_token_prefix")?,
        agent_token_label: get(row, "agent_token_label")?,
        service_id: id(row, "service_id")?,
        approver_user_id: id(row, "approver_user_id")?,
        capability: get(row, "capability")?,
        call_hash: get(row, "call_hash")?,
        sanitized_args_json: get(row, "sanitized_args_json")?,
        full_args_enc: get::<Option<Vec<u8>>>(row, "full_args_enc")?.map(SecretBytes::new),
        approval_mode: parse_enum(row, "approval_mode", ApprovalMode::parse)?,
        approval_proof_enc: get::<Option<Vec<u8>>>(row, "approval_proof_enc")?
            .map(SecretBytes::new),
        status: parse_enum(row, "status", ApprovalStatus::parse)?,
        decision_scope: parse_opt_enum(row, "decision_scope", DecisionScope::parse)?,
        decided_by_user_id: opt_id(row, "decided_by_user_id")?,
        decided_at: get(row, "decided_at")?,
        consumed_at: get(row, "consumed_at")?,
        expires_at: get(row, "expires_at")?,
        created_at: get(row, "created_at")?,
    })
}

pub(crate) fn approval_summary(row: &SqliteRow) -> MastResult<ApprovalSummary> {
    Ok(ApprovalSummary {
        request: approval_request(row)?,
        sealed_bytes: get(row, "sealed_bytes")?,
        display: ApprovalDisplay {
            agent_slug: get(row, "agent_slug")?,
            service_slug: get(row, "service_slug")?,
            vault_id: id(row, "vault_id")?,
            vault_slug: get(row, "vault_slug")?,
            vault_lock_policy: parse_enum(row, "vault_lock_policy", VaultLockPolicy::parse)?,
        },
    })
}

pub(crate) fn lease(row: &SqliteRow) -> MastResult<EphemeralLease> {
    Ok(EphemeralLease {
        id: id(row, "id")?,
        approval_request_id: id(row, "approval_request_id")?,
        grant_id: id(row, "grant_id")?,
        capability: get(row, "capability")?,
        call_hash: get(row, "call_hash")?,
        remaining_uses: get(row, "remaining_uses")?,
        expires_at: get(row, "expires_at")?,
        revoked_at: get(row, "revoked_at")?,
        created_at: get(row, "created_at")?,
    })
}

pub(crate) fn notification_channel(row: &SqliteRow) -> MastResult<NotificationChannel> {
    Ok(NotificationChannel {
        id: id(row, "id")?,
        user_id: id(row, "user_id")?,
        kind: parse_enum(row, "kind", NotificationChannelKind::parse)?,
        display_name: get(row, "display_name")?,
        config_enc: get(row, "config_enc")?,
        enabled: flag(row, "enabled")?,
        created_at: get(row, "created_at")?,
        updated_at: get(row, "updated_at")?,
    })
}

pub(crate) fn audit_event(row: &SqliteRow) -> MastResult<AuditEvent> {
    Ok(AuditEvent {
        seq: get(row, "seq")?,
        id: id(row, "id")?,
        occurred_at: get(row, "occurred_at")?,
        event_type: get(row, "event_type")?,
        actor_kind: parse_enum(row, "actor_kind", ActorKind::parse)?,
        actor_id: get(row, "actor_id")?,
        agent_token_id: opt_id(row, "agent_token_id")?,
        agent_token_prefix: get(row, "agent_token_prefix")?,
        agent_token_label: get(row, "agent_token_label")?,
        owner_user_id: opt_id(row, "owner_user_id")?,
        vault_id: opt_id(row, "vault_id")?,
        service_id: opt_id(row, "service_id")?,
        credential_id: opt_id(row, "credential_id")?,
        capability: get(row, "capability")?,
        decision: parse_enum(row, "decision", AuditDecision::parse)?,
        reason: get(row, "reason")?,
        sanitized_meta_json: get(row, "sanitized_meta_json")?,
        prev_hash: get(row, "prev_hash")?,
        event_hash: get(row, "event_hash")?,
    })
}

pub(crate) fn user_invite(row: &SqliteRow) -> MastResult<UserInvite> {
    Ok(UserInvite {
        id: id(row, "id")?,
        email: get(row, "email")?,
        role: parse_enum(row, "role", UserRole::parse)?,
        token_hash: get(row, "token_hash")?,
        created_by_user_id: id(row, "created_by_user_id")?,
        accepted_by_user_id: opt_id(row, "accepted_by_user_id")?,
        expires_at: get(row, "expires_at")?,
        accepted_at: get(row, "accepted_at")?,
        created_at: get(row, "created_at")?,
    })
}

pub(crate) fn bundle(row: &SqliteRow) -> MastResult<Bundle> {
    Ok(Bundle {
        id: id(row, "id")?,
        owner_user_id: id(row, "owner_user_id")?,
        slug: get(row, "slug")?,
        display_name: get(row, "display_name")?,
        description: get(row, "description")?,
        created_at: get(row, "created_at")?,
        updated_at: get(row, "updated_at")?,
    })
}

pub(crate) fn bundle_service(row: &SqliteRow) -> MastResult<BundleService> {
    Ok(BundleService {
        id: id(row, "id")?,
        bundle_id: id(row, "bundle_id")?,
        service_id: id(row, "service_id")?,
        tool_prefix: get(row, "tool_prefix")?,
        position: get(row, "position")?,
        created_at: get(row, "created_at")?,
    })
}

pub(crate) fn inbound_oauth_client(row: &SqliteRow) -> MastResult<InboundOAuthClient> {
    Ok(InboundOAuthClient {
        id: id(row, "id")?,
        client_id: get(row, "client_id")?,
        client_name: get(row, "client_name")?,
        redirect_uris_json: get(row, "redirect_uris_json")?,
        client_kind: parse_enum(row, "client_kind", InboundOAuthClientKind::parse)?,
        cached_until: get(row, "cached_until")?,
        created_at: get(row, "created_at")?,
    })
}

pub(crate) fn inbound_oauth_code(row: &SqliteRow) -> MastResult<InboundOAuthCode> {
    Ok(InboundOAuthCode {
        code_hash: get(row, "code_hash")?,
        client_id: get(row, "client_id")?,
        client_name: get(row, "client_name")?,
        agent_id: id(row, "agent_id")?,
        user_id: id(row, "user_id")?,
        redirect_uri: get(row, "redirect_uri")?,
        code_challenge: get(row, "code_challenge")?,
        expires_at: get(row, "expires_at")?,
        created_at: get(row, "created_at")?,
    })
}

pub(crate) fn approval_action_token(row: &SqliteRow) -> MastResult<ApprovalActionToken> {
    Ok(ApprovalActionToken {
        id: id(row, "id")?,
        token_hash: get(row, "token_hash")?,
        approval_request_id: id(row, "approval_request_id")?,
        user_id: id(row, "user_id")?,
        action: parse_enum(row, "action", QuickDecisionAction::parse)?,
        call_hash: get(row, "call_hash")?,
        expires_at: get(row, "expires_at")?,
        used_at: get(row, "used_at")?,
        created_at: get(row, "created_at")?,
    })
}

pub(crate) fn oidc_identity(row: &SqliteRow) -> MastResult<OidcIdentity> {
    Ok(OidcIdentity {
        id: id(row, "id")?,
        user_id: id(row, "user_id")?,
        provider_id: get(row, "provider_id")?,
        subject: get(row, "subject")?,
        email: get(row, "email")?,
        created_at: get(row, "created_at")?,
    })
}

pub(crate) fn user_totp(row: &SqliteRow) -> MastResult<UserTotp> {
    Ok(UserTotp {
        user_id: id(row, "user_id")?,
        suite_id: parse_enum(row, "suite_id", CryptoSuiteId::parse)?,
        secret_enc: get(row, "secret_enc")?,
        enabled: flag(row, "enabled")?,
        last_used_step: get(row, "last_used_step")?,
        setup_session_id: opt_id(row, "setup_session_id")?,
        failed_attempts: get(row, "failed_attempts")?,
        locked_until: get(row, "locked_until")?,
        created_at: get(row, "created_at")?,
        enabled_at: get(row, "enabled_at")?,
    })
}
