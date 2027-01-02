use crate::crypto_types::{
    AuditSignatureSuiteId, CryptoSuiteId, UnmatchedHostPolicy, VaultLockPolicy, WrapperKind,
};
use crate::id::*;
use crate::secret::SecretBytes;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserRole {
    Admin,
    Member,
}

impl UserRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Member => "member",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "admin" => Some(Self::Admin),
            "member" => Some(Self::Member),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct User {
    pub id: UserId,
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    pub password_hash: Option<String>,
    pub role: UserRole,
    /// When true, password-only login and password-only step-up are rejected; the User
    /// must authenticate with a Passkey or enabled 2FA.
    #[serde(default)]
    pub require_strong_auth: bool,
    pub disabled_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserPasskey {
    pub id: PasskeyId,
    pub user_id: UserId,
    pub label: String,
    pub credential_id: Vec<u8>,
    pub cose_alg: i64,
    pub passkey_json: String,
    pub last_used_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserSession {
    pub id: SessionId,
    pub user_id: UserId,
    pub token_hash: Vec<u8>,
    pub step_up_at: Option<i64>,
    /// Authentication method that established the current step-up (`password`, `totp`,
    /// `recovery_code`, `passkey`, `oidc`).
    #[serde(default)]
    pub step_up_method: Option<String>,
    pub expires_at: i64,
    pub created_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultMemberRole {
    Owner,
    Editor,
    Member,
}

impl VaultMemberRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Editor => "editor",
            Self::Member => "member",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "owner" => Some(Self::Owner),
            "editor" => Some(Self::Editor),
            "member" => Some(Self::Member),
            _ => None,
        }
    }

    pub fn can_manage_members(self) -> bool {
        matches!(self, Self::Owner)
    }

    pub fn can_edit_services(self) -> bool {
        matches!(self, Self::Owner | Self::Editor)
    }

    pub fn can_approve(self) -> bool {
        matches!(self, Self::Owner | Self::Editor)
    }

    pub fn can_grant_any_agent(self) -> bool {
        matches!(self, Self::Owner | Self::Editor)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultMember {
    pub vault_id: VaultId,
    pub user_id: UserId,
    pub role: VaultMemberRole,
    pub added_by_user_id: Option<UserId>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserPqKey {
    pub user_id: UserId,
    pub key_version: i64,
    pub suite_id: CryptoSuiteId,
    pub public_key: String,
    pub kdf_params_json: String,
    pub encrypted_secret_key: Vec<u8>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Vault {
    pub id: VaultId,
    pub owner_user_id: UserId,
    pub slug: String,
    pub display_name: String,
    pub lock_policy: VaultLockPolicy,
    pub auto_lock_seconds: Option<i64>,
    pub kek_version: i64,
    #[serde(default)]
    pub unmatched_host_policy: UnmatchedHostPolicy,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultKeyWrapper {
    pub id: VaultKeyWrapperId,
    pub vault_id: VaultId,
    #[serde(default)]
    pub user_id: Option<UserId>,
    pub wrapper_kind: WrapperKind,
    pub suite_id: CryptoSuiteId,
    pub kek_version: i64,
    pub kdf_params_json: Option<String>,
    pub wrapped_vk: Vec<u8>,
    pub created_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    McpRemote,
    HttpUpstream,
    SshTarget,
    GenericSecret,
}

impl ServiceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::McpRemote => "mcp_remote",
            Self::HttpUpstream => "http_upstream",
            Self::SshTarget => "ssh_target",
            Self::GenericSecret => "generic_secret",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "mcp_remote" => Some(Self::McpRemote),
            "http_upstream" => Some(Self::HttpUpstream),
            "ssh_target" => Some(Self::SshTarget),
            "generic_secret" => Some(Self::GenericSecret),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpTransport {
    StreamableHttp,
    LegacySse,
    Auto,
}

impl McpTransport {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::StreamableHttp => "streamable_http",
            Self::LegacySse => "legacy_sse",
            Self::Auto => "auto",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "streamable_http" => Some(Self::StreamableHttp),
            "legacy_sse" => Some(Self::LegacySse),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    Oauth21,
    StaticBearer,
    StaticHeader,
    HttpBasic,
    SshCa,
    None,
}

impl AuthMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Oauth21 => "oauth21",
            Self::StaticBearer => "static_bearer",
            Self::StaticHeader => "static_header",
            Self::HttpBasic => "http_basic",
            Self::SshCa => "ssh_ca",
            Self::None => "none",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "oauth21" => Some(Self::Oauth21),
            "static_bearer" => Some(Self::StaticBearer),
            "static_header" => Some(Self::StaticHeader),
            "http_basic" => Some(Self::HttpBasic),
            "ssh_ca" => Some(Self::SshCa),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditRedactionMode {
    KeysOnly,
    TruncatedScrubbed,
}

impl AuditRedactionMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::KeysOnly => "keys_only",
            Self::TruncatedScrubbed => "truncated_scrubbed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "keys_only" => Some(Self::KeysOnly),
            "truncated_scrubbed" => Some(Self::TruncatedScrubbed),
            _ => None,
        }
    }
}

/// MCP `ToolAnnotations` booleans as the upstream claimed them. Untrusted: they only inform
/// the Grant Preset a User reviews and MUST NOT influence whether a call is allowed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ToolAnnotations {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_only_hint: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destructive_hint: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotent_hint: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_world_hint: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredTool {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_schema: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icons: Option<Value>,
    /// Absent on catalogs cached before annotations were stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<ToolAnnotations>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Service {
    pub id: ServiceId,
    pub vault_id: VaultId,
    pub slug: String,
    pub display_name: String,
    pub service_kind: ServiceKind,
    pub upstream_url: Option<String>,
    pub mcp_transport: Option<McpTransport>,
    pub auth_mode: AuthMode,
    pub config_json: String,
    pub audit_redaction_mode: AuditRedactionMode,
    pub discovered_tools_json: Option<String>,
    pub tools_synced_at: Option<i64>,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    Oauth21Tokens,
    Oauth21Client,
    StaticSecret,
    SshCaKey,
    GenericLogin,
}

impl CredentialKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Oauth21Tokens => "oauth21_tokens",
            Self::Oauth21Client => "oauth21_client",
            Self::StaticSecret => "static_secret",
            Self::SshCaKey => "ssh_ca_key",
            Self::GenericLogin => "generic_login",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "oauth21_tokens" => Some(Self::Oauth21Tokens),
            "oauth21_client" => Some(Self::Oauth21Client),
            "static_secret" => Some(Self::StaticSecret),
            "ssh_ca_key" => Some(Self::SshCaKey),
            "generic_login" => Some(Self::GenericLogin),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Credential {
    pub id: CredentialId,
    pub vault_id: VaultId,
    pub service_id: ServiceId,
    pub credential_kind: CredentialKind,
    pub suite_id: CryptoSuiteId,
    pub key_version: i64,
    pub wrapped_dek: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub expires_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OAuthPendingFlow {
    pub state: String,
    pub service_id: ServiceId,
    pub initiated_by_user: UserId,
    pub pkce_verifier_enc: Vec<u8>,
    pub redirect_uri: String,
    pub issuer: Option<String>,
    pub token_endpoint: String,
    pub client_id: String,
    pub client_secret_enc: Option<Vec<u8>>,
    pub expires_at: i64,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Agent {
    pub id: AgentId,
    pub owner_user_id: UserId,
    pub slug: String,
    pub display_name: String,
    pub description: String,
    pub disabled_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentToken {
    pub id: AgentTokenId,
    pub agent_id: AgentId,
    pub label: String,
    pub token_prefix: String,
    pub token_hash: Vec<u8>,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub created_at: i64,
}

/// Non-secret attribution metadata identifying which [`AgentToken`] authenticated an [`Agent`]
/// call. Never carries plaintext secrets or token hashes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentTokenAttribution {
    pub token_id: AgentTokenId,
    pub token_prefix: String,
    pub token_label: String,
}

impl AgentToken {
    pub fn attribution(&self) -> AgentTokenAttribution {
        AgentTokenAttribution {
            token_id: self.id.clone(),
            token_prefix: self.token_prefix.clone(),
            token_label: self.label.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownToolAction {
    Deny,
    Ask,
}

impl UnknownToolAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Ask => "ask",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "deny" => Some(Self::Deny),
            "ask" => Some(Self::Ask),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Grant {
    pub id: GrantId,
    pub agent_id: AgentId,
    pub service_id: ServiceId,
    pub granted_by_user_id: UserId,
    pub unknown_tool_action: UnknownToolAction,
    pub max_pending_approvals: i64,
    pub deny_cooldown_seconds: i64,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl PolicyRule {
    /// Everything that is saved about the rule except its identity and timestamps. Two rule
    /// sets with the same contents are the same policy, so replacing one with the other writes
    /// nothing. Formatting of the constraints does not matter.
    pub fn content(&self) -> (&str, &'static str, &'static str, i64, String) {
        let constraints = serde_json::from_str::<Value>(&self.constraints_json)
            .map_or_else(|_| self.constraints_json.clone(), |value| value.to_string());
        (
            &self.capability,
            self.effect.as_str(),
            self.approval_mode.as_str(),
            self.priority,
            constraints,
        )
    }
}

/// Whether a Grant currently permits anything at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantStatus {
    Active,
    Expired,
    Revoked,
}

impl GrantStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }
}

impl Grant {
    pub fn status(&self, now_ms: i64) -> GrantStatus {
        if self.revoked_at.is_some() {
            GrantStatus::Revoked
        } else if self.expires_at.is_some_and(|expiry| expiry <= now_ms) {
            GrantStatus::Expired
        } else {
            GrantStatus::Active
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyEffect {
    Allow,
    Ask,
    Deny,
}

impl PolicyEffect {
    /// How much an effect permits, least first.
    pub fn permissiveness(self) -> u8 {
        match self {
            Self::Deny => 0,
            Self::Ask => 1,
            Self::Allow => 2,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Ask => "ask",
            Self::Deny => "deny",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "allow" => Some(Self::Allow),
            "ask" => Some(Self::Ask),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }
}

/// Per-rule approval restriction on an `ask` Policy Rule.
///
/// Ordered from least restrictive to strictest (`Any < Once < OncePasskey`) so the effective mode
/// is always `.max(...)` (fail-closed).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    /// Standard `ask`: permits `approve_once`, `approve_lease`, and `promote_allow`.
    #[default]
    Any,
    /// Single-call only: refuses `approve_lease` and `promote_allow`.
    Once,
    /// Single-call with a fresh per-request WebAuthn Passkey assertion (`UV=1`) signing the
    /// exact call (`X-MAST-Approval-Proof`); refuses leases, promotion, quick-action approve
    /// tokens, and 60-second step-up reuse.
    OncePasskey,
}

impl ApprovalMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Once => "once",
            Self::OncePasskey => "once_passkey",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "any" => Some(Self::Any),
            "once" => Some(Self::Once),
            "once_passkey" => Some(Self::OncePasskey),
            _ => None,
        }
    }

    pub fn allows_broader_scope(self) -> bool {
        matches!(self, Self::Any)
    }

    pub fn requires_passkey_proof(self) -> bool {
        matches!(self, Self::OncePasskey)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyRule {
    pub id: PolicyRuleId,
    pub grant_id: GrantId,
    pub capability: String,
    pub effect: PolicyEffect,
    #[serde(default)]
    pub approval_mode: ApprovalMode,
    pub constraints_json: String,
    pub priority: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
    Consumed,
}

impl ApprovalStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Consumed => "consumed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "denied" => Some(Self::Denied),
            "expired" => Some(Self::Expired),
            "consumed" => Some(Self::Consumed),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionScope {
    Once,
    Lease,
    PromoteAllow,
}

impl DecisionScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Lease => "lease",
            Self::PromoteAllow => "promote_allow",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "once" => Some(Self::Once),
            "lease" => Some(Self::Lease),
            "promote_allow" => Some(Self::PromoteAllow),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub id: ApprovalRequestId,
    pub grant_id: GrantId,
    pub agent_id: AgentId,
    #[serde(default)]
    pub agent_token_id: Option<AgentTokenId>,
    #[serde(default)]
    pub agent_token_prefix: Option<String>,
    #[serde(default)]
    pub agent_token_label: Option<String>,
    pub service_id: ServiceId,
    pub approver_user_id: UserId,
    /// In its safe form, which can differ from the exact one in `full_args_enc`.
    pub capability: String,
    pub call_hash: Vec<u8>,
    /// A summary for history, previews and Audit Events that holds no content.
    pub sanitized_args_json: String,
    /// The exact capability and canonical arguments behind `call_hash`, sealed with the host
    /// key. `None` for rows older than migration 0007 and once purged after `expires_at`.
    #[serde(skip)]
    pub full_args_enc: Option<SecretBytes>,
    #[serde(default)]
    pub approval_mode: ApprovalMode,
    /// Ephemeral WebAuthn Passkey approval proof sealed with the host key; cleared to `None`
    /// immediately upon single-use consumption or expiry.
    #[serde(skip)]
    pub approval_proof_enc: Option<SecretBytes>,
    pub status: ApprovalStatus,
    pub decision_scope: Option<DecisionScope>,
    pub decided_by_user_id: Option<UserId>,
    pub decided_at: Option<i64>,
    pub consumed_at: Option<i64>,
    pub expires_at: i64,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EphemeralLease {
    pub id: LeaseId,
    pub approval_request_id: ApprovalRequestId,
    pub grant_id: GrantId,
    pub capability: String,
    pub call_hash: Option<Vec<u8>>,
    pub remaining_uses: Option<i64>,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

/// A decision a one-tap notification button may carry. Broader decisions (a TTL Lease or
/// a standing allow rule) always require the reviewing UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuickDecisionAction {
    ApproveOnce,
    Deny,
}

impl QuickDecisionAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ApproveOnce => "approve_once",
            Self::Deny => "deny",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "approve_once" => Some(Self::ApproveOnce),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }
}

/// A single-use token authorizing `user_id` to take one [`QuickDecisionAction`] on one
/// Approval Request. Holds only the SHA-512 digest, never the plaintext token.
#[derive(Clone)]
pub struct ApprovalActionToken {
    pub id: ApprovalActionTokenId,
    pub token_hash: Vec<u8>,
    pub approval_request_id: ApprovalRequestId,
    pub user_id: UserId,
    pub action: QuickDecisionAction,
    pub call_hash: Vec<u8>,
    pub expires_at: i64,
    pub used_at: Option<i64>,
    pub created_at: i64,
}

impl std::fmt::Debug for ApprovalActionToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalActionToken")
            .field("id", &self.id)
            .field("token_hash", &"[REDACTED]")
            .field("approval_request_id", &self.approval_request_id)
            .field("user_id", &self.user_id)
            .field("action", &self.action)
            .field("expires_at", &self.expires_at)
            .field("used_at", &self.used_at)
            .finish_non_exhaustive()
    }
}

/// How the deciding User was authenticated, recorded in the audit trail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecisionVia {
    /// A browser session with step-up.
    Session,
    /// A single-use notification button token.
    QuickAction,
    /// A browser session with a fresh per-request WebAuthn Passkey assertion (`once_passkey`).
    PasskeyProof,
}

impl DecisionVia {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::QuickAction => "quick_action",
            Self::PasskeyProof => "passkey_proof",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationChannelKind {
    Ntfy,
    Matrix,
    Slack,
    Webhook,
}

impl NotificationChannelKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ntfy => "ntfy",
            Self::Matrix => "matrix",
            Self::Slack => "slack",
            Self::Webhook => "webhook",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "ntfy" => Some(Self::Ntfy),
            "matrix" => Some(Self::Matrix),
            "slack" => Some(Self::Slack),
            "webhook" => Some(Self::Webhook),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NotificationChannel {
    pub id: NotificationChannelId,
    pub user_id: UserId,
    pub kind: NotificationChannelKind,
    pub display_name: String,
    pub config_enc: Vec<u8>,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    User,
    Agent,
    System,
}

impl ActorKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Agent => "agent",
            Self::System => "system",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "user" => Some(Self::User),
            "agent" => Some(Self::Agent),
            "system" => Some(Self::System),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allow,
    Ask,
    Deny,
    Error,
    Info,
}

impl AuditDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Ask => "ask",
            Self::Deny => "deny",
            Self::Error => "error",
            Self::Info => "info",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "allow" => Some(Self::Allow),
            "ask" => Some(Self::Ask),
            "deny" => Some(Self::Deny),
            "error" => Some(Self::Error),
            "info" => Some(Self::Info),
            _ => None,
        }
    }
}

/// Encrypted RFC 6238 TOTP configuration for a [`User`].
#[derive(Clone)]
pub struct UserTotp {
    pub user_id: UserId,
    pub suite_id: CryptoSuiteId,
    pub secret_enc: Vec<u8>,
    pub enabled: bool,
    /// Monotonic 30-second TOTP counter last accepted for this User (replay guard).
    pub last_used_step: Option<i64>,
    /// Session that initiated pending enrollment; cleared on confirmation.
    pub setup_session_id: Option<SessionId>,
    /// Consecutive failed TOTP/recovery verifications (reset on success).
    pub failed_attempts: i64,
    /// Unix ms until which TOTP/recovery verification is temporarily locked out.
    pub locked_until: Option<i64>,
    pub created_at: i64,
    pub enabled_at: Option<i64>,
}

impl std::fmt::Debug for UserTotp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserTotp")
            .field("user_id", &self.user_id)
            .field("suite_id", &self.suite_id)
            .field("secret_enc", &"[REDACTED]")
            .field("enabled", &self.enabled)
            .field("last_used_step", &self.last_used_step)
            .field("setup_session_id", &self.setup_session_id)
            .field("failed_attempts", &self.failed_attempts)
            .field("locked_until", &self.locked_until)
            .field("created_at", &self.created_at)
            .field("enabled_at", &self.enabled_at)
            .finish()
    }
}

/// A second factor that is a code the User types in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MfaFactor {
    Totp,
    RecoveryCode,
}

impl MfaFactor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::RecoveryCode => "recovery_code",
        }
    }
}

/// A hashed single-use MFA recovery code belonging to a [`User`].
#[derive(Clone)]
pub struct UserMfaRecoveryCode {
    pub id: MfaRecoveryCodeId,
    pub user_id: UserId,
    pub code_hash: Vec<u8>,
    pub used_at: Option<i64>,
    pub created_at: i64,
}

impl std::fmt::Debug for UserMfaRecoveryCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserMfaRecoveryCode")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("code_hash", &"[REDACTED]")
            .field("used_at", &self.used_at)
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: i64,
    pub id: AuditEventId,
    pub occurred_at: i64,
    pub event_type: String,
    pub actor_kind: ActorKind,
    pub actor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token_id: Option<AgentTokenId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token_label: Option<String>,
    pub owner_user_id: Option<UserId>,
    pub vault_id: Option<VaultId>,
    pub service_id: Option<ServiceId>,
    pub credential_id: Option<CredentialId>,
    pub capability: Option<String>,
    pub decision: AuditDecision,
    pub reason: String,
    pub sanitized_meta_json: String,
    pub prev_hash: Vec<u8>,
    pub event_hash: Vec<u8>,
}

/// Hybrid signature metadata attached to a live or archived audit checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpointSignature {
    pub suite_id: AuditSignatureSuiteId,
    pub key_id: String,
    pub public_key: String,
    pub signature: Vec<u8>,
    pub signed_at: i64,
}

/// Signed checkpoint anchoring an unpruned live Audit Event at `seq`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveAuditCheckpoint {
    pub seq: i64,
    pub event_hash: Vec<u8>,
    pub signature: AuditCheckpointSignature,
}

/// Last Audit Event in a durably archived segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditCheckpoint {
    pub seq: i64,
    pub event_hash: Vec<u8>,
    pub archived_count: i64,
    pub archive_sha256: Vec<u8>,
    pub archived_at: i64,
    pub signature: Option<AuditCheckpointSignature>,
}

/// Input payload for appending a new hash-chained AuditEvent (seq/hashes computed atomically by store).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NewAuditEvent {
    pub id: AuditEventId,
    pub occurred_at: i64,
    pub event_type: String,
    pub actor_kind: ActorKind,
    pub actor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token_id: Option<AgentTokenId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_token_label: Option<String>,
    pub owner_user_id: Option<UserId>,
    pub vault_id: Option<VaultId>,
    pub service_id: Option<ServiceId>,
    pub credential_id: Option<CredentialId>,
    pub capability: Option<String>,
    pub decision: AuditDecision,
    pub reason: String,
    pub sanitized_meta_json: String,
}

// --- Slice 3 & Slice 4 Domain Models ---

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserInvite {
    pub id: UserInviteId,
    pub email: Option<String>,
    pub role: UserRole,
    pub token_hash: Vec<u8>,
    pub created_by_user_id: UserId,
    pub accepted_by_user_id: Option<UserId>,
    pub expires_at: i64,
    pub accepted_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Bundle {
    pub id: BundleId,
    pub owner_user_id: UserId,
    pub slug: String,
    pub display_name: String,
    pub description: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BundleService {
    pub id: BundleServiceId,
    pub bundle_id: BundleId,
    pub service_id: ServiceId,
    pub tool_prefix: String,
    pub position: i64,
    pub created_at: i64,
}

/// How an inbound OAuth client became known to MAST's authorization server.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundOAuthClientKind {
    /// Registered itself (RFC 7591).
    #[default]
    Dcr,
    /// Its `client_id` is the URL of its Client ID Metadata Document.
    Cimd,
}

impl InboundOAuthClientKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Dcr => "dcr",
            Self::Cimd => "cimd",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "dcr" => Some(Self::Dcr),
            "cimd" => Some(Self::Cimd),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InboundOAuthClient {
    pub id: InboundOAuthClientId,
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris_json: String,
    #[serde(default)]
    pub client_kind: InboundOAuthClientKind,
    /// When a `cimd` client's document must be fetched again.
    #[serde(default)]
    pub cached_until: Option<i64>,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InboundOAuthCode {
    pub code_hash: Vec<u8>,
    pub client_id: String,
    /// The name the User approved, whatever the client is called later.
    #[serde(default)]
    pub client_name: String,
    pub agent_id: AgentId,
    pub user_id: UserId,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub expires_at: i64,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OidcIdentity {
    pub id: OidcIdentityId,
    pub user_id: UserId,
    pub provider_id: String,
    pub subject: String,
    pub email: Option<String>,
    pub created_at: i64,
}
