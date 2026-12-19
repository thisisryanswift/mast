// DTOs mirroring docs/api-contract.md exactly. Timestamps are Unix ms; IDs are ULIDs.

export type ErrorCode =
  | "unauthorized"
  | "forbidden"
  | "step_up_required"
  | "vault_locked"
  | "not_found"
  | "conflict"
  | "validation_error"
  | "rate_limited"
  | "internal_error";

export type ErrorEnvelope = {
  error: { code: ErrorCode; message: string; details?: Record<string, unknown> };
};

// §1 Health & Auth
export type HealthDto = { status: "ok"; version: string; pq_tls_enabled: boolean };

export type UserDto = {
  id: string;
  username: string;
  display_name: string;
  email: string | null;
  role: "admin" | "member";
  created_at: number;
};

export type PasskeyDto = {
  id: string;
  label: string;
  cose_alg: number;
  last_used_at: number | null;
  created_at: number;
};

export type AuthStatusDto = {
  initialized: boolean;
  authenticated: boolean;
  user: UserDto | null;
  step_up_valid_until: number | null;
};

export type SetupRequest = {
  username: string;
  display_name: string;
  email?: string;
  password: string;
};
export type SetupResponse = { user: UserDto; default_vault: VaultDto };
export type LoginRequest = { username: string; password: string };
export type LoginResponse = { user: UserDto; step_up_valid_until: number };
export type MeResponse = { user: UserDto; passkeys: PasskeyDto[]; step_up_valid_until: number | null };
export type StepUpResponse = { step_up_valid_until: number };

/** JSON form of WebAuthn options as served by the server (binary fields are base64url). */
export type JsonCreationOptions = Record<string, unknown>;
export type JsonRequestOptions = Record<string, unknown>;

export type PasskeyRegisterStart = { challenge_id: string; publicKey: JsonCreationOptions };
export type PasskeyAssertionStart = { challenge_id: string; publicKey: JsonRequestOptions };

// §2 Vaults
export type LockPolicy = "auto_unlock" | "ram_locked";

export type VaultDto = {
  id: string;
  owner_user_id: string;
  slug: string;
  display_name: string;
  lock_policy: LockPolicy;
  auto_lock_seconds: number | null;
  unlocked: boolean;
  service_count: number;
  kek_version: number;
  created_at: number;
};

export type CreateVaultRequest = {
  slug: string;
  display_name: string;
  lock_policy: LockPolicy;
  auto_lock_seconds?: number | null;
  master_password?: string;
};
export type PatchVaultRequest = { display_name?: string; auto_lock_seconds?: number | null };

export const RECOVERY_SUITE_ID = "mlkem768-x25519-xchacha20poly1305-v1" as const;

export type RecoveryKitResponse = {
  suite_id: typeof RECOVERY_SUITE_ID;
  recipient_public_key: string;
  recovery_secret_key?: string;
  armored_kit: string;
  created_at: number;
};

// §3 Services
export type ServiceKind = "mcp_remote" | "http_upstream" | "ssh_target" | "generic_secret";
export type McpTransport = "streamable_http" | "legacy_sse" | "auto";
export type AuthMode = "oauth21" | "static_bearer" | "static_header" | "http_basic" | "ssh_ca" | "none";
export type AuditRedactionMode = "keys_only" | "truncated_scrubbed";

export type DiscoveredToolDto = {
  name: string;
  description: string | null;
  input_schema?: Record<string, unknown>;
};

export type ServiceDto = {
  id: string;
  vault_id: string;
  vault_slug: string;
  slug: string;
  display_name: string;
  service_kind: ServiceKind;
  upstream_url: string | null;
  mcp_transport: McpTransport | null;
  auth_mode: AuthMode;
  audit_redaction_mode: AuditRedactionMode;
  has_credential: boolean;
  credential_expires_at: number | null;
  mcp_endpoint_path: string;
  discovered_tools: DiscoveredToolDto[];
  tools_synced_at: number | null;
  enabled: boolean;
  created_at: number;
};

export type CreateServiceRequest = {
  slug: string;
  display_name: string;
  service_kind: ServiceKind;
  upstream_url: string;
  mcp_transport: McpTransport;
  auth_mode: AuthMode;
  audit_redaction_mode: AuditRedactionMode;
  static_secret?: { header_name?: string; value: string };
  oauth_client?: {
    client_id: string;
    client_secret?: string;
    scopes?: string[];
    authorize_url?: string;
    token_url?: string;
  };
};
export type PatchServiceRequest = Partial<
  Pick<CreateServiceRequest, "display_name" | "upstream_url" | "mcp_transport" | "audit_redaction_mode">
> & { enabled?: boolean };

export type OAuthCallbackMode = "server_callback" | "paste_redirect";
export type OAuthStartRequest = {
  callback_mode: OAuthCallbackMode;
  custom_redirect_uri?: string;
  scopes?: string[];
};
export type OAuthStartResponse = {
  state: string;
  authorize_url: string;
  redirect_uri: string;
  callback_mode: OAuthCallbackMode;
  expires_at: number;
};
export type OAuthPasteRedirectResponse = {
  service: ServiceDto;
  oauth_connected: true;
  tools_discovered: number;
};
export type ToolSyncResponse = { service: ServiceDto; tools: DiscoveredToolDto[] };

// §4 Agents, Tokens, Grants & Policy Rules
export type AgentTokenDto = {
  id: string;
  label: string;
  token_prefix: string;
  expires_at: number | null;
  revoked_at: number | null;
  last_used_at: number | null;
  created_at: number;
};

export type AgentDto = {
  id: string;
  owner_user_id: string;
  slug: string;
  display_name: string;
  description: string;
  disabled_at: number | null;
  tokens: AgentTokenDto[];
  created_at: number;
};

export type CreateAgentRequest = { slug: string; display_name: string; description?: string };
export type MintTokenRequest = { label: string; expires_at?: number | null };
export type MintTokenResponse = { token: AgentTokenDto; plaintext_token: string };

export type PolicyEffect = "allow" | "ask" | "deny";
export type UnknownToolAction = "deny" | "ask";

export type PolicyRuleInput = {
  capability: string;
  effect: PolicyEffect;
  constraints?: Record<string, unknown>;
  priority?: number;
};

export type PolicyRuleDto = {
  id: string;
  capability: string;
  effect: PolicyEffect;
  constraints: Record<string, unknown>;
  priority: number;
};

export type GrantDto = {
  id: string;
  agent_id: string;
  agent_slug: string;
  service_id: string;
  service_slug: string;
  vault_slug: string;
  unknown_tool_action: UnknownToolAction;
  max_pending_approvals: number;
  deny_cooldown_seconds: number;
  revoked_at: number | null;
  rules: PolicyRuleDto[];
  created_at: number;
};

export type CreateGrantRequest = {
  agent_id: string;
  service_id: string;
  unknown_tool_action?: UnknownToolAction;
  max_pending_approvals?: number;
  deny_cooldown_seconds?: number;
  rules?: PolicyRuleInput[];
};
export type PatchGrantRequest = {
  unknown_tool_action?: UnknownToolAction;
  max_pending_approvals?: number;
  deny_cooldown_seconds?: number;
  revoked?: boolean;
};

// §5 Approvals & Notifications
export type ApprovalStatus = "pending" | "approved" | "denied" | "expired" | "consumed";
export type DecisionScope = "once" | "lease" | "promote_allow";
export type Decision = "approve_once" | "approve_lease" | "promote_allow" | "deny";

export type ApprovalRequestDto = {
  id: string;
  grant_id: string;
  agent_id: string;
  agent_slug: string;
  service_id: string;
  service_slug: string;
  vault_id: string;
  vault_slug: string;
  vault_locked: boolean;
  capability: string;
  call_hash_hex: string;
  sanitized_args: Record<string, unknown>;
  status: ApprovalStatus;
  decision_scope: DecisionScope | null;
  expires_at: number;
  created_at: number;
  decided_at: number | null;
};

export type DecideRequest = {
  decision: Decision;
  lease_ttl_seconds?: number;
  vault_master_password?: string;
};
export type DecideResponse = {
  approval: ApprovalRequestDto;
  lease_id?: string;
  vault_unlocked?: boolean;
};

export type ChannelKind = "ntfy" | "matrix" | "slack" | "webhook";
export type NotificationChannelDto = {
  id: string;
  kind: ChannelKind;
  display_name: string;
  target_preview: string;
  enabled: boolean;
  created_at: number;
};
export type CreateChannelRequest = {
  kind: ChannelKind;
  display_name: string;
  config: Record<string, unknown>;
  enabled?: boolean;
};
export type ChannelTestResponse = { delivered: boolean; detail: string };

// §6 Audit
export type AuditDecision = "allow" | "ask" | "deny" | "error" | "info";
export type AuditEventDto = {
  seq: number;
  id: string;
  occurred_at: number;
  event_type: string;
  actor_kind: "user" | "agent" | "system";
  actor_id: string | null;
  vault_id: string | null;
  service_id: string | null;
  credential_id: string | null;
  capability: string | null;
  decision: AuditDecision;
  reason: string;
  sanitized_meta: Record<string, unknown>;
  event_hash_hex: string;
};
export type AuditQuery = {
  limit?: number;
  before_seq?: number;
  decision?: AuditDecision;
  service_id?: string;
  agent_id?: string;
};
export type AuditListResponse = { events: AuditEventDto[]; next_before_seq: number | null };
export type AuditVerifyResponse = {
  valid: boolean;
  checked_count: number;
  first_invalid_seq: number | null;
  head_hash_hex: string | null;
};
