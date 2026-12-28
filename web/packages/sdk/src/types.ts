// DTOs mirroring docs/api-contract.md. Timestamps are Unix ms; IDs are ULIDs.

// §8 SSH Certificate Authority & break-glass checkout (Agent Plane)
export type SshSignRequest = {
  /** OpenSSH public key line, e.g. `ssh-ed25519 AAAA… agent@host`. */
  public_key: string;
  principals: string[];
  /** Clamped server-side to 60..=900 seconds (default 300). */
  ttl_seconds?: number;
  force_command?: string;
  source_address?: string;
};

export type SshSignResponse = {
  certificate: string;
  ca_public_key: string;
  serial: number;
  /** Decimal string form of `serial` (safe above 2^53). */
  serial_str?: string;
  valid_after: number;
  valid_before: number;
  principals: string[];
};

export type SshCaPublicKeyResponse = { service_id: string; ca_public_key: string };

export type SecretCheckoutRequest = { reason: string };
export type SecretCheckoutResponse = {
  username: string;
  password: string;
  url: string | null;
  custom_fields: Record<string, string>;
};
export type SecretCheckoutPending = {
  status: "pending_approval";
  approval_id: string;
  review_path: string;
  expires_at: number;
  retry_hint: string;
};
export type SecretCheckoutOutcome =
  | ({ status: "ok" } & SecretCheckoutResponse)
  | SecretCheckoutPending;

// Management plane (subset used by scripts)
export type UserDto = {
  id: string;
  username: string;
  display_name: string;
  email: string | null;
  role: "admin" | "member";
  mfa_enabled?: boolean;
  totp_enabled?: boolean;
  require_strong_auth?: boolean;
  created_at: number;
};

export type MfaMethod = "totp" | "recovery_code" | "passkey";
export type MfaStatusDto = {
  totp_enabled: boolean;
  recovery_codes_remaining: number;
  require_strong_auth?: boolean;
};
export type LoginSuccessResponse = {
  mfa_required?: false;
  user: UserDto;
  step_up_valid_until: number;
  recovery_codes_remaining?: number;
};
export type LoginMfaRequiredResponse = {
  mfa_required: true;
  mfa_challenge_id: string;
  methods: MfaMethod[];
};
export type LoginResponse = LoginSuccessResponse | LoginMfaRequiredResponse;
export type MfaVerifyRequest = { challenge_id: string; code: string };
export type MfaPasskeyStartResponse = {
  webauthn_challenge_id: string;
  publicKey: Record<string, unknown>;
};
export type MfaPasskeyFinishRequest = {
  challenge_id: string;
  webauthn_challenge_id: string;
  credential: object;
};
export type MfaPolicyResponse = { require_strong_auth: boolean };

export type VaultMemberRole = "owner" | "editor" | "member";
export type UnmatchedHostPolicy = "deny" | "passthrough";
export type PasskeyAuthenticatorType = "any" | "security_key" | "platform";

export type VaultDto = {
  id: string;
  owner_user_id: string;
  slug: string;
  display_name: string;
  lock_policy: "auto_unlock" | "ram_locked";
  auto_lock_seconds: number | null;
  unlocked: boolean;
  service_count: number;
  kek_version: number;
  unmatched_host_policy?: UnmatchedHostPolicy;
  my_role?: VaultMemberRole;
  member_count?: number;
  created_at: number;
};

export type VaultMemberDto = {
  vault_id: string;
  user_id: string;
  username: string;
  display_name: string;
  role: VaultMemberRole;
  has_pq_wrapper: boolean;
  created_at: number;
};

export type AddVaultMemberRequest = { user_id: string; role: VaultMemberRole };
export type RotateVaultKeyResponse = { vault: VaultDto; kek_version: number; reencrypted_credentials: number };

export type ServiceKind = "mcp_remote" | "http_upstream" | "ssh_target" | "generic_secret";
export type AuthMode = "oauth21" | "static_bearer" | "static_header" | "http_basic" | "ssh_ca" | "none";

export type OAuthClientSummaryDto = {
  client_id: string;
  has_client_secret: boolean;
  scopes: string[];
  authorize_url: string;
  token_url: string;
  issuer: string | null;
  token_auth_method: "post" | "basic";
};

export type DiscoveredToolDto = {
  name: string;
  /** Policy Rule capability matching exactly this tool (glob characters escaped). */
  capability: string;
  description: string | null;
  input_schema?: Record<string, unknown>;
  annotations?: ToolAnnotationsDto;
};

/** Hints the upstream claims about a tool. Untrusted, and never consulted when it is called. */
export type ToolAnnotationsDto = {
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
};

/** Tool names a sync added, removed, or changed. Lists are cut at 200 names. */
export type ToolCatalogChanges = { added: string[]; removed: string[]; changed: string[]; truncated: boolean };
export type ToolSyncResponse = { service: ServiceDto; tools: DiscoveredToolDto[]; changes: ToolCatalogChanges };

export type GrantPreset = "read_only" | "read_ask" | "ask_all";
export type ToolCategory = "read" | "write" | "destructive" | "unknown";
export type ToolReviewFlag =
  | "annotation_conflict"
  | "sensitive_name"
  | "destructive_unspecified"
  | "unsupported_name"
  | "reserved_namespace";

/** How each Grant Preset would treat one cached tool. */
export type ToolPresetDto = Omit<DiscoveredToolDto, "input_schema"> & {
  category: ToolCategory;
  source: "annotation" | "heuristic" | "unannotated";
  flags: ToolReviewFlag[];
  /** False if no rule can safely name the tool; it follows `unknown_tool_action`. */
  supported: boolean;
  effects: Record<GrantPreset, PolicyEffect | null>;
  /** Only with `grant_id`: the saved rule that decides the tool, `null` if none covers it. */
  decided_by?: { capability: string; effect: PolicyEffect } | null;
};

export type ServicePresetsResponse = {
  service_kind: ServiceKind;
  tools_synced_at: number | null;
  has_annotations: boolean;
  supported_presets: GrantPreset[];
  /** What every preset sets the fallback to. */
  unknown_tool_action: "deny";
  /** `mcp_remote` only. */
  tools: ToolPresetDto[];
  /** `http_upstream` only: the rules of its one preset. */
  read_only?: { capability: string; effect: PolicyEffect }[];
};

export type ServiceDto = {
  id: string;
  vault_id: string;
  vault_slug: string;
  slug: string;
  display_name: string;
  service_kind: ServiceKind;
  upstream_url: string | null;
  mcp_transport: "streamable_http" | "legacy_sse" | "auto" | null;
  auth_mode: AuthMode;
  audit_redaction_mode: "keys_only" | "truncated_scrubbed";
  has_credential: boolean;
  has_oauth_client?: boolean;
  oauth_client?: OAuthClientSummaryDto;
  has_refresh_token?: boolean;
  credential_expires_at: number | null;
  allow_break_glass_checkout?: boolean;
  static_header_name?: string | null;
  allowed_hosts?: string[];
  path_prefix?: string | null;
  mcp_endpoint_path: string;
  discovered_tools: DiscoveredToolDto[];
  tools_synced_at: number | null;
  enabled: boolean;
  created_at: number;
};

export type RotateCredentialRequest = {
  static_secret?: { header_name?: string; value: string };
  generic_login?: {
    username: string;
    password: string;
    url?: string;
    notes?: string;
    custom_fields?: Record<string, string>;
    allow_break_glass_checkout?: boolean;
  };
  generate_ssh_ca?: boolean;
};
export type RotateCredentialResponse = { service: ServiceDto; ssh_ca_public_key?: string };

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

export type PolicyEffect = "allow" | "ask" | "deny";
export type PolicyRuleInput = {
  capability: string;
  effect: PolicyEffect;
  constraints?: Record<string, unknown>;
  /** Keeps the stored constraints of this current rule verbatim. Not with `constraints`. */
  constraints_from?: string;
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
  unknown_tool_action: "deny" | "ask";
  max_pending_approvals: number;
  deny_cooldown_seconds: number;
  revoked_at: number | null;
  rules: PolicyRuleDto[];
  owner_username?: string;
  direction?: "outgoing" | "inbound" | "self";
  mcp_endpoint_path?: string;
  /**
   * Cached tools no Policy Rule covers. Only on `mcp_remote` Grants the caller may manage,
   * and absent when the Service has no tool catalog. 0 on revoked and expired Grants.
   */
  unreviewed_tool_count?: number;
  unreviewed_tools?: string[];
  created_at: number;
};

export type CreateGrantRequest = {
  agent_id: string;
  service_id: string;
  unknown_tool_action?: "deny" | "ask";
  max_pending_approvals?: number;
  deny_cooldown_seconds?: number;
  rules?: PolicyRuleInput[];
};

/** Saves settings and the complete rule set together. Omitted settings keep their value. */
export type PutGrantRulesRequest = {
  rules: PolicyRuleInput[];
  unknown_tool_action?: "deny" | "ask";
  max_pending_approvals?: number;
  deny_cooldown_seconds?: number;
  /** Rule IDs the edit is based on; `409 conflict` if the Grant's rules changed since. */
  expected_rule_ids?: string[];
};

export type ApprovalStatus = "pending" | "approved" | "denied" | "expired" | "consumed";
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
  decision_scope: "once" | "lease" | "promote_allow" | null;
  expires_at: number;
  /** Unix ms until the Agent's inline HTTP hold expires (live "Agent waiting"). */
  hold_until?: number | null;
  created_at: number;
  decided_at: number | null;
};

// §10 Users, Invites & Bundles
export type DirectoryResponse = {
  users: { id: string; username: string; display_name: string }[];
  agents: { id: string; slug: string; display_name: string; owner_username: string }[];
};

export type UserInviteDto = {
  id: string;
  email: string | null;
  role: "admin" | "member";
  created_by_user_id: string;
  accepted_by_user_id: string | null;
  expires_at: number;
  accepted_at: number | null;
  created_at: number;
};

export type CreateInviteRequest = { email?: string; role?: "admin" | "member"; expires_in_hours?: number };
export type CreateInviteResponse = { invite: UserInviteDto; invite_token: string };

export type RegisterRequest = {
  invite_token: string;
  username: string;
  display_name: string;
  email?: string;
  password: string;
};

export type ChangePasswordRequest = { current_password: string; new_password: string };
export type ChangePasswordResponse = { changed: true };

export type ChannelKind = "ntfy" | "matrix" | "slack" | "webhook";
export type NotificationChannelDto = {
  id: string;
  kind: ChannelKind;
  display_name: string;
  target_preview: string;
  enabled: boolean;
  /** ntfy only: notifications carry one-tap Approve Once / Deny buttons. */
  allow_quick_actions?: boolean;
  created_at: number;
};

export type BundleServiceDto = { service_id: string; vault_slug: string; service_slug: string; tool_prefix: string };
export type BundleDto = {
  id: string;
  owner_user_id: string;
  slug: string;
  display_name: string;
  description: string;
  mcp_endpoint_path: string;
  services: BundleServiceDto[];
  created_at: number;
};
export type BundleServiceInput = { service_id: string; tool_prefix: string };
export type CreateBundleRequest = {
  slug: string;
  display_name: string;
  description?: string;
  services: BundleServiceInput[];
};
export type PatchBundleRequest = Partial<Omit<CreateBundleRequest, "slug">>;
