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
  /**
   * Policy Rule capability matching exactly this tool (glob characters escaped). Only the
   * tool's own if `callable`: otherwise it belongs to an MCP prompt or resource.
   */
  capability: string;
  description: string | null;
  /** False for names starting with `prompt:` or `resource:`, which MAST never calls. */
  callable: boolean;
  /** Whatever the upstream sent, normally a JSON Schema object. Not validated. */
  input_schema?: unknown;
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

/** A Policy Rule in the table that `ToolAccess` refers to. */
export type RuleRef = {
  capability: string;
  effect: PolicyEffect;
  priority: number;
  /** Whether the rule applies only to some arguments. */
  conditional: boolean;
  /** Whether the capability can match more than one name. */
  pattern: boolean;
};

/**
 * What a policy does with one tool on an active Grant. Being covered by a rule and having a
 * certain outcome are separate: a conditional rule covers a tool but may not match a call.
 * Rules are given as positions in the `rules` of the same response.
 */
export type ToolAccess = {
  /** Whether any rule addresses the tool, whatever its constraints. */
  covered: boolean;
  /** The outcome when no conditional rule matches. */
  effect: PolicyEffect;
  /** The unconditional rule behind `effect`; `null` if `unknown_tool_action` is. */
  decided_by: number | null;
  /** The first few rules that change the outcome for the arguments they match. */
  conditional: number[];
  /** How many there are in all. */
  conditional_count: number;
  /** Every outcome some call may get, least permissive first. An upper bound. */
  possible: PolicyEffect[];
  /** The outcome of a call without arguments, as an example. */
  empty_args_effect: PolicyEffect;
  /** MAST never calls the tool, because its name is reserved. */
  refused: boolean;
};

/** How each Grant Preset would treat one cached tool. */
export type ToolPresetDto = Omit<DiscoveredToolDto, "input_schema"> & {
  category: ToolCategory;
  source: "annotation" | "heuristic" | "unannotated";
  flags: ToolReviewFlag[];
  /**
   * False if presets write no rule for the tool. A reserved name is never called; for any
   * other, existing patterns still apply and otherwise `unknown_tool_action` decides.
   */
  supported: boolean;
  effects: Record<GrantPreset, PolicyEffect | null>;
  /** Only with `grant_id`: what the saved policy does. */
  access?: ToolAccess;
};

type ServicePresetsBase = {
  /** Send it back as `expected_service_revision` when saving. */
  service_revision: string;
  /** Only with `grant_id`. */
  grant_revision?: string;
  tools_synced_at: number | null;
  /** What every preset sets the fallback to. */
  unknown_tool_action: "deny";
};

export type McpServicePresets = ServicePresetsBase & {
  service_kind: "mcp_remote";
  /** False for a catalog cached before annotations were stored, or an upstream without any. */
  has_annotations: boolean;
  supported_presets: GrantPreset[];
  tools: ToolPresetDto[];
  /** Only with `grant_id`: the saved rules that `access` refers to. */
  rules?: RuleRef[];
};

/** HTTP Services have paths instead of tools, and one preset with fixed rules. */
export type HttpServicePresets = ServicePresetsBase & {
  service_kind: "http_upstream";
  has_annotations: false;
  supported_presets: ["read_only"];
  tools: [];
  read_only: { capability: string; effect: "allow" }[];
};

export type ServicePresetsResponse = McpServicePresets | HttpServicePresets;

/** A draft for an existing Grant may keep its rules' constraints. One for a new Grant cannot. */
export type PolicyPreviewRequest = { unknown_tool_action?: "deny" | "ask" } & (
  | { grant_id: string; rules: PolicyRuleInput[] }
  | { grant_id?: undefined; rules: NewPolicyRuleInput[] }
);

/** What a whole draft would change compared to the saved policy. */
export type PolicyPreviewResponse = {
  service_revision: string;
  grant_revision: string | null;
  /** `null` for a new Grant. The comparison always describes an active Grant. */
  grant_status: GrantStatus | null;
  /** Unless `ready`, `tools` is empty and only rules were compared. */
  catalog: "ready" | "missing" | "unreadable";
  tools: {
    name: string;
    capability: string;
    /** `null` without a saved Grant, when every call is refused. */
    before: ToolAccess | null;
    after: ToolAccess;
    /** `changed`: conditions moved, and more access could not be ruled out. */
    change: "same" | "looser" | "tighter" | "changed";
  }[];
  /**
   * Every rule of either policy. `loosens` is conservative for patterns, which also reach
   * prompts, resources, paths and future tools.
   */
  rules: (RuleRef & { change: "kept" | "added" | "removed"; loosens: boolean })[];
  fallback_before: "deny" | "ask" | null;
  fallback_after: "deny" | "ask";
  /** Tools some call of which would no longer need approval. */
  newly_allowed: string[];
  /** Tools for which that could not be ruled out, because several conditions interact. */
  possibly_newly_allowed: string[];
  /** Whether the draft may permit anything the saved policy does not. */
  loosens: boolean;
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
  /** Identifies where calls go and which tools are offered. */
  service_revision: string;
  enabled: boolean;
  created_at: number;
};

export type OAuthCallbackMode = "server_callback" | "paste_redirect";
export type OAuthStartRequest = {
  callback_mode: OAuthCallbackMode;
  custom_redirect_uri?: string;
  /**
   * Requested exactly as given. Omit for the static client's configured scopes or, without
   * any, the provider's default. The server refuses an empty list.
   */
  scopes?: string[];
  /** Skips MAST's Client ID Metadata Document, for providers that cannot reach MAST. */
  prefer_dcr?: boolean;
};
export type OAuthStartResponse = {
  state: string;
  authorize_url: string;
  redirect_uri: string;
  callback_mode: OAuthCallbackMode;
  registration_method: "static" | "cimd" | "dcr";
  expires_at: number;
};
/** Scopes to choose from before `oauth/start`. */
export type OAuthMetadataResponse = {
  scopes_supported: string[];
  /** Scopes of the static OAuth client, requested when `scopes` is omitted. */
  configured_scopes: string[];
  /** `configured_scopes` is incomplete. The scopes left out are requested all the same. */
  configured_scopes_truncated: boolean;
  /** Subset of `scopes_supported` that sounds high-risk. Guidance only: nothing enforces it. */
  sensitive_scopes: string[];
  /** Why the provider's scopes are unknown. Scopes can still be requested by name. */
  discovery_error?: string;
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
type PolicyRuleFields = {
  capability: string;
  effect: PolicyEffect;
  /** An integer within ±(2^53 - 1); 100 if omitted. */
  priority?: number;
};

type NoConstraints = { constraints?: never; constraints_json?: never; constraints_from?: never };

/** A rule for a new Grant. */
export type NewPolicyRuleInput = PolicyRuleFields &
  (
    | NoConstraints
    | (Omit<NoConstraints, "constraints"> & { constraints: Record<string, unknown> })
    /** The constraints object as JSON text, for integers a JavaScript number would round. */
    | (Omit<NoConstraints, "constraints_json"> & { constraints_json: string })
  );

/** A rule for an existing Grant, which may keep a current rule's constraints verbatim. */
export type PolicyRuleInput =
  | NewPolicyRuleInput
  | (PolicyRuleFields &
      Omit<NoConstraints, "constraints_from"> & {
        /** ID of a rule now on the Grant. Needs an expected Grant revision or rule IDs. */
        constraints_from: string;
      });

export type PolicyRuleDto = {
  id: string;
  capability: string;
  effect: PolicyEffect;
  /** Parsed, so large integers may already be rounded. Never send this back unedited. */
  constraints: Record<string, unknown>;
  /** The constraints exactly as stored. */
  constraints_json: string;
  priority: number;
};

export type GrantStatus = "active" | "expired" | "revoked";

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
  expires_at: number | null;
  /** Only an `active` Grant permits anything. */
  status: GrantStatus;
  /** Whether the caller may change this Grant. */
  manageable: boolean;
  /** Identifies the settings, status and rules. Send it back as `expected_grant_revision`. */
  grant_revision: string;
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
  rules?: NewPolicyRuleInput[];
  /** `409 conflict` if the Service or its tools changed since this revision. */
  expected_service_revision?: string;
};

/** Settings to save with the rules. Omitted ones keep their value. */
type GrantSettingsInput = {
  unknown_tool_action?: "deny" | "ask";
  max_pending_approvals?: number;
  deny_cooldown_seconds?: number;
};

/** What the edit was based on. Each is refused with `409 conflict` on mismatch. */
type GrantExpectations = {
  /** Anything about the Grant: settings, status or rules. */
  expected_grant_revision?: string;
  /** The set of rule IDs. Misses changed settings. */
  expected_rule_ids?: string[];
  /** The Service's endpoint, configuration and tools. */
  expected_service_revision?: string;
};

/**
 * The complete rule set. Rules that keep constraints by reference need to say which state of
 * the Grant they refer to.
 */
type RulesAndSource =
  | { rules: NewPolicyRuleInput[] }
  | { rules: PolicyRuleInput[]; expected_grant_revision: string }
  | { rules: PolicyRuleInput[]; expected_rule_ids: string[] };

/** Saves settings and the complete rule set together. */
export type PutGrantRulesRequest = GrantSettingsInput &
  GrantExpectations &
  RulesAndSource &
  (
    | {
        /** `409 conflict` if the Grant is revoked or expired when it is saved. */
        require_active?: boolean;
        restore?: false;
      }
    | {
        /** Also restore the revoked Grant, exactly as it and its Service were reviewed. */
        restore: true;
        require_active?: false;
        expected_grant_revision: string;
        expected_service_revision: string;
      }
  );

export type PatchGrantRequest = GrantSettingsInput &
  (
    | { revoked?: true; expected_grant_revision?: string; expected_service_revision?: string }
    /** Restores exactly the revoked state, on exactly the Service, that was reviewed. */
    | { revoked: false; expected_grant_revision: string; expected_service_revision: string }
  );

export type ApprovalStatus = "pending" | "approved" | "denied" | "expired" | "consumed";
export type ApprovalListOptions = {
  /** `summary` leaves out all exact arguments. */
  view?: "full" | "summary";
  /** At most 500; 200 by default. */
  limit?: number;
  /** `next_before` of the previous page. */
  before?: string;
};
export type ApprovalListResponse = {
  /** Newest first. */
  approvals: ApprovalRequestDto[];
  next_before: string | null;
  /** How many unexpired requests are pending altogether, whatever this list contains. */
  total_pending: number;
  /** When the first of those expires (Unix ms), which no event announces. */
  earliest_pending_expires_at: number | null;
};

/** How often each kind of hidden or misleading content occurs in a call: its capability and arguments. */
export type ArgsInspectionDto = {
  has_warnings: boolean;
  right_to_left_overrides: number;
  bidi_controls: number;
  zero_width_chars: number;
  zero_width_joiners: number;
  variation_selectors: number;
  tag_chars: number;
  invisible_chars: number;
  control_chars: number;
  ideographic_spaces: number;
  unusual_spaces: number;
  blank_line_runs: number;
  longest_blank_line_run: number;
  /** One readable line per kind found, such as `2 right-to-left overrides`. */
  summary: string[];
};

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
  /** A locked `auto_unlock` Vault has no password: it must be unlocked before approving. */
  vault_lock_policy: "auto_unlock" | "ram_locked";
  /**
   * Exact whenever `call_args` is there. Otherwise a safe form: resources without path and query,
   * and only a description of unusual names.
   */
  capability: string;
  /** Always the safe form, which is all that is left of `capability` from `expires_at` on. */
  safe_capability: string;
  call_hash_hex: string;
  /** Only well-known identifiers; everything else is described by type and size. */
  sanitized_args: Record<string, unknown>;
  /** The exact arguments, checked against the call hash. `null` if `view` or a list's size limit leaves them out. */
  call_args: Record<string, unknown> | null;
  /** The very text the call hash covers. Unlike `call_args` it keeps every digit of a number. */
  call_args_canonical_json: string | null;
  /** Whether `GET /approvals/:id` returns the exact arguments. Never from `expires_at` on. */
  full_args_available: boolean;
  /** The stored arguments do not match the call hash. The request can only be denied. */
  integrity_error: boolean;
  /** Hidden or misleading content in the call; `null` whenever `call_args` is. */
  args_warnings: ArgsInspectionDto | null;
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
