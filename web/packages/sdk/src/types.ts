// The TypeScript source of truth for the MAST HTTP API, mirroring docs/api-contract.md. The Web
// UI uses these types too. Timestamps are Unix ms; IDs are ULIDs.

/** Every `code` the server puts in its error envelope. */
export type ErrorCode =
  | "unauthorized"
  | "forbidden"
  | "service_disabled"
  | "egress_forbidden"
  | "step_up_required"
  | "vault_locked"
  | "not_found"
  | "conflict"
  | "validation_error"
  | "rate_limited"
  | "upstream_auth_failed"
  | "internal_error";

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

// §1 Health & Auth
export type HealthDto = { status: "ok"; version: string; pq_tls_enabled: boolean };

export type UserRole = "admin" | "member";

export type UserDto = {
  id: string;
  username: string;
  display_name: string;
  email: string | null;
  role: UserRole;
  mfa_enabled?: boolean;
  totp_enabled?: boolean;
  require_strong_auth?: boolean;
  /** While set, the User cannot sign in and their Agents are refused. */
  disabled_at: number | null;
  created_at: number;
};

export type PasskeyDto = {
  id: string;
  label: string;
  /** Base64url-encoded WebAuthn credential ID (no padding). */
  credential_id?: string;
  /** WebAuthn Relying Party ID expected in `rpIdHash`. */
  rp_id?: string;
  /** X.509 `SubjectPublicKeyInfo` (SPKI) PEM public key for offline proof verification. */
  public_key_pem?: string | null;
  cose_alg: number;
  last_used_at: number | null;
  created_at: number;
};

export type AuthStatusDto = {
  initialized: boolean;
  authenticated: boolean;
  user: UserDto | null;
  step_up_valid_until: number | null;
  /** Whether `setup` needs the server's `setup_token`. Older servers leave it out. */
  setup_token_required?: boolean;
};

export type SetupRequest = {
  username: string;
  display_name: string;
  email?: string;
  password: string;
  /** Required while `AuthStatusDto.setup_token_required` is `true`. */
  setup_token?: string;
};
export type SetupResponse = { user: UserDto; default_vault: VaultDto };
export type LoginRequest = { username: string; password: string };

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
  publicKey: JsonRequestOptions;
};
export type MfaPasskeyFinishRequest = {
  challenge_id: string;
  webauthn_challenge_id: string;
  credential: object;
};
export type MfaPolicyResponse = { require_strong_auth: boolean };
export type TotpSetupResponse = {
  secret_base32: string;
  otpauth_uri: string;
  issuer: string;
  account: string;
  digits: number;
  period: number;
};
export type TotpConfirmResponse = { totp_enabled: true; recovery_codes: string[] };
export type TotpDisableResponse = { totp_enabled: false };
export type RecoveryCodesResponse = { recovery_codes: string[] };
export type MeResponse = {
  user: UserDto;
  passkeys: PasskeyDto[];
  mfa?: MfaStatusDto;
  step_up_valid_until: number | null;
};
export type ChangePasswordRequest = { current_password: string; new_password: string };
export type ChangePasswordResponse = { changed: true };

// §15 CLI login, as the approving browser sees it
export type CliLoginRef = { login_id: string; user_code: string };
export type CliLoginDto = {
  status: "pending";
  /** What the CLI calls its computer. Validated as plain text, but only a claim. */
  label: string | null;
  expires_in: number;
  /** Who would approve it: the User this answer was given to. */
  user: Pick<UserDto, "id" | "username" | "role">;
  /** Send it with the decision. It counts only for this User in this session. */
  consent_token: string;
};
export type CliLoginDecision = CliLoginRef & { consent_token: string };

export type StepUpResponse = { step_up_valid_until: number };

/** JSON form of WebAuthn options as served by the server (binary fields are base64url). */
export type JsonCreationOptions = Record<string, unknown>;
export type JsonRequestOptions = Record<string, unknown>;

export type PasskeyAuthenticatorType = "any" | "security_key" | "platform";
export type PasskeyRegisterStart = { challenge_id: string; publicKey: JsonCreationOptions };
export type PasskeyAssertionStart = { challenge_id: string; publicKey: JsonRequestOptions };

// §2 & §11 Vaults
export type LockPolicy = "auto_unlock" | "ram_locked";
export type VaultMemberRole = "owner" | "editor" | "member";
export type UnmatchedHostPolicy = "deny" | "passthrough";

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
  /** Explicit HTTP/CONNECT proxy traffic to unmatched hosts (default `deny`). */
  unmatched_host_policy?: UnmatchedHostPolicy;
  /** The caller's Vault Membership role. */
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
export type PatchVaultMemberRequest = { role: VaultMemberRole };
export type VaultListResponse = { vaults: VaultDto[] };
export type VaultResponse = { vault: VaultDto };
export type VaultMemberListResponse = { members: VaultMemberDto[] };
export type VaultMemberResponse = { member: VaultMemberDto };
export type RotateVaultKeyResponse = { vault: VaultDto; kek_version: number; reencrypted_credentials: number };

export type CreateVaultRequest = {
  slug: string;
  display_name: string;
  lock_policy: LockPolicy;
  auto_lock_seconds?: number | null;
  master_password?: string;
  unmatched_host_policy?: UnmatchedHostPolicy;
};
export type PatchVaultRequest = {
  display_name?: string;
  auto_lock_seconds?: number | null;
  unmatched_host_policy?: UnmatchedHostPolicy;
};

export type RecoveryKitResponse = {
  suite_id: "mlkem768-x25519-xchacha20poly1305-v1";
  recipient_public_key: string;
  /** Only if MAST generated the keypair. Returned once. */
  recovery_secret_key?: string;
  armored_kit: string;
  created_at: number;
};

/** Exceptions to reaching public addresses only. Only an Admin may allow private ones. */
export type EgressPolicy = { allowed_cidrs: string[]; allow_loopback: boolean };

// §3 Services
export type ServiceKind = "mcp_remote" | "http_upstream" | "ssh_target" | "generic_secret";
export type McpTransport = "streamable_http" | "legacy_sse" | "auto";
export type AuthMode = "oauth21" | "static_bearer" | "static_header" | "http_basic" | "ssh_ca" | "none";
export type AuditRedactionMode = "keys_only" | "truncated_scrubbed";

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

export type GrantPreset =
  | "read_only"
  | "read_ask"
  | "ask_all"
  | "github"
  | "slack"
  | "google_workspace"
  | "todoist";
export type DestructiveMode = "deny" | "ask";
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
  approval_mode?: ApprovalMode;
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
  /** How `read_ask` and curated Service presets treated destructive tools (`"deny"` default). */
  destructive?: DestructiveMode;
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

export type ServicePresetsQuery = {
  grant_id?: string;
  preset?: GrantPreset;
  destructive?: DestructiveMode;
};

/** A draft for an existing Grant may keep its rules' constraints. One for a new Grant cannot. */
export type PolicyPreviewRequest = { unknown_tool_action?: UnknownToolAction } & (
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
  fallback_before: UnknownToolAction | null;
  fallback_after: UnknownToolAction;
  /** Tools some call of which would no longer need approval. */
  newly_allowed: string[];
  /** Tools for which that could not be ruled out, because several conditions interact. */
  possibly_newly_allowed: string[];
  /** Whether the draft may permit anything the saved policy does not. */
  loosens: boolean;
};

/** `Partial` only so that code written before these fields existed still compiles: always sent. */
export type ServiceDto = Partial<EgressPolicy> & {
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
  has_oauth_client?: boolean;
  oauth_client?: OAuthClientSummaryDto;
  has_refresh_token?: boolean;
  /** RAM-only masked suffix (`••••last4`) for unlocked static API values of 16+ chars (excluding Basic auth). */
  credential_hint?: string;
  credential_expires_at: number | null;
  credential_updated_at?: number | null;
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

export type ServiceListResponse = { services: ServiceDto[] };
export type ServiceResponse = { service: ServiceDto };

export type StaticSecretInput = {
  header_name?: string;
  value: string;
  /** Separate injected cookie value alongside a placeholder secret. */
  cookie_value?: string;
};

/** §8 generic login item (1Password-style). Raw checkout stays OFF unless explicitly opted in. */
export type GenericLoginInput = {
  username: string;
  password: string;
  url?: string;
  notes?: string;
  custom_fields?: Record<string, string>;
  allow_break_glass_checkout?: boolean;
};

/**
 * `http_upstream` injection & egress settings persisted in `service.config_json`
 * (header prefix, cookie / placeholder substitution, explicit SSRF allowlist).
 *
 * These are the contract's names. The server also takes the proxy's own `inject_prefix` for
 * `header_prefix` and `allow_cidrs` for `allowed_cidrs`, which mean the same and are not typed.
 */
export type ProxyConfigInput = Partial<EgressPolicy> & {
  /** Overrides `static_secret.header_name`. */
  inject_header?: string;
  header_prefix?: string;
  inject_suffix?: string;
  cookie_name?: string;
  placeholder?: string;
  allowed_hosts?: string[];
  /** Pass the upstream's `Set-Cookie` on to the Agent. */
  allow_set_cookie?: boolean;
  /** Literal path prefix; longest match wins when Services share a host in a Vault. */
  path_prefix?: string;
};

/** What `mcp_remote` accepts as `proxy_config`: the egress settings, and nothing about HTTP. */
export type McpProxyConfigInput = Partial<EgressPolicy> & {
  [K in Exclude<keyof ProxyConfigInput, keyof EgressPolicy>]?: never;
};

type OAuthClientFields = {
  client_id: string;
  scopes?: string[];
  authorize_url?: string;
  token_url?: string;
  issuer?: string;
};
/** HTTP Basic sends the secret to the token endpoint, so it needs one. */
type OAuthClientSecret =
  | { token_auth_method?: "post"; client_secret?: string }
  | { token_auth_method: "basic"; client_secret: string };

/** The static OAuth client of a new Service. */
export type CreateOAuthClientInput = OAuthClientFields & OAuthClientSecret & { preserve_client_secret?: never };

/** Replaces the static OAuth client of a Service. Fields left out go back to their defaults. */
export type PatchOAuthClientInput = OAuthClientFields &
  (
    | (OAuthClientSecret & { preserve_client_secret?: false })
    /** Keeps the stored secret. Refused if there is none, or if `client_id` or `token_url` changes. */
    | { preserve_client_secret: true; client_secret?: string; token_auth_method?: "post" | "basic" }
  );

type ServiceOptions = {
  mcp_transport?: McpTransport;
  proxy_config?: ProxyConfigInput | McpProxyConfigInput;
  static_secret?: StaticSecretInput;
  generic_login?: GenericLoginInput;
  /** Generate an Ed25519 OpenSSH CA key on creation. */
  generate_ssh_ca?: boolean;
  oauth_client?: CreateOAuthClientInput;
};

/** `Fields`, and no other option: the server refuses those that do not fit the Service. */
type Only<Fields extends ServiceOptions> = Fields & { [K in Exclude<keyof ServiceOptions, keyof Fields>]?: never };

type NewService = {
  slug: string;
  display_name: string;
  /** `truncated_scrubbed` if omitted. */
  audit_redaction_mode?: AuditRedactionMode;
};
type WithHeader = { header_name: string };
type WithoutCookie = { cookie_value?: never };

type McpFields = { mcp_transport?: McpTransport; proxy_config?: McpProxyConfigInput };
type NewMcpService = NewService & { service_kind: "mcp_remote"; upstream_url: string } & (
    | ({ auth_mode: "none" } & Only<McpFields>)
    /** Without `oauth_client`, MAST registers itself when the User connects. */
    | ({ auth_mode: "oauth21" } & Only<McpFields & { oauth_client?: CreateOAuthClientInput }>)
    | ({ auth_mode: "static_bearer" } & Only<McpFields & { static_secret: StaticSecretInput & WithoutCookie }>)
    | ({ auth_mode: "static_header" } & Only<
        McpFields & { static_secret: StaticSecretInput & WithHeader & WithoutCookie }
      >)
  );

/** A login may accompany any `auth_mode`, for break-glass checkout. */
type HttpFields = { proxy_config?: ProxyConfigInput; generic_login?: GenericLoginInput };
type NewHttpService = NewService & { service_kind: "http_upstream"; upstream_url: string } & (
    /** `static_secret` without an `auth_mode` is for a cookie or placeholder. */
    | ({ auth_mode: "none" } & Only<HttpFields & { static_secret?: StaticSecretInput }>)
    | ({ auth_mode: "oauth21" } & Only<HttpFields & { oauth_client?: CreateOAuthClientInput }>)
    | ({ auth_mode: "http_basic" } & Only<HttpFields & { generic_login: GenericLoginInput }>)
    | ({ auth_mode: "static_bearer" } & Only<HttpFields & { static_secret: StaticSecretInput }>)
    /** The header is named with the secret, or by `inject_header`. */
    | ({ auth_mode: "static_header" } & Only<HttpFields & { static_secret: StaticSecretInput & WithHeader }>)
    | ({ auth_mode: "static_header" } & Only<
        HttpFields & { static_secret: StaticSecretInput; proxy_config: { inject_header: string } }
      >)
  );

type NewSshService = NewService & {
  service_kind: "ssh_target";
  auth_mode: "ssh_ca" | "none";
  /** `ssh://host[:port]` */
  upstream_url?: string;
} & Only<{ generate_ssh_ca?: boolean }>;

type NewGenericSecret = NewService & { service_kind: "generic_secret"; upstream_url?: string } & (
    | ({ auth_mode: "http_basic" } & Only<{ proxy_config?: ProxyConfigInput; generic_login: GenericLoginInput }>)
    | ({ auth_mode: "none" } & Only<{ proxy_config?: ProxyConfigInput; generic_login?: GenericLoginInput }>)
  );

/** What each `service_kind` and `auth_mode` needs and accepts. */
export type CreateServiceRequest = NewMcpService | NewHttpService | NewSshService | NewGenericSecret;
export type CreateServiceResponse = { service: ServiceDto; ssh_ca_public_key?: string };
export type PatchServiceRequest = {
  display_name?: string;
  upstream_url?: string;
  mcp_transport?: McpTransport;
  audit_redaction_mode?: AuditRedactionMode;
  /** Merged with the saved settings. `mcp_remote` accepts only `McpProxyConfigInput`. */
  proxy_config?: ProxyConfigInput;
  oauth_client?: PatchOAuthClientInput;
  enabled?: boolean;
  /** `409` unless this is still the Service's revision. Take it from the `ServiceDto` the User was shown. */
  expected_service_revision?: string;
};

/** A `PatchServiceRequest` as a preview sees it: `client_secret` is left out, never sent. */
export type ServiceEditPreviewRequest = Omit<PatchServiceRequest, "oauth_client"> & {
  oauth_client?: OAuthClientFields & {
    client_secret?: never;
    /** The `PATCH` will have a `client_secret`. Refused on anything but a preview. */
    client_secret_withheld?: true;
    preserve_client_secret?: boolean;
  } & (
      | { token_auth_method?: "post" }
      | ({ token_auth_method: "basic" } & ({ client_secret_withheld: true } | { preserve_client_secret: true }))
    );
};
/** What a stored Credential is. A Service has at most one of each. */
export type CredentialKind = "generic_login" | "oauth21_client" | "oauth21_tokens" | "ssh_ca_key" | "static_secret";
/** What an edit would cost if it were saved now. The counts can change until it is. */
export type ServiceEditPreviewResponse = {
  /** If this is not the revision of the Service the User was shown, load it again instead of saving. */
  service_revision: string;
  /** The Service could reach a host it cannot reach now. */
  hosts_widened: boolean;
  /** At least one stored Credential would be deleted, and not replaced. */
  credentials_invalidated: boolean;
  /** Which ones, sorted by name. Empty exactly if `credentials_invalidated` is false. */
  invalidated_credential_kinds: CredentialKind[];
  /** The static OAuth client is among them. */
  oauth_client_cleared: boolean;
  /** The static OAuth client has a secret, and the one that would replace it has none. */
  oauth_client_secret_cleared: boolean;
  /** OAuth enrollments under way would have to be started again. */
  oauth_flows_cleared: boolean;
  discovered_tools_cleared: boolean;
  active_leases_revoked: number;
  pending_approvals_expired: number;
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

export type OAuthPasteRedirectResponse = {
  service: ServiceDto;
  oauth_connected: true;
  tools_discovered: number;
};

// §8 Credential rotation
export type RotateCredentialRequest = {
  static_secret?: StaticSecretInput;
  generic_login?: GenericLoginInput;
  generate_ssh_ca?: boolean;
  /** `409 conflict` unless this is still the Service's `service_revision`. */
  expected_service_revision?: string;
};
export type RotateCredentialResponse = { service: ServiceDto; ssh_ca_public_key?: string };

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

export type AgentListResponse = { agents: AgentDto[] };
export type AgentResponse = { agent: AgentDto };

export type CreateAgentRequest = { slug: string; display_name: string; description?: string };
export type PatchAgentRequest = { display_name?: string; description?: string; disabled?: boolean };
export type MintTokenRequest = { label: string; expires_at?: number | null };
export type MintTokenResponse = { token: AgentTokenDto; plaintext_token: string };

export type PolicyEffect = "allow" | "ask" | "deny";
export type ApprovalMode = "any" | "once" | "once_passkey";
export type UnknownToolAction = "deny" | "ask";

type PolicyRuleFields = {
  capability: string;
  effect: PolicyEffect;
  /** Only non-`any` when `effect === "ask"`; `"any"` if omitted. */
  approval_mode?: ApprovalMode;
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
  approval_mode?: ApprovalMode;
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
  unknown_tool_action: UnknownToolAction;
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
  /** Owner of the target Vault. */
  owner_username?: string;
  /** Relative to the authenticated caller. */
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

export type GrantListQuery = { agent_id?: string; service_id?: string };
export type GrantListResponse = { grants: GrantDto[] };
export type GrantResponse = { grant: GrantDto };

export type CreateGrantRequest = {
  agent_id: string;
  service_id: string;
  unknown_tool_action?: UnknownToolAction;
  max_pending_approvals?: number;
  deny_cooldown_seconds?: number;
  rules?: NewPolicyRuleInput[];
  /** `409 conflict` if the Service or its tools changed since this revision. */
  expected_service_revision?: string;
};

/** Settings to save with the rules. Omitted ones keep their value. */
type GrantSettingsInput = {
  unknown_tool_action?: UnknownToolAction;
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

// §5 Approvals & Notification Channels
export type ApprovalStatus = "pending" | "approved" | "denied" | "expired" | "consumed";
export type DecisionScope = "once" | "lease" | "promote_allow";
export type Decision = "approve_once" | "approve_lease" | "promote_allow" | "deny";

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
  /** Snapshot of the AgentToken that initiated the call (`null` on pre-attribution rows). */
  agent_token_id?: string | null;
  agent_token_prefix?: string | null;
  agent_token_label?: string | null;
  service_id: string;
  service_slug: string;
  vault_id: string;
  vault_slug: string;
  vault_locked: boolean;
  /** A locked `auto_unlock` Vault has no password: it must be unlocked before approving. */
  vault_lock_policy: LockPolicy;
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
  /** Snapshotted per-rule approval mode (`"any"` if omitted). */
  approval_mode?: ApprovalMode;
  status: ApprovalStatus;
  decision_scope: DecisionScope | null;
  expires_at: number;
  /** Unix ms until the Agent's inline HTTP hold expires (live "Agent waiting"). */
  hold_until?: number | null;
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

export type ApprovalProofChallengeDto = {
  v: number;
  domain: string;
  aud: string;
  approval_id: string;
  expires_at: number;
  capability: string;
  call_hash: string;
};
export type PasskeyApproveStartResponse = {
  challenge_id: string;
  publicKey: JsonRequestOptions;
  proof_challenge: ApprovalProofChallengeDto;
};
export type PasskeyApproveFinishRequest = {
  challenge_id: string;
  credential: object;
  vault_master_password?: string;
};

export type ChannelKind = "ntfy" | "matrix" | "slack" | "webhook";
/** `Partial` as in `ServiceDto`. */
export type NotificationChannelDto = Partial<EgressPolicy> & {
  id: string;
  kind: ChannelKind;
  display_name: string;
  target_preview: string;
  enabled: boolean;
  /** ntfy only: notifications carry one-tap Approve Once / Deny buttons. */
  allow_quick_actions?: boolean;
  /** Whether a token, HMAC signing secret, or Slack webhook URL is stored. Secrets are never returned. */
  has_secret?: boolean;
  /** Non-secret editable fields (never tokens, HMAC secrets, or Slack webhook URLs). */
  config?: Record<string, unknown>;
  created_at: number;
  updated_at?: number;
};
export type CreateChannelRequest = {
  kind: ChannelKind;
  display_name: string;
  config: Record<string, unknown>;
  enabled?: boolean;
};
export type PatchChannelRequest = {
  display_name?: string;
  enabled?: boolean;
  config?: Record<string, unknown>;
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
  /** Snapshot of the AgentToken that authenticated a brokered Agent call (`null` when unattributed). */
  agent_token_id?: string | null;
  agent_token_prefix?: string | null;
  agent_token_label?: string | null;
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
  /** Comma-separated exact Audit Event names. */
  event_type?: string;
  /** Applied after inclusion, before pagination. */
  exclude_event_types?: string;
  limit?: number;
  before_seq?: number;
  decision?: AuditDecision;
  service_id?: string;
  agent_id?: string;
  agent_token_id?: string;
};
export type AuditListResponse = { events: AuditEventDto[]; next_before_seq: number | null };
export type AuditSignatureSuiteId = "ed25519-mldsa65-v1";
export type AuditCheckpointKind = "live" | "archive";
export type AuditVerifyingKeyResponse = {
  v: 1;
  suite_id: AuditSignatureSuiteId;
  key_id: string;
  public_key: string;
};
export type AuditSignedCheckpointDto = {
  seq: number;
  event_hash_hex: string;
  kind: AuditCheckpointKind;
  archive_sha256_hex: string | null;
  suite_id: AuditSignatureSuiteId;
  key_id: string;
  public_key: string;
  signature: string;
  signed_at: number;
};
export type AuditCheckpointResponse = { checkpoint: AuditSignedCheckpointDto };
export type AuditSignedCheckpointSummaryDto = {
  seq: number;
  event_hash_hex: string;
  kind: AuditCheckpointKind;
  suite_id: AuditSignatureSuiteId;
  key_id: string;
  signed_at: number;
};
export type AuditVerifyResponse = {
  valid: boolean;
  checked_count: number;
  first_invalid_seq: number | null;
  head_hash_hex: string | null;
  checkpoint_seq?: number | null;
  checkpoint_hash_hex?: string | null;
  archive_sha256_hex?: string | null;
  archived_at?: number | null;
  checkpoint_signed?: boolean | null;
  signature_valid?: boolean | null;
  signed_checkpoint?: AuditSignedCheckpointSummaryDto | null;
};

// §9 OIDC SSO
export type OidcProviderDto = { id: string; display_name: string };

// §10 Users, Invites, Directory & Bundles
export type DirectoryUserDto = { id: string; username: string; display_name: string };
export type DirectoryAgentDto = { id: string; slug: string; display_name: string; owner_username: string };
export type DirectoryResponse = { users: DirectoryUserDto[]; agents: DirectoryAgentDto[] };

export type UserListResponse = { users: UserDto[] };
/** At least one field. Self-edits may change `display_name` and `email` only. */
export type PatchUserRequest =
  | { display_name: string; email?: string | null; role?: UserRole; disabled?: boolean }
  | { display_name?: string; email: string | null; role?: UserRole; disabled?: boolean }
  | { display_name?: string; email?: string | null; role: UserRole; disabled?: boolean }
  | { display_name?: string; email?: string | null; role?: UserRole; disabled: boolean };
export type UserResponse = { user: UserDto };
/** `changed` is false if the User had neither TOTP nor `require_strong_auth`. */
export type ResetUserMfaResponse = { user: UserDto; changed: boolean };

export type UserInviteDto = {
  id: string;
  email: string | null;
  role: UserRole;
  created_by_user_id: string;
  accepted_by_user_id: string | null;
  expires_at: number;
  accepted_at: number | null;
  created_at: number;
};

export type InviteListResponse = { invites: UserInviteDto[] };
export type CreateInviteRequest = { email?: string; role?: UserRole; expires_in_hours?: number };
export type CreateInviteResponse = { invite: UserInviteDto; invite_token: string };

export type RegisterRequest = {
  invite_token: string;
  username: string;
  display_name: string;
  email?: string;
  password: string;
};
export type RegisterResponse = { user: UserDto; default_vault: VaultDto };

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
export type BundleListResponse = { bundles: BundleDto[] };
export type BundleResponse = { bundle: BundleDto };
export type BundleServiceInput = { service_id: string; tool_prefix: string };
export type CreateBundleRequest = {
  slug: string;
  display_name: string;
  description?: string;
  services: BundleServiceInput[];
};
export type PatchBundleRequest = Partial<Omit<CreateBundleRequest, "slug">>;
