/**
 * Compile-time checks, run by `tsc`. Every `@ts-expect-error` marks a request the server
 * refuses, and fails the typecheck if the types start to accept it.
 */
import type {
  CliLoginDecision,
  CreateGrantRequest,
  CreateServiceRequest,
  DecideRequest,
  DiscoveredToolDto,
  ErrorCode,
  LoginResponse,
  MastAdminClient,
  MastErrorCode,
  MastSdkError,
  MfaMethod,
  NotificationChannelDto,
  PatchGrantRequest,
  PatchServiceRequest,
  PolicyPreviewRequest,
  PolicyRuleInput,
  ProxyConfigInput,
  PutGrantRulesRequest,
  RotateCredentialRequest,
  ServiceDto,
  ServiceEditPreviewRequest,
  ServiceEditPreviewResponse,
  ServicePresetsResponse,
} from "./index.js";

const rule = { capability: "x", effect: "deny" } as const;
const target = { agent_id: "a", service_id: "s" };

export const creates: CreateGrantRequest[] = [
  { ...target, rules: [rule, { ...rule, constraints: { forbidden_keys: ["y"] } }, { ...rule, constraints_json: "{}" }] },
  // @ts-expect-error a new Grant has no rule to copy constraints from
  { ...target, rules: [{ ...rule, constraints_from: "r1" }] },
];

export const rules: PolicyRuleInput[] = [
  { ...rule, constraints_from: "r1" },
  // @ts-expect-error constraints are given or copied, not both
  { ...rule, constraints_from: "r1", constraints: {} },
  // @ts-expect-error one representation at a time
  { ...rule, constraints: {}, constraints_json: "{}" },
];

const copy = { ...rule, constraints_from: "r1" } as const;
const reviewed = { expected_grant_revision: "g", expected_service_revision: "s" };

export const puts: PutGrantRulesRequest[] = [
  { rules: [rule] },
  { rules: [copy], expected_grant_revision: "g" },
  { rules: [copy], expected_rule_ids: ["r1"] },
  { rules: [], require_active: true },
  { rules: [copy], restore: true, ...reviewed },
  // @ts-expect-error a copy refers to one state of the Grant, so it has to say which
  { rules: [copy] },
  // @ts-expect-error the Service's revision does not say which either
  { rules: [copy], expected_service_revision: "s" },
  // @ts-expect-error restoring is bound to what was reviewed
  { rules: [], restore: true },
  // @ts-expect-error including the Service the rules will apply to
  { rules: [], restore: true, expected_grant_revision: "g" },
  // @ts-expect-error a Grant to restore is not active
  { rules: [], restore: true, require_active: true, ...reviewed },
];

export const patches: PatchGrantRequest[] = [
  { revoked: true },
  { revoked: false, ...reviewed },
  // @ts-expect-error restoring is bound to what was reviewed
  { revoked: false },
  // @ts-expect-error including the Service the rules will apply to
  { revoked: false, expected_grant_revision: "g" },
];

// One by one: in a mixed array literal the compiler merges the element types first.
export const newPreview: PolicyPreviewRequest = { rules: [rule] };
export const grantPreview: PolicyPreviewRequest = { grant_id: "g1", rules: [copy] };
// @ts-expect-error without a Grant there is nothing to copy from
export const orphanPreview: PolicyPreviewRequest = { rules: [copy] };

export function readPresets(presets: ServicePresetsResponse): string[] {
  if (presets.service_kind === "http_upstream") {
    const none: 0 = presets.tools.length;
    const effects: "allow"[] = presets.read_only.map((r) => r.effect);
    return [String(none), ...effects];
  }
  // @ts-expect-error the server refuses presets for other kinds of Service
  const never: boolean = presets.service_kind === "ssh_target";
  // @ts-expect-error only HTTP Services have fixed rules
  void presets.read_only;
  return [String(never), ...presets.tools.map((t) => t.category)];
}

export function readSchema(tool: DiscoveredToolDto): unknown {
  // @ts-expect-error the upstream's schema must be checked before use
  return tool.input_schema.type;
}

export const upstreamRefused: ErrorCode = "upstream_auth_failed";
// @ts-expect-error `mcp_error` is raised by the SDK, never sent by the server
export const notOnTheWire: ErrorCode = "mcp_error";

export const cookieRotation: RotateCredentialRequest = {
  static_secret: { header_name: "X-Api-Key", value: "v", cookie_value: "c" },
};

// Creating a Service. Every refused request below is a valid one with a single change.
const named = { slug: "s", display_name: "S", audit_redaction_mode: "keys_only" } as const;
const url = { upstream_url: "https://api.example.com" };
const mcp = { ...named, ...url, service_kind: "mcp_remote" } as const;
const http = { ...named, ...url, service_kind: "http_upstream" } as const;
const ssh = { ...named, service_kind: "ssh_target" } as const;
const item = { ...named, service_kind: "generic_secret" } as const;
const secret = { static_secret: { value: "v" } };
const headerSecret = { static_secret: { header_name: "X-Api-Key", value: "v" } };
const cookieSecret = { static_secret: { header_name: "X-Api-Key", value: "v", cookie_value: "c" } };
const login = { generic_login: { username: "u", password: "p" } };
const client = { oauth_client: { client_id: "c" } };
const egress = { allowed_cidrs: ["2001:db8::/64"], allow_loopback: false };
const injection = { header_prefix: "Token ", inject_suffix: ";v=1", allow_set_cookie: false, path_prefix: "/v1" };

export const mcpServices: CreateServiceRequest[] = [
  { ...mcp, auth_mode: "none", mcp_transport: "auto" },
  { ...mcp, auth_mode: "none", proxy_config: egress },
  { ...mcp, auth_mode: "oauth21" },
  { ...mcp, auth_mode: "oauth21", ...client },
  { ...mcp, auth_mode: "static_bearer", ...secret },
  { ...mcp, auth_mode: "static_header", ...headerSecret },
];
// @ts-expect-error an MCP Service needs its URL
export const mcpWithoutUrl: CreateServiceRequest = { ...named, service_kind: "mcp_remote", auth_mode: "none" };
// @ts-expect-error only egress settings apply to MCP, not HTTP injection
export const mcpInjection: CreateServiceRequest = { ...mcp, auth_mode: "none", proxy_config: { ...egress, path_prefix: "/v1" } };
// @ts-expect-error nor the hosts of the HTTP proxy
export const mcpHosts: CreateServiceRequest = { ...mcp, auth_mode: "none", proxy_config: { allowed_hosts: ["api.example.com"] } };
declare const anyProxyConfig: ProxyConfigInput;
// @ts-expect-error settings that may hold HTTP members do not do either
export const mcpAnyConfig: CreateServiceRequest = { ...mcp, auth_mode: "none", proxy_config: anyProxyConfig };
// @ts-expect-error static auth needs its secret
export const mcpWithoutSecret: CreateServiceRequest = { ...mcp, auth_mode: "static_bearer" };
// @ts-expect-error and `static_header` the header to send it in
export const mcpWithoutHeader: CreateServiceRequest = { ...mcp, auth_mode: "static_header", ...secret };
// @ts-expect-error cookies are injected by the HTTP proxy only
export const mcpCookie: CreateServiceRequest = { ...mcp, auth_mode: "static_header", ...cookieSecret };
// @ts-expect-error a secret nothing would send
export const mcpUnusedSecret: CreateServiceRequest = { ...mcp, auth_mode: "none", ...secret };
// @ts-expect-error MCP has no HTTP Basic
export const mcpBasic: CreateServiceRequest = { ...mcp, auth_mode: "http_basic" };
// @ts-expect-error a login is not for MCP
export const mcpLogin: CreateServiceRequest = { ...mcp, auth_mode: "none", ...login };

export const httpServices: CreateServiceRequest[] = [
  { ...http, auth_mode: "none" },
  { ...http, auth_mode: "none", ...secret, proxy_config: { ...egress, placeholder: "{{SECRET}}" } },
  { ...http, auth_mode: "oauth21", ...client },
  { ...http, auth_mode: "http_basic", ...login },
  { ...http, auth_mode: "static_bearer", ...secret, ...login },
  { ...http, auth_mode: "static_header", ...cookieSecret, proxy_config: { ...injection, cookie_name: "session" } },
  { ...http, auth_mode: "static_header", ...secret, proxy_config: { ...injection, inject_header: "X-Api-Key" } },
];
// @ts-expect-error an HTTP Service needs its URL
export const httpWithoutUrl: CreateServiceRequest = { ...named, service_kind: "http_upstream", auth_mode: "none" };
// @ts-expect-error static auth needs its secret
export const httpWithoutSecret: CreateServiceRequest = { ...http, auth_mode: "static_bearer" };
// @ts-expect-error the header has to be named with the secret or in `proxy_config`
export const httpWithoutHeader: CreateServiceRequest = { ...http, auth_mode: "static_header", ...secret, proxy_config: injection };
// @ts-expect-error HTTP Basic needs its login
export const httpWithoutLogin: CreateServiceRequest = { ...http, auth_mode: "http_basic" };
// @ts-expect-error a client is for OAuth only
export const httpUnusedClient: CreateServiceRequest = { ...http, auth_mode: "none", ...client };
// @ts-expect-error the server refuses members it does not know
export const httpUnknown: CreateServiceRequest = { ...http, auth_mode: "none", proxy_config: { follow_redirects: true } };

// OAuth clients. HTTP Basic sends the secret, so there has to be one.
const oauth = { ...http, auth_mode: "oauth21" } as const;
export const newClients: CreateServiceRequest[] = [
  { ...oauth, oauth_client: { client_id: "c", token_auth_method: "post" } },
  { ...oauth, oauth_client: { client_id: "c", client_secret: "x" } },
  { ...oauth, oauth_client: { client_id: "c", client_secret: "x", token_auth_method: "basic" } },
  { ...mcp, auth_mode: "oauth21", oauth_client: { client_id: "c", client_secret: "x", token_auth_method: "basic" } },
];
// @ts-expect-error HTTP Basic without a secret
export const basicWithoutSecret: CreateServiceRequest = { ...oauth, oauth_client: { client_id: "c", token_auth_method: "basic" } };
// @ts-expect-error for MCP too
export const mcpBasicWithoutSecret: CreateServiceRequest = { ...mcp, auth_mode: "oauth21", oauth_client: { client_id: "c", token_auth_method: "basic" } };
// @ts-expect-error a new Service has no stored secret to preserve
export const preserveOnCreate: CreateServiceRequest = { ...oauth, oauth_client: { client_id: "c", preserve_client_secret: true } };

export const patchedClients: PatchServiceRequest[] = [
  { oauth_client: { client_id: "c" } },
  { oauth_client: { client_id: "c", preserve_client_secret: true } },
  { oauth_client: { client_id: "c", preserve_client_secret: true, token_auth_method: "basic" } },
  { oauth_client: { client_id: "c", client_secret: "x", token_auth_method: "basic" } },
];
// @ts-expect-error HTTP Basic with neither a new nor the stored secret
export const patchWithoutSecret: PatchServiceRequest = { oauth_client: { client_id: "c", token_auth_method: "basic" } };
// @ts-expect-error saying outright that the stored one is not kept changes nothing
export const patchDroppedSecret: PatchServiceRequest = { oauth_client: { client_id: "c", preserve_client_secret: false, token_auth_method: "basic" } };

export const editPreviews: ServiceEditPreviewRequest[] = [
  {},
  { upstream_url: "https://api.example.com", expected_service_revision: "s" },
  { oauth_client: { client_id: "c", preserve_client_secret: true } },
  { oauth_client: { client_id: "c", client_secret_withheld: true, token_auth_method: "basic" } },
];
export const previewedBasic: ServiceEditPreviewRequest = {
  oauth_client: { client_id: "c", preserve_client_secret: true, token_auth_method: "basic" },
};
// @ts-expect-error HTTP Basic with neither a new nor the stored secret
export const previewedWithoutSecret: ServiceEditPreviewRequest = { oauth_client: { client_id: "c", token_auth_method: "basic" } };
// @ts-expect-error a preview is not told the secret
export const previewedSecret: ServiceEditPreviewRequest = { oauth_client: { client_id: "c", client_secret: "x" } };
// @ts-expect-error and nothing can be saved without it
export const savedWithheld: PatchServiceRequest = { oauth_client: { client_id: "c", client_secret_withheld: true } };
export const saveReviewed = (shown: ServiceDto): PatchServiceRequest => ({
  enabled: true,
  expected_service_revision: shown.service_revision,
});

export const lostLogin = (preview: ServiceEditPreviewResponse): boolean =>
  preview.invalidated_credential_kinds.includes("generic_login");
// @ts-expect-error not a kind of Credential
export const lostNothing = (preview: ServiceEditPreviewResponse) => preview.invalidated_credential_kinds.includes("password");

/** `audit_redaction_mode` has a default. */
export const defaultRedaction: CreateServiceRequest = { slug: "s", display_name: "S", service_kind: "ssh_target", auth_mode: "none" };

// The contract's names are typed. Its aliases, the proxy's own names, mean the same and are not.
export const contractNames: ProxyConfigInput = { header_prefix: "Token ", allowed_cidrs: ["2001:db8::/64"] };
// @ts-expect-error use `header_prefix`
export const prefixAlias: ProxyConfigInput = { inject_prefix: "Token " };
// @ts-expect-error use `allowed_cidrs`
export const cidrsAlias: ProxyConfigInput = { allow_cidrs: ["2001:db8::/64"] };

export const otherServices: CreateServiceRequest[] = [
  { ...ssh, auth_mode: "ssh_ca", generate_ssh_ca: true },
  { ...ssh, auth_mode: "none", upstream_url: "ssh://host.example.com:22" },
  { ...item, auth_mode: "http_basic", ...login, ...url },
  { ...item, auth_mode: "none", ...login, proxy_config: { inject_header: "X-Api-Key" } },
];
// @ts-expect-error SSH Services are not proxied
export const sshProxied: CreateServiceRequest = { ...ssh, auth_mode: "ssh_ca", proxy_config: egress };
// @ts-expect-error only SSH Services have a certificate authority
export const itemCa: CreateServiceRequest = { ...item, auth_mode: "none", generate_ssh_ca: true };
// @ts-expect-error a login item needs its login
export const itemWithoutLogin: CreateServiceRequest = { ...item, auth_mode: "http_basic" };

export const readEgress = (from: ServiceDto | NotificationChannelDto): string[] => from.allowed_cidrs ?? [];

export function readLogin(login: LoginResponse): number | MfaMethod[] {
  // @ts-expect-error there is no session until the second factor is verified
  void login.step_up_valid_until;
  return login.mfa_required ? login.methods : login.step_up_valid_until;
}

const cliLogin = { login_id: "l", user_code: "ABCD-EFGH" };
export const cliDecision: CliLoginDecision = { ...cliLogin, consent_token: "t" };
// @ts-expect-error a decision has to carry the consent it is based on
export const blindCliDecision: CliLoginDecision = cliLogin;

export const decision: DecideRequest = { decision: "approve_lease", lease_ttl_seconds: 900 };
// @ts-expect-error `once` is a decision's scope, not a decision
export const scopeAsDecision: DecideRequest = { decision: "once" };

// Code written for the SDK before the UI's types moved here. It has to keep compiling.
export const legacyCodes: Record<MastErrorCode, string> = {
  unauthorized: "",
  forbidden: "",
  step_up_required: "",
  vault_locked: "",
  not_found: "",
  conflict: "",
  validation_error: "",
  rate_limited: "",
  internal_error: "",
  mcp_error: "",
  invalid_response: "",
  pending_approval: "",
  policy_denied: "",
};
export const legacyLabel = (e: MastSdkError): string => legacyCodes[e.code];
export const legacyError: MastSdkError = { name: "", message: "", status: 403, code: "forbidden", details: {} };

export const legacyMe: Awaited<ReturnType<MastAdminClient["me"]>> = {
  user: { id: "u", username: "u", display_name: "U", email: null, role: "admin", disabled_at: null, created_at: 0 },
  step_up_valid_until: null,
};

export const legacyChannel: NotificationChannelDto = {
  id: "c",
  kind: "ntfy",
  display_name: "C",
  target_preview: "",
  enabled: true,
  created_at: 0,
};

export const legacyService: ServiceDto = {
  id: "s",
  vault_id: "v",
  vault_slug: "v",
  slug: "s",
  display_name: "S",
  service_kind: "mcp_remote",
  upstream_url: null,
  mcp_transport: null,
  auth_mode: "none",
  audit_redaction_mode: "keys_only",
  has_credential: false,
  credential_expires_at: null,
  mcp_endpoint_path: "/mcp/v/s",
  discovered_tools: [],
  tools_synced_at: null,
  service_revision: "r",
  enabled: true,
  created_at: 0,
};
