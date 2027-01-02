import type { ReactElement } from "react";
import { render } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { vi } from "vitest";
import { ApiProvider } from "@/app/ApiContext";
import { AuthProvider } from "@/app/AuthContext";
import type { ApiClient } from "@/lib/api";
import type {
  ApprovalListResponse,
  ApprovalRequestDto,
  AuthStatusDto,
  BundleDto,
  GrantDto,
  McpServicePresets,
  PolicyEffect,
  PolicyPreviewResponse,
  PolicyRuleDto,
  PolicyRuleInput,
  RuleRef,
  ServiceDto,
  ServiceEditPreviewResponse,
  ToolAccess,
  ToolCategory,
  ToolPresetDto,
  UserDto,
  VaultDto,
} from "@/lib/types";

/** API stub: listed methods are vi.fn mocks; any other call fails loudly. */
export function stubApi(impl: Partial<Record<keyof ApiClient, (...args: never[]) => unknown>>): ApiClient {
  const mocks = Object.fromEntries(Object.entries(impl).map(([k, f]) => [k, vi.fn(f as (...a: unknown[]) => unknown)]));
  return new Proxy(mocks, {
    get(target, prop: string) {
      if (prop in target) return target[prop];
      if (prop === "setStepUpHandler" || prop === "setUnauthorizedHandler") return () => {};
      if (prop === "oidcLoginUrl") return (id: string) => `/api/v1/auth/oidc/login?provider=${id}`;
      return () => Promise.reject(new Error(`unexpected api.${prop} call`));
    },
  }) as unknown as ApiClient;
}

/** A promise that settles when the test says so. */
export function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

export function renderWithApi(ui: ReactElement, api: ApiClient, route = "/") {
  return render(
    <ApiProvider client={api}>
      <MemoryRouter initialEntries={[route]}>{ui}</MemoryRouter>
    </ApiProvider>,
  );
}

/** Renders the current pathname so tests can assert navigation. */
export function LocationProbe() {
  const loc = useLocation();
  return <output aria-label="location">{loc.pathname}</output>;
}

/** Render `ui` at `route` inside Api + Auth providers, with a probe on other routes. */
export function renderWithAuth(ui: ReactElement, api: ApiClient, route: string, path: string) {
  return render(
    <ApiProvider client={api}>
      <MemoryRouter initialEntries={[route]}>
        <AuthProvider>
          <Routes>
            <Route path={path} element={ui} />
            <Route path="*" element={<LocationProbe />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    </ApiProvider>,
  );
}

/** An edit of `service()` that costs nothing, but for `over`. The Credential flags follow from the kinds. */
export function editImpact(
  over: Partial<Omit<ServiceEditPreviewResponse, "credentials_invalidated" | "oauth_client_cleared">> = {},
): ServiceEditPreviewResponse {
  const kinds = over.invalidated_credential_kinds ?? [];
  return {
    service_revision: "s1",
    hosts_widened: false,
    credentials_invalidated: kinds.length > 0,
    invalidated_credential_kinds: kinds,
    oauth_client_cleared: kinds.includes("oauth21_client"),
    oauth_client_secret_cleared: false,
    oauth_flows_cleared: false,
    discovered_tools_cleared: false,
    active_leases_revoked: 0,
    pending_approvals_expired: 0,
    ...over,
  };
}

export function user(over: Partial<UserDto> = {}): UserDto {
  return {
    id: "01USER",
    username: "admin",
    display_name: "Admin",
    email: null,
    role: "admin",
    disabled_at: null,
    created_at: 1_700_000_000_000,
    ...over,
  };
}

export function authStatus(over: Partial<AuthStatusDto> = {}): AuthStatusDto {
  return { initialized: true, authenticated: false, user: null, step_up_valid_until: null, ...over };
}

export function bundle(over: Partial<BundleDto> = {}): BundleDto {
  return {
    id: "01BUNDLE",
    owner_user_id: "01USER",
    slug: "dev",
    display_name: "Dev tools",
    description: "",
    mcp_endpoint_path: "/mcp/bundles/dev",
    services: [{ service_id: "01SVC", vault_slug: "personal", service_slug: "github", tool_prefix: "gh" }],
    created_at: 1_700_000_000_000,
    ...over,
  };
}

export function vault(over: Partial<VaultDto> = {}): VaultDto {
  return {
    id: "01VAULT",
    owner_user_id: "01USER",
    slug: "personal",
    display_name: "Personal",
    lock_policy: "auto_unlock",
    auto_lock_seconds: null,
    unlocked: true,
    service_count: 2,
    kek_version: 1,
    my_role: "owner",
    created_at: 1_700_000_000_000,
    ...over,
  };
}

export function service(over: Partial<ServiceDto> = {}): ServiceDto {
  return {
    id: "01SVC",
    vault_id: "01VAULT",
    vault_slug: "personal",
    slug: "github",
    display_name: "GitHub",
    service_kind: "mcp_remote",
    upstream_url: "https://mcp.example.com/mcp",
    mcp_transport: "auto",
    auth_mode: "oauth21",
    audit_redaction_mode: "truncated_scrubbed",
    has_credential: true,
    credential_expires_at: null,
    mcp_endpoint_path: "/mcp/personal/github",
    discovered_tools: [
      { name: "list_repos", capability: "list_repos", callable: true, description: "List repositories" },
      { name: "create_issue", capability: "create_issue", callable: true, description: "Open an issue" },
      { name: "delete_repo", capability: "delete_repo", callable: true, description: "Delete a repository" },
    ],
    tools_synced_at: null,
    service_revision: "s1",
    enabled: true,
    created_at: 1_700_000_000_000,
    ...over,
  };
}

export function approval(over: Partial<ApprovalRequestDto> = {}): ApprovalRequestDto {
  return {
    id: "01APPROVAL",
    grant_id: "01GRANT",
    agent_id: "01AGENT",
    agent_slug: "claude-laptop",
    service_id: "01SVC",
    service_slug: "github",
    vault_id: "01VAULT",
    vault_slug: "personal",
    vault_locked: false,
    vault_lock_policy: "ram_locked",
    capability: "create_issue",
    safe_capability: over.capability ?? "create_issue",
    call_hash_hex: "a".repeat(64) + "b".repeat(64),
    sanitized_args: { repo: "acme/widgets", title: "Bug" },
    call_args: { repo: "acme/widgets", title: "Bug" },
    call_args_canonical_json: '{"repo":"acme/widgets","title":"Bug"}',
    full_args_available: true,
    integrity_error: false,
    args_warnings: null,
    status: "pending",
    decision_scope: null,
    expires_at: Date.now() + 5 * 60_000,
    created_at: Date.now() - 10_000,
    decided_at: null,
    ...over,
  };
}

/** An answer of `GET /approvals`. By default everything there is fits into it. */
export function approvalList(approvals: ApprovalRequestDto[], over: Partial<ApprovalListResponse> = {}): ApprovalListResponse {
  return {
    approvals,
    next_before: null,
    total_pending: approvals.length,
    earliest_pending_expires_at: approvals.length ? Math.min(...approvals.map((a) => a.expires_at)) : null,
    ...over,
  };
}

/** A classified tool with the effects the server gives an unflagged tool of its category. */
export function presetTool(name: string, category: ToolCategory, over: Partial<ToolPresetDto> = {}): ToolPresetDto {
  const effects = {
    read: {
      read_only: "allow",
      read_ask: "allow",
      ask_all: "ask",
      github: "allow",
      slack: "allow",
      google_workspace: "allow",
      todoist: "allow",
    },
    write: {
      read_only: "deny",
      read_ask: "ask",
      ask_all: "ask",
      github: "ask",
      slack: "ask",
      google_workspace: "ask",
      todoist: "ask",
    },
    unknown: {
      read_only: "deny",
      read_ask: "ask",
      ask_all: "ask",
      github: "ask",
      slack: "ask",
      google_workspace: "ask",
      todoist: "ask",
    },
    destructive: {
      read_only: "deny",
      read_ask: "deny",
      ask_all: "ask",
      github: "deny",
      slack: "deny",
      google_workspace: "deny",
      todoist: "deny",
    },
  } as const;
  const unsupportedEffects = {
    read_only: null,
    read_ask: null,
    ask_all: null,
    github: null,
    slack: null,
    google_workspace: null,
    todoist: null,
  } as const;
  const supported = over.supported ?? true;
  return {
    name,
    capability: name,
    callable: true,
    description: null,
    category,
    source: "annotation",
    flags: [],
    supported,
    effects: supported ? effects[category] : unsupportedEffects,
    ...over,
  };
}

/** Presets matching the default `service()` fixture unless given other tools. */
export function presetsFor(...tools: ToolPresetDto[]): McpServicePresets {
  return {
    service_kind: "mcp_remote",
    service_revision: "s1",
    tools_synced_at: null,
    destructive: "deny",
    has_annotations: true,
    supported_presets: ["read_only", "read_ask", "ask_all", "github", "slack", "google_workspace", "todoist"],
    unknown_tool_action: "deny",
    tools,
  };
}

export function ruleDto(id: string, capability: string, effect: PolicyEffect, over: Partial<PolicyRuleDto> = {}): PolicyRuleDto {
  return { id, capability, effect, constraints: {}, constraints_json: "{}", priority: 100, ...over };
}

export function grantDto(over: Partial<GrantDto> = {}): GrantDto {
  return {
    id: "g1",
    agent_id: "01MINE",
    agent_slug: "claude-laptop",
    service_id: "01SVC",
    service_slug: "github",
    vault_slug: "personal",
    unknown_tool_action: "deny",
    max_pending_approvals: 3,
    deny_cooldown_seconds: 300,
    revoked_at: null,
    expires_at: null,
    status: "active",
    manageable: true,
    grant_revision: "rev1",
    direction: "self",
    rules: [],
    created_at: 0,
    ...over,
  };
}

const rank = { deny: 0, ask: 1, allow: 2 };
const strength = { deny: 0, allow: 1, ask: 2 };
type SimpleRule = RuleRef;

function simpleRule(r: PolicyRuleInput | PolicyRuleDto): SimpleRule {
  const json = "id" in r ? r.constraints_json : r.constraints_json ?? (r.constraints_from ? "{…}" : "{}");
  const mode = r.effect === "ask" && r.approval_mode && r.approval_mode !== "any" ? r.approval_mode : undefined;
  return {
    capability: r.capability,
    effect: r.effect,
    ...(mode ? { approval_mode: mode } : {}),
    priority: r.priority ?? 100,
    conditional: json.replace(/\s/g, "") !== "{}",
    pattern: r.capability.includes("*") && !r.capability.includes("\\"),
  };
}

const covers = ({ capability }: SimpleRule, name: string) =>
  capability.replace(/\\(.)/g, "$1") === name && capability.includes("\\")
    ? true
    : new RegExp(`^${capability.split("*").map((s) => s.replace(/[^\w]/g, "\\$&")).join("[^/]*")}$`).test(name) &&
      !capability.includes("\\");

/** A stand-in for the server's evaluator, enough for exact names, `*` patterns and conditions. */
export function fakePreview(
  tools: { name: string; capability: string; callable: boolean }[],
  saved: GrantDto | null,
  unknown: "deny" | "ask",
  draft: PolicyRuleInput[],
): PolicyPreviewResponse {
  const after = draft.map(simpleRule);
  const before = (saved?.rules ?? []).map(simpleRule);
  const same = (a: SimpleRule) => (b: SimpleRule) => JSON.stringify(a) === JSON.stringify(b);
  const table: PolicyPreviewResponse["rules"] = [
    ...after.map((r) =>
      before.some(same(r))
        ? { ...r, change: "kept" as const, loosens: false }
        : { ...r, change: "added" as const, loosens: r.effect === "allow" },
    ),
    ...before
      .filter((r) => !after.some(same(r)))
      .map((r) => ({
        ...r,
        change: "removed" as const,
        loosens: r.effect === "deny" || (r.effect === "ask" && Boolean(r.approval_mode && r.approval_mode !== "any")),
      })),
  ];
  const position = (r: SimpleRule) =>
    table.findIndex(({ change: _change, loosens: _loosens, ...entry }) => same(r)(entry));
  const accessWith = (rules: SimpleRule[], fallback: PolicyEffect) => (name: string): ToolAccess => {
    const matching = rules.filter((r) => covers(r, name)).sort((a, b) => strength[a.effect] - strength[b.effect]);
    const winner = matching.find((r) => !r.conditional);
    const effect = winner?.effect ?? fallback;
    const conditional = matching.filter(
      (r) => r.conditional && (!winner || strength[r.effect] < strength[winner.effect]),
    );
    const possible = [...new Set([effect, ...conditional.map((r) => r.effect)])].sort((a, b) => rank[a] - rank[b]);
    return {
      covered: matching.length > 0,
      effect,
      decided_by: winner ? position(winner) : null,
      conditional: conditional.slice(0, 3).map(position),
      conditional_count: conditional.length,
      possible,
      empty_args_effect: effect,
      refused: false,
    };
  };
  const newAccess = accessWith(after, unknown);
  const oldAccess = accessWith(before, saved?.unknown_tool_action ?? "deny");
  const highest = (a: ToolAccess | null) => (a ? rank[a.possible.at(-1)!] : 0);
  const compared = tools
    .filter((t) => t.callable)
    .map((t) => {
      const [b, a] = [saved ? oldAccess(t.name) : null, newAccess(t.name)];
      const looser = highest(a) > highest(b) || rank[a.effect] > rank[b?.effect ?? "deny"];
      return { name: t.name, capability: t.capability, before: b, after: a, change: looser ? "looser" : "same" } as const;
    });
  return {
    service_revision: "s1",
    grant_revision: saved?.grant_revision ?? null,
    grant_status: saved?.status ?? null,
    catalog: tools.length ? "ready" : "missing",
    tools: compared,
    rules: table,
    fallback_before: saved?.unknown_tool_action ?? null,
    fallback_after: unknown,
    newly_allowed: compared.filter((t) => highest(t.after) === 2 && highest(t.before) < 2).map((t) => t.name),
    possibly_newly_allowed: [],
    loosens:
      table.some((r) => r.loosens) ||
      compared.some((t) => t.change === "looser") ||
      (unknown === "ask" && saved?.unknown_tool_action !== "ask"),
  };
}
