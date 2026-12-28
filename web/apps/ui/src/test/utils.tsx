import type { ReactElement } from "react";
import { render } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { vi } from "vitest";
import { ApiProvider } from "@/app/ApiContext";
import { AuthProvider } from "@/app/AuthContext";
import type { ApiClient } from "@/lib/api";
import type {
  ApprovalRequestDto,
  AuthStatusDto,
  BundleDto,
  ServiceDto,
  ServicePresetsResponse,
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

export function user(over: Partial<UserDto> = {}): UserDto {
  return {
    id: "01USER",
    username: "admin",
    display_name: "Admin",
    email: null,
    role: "admin",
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
      { name: "list_repos", capability: "list_repos", description: "List repositories" },
      { name: "create_issue", capability: "create_issue", description: "Open an issue" },
      { name: "delete_repo", capability: "delete_repo", description: "Delete a repository" },
    ],
    tools_synced_at: null,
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
    capability: "create_issue",
    call_hash_hex: "a".repeat(64) + "b".repeat(64),
    sanitized_args: { repo: "acme/widgets", title: "Bug" },
    status: "pending",
    decision_scope: null,
    expires_at: Date.now() + 5 * 60_000,
    created_at: Date.now() - 10_000,
    decided_at: null,
    ...over,
  };
}

/** A classified tool with the effects the server gives an unflagged tool of its category. */
export function presetTool(name: string, category: ToolCategory, over: Partial<ToolPresetDto> = {}): ToolPresetDto {
  const effects = {
    read: { read_only: "allow", read_ask: "allow", ask_all: "ask" },
    write: { read_only: "deny", read_ask: "ask", ask_all: "ask" },
    unknown: { read_only: "deny", read_ask: "ask", ask_all: "ask" },
    destructive: { read_only: "deny", read_ask: "deny", ask_all: "ask" },
  } as const;
  const supported = over.supported ?? true;
  return {
    name,
    capability: name,
    description: null,
    category,
    source: "annotation",
    flags: [],
    supported,
    effects: supported ? effects[category] : { read_only: null, read_ask: null, ask_all: null },
    decided_by: null,
    ...over,
  };
}

/** Presets matching the default `service()` fixture unless given other tools. */
export function presetsFor(...tools: ToolPresetDto[]): ServicePresetsResponse {
  return {
    service_kind: "mcp_remote",
    tools_synced_at: null,
    has_annotations: true,
    supported_presets: ["read_only", "read_ask", "ask_all"],
    unknown_tool_action: "deny",
    tools,
  };
}
