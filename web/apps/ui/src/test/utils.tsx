import type { ReactElement } from "react";
import { render } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { vi } from "vitest";
import { ApiProvider } from "@/app/ApiContext";
import type { ApiClient } from "@/lib/api";
import type { ApprovalRequestDto, ServiceDto, VaultDto } from "@/lib/types";

/** API stub: listed methods are vi.fn mocks; any other call fails loudly. */
export function stubApi(impl: Partial<Record<keyof ApiClient, (...args: never[]) => unknown>>): ApiClient {
  const mocks = Object.fromEntries(Object.entries(impl).map(([k, f]) => [k, vi.fn(f as (...a: unknown[]) => unknown)]));
  return new Proxy(mocks, {
    get(target, prop: string) {
      if (prop in target) return target[prop];
      if (prop === "setStepUpHandler") return () => {};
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
      { name: "list_repos", description: "List repositories" },
      { name: "create_issue", description: "Open an issue" },
      { name: "delete_repo", description: "Delete a repository" },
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
