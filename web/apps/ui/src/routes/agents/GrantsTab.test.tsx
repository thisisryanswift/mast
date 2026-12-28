import { afterEach, describe, expect, it, vi } from "vitest";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { presetsFor, presetTool, renderWithApi, service, stubApi, vault } from "@/test/utils";
import { ApiError } from "@/lib/api";
import type { AgentDto, CreateGrantRequest, GrantDto, PutGrantRulesRequest } from "@/lib/types";
import { AgentsPage } from "./AgentsPage";

const mine: AgentDto = {
  id: "01MINE",
  owner_user_id: "01USER",
  slug: "claude-laptop",
  display_name: "Claude laptop",
  description: "",
  disabled_at: null,
  tokens: [],
  created_at: 0,
};

const grantFor = (b: CreateGrantRequest): GrantDto => ({
  id: "g-new",
  agent_id: b.agent_id,
  agent_slug: "alice-bot",
  service_id: b.service_id,
  service_slug: "github",
  vault_slug: "personal",
  unknown_tool_action: b.unknown_tool_action ?? "deny",
  max_pending_approvals: 5,
  deny_cooldown_seconds: 300,
  revoked_at: null,
  rules: [],
  created_at: 0,
});

function setup(directory: () => Promise<unknown>) {
  const api = stubApi({
    listAgents: async () => ({ agents: [mine] }),
    listVaults: async () => ({ vaults: [vault()] }),
    listServices: async () => ({ services: [service()] }),
    listGrants: async () => ({ grants: [] }),
    directory,
    createGrant: async (b: CreateGrantRequest) => ({ grant: grantFor(b) }),
  });
  renderWithApi(<AgentsPage initialTab="grants" />, api);
  return api;
}

describe("Grants — Cross-User Opt-In Grant picker", () => {
  it("offers other Users' Agents from the directory and creates a clearly labelled cross-User Grant", async () => {
    const api = setup(async () => ({
      users: [],
      agents: [
        { id: "01MINE", slug: "claude-laptop", display_name: "Claude laptop", owner_username: "admin" },
        { id: "01ALICE", slug: "alice-bot", display_name: "Alice bot", owner_username: "alice" },
      ],
    }));

    const agentSelect = await screen.findByLabelText("Agent");
    const crossGroup = await within(agentSelect).findByRole("group", { name: /cross-user opt-in grant/i });
    expect(within(crossGroup).getByRole("option", { name: "@alice / alice-bot" })).toBeInTheDocument();
    // Own Agents are not duplicated into the cross-User group.
    expect(within(crossGroup).queryByRole("option", { name: /claude-laptop/ })).not.toBeInTheDocument();

    await userEvent.selectOptions(agentSelect, "01ALICE");
    await userEvent.selectOptions(screen.getByLabelText("Service"), "01SVC");

    const warning = screen.getAllByRole("alert").find((a) => a.textContent?.includes("Cross-User Opt-In Grant"));
    expect(warning).toHaveTextContent(/@alice \/ alice-bot.*another User/);
    await userEvent.click(screen.getByRole("button", { name: /create grant/i }));

    expect(api.createGrant).toHaveBeenCalledWith(expect.objectContaining({ agent_id: "01ALICE", service_id: "01SVC" }));
    const row = await screen.findByRole("button", { name: /@alice \/ alice-bot.*personal\/github/ });
    expect(within(row).getByText("cross-user")).toBeInTheDocument();
  });

  it("falls back to own Agents only when the directory is unavailable", async () => {
    setup(async () => {
      throw new Error("forbidden");
    });
    const agentSelect = await screen.findByLabelText("Agent");
    await within(agentSelect).findByRole("option", { name: "Claude laptop (claude-laptop)" });
    expect(within(agentSelect).queryByRole("group", { name: /cross-user/i })).not.toBeInTheDocument();
  });
});

describe("Grants — Shared With My Agents (inbound cross-User Grants)", () => {
  const inbound: GrantDto = {
    id: "g-in",
    agent_id: "01BOBBOT",
    agent_slug: "bob-bot",
    service_id: "01ADMINSVC",
    service_slug: "github",
    vault_slug: "work",
    unknown_tool_action: "ask",
    max_pending_approvals: 5,
    deny_cooldown_seconds: 300,
    revoked_at: null,
    rules: [
      { id: "r1", capability: "list_repos", effect: "allow", constraints: {}, priority: 0 },
      { id: "r2", capability: "create_issue", effect: "ask", constraints: {}, priority: 0 },
    ],
    owner_username: "admin",
    direction: "inbound",
    mcp_endpoint_path: "/mcp/u/admin/work/github",
    created_at: 0,
  };
  const outgoing: GrantDto = { ...grantFor({ agent_id: "01MINE", service_id: "01SVC" }), id: "g-out", agent_slug: "claude-laptop", direction: "self" };

  it("lists inbound Grants read-only with the owner, copyable /mcp/u/<owner>/… URL and granted rules", async () => {
    const writes: string[] = [];
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText: async (v: string) => void writes.push(v) },
    });
    const api = stubApi({
      listAgents: async () => ({ agents: [mine] }),
      listVaults: async () => ({ vaults: [vault()] }),
      listServices: async () => ({ services: [service()] }),
      listGrants: async () => ({ grants: [outgoing, inbound] }),
      directory: async () => ({ users: [], agents: [] }),
    });
    renderWithApi(<AgentsPage initialTab="grants" />, api);

    const shared = await screen.findByRole("generic", { name: "Shared With My Agents" });
    const row = within(shared).getByRole("listitem", { name: "Inbound grant bob-bot from @admin" });
    expect(within(row).getByText("@admin")).toBeInTheDocument();
    expect(within(row).getByLabelText("MCP endpoint")).toHaveTextContent("/mcp/u/admin/work/github");
    expect(within(row).queryByLabelText("HTTP proxy endpoint")).not.toBeInTheDocument();
    const rules = within(row).getByRole("list", { name: "Granted rules" });
    expect(within(rules).getByText("list_repos")).toBeInTheDocument();
    expect(within(rules).getByText("create_issue")).toBeInTheDocument();
    // Read-only: nothing to revoke/edit in the inbound section.
    expect(within(shared).queryByRole("button", { name: /revoke|delete|edit/i })).not.toBeInTheDocument();

    await userEvent.click(within(row).getByRole("button", { name: "Copy MCP URL" }));
    expect(writes).toEqual([`${window.location.origin}/mcp/u/admin/work/github`]);

    // Inbound Grants are not mixed into my own Services' Grants.
    const ownList = screen.getByText("My Services’ Grants").closest("div")!.parentElement!;
    expect(within(ownList).queryByText(/bob-bot/)).not.toBeInTheDocument();
    expect(within(ownList).getByText("claude-laptop")).toBeInTheDocument();
  });
});

describe("Grants — saving an existing policy", () => {
  const rule = (id: string, capability: string, effect: "allow" | "ask" | "deny") => ({
    id,
    capability,
    effect,
    constraints: {},
    priority: 100,
  });
  const existing: GrantDto = {
    ...grantFor({ agent_id: "01MINE", service_id: "01SVC" }),
    id: "g1",
    agent_slug: "claude-laptop",
    direction: "self",
    rules: [rule("r1", "create_issue", "ask")],
  };
  const effect = (tool: string, name: string) =>
    within(screen.getByRole("group", { name: `Effect for ${tool}` })).getByRole("button", { name });

  it("saves settings and rules in one request, and keeps the draft on 409 until reloaded", async () => {
    let current = existing;
    const api = stubApi({
      listAgents: async () => ({ agents: [mine] }),
      listVaults: async () => ({ vaults: [vault()] }),
      listServices: async () => ({ services: [service()] }),
      listGrants: async () => ({ grants: [current] }),
      directory: async () => ({ users: [], agents: [] }),
      getService: async () => ({ service: service() }),
      getServicePresets: async () => presetsFor(),
      putGrantRules: async (_id: string, b: PutGrantRulesRequest) => {
        if (b.expected_rule_ids?.join() !== current.rules.map((r) => r.id).join()) {
          throw new ApiError(409, "conflict", "changed");
        }
        current = { ...current, rules: b.rules.map((r, i) => rule(`new${i}`, r.capability, r.effect)) };
        return { grant: current };
      },
    });
    renderWithApi(<AgentsPage initialTab="grants" />, api);
    await userEvent.click(await screen.findByRole("button", { name: /claude-laptop.*personal\/github/ }));
    await userEvent.click(effect("list_repos", "allow"));

    // Meanwhile an approval is promoted to Allow.
    current = { ...existing, rules: [...existing.rules, rule("r2", "create_issue", "allow")] };
    await userEvent.click(screen.getByRole("button", { name: /save policy/i }));
    expect(await screen.findByText(/changed while you were editing/i)).toBeInTheDocument();
    expect(effect("list_repos", "allow")).toHaveAttribute("aria-pressed", "true");

    await userEvent.click(screen.getByRole("button", { name: /discard draft and reload/i }));
    expect(await screen.findByRole("group", { name: "Effect for create_issue (rule 2 of 2)" })).toBeInTheDocument();
    expect(screen.queryByText(/changed while you were editing/i)).not.toBeInTheDocument();
    expect(effect("list_repos", "allow")).toHaveAttribute("aria-pressed", "false");

    await userEvent.click(effect("list_repos", "allow"));
    await userEvent.click(screen.getByRole("button", { name: /save policy/i }));
    expect(await screen.findByText("Policy saved.")).toBeInTheDocument();
    expect(api.putGrantRules).toHaveBeenLastCalledWith("g1", {
      rules: [
        { capability: "list_repos", effect: "allow" },
        { capability: "create_issue", effect: "ask", priority: 100 },
        { capability: "create_issue", effect: "allow", priority: 100 },
      ],
      expected_rule_ids: ["r1", "r2"],
    });
  });
});

describe("Grants — uncovered tools and unsaved drafts", () => {
  afterEach(() => vi.restoreAllMocks());

  const own: GrantDto = {
    ...grantFor({ agent_id: "01MINE", service_id: "01SVC" }),
    id: "g1",
    agent_slug: "claude-laptop",
    direction: "self",
    unreviewed_tool_count: 2,
    unreviewed_tools: ["list_repos", "create_issue"],
  };
  const other: GrantDto = { ...own, id: "g2", service_id: "01SVC2", service_slug: "linear", unreviewed_tool_count: 0 };
  const unmanaged: GrantDto = {
    ...grantFor({ agent_id: "01X", service_id: "01SVC" }),
    id: "g3",
    agent_slug: "someone",
    direction: "outgoing",
  };
  const open = async () => {
    const api = stubApi({
      listAgents: async () => ({ agents: [mine] }),
      listVaults: async () => ({ vaults: [vault()] }),
      listServices: async () => ({
        services: [service({ tools_synced_at: Date.now() - 3 * 86_400_000 }), service({ id: "01SVC2", slug: "linear" })],
      }),
      listGrants: async () => ({ grants: [own, other, unmanaged] }),
      directory: async () => ({ users: [], agents: [] }),
      getServicePresets: async (id: string) =>
        id === "01SVC" ? presetsFor(presetTool("list_repos", "read"), presetTool("delete_repo", "destructive")) : presetsFor(),
    });
    renderWithApi(<AgentsPage initialTab="grants" />, api);
    return { api, row: await screen.findByRole("button", { name: /claude-laptop.*personal\/github/ }) };
  };

  it("badges Grants with tools no rule covers, and only those", async () => {
    const { api, row } = await open();
    expect(row).toHaveTextContent(/2 tools without a rule · last synced 3/);
    expect(screen.getAllByText(/without a rule/)).toHaveLength(1);
    await userEvent.click(row);
    expect(await screen.findByText("destructive")).toBeInTheDocument();
    expect(api.getServicePresets).toHaveBeenCalledWith("01SVC", { grant_id: "g1" });
  });

  it("asks before another selection or tab discards a draft", async () => {
    const { row } = await open();
    const ask = vi.spyOn(window, "confirm").mockReturnValue(false);
    await userEvent.click(row);
    const linear = screen.getByRole("button", { name: /personal\/linear/ });
    const allow = () =>
      within(screen.getByRole("group", { name: "Effect for list_repos" })).getByRole("button", { name: "allow" });
    await userEvent.click(allow());

    await userEvent.click(linear);
    await userEvent.click(screen.getByRole("tab", { name: "Agents & tokens" }));
    expect(ask).toHaveBeenCalledTimes(2);
    expect(screen.getByLabelText("Service")).toHaveValue("01SVC");
    expect(allow()).toHaveAttribute("aria-pressed", "true");

    ask.mockReturnValue(true);
    await userEvent.click(linear);
    expect(screen.getByLabelText("Service")).toHaveValue("01SVC2");
    expect(allow()).toHaveAttribute("aria-pressed", "false");
    await userEvent.click(row);
    expect(ask).toHaveBeenCalledTimes(3);
  });
});
