import { afterEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { fakePreview, grantDto, presetsFor, presetTool, renderWithApi, ruleDto, service, stubApi, vault } from "@/test/utils";
import { ApiError } from "@/lib/api";
import type { AgentDto, CreateGrantRequest, GrantDto, PolicyPreviewRequest, PutGrantRulesRequest, ServiceDto } from "@/lib/types";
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

const grantFor = (b: Pick<CreateGrantRequest, "agent_id" | "service_id">): GrantDto =>
  grantDto({ id: "g-new", agent_id: b.agent_id, agent_slug: "alice-bot", service_id: b.service_id, direction: "outgoing" });

function setup(directory: () => Promise<unknown>) {
  const api = stubApi({
    listAgents: async () => ({ agents: [mine] }),
    listVaults: async () => ({ vaults: [vault()] }),
    listServices: async () => ({ services: [service()] }),
    listGrants: async () => ({ grants: [] }),
    directory,
    getServicePresets: async () => presetsFor(),
    previewPolicy: async (_id: string, b: PolicyPreviewRequest) =>
      fakePreview(service().discovered_tools, null, b.unknown_tool_action ?? "deny", b.rules),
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

    await waitFor(() =>
      expect(api.createGrant).toHaveBeenCalledWith(
        expect.objectContaining({ agent_id: "01ALICE", service_id: "01SVC", expected_service_revision: "s1" }),
      ),
    );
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
  const inbound = grantDto({
    id: "g-in",
    agent_id: "01BOBBOT",
    agent_slug: "bob-bot",
    service_id: "01ADMINSVC",
    vault_slug: "work",
    unknown_tool_action: "ask",
    rules: [ruleDto("r1", "list_repos", "allow"), ruleDto("r2", "create_issue", "ask")],
    owner_username: "admin",
    direction: "inbound",
    manageable: false,
    mcp_endpoint_path: "/mcp/u/admin/work/github",
  });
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

/** A server with two Services, `github` (01SVC) and `linear` (01SVC2), and one Grant on each. */
function twoGrants(over: { services?: ServiceDto[]; grants?: GrantDto[]; api?: Parameters<typeof stubApi>[0] } = {}) {
  const services = over.services ?? [
    service({ tools_synced_at: Date.now() - 3 * 86_400_000 }),
    service({ id: "01SVC2", slug: "linear", display_name: "Linear" }),
  ];
  const stored = new Map(
    (
      over.grants ?? [
        grantDto({ unreviewed_tool_count: 2, unreviewed_tools: ["list_repos", "create_issue"] }),
        grantDto({ id: "g2", service_id: "01SVC2", service_slug: "linear", unreviewed_tool_count: 0 }),
      ]
    ).map((g) => [g.id, g]),
  );
  const put = async (id: string, b: PutGrantRulesRequest) => {
    const now = stored.get(id)!;
    if (b.expected_grant_revision !== now.grant_revision) throw new ApiError(409, "conflict", "changed");
    const next = {
      ...now,
      grant_revision: `${now.grant_revision}+`,
      rules: b.rules.map((r, i) => ruleDto(`${now.grant_revision}-${i}`, r.capability, r.effect)),
    };
    stored.set(id, next);
    return { grant: next };
  };
  const api = stubApi({
    listAgents: async () => ({ agents: [mine] }),
    listVaults: async () => ({ vaults: [vault()] }),
    listServices: async () => ({ services }),
    listGrants: async (q: { service_id?: string } = {}) => ({
      grants: [...stored.values()].filter((g) => !q.service_id || g.service_id === q.service_id),
    }),
    directory: async () => ({ users: [], agents: [] }),
    getService: async (id: string) => ({ service: services.find((s) => s.id === id)! }),
    getServicePresets: async () =>
      presetsFor(
        presetTool("list_repos", "read"),
        presetTool("create_issue", "write"),
        presetTool("delete_repo", "destructive"),
      ),
    previewPolicy: async (_id: string, b: PolicyPreviewRequest) =>
      fakePreview(
        service().discovered_tools,
        (b.grant_id && stored.get(b.grant_id)) || null,
        b.unknown_tool_action ?? "deny",
        b.rules,
      ),
    putGrantRules: put,
    ...over.api,
  });
  renderWithApi(<AgentsPage initialTab="grants" />, api);
  return { api, stored, put };
}

const openGrant = async (slug: "github" | "linear") =>
  userEvent.click(await screen.findByRole("button", { name: new RegExp(`claude-laptop.*personal/${slug}`) }));
const effect = (tool: string, name: string) =>
  within(screen.getByRole("group", { name: `Effect for ${tool}` })).getByRole("button", { name });
const isPressed = (tool: string, name: string) => effect(tool, name).getAttribute("aria-pressed") === "true";
/** Tool rows accept edits once their classification has loaded. */
const edit = async (tool: string, name: string) => {
  await waitFor(() => expect(effect(tool, name)).toBeEnabled());
  await userEvent.click(effect(tool, name));
};
const saveAndConfirm = async () => {
  await userEvent.click(screen.getByRole("button", { name: /save policy/i }));
  await userEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: /save policy/i }));
};
/** A promise settled from the test. */
function deferred<T>() {
  let resolve!: (v: T) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<T>((a, b) => {
    resolve = a;
    reject = b;
  });
  return { promise, resolve, reject };
}

describe("Grants — saving an existing policy", () => {
  afterEach(() => vi.restoreAllMocks());

  it("saves against the loaded revisions, and keeps the draft on 409 until reloaded", async () => {
    const { api, stored } = twoGrants({
      grants: [grantDto({ rules: [ruleDto("r1", "create_issue", "ask")] })],
    });
    await openGrant("github");
    await edit("list_repos", "allow");
    // Meanwhile an approval is promoted to Allow.
    stored.set(
      "g1",
      grantDto({
        grant_revision: "rev2",
        rules: [ruleDto("r1", "create_issue", "ask"), ruleDto("r2", "create_issue", "allow")],
      }),
    );
    await userEvent.click(screen.getByRole("button", { name: /save policy/i }));
    expect(await screen.findByText(/changed while you were editing/i)).toBeInTheDocument();
    expect(isPressed("list_repos", "allow")).toBe(true);
    expect(api.putGrantRules).not.toHaveBeenCalled();

    await userEvent.click(screen.getByRole("button", { name: /discard draft and reload/i }));
    expect(await screen.findByRole("group", { name: "Effect for create_issue (rule 2 of 2)" })).toBeInTheDocument();
    expect(screen.queryByText(/changed while you were editing/i)).not.toBeInTheDocument();
    expect(isPressed("list_repos", "allow")).toBe(false);

    await edit("list_repos", "allow");
    await saveAndConfirm();
    expect(await screen.findByText("Policy saved.")).toBeInTheDocument();
    expect(api.putGrantRules).toHaveBeenLastCalledWith("g1", {
      rules: [
        { capability: "list_repos", effect: "allow" },
        { capability: "create_issue", effect: "ask", priority: 100 },
        { capability: "create_issue", effect: "allow", priority: 100 },
      ],
      expected_grant_revision: "rev2",
      expected_service_revision: "s1",
    });
  });

  it("does not let a late save of one Grant touch the draft of another", async () => {
    const pending = deferred<void>();
    const { api, put } = twoGrants();
    vi.mocked(api.putGrantRules).mockImplementationOnce(async (id, b) => {
      await pending.promise;
      return put(id, b);
    });
    vi.spyOn(window, "confirm").mockReturnValue(true);
    await openGrant("github");
    await edit("list_repos", "allow");
    await saveAndConfirm();
    // Nothing can be edited into a draft that is being saved.
    await waitFor(() => expect(effect("create_issue", "ask")).toBeDisabled());

    await openGrant("linear");
    await edit("create_issue", "deny");
    pending.resolve();
    // The list shows the save, the open draft does not notice it.
    expect(await screen.findByRole("button", { name: /personal\/github.*1 rules/ })).toBeInTheDocument();
    expect(screen.getByLabelText("Service")).toHaveValue("01SVC2");
    expect(isPressed("create_issue", "deny")).toBe(true);
    expect(screen.queryByText("Policy saved.")).not.toBeInTheDocument();
    expect(screen.queryByText(/was not saved|changed while you were editing/)).not.toBeInTheDocument();
  });

  it("reports a late conflict against the Grant it belongs to", async () => {
    const pending = deferred<never>();
    const { api } = twoGrants();
    vi.mocked(api.putGrantRules).mockImplementationOnce(() => pending.promise);
    vi.spyOn(window, "confirm").mockReturnValue(true);
    await openGrant("github");
    await edit("list_repos", "allow");
    await saveAndConfirm();
    await openGrant("linear");
    await edit("create_issue", "deny");
    pending.reject(new ApiError(409, "conflict", "changed"));
    expect(await screen.findByText(/claude-laptop → personal\/github was not saved/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /discard draft and reload/i })).not.toBeInTheDocument();
    expect(isPressed("create_issue", "deny")).toBe(true);
  });

  it("keeps newer edits when the save they followed completes", async () => {
    const pending = deferred<void>();
    const { api, put } = twoGrants();
    vi.mocked(api.putGrantRules).mockImplementationOnce(async (id, b) => {
      await pending.promise;
      return put(id, b);
    });
    vi.spyOn(window, "confirm").mockReturnValue(true);
    await openGrant("github");
    await edit("list_repos", "allow");
    await saveAndConfirm();
    await openGrant("linear");
    await openGrant("github"); // back before the save is done, on the old policy
    pending.resolve();
    // Untouched since, so it simply shows the saved policy.
    await waitFor(() => expect(isPressed("list_repos", "allow")).toBe(true));
    await edit("create_issue", "deny");
    expect(isPressed("create_issue", "deny")).toBe(true);
  });

  it("does not let a late reload discard another Grant's draft", async () => {
    const pending = deferred<void>();
    const { api, stored } = twoGrants();
    vi.spyOn(window, "confirm").mockReturnValue(true);
    await openGrant("github");
    await edit("list_repos", "deny");
    stored.set("g1", grantDto({ grant_revision: "rev2" }));
    await userEvent.click(screen.getByRole("button", { name: /save policy/i }));
    const list = vi.mocked(api.listGrants).getMockImplementation()!;
    vi.mocked(api.listGrants).mockImplementationOnce(async (q) => {
      await pending.promise;
      return list(q);
    });
    await userEvent.click(await screen.findByRole("button", { name: /discard draft and reload/i }));
    await openGrant("linear");
    await edit("create_issue", "deny");
    pending.resolve();
    await new Promise((r) => setTimeout(r, 50));
    expect(isPressed("create_issue", "deny")).toBe(true);
    expect(screen.getByLabelText("Service")).toHaveValue("01SVC2");
  });

  it("restores only the revoked state on screen", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    const revoked = grantDto({ revoked_at: 1, status: "revoked", grant_revision: "revoked1" });
    const { api } = twoGrants({
      grants: [revoked],
      api: { patchGrant: async () => Promise.reject(new ApiError(409, "conflict", "changed")) },
    });
    await openGrant("github");
    await userEvent.click(screen.getByRole("button", { name: "Restore Grant" }));
    expect(api.patchGrant).toHaveBeenCalledWith("g1", { revoked: false, expected_grant_revision: "revoked1" });
    expect(await screen.findByText(/changed while you were editing/i)).toBeInTheDocument();
  });
});

describe("Grants — stale and disabled Services", () => {
  it("applies no preset classified from another version of the Service", async () => {
    let current = service({ tools_synced_at: 1 });
    twoGrants({
      services: [current],
      api: {
        getService: async () => ({ service: current }),
        getServicePresets: async () => ({ ...presetsFor(presetTool("list_repos", "read")), service_revision: "s2" }),
      },
    });
    await openGrant("github");
    expect(await screen.findByText(/tool catalog changed since this page loaded$/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Read-Only" })).toBeDisabled();
    expect(effect("list_repos", "allow")).toBeDisabled();
    current = service({ tools_synced_at: 1, service_revision: "s2" });
    await userEvent.click(screen.getByRole("button", { name: "Reload tools" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Read-Only" })).toBeEnabled());
    expect(effect("list_repos", "allow")).toBeEnabled();
  });

  it("applies no preset to a disabled Service, but still tightens rules", async () => {
    twoGrants({
      services: [service({ enabled: false })],
      grants: [grantDto({ rules: [ruleDto("r1", "list_repos", "allow")] })],
    });
    await openGrant("github");
    expect(await screen.findByText(/this Service is disabled/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Read-Only" })).toBeDisabled();
    await edit("list_repos", "deny");
    await userEvent.click(screen.getByRole("button", { name: /save policy/i }));
    expect(await screen.findByText("Policy saved.")).toBeInTheDocument();
  });
});

describe("Grants — uncovered tools and unsaved drafts", () => {
  afterEach(() => vi.restoreAllMocks());

  it("badges Grants with tools no rule covers, and only those", async () => {
    twoGrants({
      grants: [
        grantDto({ unreviewed_tool_count: 2 }),
        grantDto({ id: "g2", service_id: "01SVC2", service_slug: "linear", status: "expired", unreviewed_tool_count: 0 }),
        grantDto({ id: "g3", agent_slug: "someone", direction: "outgoing", manageable: false }),
      ],
    });
    const row = await screen.findByRole("button", { name: /claude-laptop.*personal\/github/ });
    expect(row).toHaveTextContent(/2 tools without a rule · last synced 3/);
    expect(screen.getAllByText(/without a rule/)).toHaveLength(1);
    expect(screen.getByRole("button", { name: /personal\/linear/ })).toHaveTextContent("expired");
  });

  it("offers no actions on a Grant the User may not manage", async () => {
    twoGrants({ grants: [grantDto({ manageable: false })] });
    await openGrant("github");
    expect(screen.getByText(/only they can change it/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /revoke grant/i })).not.toBeInTheDocument();
  });

  it("asks before another selection or tab discards a draft", async () => {
    twoGrants();
    const ask = vi.spyOn(window, "confirm").mockReturnValue(false);
    await openGrant("github");
    await edit("list_repos", "allow");
    await openGrant("linear");
    await userEvent.click(screen.getByRole("tab", { name: "Agents & tokens" }));
    expect(ask).toHaveBeenCalledTimes(2);
    expect(screen.getByLabelText("Service")).toHaveValue("01SVC");
    expect(isPressed("list_repos", "allow")).toBe(true);

    ask.mockReturnValue(true);
    await openGrant("linear");
    expect(screen.getByLabelText("Service")).toHaveValue("01SVC2");
    expect(isPressed("list_repos", "allow")).toBe(false);
    await openGrant("github");
    expect(ask).toHaveBeenCalledTimes(3);
  });
});
