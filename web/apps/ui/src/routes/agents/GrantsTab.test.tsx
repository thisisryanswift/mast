import { afterEach, describe, expect, it, vi } from "vitest";
import { Link } from "react-router-dom";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { fakePreview, grantDto, presetsFor, presetTool, renderWithApi, ruleDto, service, stubApi, vault } from "@/test/utils";
import { ApiError } from "@/lib/api";
import type { AgentDto, CreateGrantRequest, GrantDto, PolicyPreviewRequest, PutGrantRulesRequest, ServiceDto } from "@/lib/types";
import { AgentsPage, GrantsPage } from "./AgentsPage";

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
  renderWithApi(<GrantsPage />, api, "/grants");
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

    await userEvent.click(await screen.findByRole("button", { name: /new grant/i }));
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
    const row = await screen.findByRole("button", { name: /@alice \/ alice-bot → personal\/github/ });
    expect(within(row).getByText("cross-user")).toBeInTheDocument();
  });

  it("falls back to own Agents only when the directory is unavailable", async () => {
    setup(async () => {
      throw new Error("forbidden");
    });
    await userEvent.click(await screen.findByRole("button", { name: /new grant/i }));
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
    renderWithApi(<GrantsPage />, api, "/grants");

    // Inbound Grants are separated from My Services' Grants via the rail scope toggle.
    const mineRegion = await screen.findByLabelText("My Services’ Grants");
    expect(within(mineRegion).queryByText(/bob-bot/)).not.toBeInTheDocument();
    expect(within(mineRegion).getByRole("button", { name: /claude-laptop → personal\/github/ })).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Shared (1)" }));
    const detail = await screen.findByLabelText("Inbound grant bob-bot from @admin");
    expect(within(detail).getByText(/Shared by @admin/)).toBeInTheDocument();
    expect(within(detail).getByLabelText("MCP endpoint")).toHaveTextContent("/mcp/u/admin/work/github");
    expect(within(detail).queryByLabelText("HTTP proxy endpoint")).not.toBeInTheDocument();
    const rules = within(detail).getByRole("list", { name: "Granted rules" });
    expect(within(rules).getByText("list_repos")).toBeInTheDocument();
    expect(within(rules).getByText("create_issue")).toBeInTheDocument();
    // Read-only: nothing to revoke/delete/edit in the inbound detail view.
    expect(within(detail).queryByRole("button", { name: /revoke|delete|edit/i })).not.toBeInTheDocument();

    await userEvent.click(within(detail).getByRole("button", { name: "Copy MCP URL" }));
    expect(writes).toEqual([`${window.location.origin}/mcp/u/admin/work/github`]);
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
  renderWithApi(
    <>
      <Link to="/agents">Agents</Link>
      <GrantsPage />
    </>,
    api,
    "/grants",
  );
  return { api, stored, put };
}

const openGrant = async (slug: "github" | "linear") =>
  userEvent.click(await screen.findByRole("button", { name: new RegExp(`claude-laptop → personal/${slug}`) }));
const editGrant = async (slug: "github" | "linear") => {
  await openGrant(slug);
  await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
};
const effect = (tool: string, name: string) =>
  within(screen.getByRole("group", { name: `Effect for ${tool}` })).getByRole("button", { name });
const isPressed = (tool: string, name: string) => effect(tool, name).getAttribute("aria-pressed") === "true";
/** Tool rows accept edits once their classification has loaded. */
const edit = async (tool: string, name: string) => {
  await waitFor(() => expect(effect(tool, name)).toBeEnabled());
  await userEvent.click(effect(tool, name));
};
const saveAndConfirm = async () => {
  await userEvent.click(screen.getByRole("button", { name: /save grant/i }));
  await userEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: /save grant/i }));
};
const confirmDiscardIfAsked = async () => {
  const dlg = screen.queryByRole("dialog", { name: /discard your unsaved grant changes/i });
  if (dlg) await userEvent.click(within(dlg).getByRole("button", { name: "Discard changes" }));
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
    await editGrant("github");
    await edit("list_repos", "allow");
    // Meanwhile an approval is promoted to Allow.
    stored.set(
      "g1",
      grantDto({
        grant_revision: "rev2",
        rules: [ruleDto("r1", "create_issue", "ask"), ruleDto("r2", "create_issue", "allow")],
      }),
    );
    await userEvent.click(screen.getByRole("button", { name: /save grant/i }));
    expect(await screen.findByText(/Grant or its Service changed/i)).toBeInTheDocument();
    expect(isPressed("list_repos", "allow")).toBe(true);
    expect(api.putGrantRules).not.toHaveBeenCalled();

    await userEvent.click(screen.getByRole("button", { name: /discard draft and reload/i }));
    expect(await screen.findByRole("group", { name: "Effect for create_issue (rule 2 of 2)" })).toBeInTheDocument();
    expect(screen.queryByText(/Grant or its Service changed/i)).not.toBeInTheDocument();
    expect(isPressed("list_repos", "allow")).toBe(false);

    await edit("list_repos", "allow");
    await saveAndConfirm();
    expect(await screen.findByText("Grant saved.")).toBeInTheDocument();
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
    await editGrant("github");
    await edit("list_repos", "allow");
    await saveAndConfirm();
    // Nothing can be edited into a draft that is being saved.
    await waitFor(() => expect(effect("create_issue", "ask")).toBeDisabled());

    await openGrant("linear");
    await confirmDiscardIfAsked();
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    await edit("create_issue", "deny");
    pending.resolve();
    // The rail shows the save, the open draft does not notice it.
    await waitFor(() =>
      expect(screen.getByRole("button", { name: /claude-laptop → personal\/github/ })).toHaveTextContent(/1 rule/),
    );
    expect(screen.getByRole("heading", { name: /Claude laptop → Linear/ })).toBeInTheDocument();
    expect(isPressed("create_issue", "deny")).toBe(true);
    expect(screen.queryByText("Grant saved.")).not.toBeInTheDocument();
    expect(screen.queryByText(/was not saved|Grant or its Service changed/)).not.toBeInTheDocument();
  });

  it("reports a late conflict against the Grant it belongs to", async () => {
    const pending = deferred<never>();
    const { api } = twoGrants();
    vi.mocked(api.putGrantRules).mockImplementationOnce(() => pending.promise);
    await editGrant("github");
    await edit("list_repos", "allow");
    await saveAndConfirm();
    await openGrant("linear");
    await confirmDiscardIfAsked();
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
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
    await editGrant("github");
    await edit("list_repos", "allow");
    await saveAndConfirm();
    await openGrant("linear");
    await confirmDiscardIfAsked();
    await editGrant("github"); // back before the save is done, on the old policy
    pending.resolve();
    // Untouched since, so it completes into View showing the saved rule.
    expect(await screen.findByText("Grant saved.")).toBeInTheDocument();
    expect(screen.getByRole("list", { name: "Saved policy rules" })).toHaveTextContent(/list_repos.*allow/i);
    await userEvent.click(screen.getByRole("button", { name: "Edit" }));
    await edit("create_issue", "deny");
    expect(isPressed("create_issue", "deny")).toBe(true);
  });

  it("does not let a late reload discard another Grant's draft", async () => {
    const pending = deferred<void>();
    const { api, stored } = twoGrants();
    await editGrant("github");
    await edit("list_repos", "deny");
    stored.set("g1", grantDto({ grant_revision: "rev2" }));
    await userEvent.click(screen.getByRole("button", { name: /save grant/i }));
    const list = vi.mocked(api.listGrants).getMockImplementation()!;
    vi.mocked(api.listGrants).mockImplementationOnce(async (q) => {
      await pending.promise;
      return list(q);
    });
    await userEvent.click(await screen.findByRole("button", { name: /discard draft and reload/i }));
    await openGrant("linear");
    await confirmDiscardIfAsked();
    await userEvent.click(await screen.findByRole("button", { name: "Edit" }));
    await edit("create_issue", "deny");
    pending.resolve();
    await new Promise((r) => setTimeout(r, 50));
    expect(isPressed("create_issue", "deny")).toBe(true);
    expect(screen.getByRole("heading", { name: /Claude laptop → Linear/ })).toBeInTheDocument();
  });

  describe("when the Grant itself appears or disappears", () => {
    /** Opens the pair, edits, saves into a 409, then edits again while the reload is under way. */
    const reloadRace = async (first: GrantDto[], then: GrantDto[]) => {
      const pending = deferred<void>();
      const conflict = async () => Promise.reject(new ApiError(409, "conflict", "exists"));
      const { api, stored } = twoGrants({
        services: [service()],
        grants: first,
        api: { createGrant: conflict, putGrantRules: conflict },
      });
      if (first.length === 0) {
        await userEvent.click(await screen.findByRole("button", { name: /new grant/i }));
        const agentSelect = await screen.findByLabelText("Agent");
        await within(agentSelect).findByRole("option", { name: /Claude laptop/ });
        await userEvent.selectOptions(agentSelect, "01MINE");
        await userEvent.selectOptions(screen.getByLabelText("Service"), "01SVC");
      } else {
        await editGrant("github");
      }
      await edit("list_repos", "deny");
      await userEvent.click(screen.getByRole("button", { name: /save grant|create grant/i }));
      const reload = await screen.findByRole("button", { name: /discard draft and reload/i });
      stored.clear();
      for (const g of then) stored.set(g.id, g);
      const list = vi.mocked(api.listGrants).getMockImplementation()!;
      vi.mocked(api.listGrants).mockImplementationOnce(async (q) => {
        await pending.promise;
        return list(q);
      });
      await userEvent.click(reload);
      await edit("create_issue", "deny");
      vi.mocked(api.createGrant).mockClear();
      vi.mocked(api.putGrantRules).mockClear();
      pending.resolve();
      return { api, list };
    };
    const theirs = grantDto({ grant_revision: "theirs", rules: [ruleDto("r1", "delete_repo", "deny")] });

    it("never turns a draft for a new Grant into a replacement", async () => {
      const { api } = await reloadRace([], [theirs]);
      // The rail knows the new Grant, but the draft on screen was not made for it.
      await waitFor(() =>
        expect(screen.getByRole("button", { name: /claude-laptop → personal\/github/ })).toHaveTextContent(/1 rule/),
      );
      expect(isPressed("create_issue", "deny")).toBe(true);
      await userEvent.click(screen.getByRole("button", { name: /create grant/i }));
      expect(await screen.findByText(/This Grant or its Service changed/)).toBeInTheDocument();
      expect(api.putGrantRules).not.toHaveBeenCalled();
      expect(api.createGrant).not.toHaveBeenCalled();

      // Reloading without further edits shows their policy, and then it can be replaced.
      await userEvent.click(screen.getByRole("button", { name: /discard draft and reload/i }));
      await waitFor(() => expect(isPressed("delete_repo", "deny")).toBe(true));
      expect(isPressed("create_issue", "deny")).toBe(false);
    });

    it("never turns a draft for a deleted Grant into a new one", async () => {
      const { api } = await reloadRace([grantDto()], []);
      await waitFor(() => expect(screen.queryByRole("button", { name: /revoke grant/i })).not.toBeInTheDocument());
      await userEvent.click(screen.getByRole("button", { name: /save grant/i }));
      expect(await screen.findByText(/This Grant or its Service changed/)).toBeInTheDocument();
      expect(api.createGrant).not.toHaveBeenCalled();
      expect(api.putGrantRules).not.toHaveBeenCalled();
    });

    it("does not replace a Grant whose creation finished late", async () => {
      const pending = deferred<void>();
      const created = grantDto({ grant_revision: "created", rules: [ruleDto("r1", "list_repos", "deny")] });
      const server = twoGrants({
        grants: [grantDto({ id: "g2", service_id: "01SVC2", service_slug: "linear" })],
        api: {
          createGrant: async () => {
            await pending.promise;
            server.stored.set("g1", created);
            return { grant: created };
          },
        },
      });
      const { api } = server;
      await userEvent.click(await screen.findByRole("button", { name: /new grant/i }));
      const agentSelect = await screen.findByLabelText("Agent");
      await within(agentSelect).findByRole("option", { name: /Claude laptop/ });
      await userEvent.selectOptions(agentSelect, "01MINE");
      await userEvent.selectOptions(screen.getByLabelText("Service"), "01SVC");
      await edit("list_repos", "deny");
      await userEvent.click(screen.getByRole("button", { name: /create grant/i }));
      await waitFor(() => expect(api.createGrant).toHaveBeenCalled());
      // Away and back: a second draft for the pair, opened before the first one was created.
      await openGrant("linear");
      await confirmDiscardIfAsked();
      await userEvent.click(screen.getByRole("button", { name: /new grant/i }));
      await userEvent.selectOptions(screen.getByLabelText("Agent"), "01MINE");
      await userEvent.selectOptions(screen.getByLabelText("Service"), "01SVC");
      await waitFor(() => expect(effect("list_repos", "deny")).toBeDisabled());
      pending.resolve();
      expect(await screen.findByText("Grant saved.")).toBeInTheDocument();
      await userEvent.click(screen.getByRole("button", { name: "Edit" }));
      await waitFor(() => expect(isPressed("list_repos", "deny")).toBe(true));
      await edit("create_issue", "deny");
      await userEvent.click(screen.getByRole("button", { name: /save grant/i }));
      await waitFor(() =>
        expect(api.putGrantRules).toHaveBeenCalledWith(
          "g1",
          expect.objectContaining({ expected_grant_revision: "created" }),
        ),
      );
      expect(api.createGrant).toHaveBeenCalledTimes(1);
    });
  });
});

describe("Grants — restoring", () => {
  const revoked = grantDto({
    revoked_at: 1,
    status: "revoked",
    grant_revision: "revoked1",
    rules: [
      ruleDto("r1", "list_repos", "allow"),
      ruleDto("r2", "delete_*", "deny", { constraints_json: '{"forbidden_keys":["force"]}' }),
    ],
  });

  it("shows the saved policy and target, and is bound to both", async () => {
    const { api } = twoGrants({
      grants: [revoked],
      api: { patchGrant: async () => ({ grant: { ...revoked, status: "active", revoked_at: null, grant_revision: "r2" } }) },
    });
    await openGrant("github");
    await userEvent.click(screen.getByRole("button", { name: "Restore Grant" }));
    const review = await screen.findByRole("dialog");
    expect(review).toHaveTextContent("https://mcp.example.com/mcp");
    const rules = within(review).getByRole("list", { name: "Saved rules" });
    expect(rules).toHaveTextContent(/allow.*list_repos.*deny.*delete_\*.*for some arguments/i);
    expect(within(review).queryByText(/unsaved edits/)).not.toBeInTheDocument();
    await userEvent.click(within(review).getByRole("button", { name: "Restore Grant" }));
    expect(api.patchGrant).toHaveBeenCalledWith("g1", {
      revoked: false,
      expected_grant_revision: "revoked1",
      expected_service_revision: "s1",
    });
    expect(await screen.findByRole("button", { name: /revoke grant/i })).toBeInTheDocument();
  });

  it("does not pass unsaved edits off as part of it, and needs a new review after 409", async () => {
    let moved = service();
    const { api } = twoGrants({
      services: [moved],
      grants: [revoked],
      api: {
        getService: async () => ({ service: moved }),
        getServicePresets: async () => ({ ...presetsFor(presetTool("list_repos", "read")), service_revision: moved.service_revision }),
        patchGrant: async () => Promise.reject(new ApiError(409, "conflict", "changed")),
      },
    });
    await editGrant("github");
    await edit("list_repos", "deny");
    await userEvent.click(screen.getByRole("button", { name: "Restore Grant" }));
    const review = await screen.findByRole("dialog");
    expect(review).toHaveTextContent(/unsaved edits are not included/);
    expect(within(review).getByRole("list", { name: "Saved rules" })).toHaveTextContent(/allow.*list_repos/i);
    moved = service({ upstream_url: "https://elsewhere.example.com/mcp", service_revision: "s2" });
    await userEvent.click(within(review).getByRole("button", { name: "Restore Grant" }));
    expect(await screen.findByText(/Nothing was saved or restored/)).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: /discard draft and reload/i }));
    await waitFor(() => expect(screen.queryByText(/Nothing was saved or restored/)).not.toBeInTheDocument());
    await userEvent.click(screen.getByRole("button", { name: "Restore Grant" }));
    const again = await screen.findByRole("dialog");
    expect(again).toHaveTextContent("https://elsewhere.example.com/mcp");
    await userEvent.click(within(again).getByRole("button", { name: "Restore Grant" }));
    expect(api.patchGrant).toHaveBeenLastCalledWith(
      "g1",
      expect.objectContaining({ expected_service_revision: "s2" }),
    );
  });

  it("keeps the Restore dialog open on a transient error so the User can retry", async () => {
    let fail = true;
    const { api } = twoGrants({
      grants: [revoked],
      api: {
        patchGrant: async () => {
          if (fail) throw new ApiError(503, "internal_error", "temporary failure");
          return { grant: { ...revoked, status: "active", revoked_at: null, grant_revision: "r2" } };
        },
      },
    });
    await openGrant("github");
    await userEvent.click(screen.getByRole("button", { name: "Restore Grant" }));
    const dialog = await screen.findByRole("dialog", { name: "Restore this Grant?" });
    await userEvent.click(within(dialog).getByRole("button", { name: "Restore Grant" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("temporary failure");
    expect(screen.getAllByText("temporary failure")).toHaveLength(1);

    fail = false;
    await userEvent.click(within(dialog).getByRole("button", { name: "Restore Grant" }));
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    expect(api.patchGrant).toHaveBeenCalledTimes(2);
    expect(await screen.findByRole("button", { name: /revoke grant/i })).toBeInTheDocument();
    expect(screen.queryByText("temporary failure")).not.toBeInTheDocument();
  });

  it("revokes without conditions after dialog confirmation", async () => {
    const { api } = twoGrants({ api: { patchGrant: async () => ({ grant: revoked }) } });
    await openGrant("github");
    await userEvent.click(screen.getByRole("button", { name: /revoke grant/i }));
    expect(api.patchGrant).not.toHaveBeenCalled();
    const dialog = screen.getByRole("dialog", { name: "Revoke Grant?" });
    await userEvent.click(within(dialog).getByRole("button", { name: "Revoke Grant" }));
    expect(api.patchGrant).toHaveBeenCalledWith("g1", { revoked: true }, expect.any(AbortSignal));
  });

  it("keeps the Revoke Grant dialog open on error so the User can retry", async () => {
    let fail = true;
    const { api } = twoGrants({
      api: {
        patchGrant: async () => {
          if (fail) throw new ApiError(500, "internal_error", "temporary failure");
          return { grant: revoked };
        },
      },
    });
    await openGrant("github");
    await userEvent.click(screen.getByRole("button", { name: /revoke grant/i }));
    const dialog = screen.getByRole("dialog", { name: "Revoke Grant?" });
    await userEvent.click(within(dialog).getByRole("button", { name: "Revoke Grant" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("temporary failure");
    expect(screen.getByRole("dialog", { name: "Revoke Grant?" })).toBeInTheDocument();

    fail = false;
    await userEvent.click(within(dialog).getByRole("button", { name: "Revoke Grant" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Revoke Grant?" })).not.toBeInTheDocument());
    expect(api.patchGrant).toHaveBeenCalledTimes(2);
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
    await editGrant("github");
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
    await editGrant("github");
    expect(await screen.findByText(/this Service is disabled/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Read-Only" })).toBeDisabled();
    await edit("list_repos", "deny");
    await userEvent.click(screen.getByRole("button", { name: /save grant/i }));
    expect(await screen.findByText("Grant saved.")).toBeInTheDocument();
  });
});

describe("Grants — uncovered tools and unsaved drafts", () => {
  afterEach(() => vi.restoreAllMocks());

  it("marks Grants with tools no rule covers in the rail and View ledger, and only those", async () => {
    twoGrants({
      grants: [
        grantDto({ unreviewed_tool_count: 2 }),
        grantDto({ id: "g2", service_id: "01SVC2", service_slug: "linear", status: "expired", unreviewed_tool_count: 0 }),
        grantDto({ id: "g3", agent_slug: "someone", direction: "outgoing", manageable: false }),
      ],
    });
    const row = await screen.findByRole("button", { name: /claude-laptop → personal\/github/ });
    expect(row).toHaveTextContent(/2 unreviewed/);
    expect(screen.getAllByText(/unreviewed/)).toHaveLength(1);
    expect(screen.getByText(/2 tools without a rule · last synced 3/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /claude-laptop → personal\/linear/ })).toHaveTextContent("expired");
  });

  it("offers no actions on a Grant the User may not manage", async () => {
    twoGrants({ grants: [grantDto({ manageable: false })] });
    await openGrant("github");
    expect(screen.getByText(/only they can change it/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Edit" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /revoke grant/i })).not.toBeInTheDocument();
  });

  it("asks before another selection or link discards a draft", async () => {
    twoGrants();
    await editGrant("github");
    await edit("list_repos", "allow");

    // Switching Grants asks in a ConfirmDialog; Cancel keeps the draft intact.
    await openGrant("linear");
    const dlg1 = await screen.findByRole("dialog", { name: /discard your unsaved grant changes/i });
    await userEvent.click(within(dlg1).getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("heading", { name: /Claude laptop → GitHub/ })).toBeInTheDocument();
    expect(isPressed("list_repos", "allow")).toBe(true);

    // Clicking a link also asks in a ConfirmDialog; Cancel stays on the draft.
    await userEvent.click(screen.getByRole("link", { name: "Agents" }));
    const dlg2 = await screen.findByRole("dialog", { name: /discard your unsaved grant changes/i });
    await userEvent.click(within(dlg2).getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("heading", { name: /Claude laptop → GitHub/ })).toBeInTheDocument();
    expect(isPressed("list_repos", "allow")).toBe(true);

    // Confirming discards the draft and switches cleanly without prompting again on a clean form.
    await openGrant("linear");
    const dlg3 = await screen.findByRole("dialog", { name: /discard your unsaved grant changes/i });
    await userEvent.click(within(dlg3).getByRole("button", { name: "Discard changes" }));
    expect(await screen.findByRole("heading", { name: /Claude laptop → Linear/ })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Edit" }));
    expect(isPressed("list_repos", "allow")).toBe(false);
    await openGrant("github");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("groups Grants by Agent or Vault and supports searching without discarding View flow", async () => {
    twoGrants();
    expect(await screen.findByText("Claude laptop")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "By Vault" }));
    expect(screen.getByText("personal")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Search grants"), "linear");
    expect(screen.getByRole("button", { name: /claude-laptop → personal\/linear/ })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /claude-laptop → personal\/github/ })).not.toBeInTheDocument();
  });

  it("ignores Escape in left-rail search during inline Edit, and exits cleanly on Escape inside the editor", async () => {
    twoGrants();
    await editGrant("github");
    const search = screen.getByLabelText("Search grants");
    await userEvent.click(search);
    await userEvent.keyboard("{Escape}");
    expect(screen.getByRole("button", { name: /save grant/i })).toBeInTheDocument();

    await userEvent.click(screen.getByLabelText("Unknown tool action"));
    await userEvent.keyboard("{Escape}");
    expect(screen.queryByRole("button", { name: /save grant/i })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Edit" })).toBeInTheDocument();
  });
});

describe("Grants — choosing a Service", () => {
  const open = (route: string, listServices: (vaultId: string) => Promise<{ services: ServiceDto[] }>) =>
    renderWithApi(
      <GrantsPage />,
      stubApi({
        listAgents: async () => ({ agents: [mine] }),
        listVaults: async () => ({ vaults: [vault(), vault({ id: "v-work", slug: "work", display_name: "Work" })] }),
        listServices,
        listGrants: async () => ({ grants: [] }),
        directory: async () => ({ users: [], agents: [] }),
      }),
      route,
    );

  it("names a Vault that fails to load and offers the Services of the others", async () => {
    open("/grants", async (id) => {
      if (id === "v-work") throw new Error("down");
      return { services: [service()] };
    });
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load the Services of Work");
    await userEvent.click(screen.getByRole("button", { name: /new grant/i }));
    expect(screen.getByRole("option", { name: "GitHub" })).toBeInTheDocument();
  });

  it("starts with the Agent and Service named in the URL", async () => {
    open("/grants?agent_id=01MINE&service_id=01SVC", async (id) => ({
      services: id === "v-work" ? [] : [service()],
    }));
    await screen.findByRole("option", { name: "GitHub" });
    expect(screen.getByLabelText("Agent")).toHaveValue("01MINE");
    expect(screen.getByLabelText("Service")).toHaveValue("01SVC");
  });

  it("refuses to create a Grant for an unlisted Agent ID from the URL when the directory is unavailable", async () => {
    const api = stubApi({
      listAgents: async () => ({ agents: [mine] }),
      listVaults: async () => ({ vaults: [vault()] }),
      listServices: async () => ({ services: [service()] }),
      listGrants: async () => ({ grants: [] }),
      directory: async () => {
        throw new Error("directory unavailable");
      },
      createGrant: async (b: CreateGrantRequest) => ({ grant: grantFor(b) }),
    });
    renderWithApi(<GrantsPage />, api, "/grants?agent_id=01UNLISTED&service_id=01SVC");
    await screen.findByRole("option", { name: "GitHub" });
    expect(screen.getByLabelText("Agent")).toHaveValue("");
    expect(screen.getByLabelText("Service")).toHaveValue("01SVC");
    expect(screen.queryByRole("button", { name: /create grant/i })).not.toBeInTheDocument();
    expect(screen.getByText(/Select an Agent and a Service above/i)).toBeInTheDocument();
  });

  it("displays the /proxy/ path for HTTP Services and hides endpoint paths for Services without one", async () => {
    const httpSvc = service({
      id: "01HTTP",
      slug: "google",
      display_name: "Google Personal",
      service_kind: "http_upstream",
      mcp_endpoint_path: "/mcp/personal/google",
      discovered_tools: [],
    });
    const secretSvc = service({
      id: "01SEC",
      slug: "portal-login",
      display_name: "Portal Login",
      service_kind: "generic_secret",
      mcp_endpoint_path: "/mcp/personal/portal-login",
      discovered_tools: [],
    });
    const httpGrant = grantDto({
      id: "g-http",
      agent_id: mine.id,
      agent_slug: mine.slug,
      service_id: httpSvc.id,
      service_slug: httpSvc.slug,
      mcp_endpoint_path: "/proxy/personal/google",
    });
    const secretGrant = grantDto({
      id: "g-sec",
      agent_id: mine.id,
      agent_slug: mine.slug,
      service_id: secretSvc.id,
      service_slug: secretSvc.slug,
      mcp_endpoint_path: "",
    });
    const api = stubApi({
      listAgents: async () => ({ agents: [mine] }),
      listVaults: async () => ({ vaults: [vault()] }),
      listServices: async () => ({ services: [httpSvc, secretSvc] }),
      listGrants: async () => ({ grants: [httpGrant, secretGrant] }),
      directory: async () => ({ users: [], agents: [] }),
      getServicePresets: async () => presetsFor(),
      previewPolicy: async (_id: string, b: PolicyPreviewRequest) =>
        fakePreview([], httpGrant, b.unknown_tool_action ?? "deny", b.rules),
    });
    renderWithApi(<GrantsPage />, api, "/grants");

    const httpDetail = await screen.findByLabelText("Grant claude-laptop to personal/google");
    expect(within(httpDetail).getByText("/proxy/personal/google/")).toBeInTheDocument();
    expect(within(httpDetail).queryByText("/mcp/personal/google")).not.toBeInTheDocument();

    await userEvent.click(within(httpDetail).getByRole("button", { name: /^edit$/i }));
    const editPane = await screen.findByLabelText("Edit Grant claude-laptop to google");
    expect(within(editPane).getByText("/proxy/personal/google/")).toBeInTheDocument();
    expect(within(editPane).queryByText("/mcp/personal/google")).not.toBeInTheDocument();
    await userEvent.click(within(editPane).getByRole("button", { name: /^cancel$/i }));

    await userEvent.click(screen.getByRole("button", { name: /claude-laptop → personal\/portal-login/ }));
    const secDetail = await screen.findByLabelText("Grant claude-laptop to personal/portal-login");
    expect(within(secDetail).queryByText(/\/mcp\/personal\/portal-login/)).not.toBeInTheDocument();
    expect(within(secDetail).queryByText(/\/proxy\//)).not.toBeInTheDocument();
  });
});

describe("Agents — MITM proxy CA download", () => {
  it("downloads the MITM CA cert from the Agents page and explains a 404 disabled proxy", async () => {
    const api = stubApi({
      listAgents: async () => ({ agents: [mine] }),
      downloadCaCert: async () => {
        throw new ApiError(404, "not_found", "Not found");
      },
    });
    renderWithApi(<AgentsPage />, api);
    await userEvent.click(await screen.findByRole("button", { name: /download mitm ca cert/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/--proxy-bind/);
  });
});

describe("Grants — destructive-tool preset mode and curated Service presets", () => {
  it("refetches presets with destructive=ask and stages routine destructiveHint edits at ask", async () => {
    const slackSvc = service({
      id: "01SLACK",
      slug: "slack",
      display_name: "Slack",
      mcp_endpoint_path: "/mcp/personal/slack",
      discovered_tools: [
        { name: "slack_read_channel", capability: "slack_read_channel", callable: true, description: "Read channel" },
        { name: "slack_update_canvas", capability: "slack_update_canvas", callable: true, description: "Update canvas" },
        { name: "slack_delete_message", capability: "slack_delete_message", callable: true, description: "Delete message" },
      ],
    });
    const presetsByMode = (destructive: "deny" | "ask") =>
      presetsFor(
        presetTool("slack_read_channel", "read"),
        presetTool("slack_update_canvas", "destructive", {
          effects: {
            read_only: "deny",
            read_ask: destructive,
            ask_all: "ask",
            github: destructive,
            slack: "ask",
            google_workspace: destructive,
            todoist: destructive,
          },
        }),
        presetTool("slack_delete_message", "destructive", {
          effects: {
            read_only: "deny",
            read_ask: destructive,
            ask_all: "ask",
            github: destructive,
            slack: destructive,
            google_workspace: destructive,
            todoist: destructive,
          },
        }),
      );

    const api = stubApi({
      listAgents: async () => ({ agents: [mine] }),
      listVaults: async () => ({ vaults: [vault()] }),
      listServices: async () => ({ services: [slackSvc] }),
      listGrants: async () => ({ grants: [] }),
      directory: async () => ({ users: [], agents: [] }),
      getServicePresets: async (_id: string, q?: { destructive?: "deny" | "ask" }) =>
        presetsByMode(q?.destructive ?? "deny"),
      previewPolicy: async (_id: string, b: PolicyPreviewRequest) =>
        fakePreview(slackSvc.discovered_tools, null, b.unknown_tool_action ?? "deny", b.rules),
      createGrant: async (b: CreateGrantRequest) => ({ grant: grantFor(b) }),
    });
    renderWithApi(<GrantsPage />, api, "/grants");

    await userEvent.click(await screen.findByRole("button", { name: /new grant/i }));
    await userEvent.selectOptions(await screen.findByLabelText("Agent"), "01MINE");
    await userEvent.selectOptions(screen.getByLabelText("Service"), "01SLACK");

    await userEvent.click(await screen.findByRole("button", { name: "Read + Ask-to-Act" }));
    const destructiveSelect = screen.getByLabelText("Destructive tools");
    expect(destructiveSelect).toHaveValue("deny");

    await userEvent.selectOptions(destructiveSelect, "ask");
    await waitFor(() =>
      expect(api.getServicePresets).toHaveBeenCalledWith("01SLACK", { destructive: "ask" }),
    );
    const replaceBtn = screen.getByRole("button", { name: "Replace discovered tool rules with preset" });
    await waitFor(() => expect(replaceBtn).toBeEnabled());
    await userEvent.click(replaceBtn);

    expect(await screen.findByText(/^Read \+ Ask-to-Act staged: 1 allow, 2 ask, 0 deny/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /create grant/i }));
    const confirm = await screen.findByRole("dialog");
    await userEvent.click(within(confirm).getByRole("button", { name: /create grant/i }));

    await waitFor(() =>
      expect(api.createGrant).toHaveBeenCalledWith(
        expect.objectContaining({
          unknown_tool_action: "deny",
          rules: [
            { capability: "slack_read_channel", effect: "allow" },
            { capability: "slack_update_canvas", effect: "ask" },
            { capability: "slack_delete_message", effect: "ask" },
          ],
        }),
      ),
    );
  });
});
