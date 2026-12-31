import { describe, expect, it } from "vitest";
import { Route, Routes } from "react-router-dom";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { grantDto, renderWithApi, ruleDto, service, stubApi, vault } from "@/test/utils";
import type { AgentDto, PatchAgentRequest } from "@/lib/types";
import { AgentsPage, GrantsPage } from "./AgentsPage";

function agent(over: Partial<AgentDto> = {}): AgentDto {
  return {
    id: "01AG1",
    owner_user_id: "01USER",
    slug: "ops-assistant",
    display_name: "Ops Assistant",
    description: "Handles routine checks.",
    disabled_at: null,
    tokens: [
      {
        id: "01TOK1",
        label: "workstation",
        token_prefix: "qSMmpK149NmJ",
        expires_at: null,
        revoked_at: null,
        last_used_at: null,
        created_at: 1_700_000_000_000,
      },
    ],
    created_at: 1_700_000_000_000,
    ...over,
  };
}

describe("AgentsPage — 2-pane Identities workbench", () => {
  it("lists Agents in the left rail, filters by search, and shows tokens and Grants in the detail pane", async () => {
    const a1 = agent();
    const a2 = agent({
      id: "01AG2",
      slug: "build-bot",
      display_name: "Build Bot",
      description: "CI worker.",
      tokens: [],
    });
    const g1 = grantDto({
      id: "g1",
      agent_id: a1.id,
      agent_slug: a1.slug,
      service_id: "01SVC",
      vault_slug: "personal",
      service_slug: "github",
      rules: [ruleDto("r1", "list_repos", "allow")],
    });
    const api = stubApi({
      listAgents: async () => ({ agents: [a1, a2] }),
      listGrants: async () => ({ grants: [g1] }),
    });

    renderWithApi(<AgentsPage />, api, "/agents");

    const list = await screen.findByRole("list", { name: "Agents" });
    expect(within(list).getByRole("button", { name: /Ops Assistant/ })).toHaveAttribute("aria-current", "true");
    const detail = screen.getByLabelText("Agent Ops Assistant");
    expect(within(detail).getByText("qSMmpK149NmJ…")).toBeInTheDocument();
    expect(within(detail).getByText("personal/github")).toBeInTheDocument();
    expect(within(detail).getByRole("link", { name: /edit grant/i })).toHaveAttribute(
      "href",
      "/grants?agent_id=01AG1&service_id=01SVC",
    );
    expect(within(detail).getByRole("link", { name: /add grant/i })).toHaveAttribute(
      "href",
      "/grants?agent_id=01AG1",
    );

    // Selecting another Agent switches the inspector.
    await userEvent.click(within(list).getByRole("button", { name: /Build Bot/ }));
    const buildDetail = screen.getByLabelText("Agent Build Bot");
    expect(within(buildDetail).getByText(/no tokens minted yet/i)).toBeInTheDocument();
    expect(within(buildDetail).getByText(/no grants yet/i)).toBeInTheDocument();

    // Search filters the rail and offers Clear search on zero matches.
    const search = screen.getByLabelText("Search agents");
    await userEvent.type(search, "nonexistent");
    expect(screen.getByText(/no agents match/i)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Clear search" }));
    expect(within(screen.getByRole("list", { name: "Agents" })).getAllByRole("listitem")).toHaveLength(2);
  });

  it("edits display name, description, and disabled status inline via PATCH /agents/:id without discarding on search Escape", async () => {
    let current = agent();
    const api = stubApi({
      listAgents: async () => ({ agents: [current] }),
      listGrants: async () => ({ grants: [] }),
      patchAgent: async (_id: string, body: PatchAgentRequest) => {
        current = {
          ...current,
          display_name: body.display_name ?? current.display_name,
          description: body.description ?? current.description,
          disabled_at: body.disabled === undefined ? current.disabled_at : body.disabled ? 1_700_000_001_000 : null,
        };
        return { agent: current };
      },
    });

    renderWithApi(<AgentsPage />, api, "/agents");
    await userEvent.click(await screen.findByRole("button", { name: "Edit Ops Assistant" }));

    const form = screen.getByLabelText("Edit Ops Assistant");
    const nameInput = within(form).getByLabelText("Display name");
    await userEvent.clear(nameInput);
    await userEvent.type(nameInput, "Ops Bot Prime");

    // Pressing Escape inside the search box must NOT discard the inline edit draft.
    const search = screen.getByLabelText("Search agents");
    await userEvent.click(search);
    await userEvent.keyboard("{Escape}");
    expect(screen.getByLabelText("Edit Ops Assistant")).toBeInTheDocument();

    const descInput = within(form).getByLabelText("Description");
    expect(descInput.tagName).toBe("TEXTAREA");
    await userEvent.clear(descInput);
    await userEvent.type(descInput, "Paused for audit.");
    await userEvent.selectOptions(within(form).getByLabelText("Status"), "disabled");
    expect(within(form).getByText(/immediately rejects this agent’s tokens/i)).toBeInTheDocument();

    await userEvent.click(within(form).getByRole("button", { name: "Save changes" }));
    await waitFor(() =>
      expect(api.patchAgent).toHaveBeenCalledWith(
        "01AG1",
        { display_name: "Ops Bot Prime", description: "Paused for audit.", disabled: true },
        expect.any(AbortSignal),
      ),
    );

    const updated = await screen.findByLabelText("Agent Ops Bot Prime");
    expect(within(updated).getByText("Paused for audit.")).toBeInTheDocument();
    expect(within(updated).getByText("This Agent is disabled")).toBeInTheDocument();
  });

  it("closes inline Edit without calling patchAgent when nothing changed", async () => {
    const api = stubApi({
      listAgents: async () => ({ agents: [agent()] }),
      listGrants: async () => ({ grants: [] }),
      patchAgent: async () => ({ agent: agent() }),
    });
    renderWithApi(<AgentsPage />, api, "/agents");
    await userEvent.click(await screen.findByRole("button", { name: "Edit Ops Assistant" }));
    await userEvent.click(screen.getByRole("button", { name: "Save changes" }));
    expect(api.patchAgent).not.toHaveBeenCalled();
    expect(screen.getByLabelText("Agent Ops Assistant")).toBeInTheDocument();
  });

  it("confirms token revocation and Agent deletion in dialogs instead of window.confirm", async () => {
    let list = [agent()];
    const api = stubApi({
      listAgents: async () => ({ agents: list }),
      listGrants: async () => ({ grants: [] }),
      revokeToken: async () => {
        list = [agent({ tokens: [{ ...agent().tokens[0]!, revoked_at: 1_700_000_002_000 }] })];
      },
      deleteAgent: async (id: string) => {
        list = list.filter((x) => x.id !== id);
      },
    });
    renderWithApi(<AgentsPage />, api, "/agents");

    await userEvent.click(await screen.findByRole("button", { name: "Revoke workstation" }));
    expect(api.revokeToken).not.toHaveBeenCalled();
    const revokeDlg = screen.getByRole("dialog", { name: "Revoke token “workstation”?" });
    await userEvent.click(within(revokeDlg).getByRole("button", { name: "Revoke token" }));
    expect(api.revokeToken).toHaveBeenCalledWith("01AG1", "01TOK1", expect.any(AbortSignal));
    expect(await screen.findByText("Revoked")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Delete Ops Assistant" }));
    expect(api.deleteAgent).not.toHaveBeenCalled();
    const deleteDlg = screen.getByRole("dialog", { name: "Delete Ops Assistant?" });
    await userEvent.click(within(deleteDlg).getByRole("button", { name: "Delete Agent" }));
    expect(api.deleteAgent).toHaveBeenCalledWith("01AG1", expect.any(AbortSignal));
    expect(await screen.findByText("No Agents yet")).toBeInTheDocument();
  });

  it("navigates from Edit Grant link straight to the matching Agent and Service in Grants", async () => {
    const a1 = agent();
    const g1 = grantDto({
      id: "g1",
      agent_id: a1.id,
      agent_slug: a1.slug,
      service_id: "01SVC",
      vault_slug: "personal",
      service_slug: "github",
    });
    const api = stubApi({
      listAgents: async () => ({ agents: [a1] }),
      listVaults: async () => ({ vaults: [vault()] }),
      listServices: async () => ({ services: [service()] }),
      listGrants: async () => ({ grants: [g1] }),
      directory: async () => ({ users: [], agents: [] }),
      getServicePresets: async () => ({
        service_revision: "s1",
        tools: [],
      }),
    });

    renderWithApi(
      <Routes>
        <Route path="/agents" element={<AgentsPage />} />
        <Route path="/grants" element={<GrantsPage />} />
      </Routes>,
      api,
      "/agents",
    );
    await userEvent.click(await screen.findByRole("link", { name: /edit grant/i }));
    const grantDetail = await screen.findByLabelText("Grant ops-assistant to personal/github");
    expect(within(grantDetail).getByRole("heading", { name: /Ops Assistant → GitHub/ })).toBeInTheDocument();
    await userEvent.click(within(grantDetail).getByRole("button", { name: "Edit" }));
    expect(await screen.findByRole("button", { name: /save grant/i })).toBeInTheDocument();
  });

  it("redirects legacy /agents?tab=policies links to /grants preserving query params", async () => {
    const a1 = agent();
    const api = stubApi({
      listAgents: async () => ({ agents: [a1] }),
      listVaults: async () => ({ vaults: [vault()] }),
      listServices: async () => ({ services: [service()] }),
      listGrants: async () => ({ grants: [] }),
      directory: async () => ({ users: [], agents: [] }),
      getServicePresets: async () => ({ service_revision: "s1", tools: [] }),
    });

    renderWithApi(
      <Routes>
        <Route path="/agents" element={<AgentsPage />} />
        <Route path="/grants" element={<GrantsPage />} />
      </Routes>,
      api,
      "/agents?tab=policies&agent_id=01AG1&service_id=01SVC",
    );
    expect(await screen.findByRole("heading", { name: "Grants" })).toBeInTheDocument();
    expect(await screen.findByLabelText("Agent")).toHaveValue("01AG1");
    expect(screen.getByLabelText("Service")).toHaveValue("01SVC");
  });

  it("omits grant counts and denial copy when listGrants fails, and reloads on Retry", async () => {
    let failGrants = true;
    const a1 = agent();
    const g1 = grantDto({
      id: "g1",
      agent_id: a1.id,
      agent_slug: a1.slug,
      service_id: "01SVC",
      vault_slug: "personal",
      service_slug: "github",
    });
    const api = stubApi({
      listAgents: async () => ({ agents: [a1] }),
      listGrants: async () => {
        if (failGrants) throw new Error("temporary outage");
        return { grants: [g1] };
      },
    });

    renderWithApi(<AgentsPage />, api, "/agents");
    const list = await screen.findByRole("list", { name: "Agents" });
    expect(within(list).getByRole("button", { name: /Ops Assistant/ })).not.toHaveTextContent(/0 grants/i);
    const detail = screen.getByLabelText("Agent Ops Assistant");
    expect(within(detail).getByText(/could not load grants/i)).toBeInTheDocument();
    expect(within(detail).queryByText(/no grants yet|refuses all calls/i)).not.toBeInTheDocument();

    failGrants = false;
    await userEvent.click(within(detail).getByRole("button", { name: "Retry" }));
    expect(await within(detail).findByText("personal/github")).toBeInTheDocument();
    expect(within(list).getByRole("button", { name: /Ops Assistant/ })).toHaveTextContent(/1 grant/i);
  });

  it("clears an excluding search filter after creating or renaming an Agent so the target Agent opens", async () => {
    let current = agent({ id: "01AG1", slug: "ops", display_name: "Ops Assistant", description: "Checks." });
    const created = agent({ id: "01AG2", slug: "builder", display_name: "Builder", description: "Builds.", tokens: [] });
    const api = stubApi({
      listAgents: async () => ({ agents: [current, created].filter((x) => x.id === current.id || createdAdded) }),
      listGrants: async () => ({ grants: [] }),
      createAgent: async () => {
        createdAdded = true;
        return { agent: created };
      },
      patchAgent: async (_id: string, body: PatchAgentRequest) => {
        current = { ...current, display_name: body.display_name ?? current.display_name };
        return { agent: current };
      },
    });
    let createdAdded = false;

    renderWithApi(<AgentsPage />, api, "/agents");
    await screen.findByLabelText("Agent Ops Assistant");

    // Filter to "Assistant", then create "Builder" (which does not match "Assistant").
    const search = screen.getByLabelText("Search agents");
    await userEvent.type(search, "Assistant");
    await userEvent.click(screen.getByRole("button", { name: /new agent/i }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    const pane = screen.getByRole("region", { name: "New Agent" });
    await userEvent.type(within(pane).getByLabelText("Display name"), "Builder");
    await userEvent.click(within(pane).getByRole("button", { name: "Create Agent" }));

    expect(await screen.findByLabelText("Agent Builder")).toBeInTheDocument();
    expect(search).toHaveValue("");

    // Now filter by "Assistant", edit Ops Assistant -> "Platform Worker" (excluded by "Assistant").
    await userEvent.type(search, "Assistant");
    await userEvent.click(screen.getByRole("button", { name: "Edit Ops Assistant" }));
    const editPane = screen.getByLabelText("Edit Ops Assistant");
    const nameInput = within(editPane).getByLabelText("Display name");
    await userEvent.clear(nameInput);
    await userEvent.type(nameInput, "Platform Worker");
    await userEvent.click(within(editPane).getByRole("button", { name: "Save changes" }));

    expect(await screen.findByLabelText("Agent Platform Worker")).toBeInTheDocument();
    expect(search).toHaveValue("");
  });
});
