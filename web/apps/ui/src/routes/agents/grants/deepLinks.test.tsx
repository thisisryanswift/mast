import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import { fakePreview, grantDto, presetsFor, renderWithApi, service, stubApi, vault } from "@/test/utils";
import type { AgentDto, GrantDto, PolicyPreviewRequest } from "@/lib/types";
import { GrantsPage } from "../GrantsPage";

const agent = (id: string, slug: string): AgentDto => ({
  id,
  owner_user_id: "01USER",
  slug,
  display_name: slug,
  description: "",
  disabled_at: null,
  tokens: [],
  created_at: 0,
});

const grant = (id: string, agentId: string, agentSlug: string): GrantDto =>
  grantDto({ id, agent_id: agentId, agent_slug: agentSlug, service_id: "01SVC", direction: "self" });

const inbound = grantDto({
  id: "g-in",
  agent_id: "01ONE",
  agent_slug: "one",
  service_id: "01OTHER",
  owner_username: "admin",
  direction: "inbound",
  manageable: false,
});

function open(search: string, grants: GrantDto[]) {
  const api = stubApi({
    listAgents: async () => ({ agents: [agent("01ONE", "one"), agent("01TWO", "two"), agent("01NEW", "new")] }),
    listVaults: async () => ({ vaults: [vault()] }),
    listServices: async () => ({ services: [service()] }),
    listGrants: async () => ({ grants }),
    directory: async () => ({ users: [], agents: [] }),
    getServicePresets: async () => presetsFor(),
    previewPolicy: async (_id: string, b: PolicyPreviewRequest) =>
      fakePreview(service().discovered_tools, null, b.unknown_tool_action ?? "deny", b.rules),
  });
  renderWithApi(<GrantsPage />, api, `/grants${search}`);
}

const both = [grant("g1", "01ONE", "one"), grant("g2", "01TWO", "two")];

describe("Grants — URL deep links", () => {
  it("opens the Grant of the named Agent and Service, not just the Service's first one", async () => {
    open("?agent_id=01TWO&service_id=01SVC", both);
    expect(await screen.findByLabelText(/^Grant two to /)).toBeInTheDocument();
  });

  it("opens a Service's first Grant if only the Service is named", async () => {
    open("?service_id=01SVC", both);
    expect(await screen.findByLabelText(/^Grant one to /)).toBeInTheDocument();
  });

  it.each([
    ["an Agent and Service without a Grant", "?agent_id=01NEW&service_id=01SVC", both, "01NEW", "01SVC"],
    ["an Agent alone, even if it has Grants", "?agent_id=01TWO", both, "01TWO", ""],
    ["a Service without any Grant", "?service_id=01SVC", [], "", "01SVC"],
  ])("starts a new Grant for %s", async (_case, search, grants, agentId, serviceId) => {
    open(search, grants);
    expect(await screen.findByLabelText("Agent")).toHaveValue(agentId);
    expect(screen.getByLabelText("Service")).toHaveValue(serviceId);
  });

  it("opens the first shared Grant if the User has no others", async () => {
    open("", [inbound]);
    expect(await screen.findByLabelText("Inbound grant one from @admin")).toBeInTheDocument();
  });
});
