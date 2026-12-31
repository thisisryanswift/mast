import { describe, expect, it, vi } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { bundle, renderWithApi, service, stubApi, vault } from "@/test/utils";
import type { CreateBundleRequest } from "@/lib/types";
import { BundlesPage, defaultToolPrefix, validateBundleServices } from "./BundlesPage";

const github = service();
const linear = service({ id: "01LIN", slug: "linear", display_name: "Linear", mcp_endpoint_path: "/mcp/personal/linear" });

function setup(extra: Parameters<typeof stubApi>[0] = {}) {
  const api = stubApi({
    listBundles: async () => ({ bundles: [bundle()] }),
    listVaults: async () => ({ vaults: [vault()] }),
    listServices: async () => ({ services: [github, linear] }),
    ...extra,
  });
  renderWithApi(<BundlesPage />, api);
  return api;
}

describe("bundle helpers", () => {
  it("derives a default prefix and rejects duplicate or invalid prefixes", () => {
    expect(defaultToolPrefix("my.github")).toBe("my-github");
    expect(validateBundleServices([])).toMatch(/at least one/);
    expect(validateBundleServices([{ service_id: "a", tool_prefix: "gh" }, { service_id: "b", tool_prefix: "gh" }])).toMatch(/unique/);
    expect(validateBundleServices([{ service_id: "a", tool_prefix: "GH!" }])).toMatch(/Invalid/);
    expect(validateBundleServices([{ service_id: "a", tool_prefix: "gh" }])).toBeNull();
  });
});

describe("BundlesPage", () => {
  it("renders the Bundle index and editorial ledger with /mcp/bundles URL and prefixed Services", async () => {
    const second = bundle({
      id: "01BUNDLE2",
      slug: "team-core",
      display_name: "Team Core",
      mcp_endpoint_path: "/mcp/bundles/team-core",
      services: [{ service_id: "01LIN", vault_slug: "personal", service_slug: "linear", tool_prefix: "lin" }],
    });
    setup({ listBundles: async () => ({ bundles: [bundle(), second] }) });

    const detail = await screen.findByRole("generic", { name: "Bundle Dev tools" });
    expect(within(detail).getByText("/mcp/bundles/dev")).toBeInTheDocument();
    expect(within(detail).getByRole("button", { name: "Copy URL" })).toBeInTheDocument();
    expect(within(detail).getByText("gh__*")).toBeInTheDocument();
    expect(within(detail).getByText("GitHub")).toBeInTheDocument();

    const list = screen.getByRole("list", { name: "Bundles" });
    await userEvent.click(within(list).getByRole("button", { name: /Team Core/ }));

    const next = await screen.findByRole("generic", { name: "Bundle Team Core" });
    expect(within(next).getByText("/mcp/bundles/team-core")).toBeInTheDocument();
    expect(within(next).getByText("lin__*")).toBeInTheDocument();
    expect(within(next).getByText("Linear")).toBeInTheDocument();
  });

  it("creates a Bundle from multiple Services with custom tool prefixes", async () => {
    const api = setup({
      createBundle: async (b: CreateBundleRequest) => ({
        bundle: bundle({ id: "b2", slug: b.slug, display_name: b.display_name, mcp_endpoint_path: `/mcp/bundles/${b.slug}` }),
      }),
    });
    await userEvent.click(await screen.findByRole("button", { name: /new bundle/i }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    const pane = await screen.findByRole("region", { name: "New Bundle" });
    await userEvent.type(within(pane).getByLabelText("Display name"), "Work Stack");
    await userEvent.click(within(pane).getByRole("checkbox", { name: "Include GitHub" }));
    await userEvent.click(within(pane).getByRole("checkbox", { name: "Include Linear" }));
    const prefix = within(pane).getByLabelText("Tool prefix for GitHub");
    expect(prefix).toHaveValue("github");
    await userEvent.clear(prefix);
    await userEvent.type(prefix, "gh");
    await userEvent.click(within(pane).getByRole("button", { name: "Create Bundle" }));

    expect(api.createBundle).toHaveBeenCalledWith(
      {
        slug: "work-stack",
        display_name: "Work Stack",
        services: [
          { service_id: "01SVC", tool_prefix: "gh" },
          { service_id: "01LIN", tool_prefix: "linear" },
        ],
      },
      expect.any(AbortSignal),
    );
    expect(await screen.findByRole("generic", { name: "Bundle Work Stack" })).toBeInTheDocument();
  });

  it("blocks duplicate prefixes client-side", async () => {
    const api = setup({ createBundle: async () => ({ bundle: bundle() }) });
    await userEvent.click(await screen.findByRole("button", { name: /new bundle/i }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    const pane = await screen.findByRole("region", { name: "New Bundle" });
    await userEvent.type(within(pane).getByLabelText("Display name"), "Dup");
    await userEvent.click(within(pane).getByRole("checkbox", { name: "Include GitHub" }));
    await userEvent.click(within(pane).getByRole("checkbox", { name: "Include Linear" }));
    const p = within(pane).getByLabelText("Tool prefix for Linear");
    await userEvent.clear(p);
    await userEvent.type(p, "github");
    await userEvent.click(within(pane).getByRole("button", { name: "Create Bundle" }));

    expect(await within(pane).findByText(/must be unique/)).toBeInTheDocument();
    expect(api.createBundle).not.toHaveBeenCalled();
  });

  it("edits a Bundle inline via PATCH and deletes via DELETE", async () => {
    const api = setup({
      patchBundle: async () => ({ bundle: bundle({ display_name: "Renamed", description: "Updated note" }) }),
      deleteBundle: async () => undefined,
    });
    const detail = await screen.findByRole("generic", { name: "Bundle Dev tools" });
    await userEvent.click(within(detail).getByRole("button", { name: "Edit Dev tools" }));

    const editor = await screen.findByRole("region", { name: "Edit Dev tools" });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(within(editor).getByText("/mcp/bundles/dev")).toBeInTheDocument();
    expect(within(editor).getByRole("checkbox", { name: "Include GitHub" })).toBeChecked();
    const name = within(editor).getByLabelText("Display name");
    await userEvent.clear(name);
    await userEvent.type(name, "Renamed");
    await userEvent.type(within(editor).getByLabelText("Description"), "Updated note");
    await userEvent.click(within(editor).getByRole("button", { name: /save changes/i }));

    expect(api.patchBundle).toHaveBeenCalledWith(
      "01BUNDLE",
      {
        display_name: "Renamed",
        description: "Updated note",
        services: [{ service_id: "01SVC", tool_prefix: "gh" }],
      },
      expect.any(AbortSignal),
    );

    const renamed = await screen.findByRole("generic", { name: "Bundle Renamed" });
    await userEvent.click(within(renamed).getByRole("button", { name: "Delete Renamed" }));
    await userEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Delete Bundle" }));
    expect(api.deleteBundle).toHaveBeenCalledWith("01BUNDLE", expect.any(AbortSignal));
    await waitFor(() => expect(screen.queryByRole("generic", { name: "Bundle Renamed" })).not.toBeInTheDocument());
  });

  it("exits inline edit without saving when switching to another Bundle in the index", async () => {
    const patchBundle = vi.fn();
    const second = bundle({
      id: "01BUNDLE2",
      slug: "ops",
      display_name: "Ops Stack",
      mcp_endpoint_path: "/mcp/bundles/ops",
    });
    setup({ listBundles: async () => ({ bundles: [bundle(), second] }), patchBundle });

    await userEvent.click(await screen.findByRole("button", { name: "Edit Dev tools" }));
    const editor = await screen.findByRole("region", { name: "Edit Dev tools" });
    await userEvent.type(within(editor).getByLabelText("Display name"), " draft");

    const list = screen.getByRole("list", { name: "Bundles" });
    await userEvent.click(within(list).getByRole("button", { name: /Ops Stack/ }));

    expect(screen.queryByRole("region", { name: "Edit Dev tools" })).not.toBeInTheDocument();
    expect(await screen.findByRole("generic", { name: "Bundle Ops Stack" })).toBeInTheDocument();
    expect(patchBundle).not.toHaveBeenCalled();
  });
});
