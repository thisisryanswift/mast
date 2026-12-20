import { describe, expect, it } from "vitest";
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
  it("lists Bundles with their /mcp/bundles URL and prefixed Services", async () => {
    setup();
    const card = await screen.findByRole("generic", { name: "Bundle Dev tools" });
    expect(within(card).getByText("/mcp/bundles/dev")).toBeInTheDocument();
    expect(within(card).getByRole("button", { name: "Copy URL" })).toBeInTheDocument();
    expect(within(card).getByText("gh__*")).toBeInTheDocument();
  });

  it("creates a Bundle from multiple Services with custom tool prefixes", async () => {
    const api = setup({
      createBundle: async (b: CreateBundleRequest) => ({ bundle: bundle({ id: "b2", slug: b.slug, display_name: b.display_name, mcp_endpoint_path: `/mcp/bundles/${b.slug}` }) }),
    });
    await userEvent.click(await screen.findByRole("button", { name: /new bundle/i }));
    const dialog = await screen.findByRole("dialog", { name: "New Bundle" });
    await userEvent.type(within(dialog).getByLabelText("Display name"), "Work Stack");
    await userEvent.click(within(dialog).getByRole("checkbox", { name: "Include GitHub" }));
    await userEvent.click(within(dialog).getByRole("checkbox", { name: "Include Linear" }));
    const prefix = within(dialog).getByLabelText("Tool prefix for GitHub");
    expect(prefix).toHaveValue("github");
    await userEvent.clear(prefix);
    await userEvent.type(prefix, "gh");
    await userEvent.click(within(dialog).getByRole("button", { name: "Create Bundle" }));

    expect(api.createBundle).toHaveBeenCalledWith({
      slug: "work-stack",
      display_name: "Work Stack",
      services: [
        { service_id: "01SVC", tool_prefix: "gh" },
        { service_id: "01LIN", tool_prefix: "linear" },
      ],
    });
    expect(await screen.findByRole("generic", { name: "Bundle Work Stack" })).toBeInTheDocument();
  });

  it("blocks duplicate prefixes client-side", async () => {
    const api = setup({ createBundle: async () => ({ bundle: bundle() }) });
    await userEvent.click(await screen.findByRole("button", { name: /new bundle/i }));
    const dialog = await screen.findByRole("dialog", { name: "New Bundle" });
    await userEvent.type(within(dialog).getByLabelText("Display name"), "Dup");
    await userEvent.click(within(dialog).getByRole("checkbox", { name: "Include GitHub" }));
    await userEvent.click(within(dialog).getByRole("checkbox", { name: "Include Linear" }));
    const p = within(dialog).getByLabelText("Tool prefix for Linear");
    await userEvent.clear(p);
    await userEvent.type(p, "github");
    await userEvent.click(within(dialog).getByRole("button", { name: "Create Bundle" }));

    expect(await within(dialog).findByText(/must be unique/)).toBeInTheDocument();
    expect(api.createBundle).not.toHaveBeenCalled();
  });

  it("edits a Bundle via PATCH and deletes via DELETE", async () => {
    const api = setup({
      patchBundle: async () => ({ bundle: bundle({ display_name: "Renamed" }) }),
      deleteBundle: async () => undefined,
    });
    const card = await screen.findByRole("generic", { name: "Bundle Dev tools" });
    await userEvent.click(within(card).getByRole("button", { name: /edit/i }));
    const dialog = await screen.findByRole("dialog", { name: /edit dev tools/i });
    expect(within(dialog).getByLabelText("Slug")).toBeDisabled();
    expect(within(dialog).getByRole("checkbox", { name: "Include GitHub" })).toBeChecked();
    const name = within(dialog).getByLabelText("Display name");
    await userEvent.clear(name);
    await userEvent.type(name, "Renamed");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save Bundle" }));
    expect(api.patchBundle).toHaveBeenCalledWith("01BUNDLE", {
      display_name: "Renamed",
      description: "",
      services: [{ service_id: "01SVC", tool_prefix: "gh" }],
    });

    const renamed = await screen.findByRole("generic", { name: "Bundle Renamed" });
    await userEvent.click(within(renamed).getByRole("button", { name: "Delete Renamed" }));
    await userEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Delete Bundle" }));
    expect(api.deleteBundle).toHaveBeenCalledWith("01BUNDLE");
    await waitFor(() => expect(screen.queryByRole("generic", { name: "Bundle Renamed" })).not.toBeInTheDocument());
  });
});
