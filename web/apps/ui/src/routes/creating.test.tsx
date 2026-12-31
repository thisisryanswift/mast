import type { ReactElement } from "react";
import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Route, Routes } from "react-router-dom";
import { bundle, renderWithApi, service, stubApi, vault } from "@/test/utils";
import { AgentsPage } from "./agents/AgentsPage";
import { BundlesPage } from "./bundles/BundlesPage";
import { ServicesPage } from "./services/ServicesPage";
import { VaultsPage } from "./vaults/VaultsPage";

type Impl = Parameters<typeof stubApi>[0];

const lists: Impl = {
  listVaults: async () => ({ vaults: [vault()] }),
  listServices: async () => ({ services: [service()] }),
  listBundles: async () => ({ bundles: [bundle()] }),
  listAgents: async () => ({ agents: [agent] }),
};
const agent = {
  id: "01AGENT",
  owner_user_id: "01USER",
  slug: "bot",
  display_name: "Bot",
  description: "",
  tokens: [],
  disabled_at: null,
  created_at: 1_700_000_000_000,
};

/** Every dialog that names something new, and the request it ends in. */
const DIALOGS: { page: ReactElement; route?: string; open: string; dialog: string; submit: string; call: keyof Impl; more?: () => Promise<void> }[] = [
  { page: <VaultsPage />, open: "Create Vault", dialog: "Create Vault", submit: "Create Vault", call: "createVault" },
  {
    page: <BundlesPage />,
    open: "New Bundle",
    dialog: "New Bundle",
    submit: "Create Bundle",
    call: "createBundle",
    more: () => userEvent.click(screen.getByRole("checkbox", { name: "Include GitHub" })),
  },
  {
    page: (
      <Routes>
        <Route path="/vaults/:slug/services" element={<ServicesPage />} />
      </Routes>
    ),
    route: "/vaults/personal/services",
    open: "Add Service",
    dialog: "Add Service",
    submit: "Save & Connect OAuth 2.1",
    call: "createService",
    more: () => userEvent.type(screen.getByLabelText("Upstream MCP URL"), "https://mcp.example.com/mcp"),
  },
];

describe.each(DIALOGS)("$dialog", ({ page, route, open, dialog: title, submit, call, more }) => {
  const start = (impl: Impl = {}) => {
    const api = stubApi({ ...lists, ...impl });
    renderWithApi(page, api, route);
    return api;
  };
  const show = async () => {
    // The page's button; the inline pane may have one of the same name.
    const button = await screen.findByRole("button", { name: open });
    await waitFor(() => expect(button).toBeEnabled());
    await userEvent.click(button);
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    return within(await screen.findByRole("region", { name: title }));
  };

  it("derives the slug from the name until it is edited, and starts over when reopened", async () => {
    start();
    let dialog = await show();
    await userEvent.type(dialog.getByLabelText("Display name"), "My First");
    expect(dialog.getByLabelText("Slug")).toHaveValue("my-first");
    await userEvent.clear(dialog.getByLabelText("Slug"));
    await userEvent.type(dialog.getByLabelText("Slug"), "mine");
    await userEvent.type(dialog.getByLabelText("Display name"), " Again");
    expect(dialog.getByLabelText("Slug")).toHaveValue("mine");
    await userEvent.click(dialog.getByRole("button", { name: "Cancel" }));

    dialog = await show();
    expect(dialog.getByLabelText("Display name")).toHaveValue("");
    expect(dialog.getByLabelText("Slug")).toHaveValue("");
    await userEvent.type(dialog.getByLabelText("Display name"), "Second");
    expect(dialog.getByLabelText("Slug")).toHaveValue("second");
  });

  it("keeps what was entered when saving fails, and forgets the error when closed", async () => {
    const api = start({
      [call]: async () => {
        throw new Error("the slug is taken");
      },
    });
    let dialog = await show();
    await userEvent.type(dialog.getByLabelText("Display name"), "Taken");
    await more?.();
    await userEvent.click(dialog.getByRole("button", { name: submit }));
    expect(await dialog.findByText("the slug is taken")).toBeInTheDocument();
    expect(api[call as "createVault"]).toHaveBeenCalledTimes(1);
    expect(dialog.getByLabelText("Slug")).toHaveValue("taken");
    expect(dialog.getByRole("button", { name: submit })).toBeEnabled();
    await userEvent.click(dialog.getByRole("button", { name: "Cancel" }));

    dialog = await show();
    expect(dialog.queryByText("the slug is taken")).not.toBeInTheDocument();
  });
});

describe("Mint token", () => {
  it("shows the token once, and only closes after the User says it was copied", async () => {
    const api = stubApi({
      ...lists,
      mintToken: async () => ({ plaintext_token: "mast_ag_ONCE", token: {} }),
    });
    renderWithApi(<AgentsPage />, api);
    await userEvent.click(await screen.findByRole("button", { name: "Mint token" }));
    const form = within(await screen.findByRole("dialog", { name: "Mint token for Bot" }));
    await userEvent.selectOptions(form.getByLabelText("Expires"), "Never");
    await userEvent.click(form.getByRole("button", { name: "Mint token" }));
    expect(api.mintToken).toHaveBeenCalledWith("01AGENT", { label: "default", expires_at: null });

    const shown = within(await screen.findByRole("dialog", { name: "Copy your Agent token now" }));
    expect(shown.getByLabelText("Plaintext token")).toHaveTextContent("mast_ag_ONCE");
    expect(shown.queryByRole("button", { name: "Close" })).not.toBeInTheDocument();
    expect(shown.getByRole("button", { name: "Done" })).toBeDisabled();
    await userEvent.keyboard("{Escape}");
    expect(shown.getByLabelText("Plaintext token")).toBeInTheDocument();
    await userEvent.click(shown.getByRole("checkbox"));
    await userEvent.click(shown.getByRole("button", { name: "Done" }));
    expect(screen.queryByText("mast_ag_ONCE")).not.toBeInTheDocument();

    // The next token has to be acknowledged too.
    await userEvent.click(screen.getByRole("button", { name: "Mint token" }));
    const again = within(await screen.findByRole("dialog", { name: "Mint token for Bot" }));
    await userEvent.click(again.getByRole("button", { name: "Mint token" }));
    expect(await screen.findByRole("button", { name: "Done" })).toBeDisabled();
  });
});

describe.each([
  { page: <VaultsPage />, what: "Vaults", call: "listVaults", none: { vaults: [] }, empty: "No Vaults yet" },
  { page: <BundlesPage />, what: "Bundles", call: "listBundles", none: { bundles: [] }, empty: "No Bundles yet" },
  { page: <AgentsPage />, what: "Agents", call: "listAgents", none: { agents: [] }, empty: "No Agents yet" },
] as const)("The list of $what", ({ page, what, call, none, empty }) => {
  it("tells loading, failed and empty apart", async () => {
    let answer: (list: unknown) => void = () => undefined;
    const pending = new Promise((resolve) => (answer = resolve));
    const first = renderWithApi(page, stubApi({ ...lists, [call]: () => pending }));
    expect(screen.getByText(`Loading ${what}…`)).toBeInTheDocument();
    expect(screen.queryByText(empty)).not.toBeInTheDocument();
    answer(none);
    expect(await screen.findByText(empty)).toBeInTheDocument();
    expect(screen.queryByText(`Loading ${what}…`)).not.toBeInTheDocument();
    first.unmount();

    const failing = () => Promise.reject(new Error("the server is down"));
    renderWithApi(page, stubApi({ ...lists, [call]: failing }));
    expect(await screen.findByText("the server is down")).toBeInTheDocument();
    expect(screen.queryByText(`Loading ${what}…`)).not.toBeInTheDocument();
  });
});
