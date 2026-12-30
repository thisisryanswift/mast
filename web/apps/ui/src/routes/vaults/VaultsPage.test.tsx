import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithApi, service, stubApi, vault } from "@/test/utils";
import { VaultsPage } from "./VaultsPage";
import { PanicLockDialog } from "./PanicLock";
import type { VaultDto } from "@/lib/types";

const auto = vault({ id: "v-auto", slug: "work", display_name: "Work", lock_policy: "auto_unlock", unlocked: true });
const ram = vault({ id: "v-ram", slug: "secrets", display_name: "Secrets", lock_policy: "ram_locked", unlocked: false });

describe("VaultsPage", () => {
  it("renders lock status and lock policy badges per Vault", async () => {
    renderWithApi(<VaultsPage />, stubApi({ listVaults: async () => ({ vaults: [auto, ram] }) }));

    const work = await screen.findByRole("generic", { name: "Vault Work" });
    expect(within(work).getByLabelText("Vault unlocked")).toBeInTheDocument();
    expect(within(work).getByText("Auto-Unlock")).toBeInTheDocument();
    expect(within(work).getByRole("button", { name: /^lock$/i })).toBeInTheDocument();

    const secrets = screen.getByRole("generic", { name: "Vault Secrets" });
    expect(within(secrets).getByLabelText("Vault locked")).toBeInTheDocument();
    expect(within(secrets).getByText("RAM-Locked")).toBeInTheDocument();
    expect(within(secrets).getByRole("button", { name: /recovery kit/i })).toBeDisabled();
  });

  it("locks an unlocked Vault with one tap and reflects the new state", async () => {
    const api = stubApi({
      listVaults: async () => ({ vaults: [auto] }),
      lockVault: async (id: string) => ({ vault: { ...auto, id, unlocked: false } }),
    });
    renderWithApi(<VaultsPage />, api);
    const card = await screen.findByRole("generic", { name: "Vault Work" });
    await userEvent.click(within(card).getByRole("button", { name: /^lock$/i }));

    expect(api.lockVault).toHaveBeenCalledWith("v-auto");
    expect(await within(card).findByLabelText("Vault locked")).toBeInTheDocument();
  });

  it("asks for the master password before unlocking a RAM-Locked Vault", async () => {
    const api = stubApi({
      listVaults: async () => ({ vaults: [ram] }),
      unlockVault: async (id: string): Promise<{ vault: VaultDto }> => ({ vault: { ...ram, id, unlocked: true } }),
    });
    renderWithApi(<VaultsPage />, api);
    const card = await screen.findByRole("generic", { name: "Vault Secrets" });
    await userEvent.click(within(card).getByRole("button", { name: /^unlock$/i }));

    const dialog = await screen.findByRole("dialog", { name: /unlock secrets/i });
    expect(api.unlockVault).not.toHaveBeenCalled();
    await userEvent.type(within(dialog).getByLabelText(/master password/i), "correct horse battery");
    await userEvent.click(within(dialog).getByRole("button", { name: /unlock vault/i }));

    expect(api.unlockVault).toHaveBeenCalledWith("v-ram", "correct horse battery");
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(within(card).getByLabelText("Vault unlocked")).toBeInTheDocument();
  });

  it("Panic Lock confirms, calls the API, reports the count, and refreshes Vaults", async () => {
    let locked = false;
    const api = stubApi({
      listVaults: async () => ({ vaults: [{ ...auto, unlocked: !locked }] }),
      panicLock: async () => {
        locked = true;
        return { locked_vault_ids: ["v-auto"] };
      },
    });
    renderWithApi(
      <>
        <VaultsPage />
        <PanicLockDialog open onClose={() => undefined} />
      </>,
      api,
    );
    await screen.findByRole("generic", { name: "Vault Work" });

    const dialog = await screen.findByRole("dialog", { name: /panic lock/i });
    expect(api.panicLock).not.toHaveBeenCalled();
    await userEvent.click(within(dialog).getByRole("button", { name: /lock everything now/i }));

    expect(api.panicLock).toHaveBeenCalledTimes(1);
    expect(await within(dialog).findByText(/1 Vault locked/)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByLabelText("Vault locked")).toBeInTheDocument());
  });

  it("edits display name and idle auto-lock via PATCH", async () => {
    const api = stubApi({
      listVaults: async () => ({ vaults: [auto] }),
      patchVault: async (_id: string, b: { display_name?: string }) => ({ vault: { ...auto, display_name: b.display_name ?? "", auto_lock_seconds: 900 } }),
    });
    renderWithApi(<VaultsPage />, api);
    const card = await screen.findByRole("generic", { name: "Vault Work" });
    await userEvent.click(within(card).getByRole("button", { name: "Edit Work" }));
    const dialog = await screen.findByRole("dialog", { name: "Edit Work" });
    const name = within(dialog).getByLabelText("Display name");
    await userEvent.clear(name);
    await userEvent.type(name, "Work Stuff");
    await userEvent.type(within(dialog).getByLabelText(/idle auto-lock/i), "15");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save" }));

    expect(api.patchVault).toHaveBeenCalledWith("v-auto", { display_name: "Work Stuff", auto_lock_seconds: 900 });
    expect(await screen.findByRole("generic", { name: "Vault Work Stuff" })).toBeInTheDocument();
  });

  it("deletes a Vault only after typing its slug", async () => {
    const api = stubApi({ listVaults: async () => ({ vaults: [auto, ram] }), deleteVault: async () => undefined });
    renderWithApi(<VaultsPage />, api);
    const card = await screen.findByRole("generic", { name: "Vault Work" });
    await userEvent.click(within(card).getByRole("button", { name: "Delete Work" }));
    const dialog = await screen.findByRole("dialog", { name: /delete work/i });
    const go = within(dialog).getByRole("button", { name: "Delete Vault" });
    expect(go).toBeDisabled();
    await userEvent.type(within(dialog).getByLabelText(/to confirm/i), "work");
    await userEvent.click(go);

    expect(api.deleteVault).toHaveBeenCalledWith("v-auto");
    await waitFor(() => expect(screen.queryByRole("generic", { name: "Vault Work" })).not.toBeInTheDocument());
    expect(screen.getByRole("generic", { name: "Vault Secrets" })).toBeInTheDocument();
  });

  it("Shared Vault cards show role + member count, and hide owner-only actions for non-owners", async () => {
    const shared = vault({ id: "v-team", slug: "team", display_name: "Team", my_role: "member", member_count: 3 });
    const owned = vault({ id: "v-own", slug: "mine", display_name: "Mine", my_role: "owner", member_count: 1 });
    renderWithApi(<VaultsPage />, stubApi({ listVaults: async () => ({ vaults: [shared, owned] }) }));

    const team = await screen.findByRole("generic", { name: "Vault Team" });
    expect(within(team).getByLabelText("Role member")).toBeInTheDocument();
    expect(within(team).getByRole("button", { name: "Members of Team" })).toHaveTextContent("3");
    expect(within(team).queryByRole("button", { name: "Delete Team" })).not.toBeInTheDocument();
    expect(within(team).queryByRole("button", { name: "Edit Team" })).not.toBeInTheDocument();
    expect(within(team).queryByRole("button", { name: /recovery kit/i })).not.toBeInTheDocument();

    const mine = screen.getByRole("generic", { name: "Vault Mine" });
    expect(within(mine).getByLabelText("Role owner")).toBeInTheDocument();
    expect(within(mine).getByRole("button", { name: "Delete Mine" })).toBeInTheDocument();
  });

  it("creates a Vault with the chosen unmatched host policy", async () => {
    const api = stubApi({
      listVaults: async () => ({ vaults: [] }),
      createVault: async (b: { slug: string; display_name: string }) => ({ vault: vault({ id: "v-new", slug: b.slug, display_name: b.display_name }) }),
    });
    renderWithApi(<VaultsPage />, api);
    await userEvent.click(await screen.findByRole("button", { name: /create vault/i }));
    const dialog = await screen.findByRole("dialog", { name: "Create Vault" });
    await userEvent.type(within(dialog).getByLabelText("Display name"), "Scraping");
    const policy = within(dialog).getByLabelText("Unmatched host policy");
    expect(policy).toHaveValue("deny");
    await userEvent.selectOptions(policy, "passthrough");
    await userEvent.click(within(dialog).getByRole("button", { name: "Create Vault" }));

    expect(api.createVault).toHaveBeenCalledWith(expect.objectContaining({ slug: "scraping", unmatched_host_policy: "passthrough" }));
  });

  it("shows explicit Services links on Vault cards and lets Users add an OAuth Service directly from /vaults", async () => {
    const created = service({ id: "svc-1", vault_id: "v-auto", slug: "linear", display_name: "Linear", auth_mode: "oauth21", has_credential: false });
    const api = stubApi({
      listVaults: async () => ({ vaults: [{ ...auto, service_count: 2 }, ram] }),
      createService: async () => ({ service: created }),
      oauthMetadata: async () => ({
        scopes_supported: [],
        configured_scopes: [],
        sensitive_scopes: [],
        configured_scopes_truncated: false,
      }),
    });
    renderWithApi(<VaultsPage />, api);

    const card = await screen.findByRole("generic", { name: "Vault Work" });
    const openServices = within(card).getByRole("link", { name: "Open Work services" });
    expect(openServices).toHaveTextContent("Services(2)");
    expect(openServices).toHaveAttribute("href", "/vaults/work/services?vault_id=v-auto");

    await userEvent.click(screen.getByRole("button", { name: "Add Service" }));
    const dialog = await screen.findByRole("dialog", { name: "Add Service" });
    await userEvent.type(within(dialog).getByLabelText("Display name"), "Linear");
    await userEvent.type(within(dialog).getByLabelText("Upstream MCP URL"), "https://mcp.linear.app/mcp");
    await userEvent.click(within(dialog).getByRole("button", { name: "Save & Connect OAuth 2.1" }));

    expect(api.createService).toHaveBeenCalledWith(
      "v-auto",
      expect.objectContaining({ slug: "linear", auth_mode: "oauth21" }),
      expect.any(AbortSignal),
    );
    expect(await screen.findByRole("dialog", { name: /connect oauth 2\.1 — linear/i })).toBeInTheDocument();
    expect(within(card).getByRole("link", { name: "Open Work services" })).toHaveTextContent("Services(3)");
  });
});
