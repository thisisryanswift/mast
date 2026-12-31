import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithApi, stubApi, vault } from "@/test/utils";
import { VaultsPage } from "./VaultsPage";
import { PanicLockDialog } from "./PanicLock";
import { ApiError } from "@/lib/api";
import { emitVaultsChanged } from "@/lib/events";
import type { PatchVaultRequest, VaultDto } from "@/lib/types";

const auto = vault({ id: "v-auto", slug: "work", display_name: "Work", lock_policy: "auto_unlock", unlocked: true });
const ram = vault({ id: "v-ram", slug: "secrets", display_name: "Secrets", lock_policy: "ram_locked", unlocked: false });

describe("VaultsPage", () => {
  it("renders the Vault index and lets Users inspect lock status, policy, and Recovery Kit state per Vault", async () => {
    renderWithApi(<VaultsPage />, stubApi({ listVaults: async () => ({ vaults: [auto, ram] }) }));

    const work = await screen.findByRole("generic", { name: "Vault Work" });
    expect(within(work).getByLabelText("Vault unlocked")).toBeInTheDocument();
    expect(within(work).getAllByText("Auto-Unlock").length).toBeGreaterThan(0);
    expect(within(work).getByRole("button", { name: /^lock$/i })).toBeInTheDocument();

    const list = screen.getByRole("list", { name: "Vaults" });
    await userEvent.click(within(list).getByRole("button", { name: /Secrets/ }));

    const secrets = await screen.findByRole("generic", { name: "Vault Secrets" });
    expect(within(secrets).getByLabelText("Vault locked")).toBeInTheDocument();
    expect(within(secrets).getAllByText("RAM-Locked").length).toBeGreaterThan(0);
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

    expect(api.unlockVault).toHaveBeenCalledWith("v-ram", "correct horse battery", expect.any(AbortSignal));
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
    await userEvent.click(within(dialog).getByRole("button", { name: /engage panic lock/i }));

    expect(api.panicLock).toHaveBeenCalledTimes(1);
    expect(await within(dialog).findByText(/1 RAM-locked Vault locked/)).toBeInTheDocument();
    await waitFor(() => expect(screen.getByLabelText("Vault locked")).toBeInTheDocument());
  });

  it("Panic Lock clears its receipt on close and explains when 0 RAM-locked Vaults were open", async () => {
    const api = stubApi({
      panicLock: async () => ({ locked_vault_ids: [] }),
    });
    const { rerender } = renderWithApi(<PanicLockDialog open onClose={() => undefined} />, api);
    const dialog = await screen.findByRole("dialog", { name: /panic lock/i });
    expect(dialog).toHaveTextContent(/auto-unlock vaults are unaffected/i);
    await userEvent.click(within(dialog).getByRole("button", { name: /engage panic lock/i }));
    expect(await within(dialog).findByText(/no ram-locked vaults were unlocked/i)).toBeInTheDocument();

    // Closing and reopening starts fresh rather than showing the stale receipt.
    rerender(<PanicLockDialog open={false} onClose={() => undefined} />);
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    rerender(<PanicLockDialog open onClose={() => undefined} />);
    const reopened = await screen.findByRole("dialog", { name: /panic lock/i });
    expect(within(reopened).getByRole("button", { name: /engage panic lock/i })).toBeInTheDocument();
    expect(within(reopened).queryByText(/no ram-locked vaults were unlocked/i)).not.toBeInTheDocument();
  });

  it("edits display name and idle auto-lock inline via PATCH", async () => {
    const api = stubApi({
      listVaults: async () => ({ vaults: [auto] }),
      patchVault: async (_id: string, b: { display_name?: string }) => ({ vault: { ...auto, display_name: b.display_name ?? "", auto_lock_seconds: 900 } }),
    });
    renderWithApi(<VaultsPage />, api);
    const card = await screen.findByRole("generic", { name: "Vault Work" });
    await userEvent.click(within(card).getByRole("button", { name: "Edit Work" }));
    const editor = await screen.findByRole("region", { name: "Edit Work" });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    const name = within(editor).getByLabelText("Display name");
    await userEvent.clear(name);
    await userEvent.type(name, "Work Stuff");
    await userEvent.type(within(editor).getByLabelText(/idle auto-lock/i), "15");
    await userEvent.click(within(editor).getByRole("button", { name: /save changes/i }));

    expect(api.patchVault).toHaveBeenCalledWith("v-auto", { display_name: "Work Stuff", auto_lock_seconds: 900 }, expect.any(AbortSignal));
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

    expect(api.deleteVault).toHaveBeenCalledWith("v-auto", expect.any(AbortSignal));
    await waitFor(() => expect(screen.queryByRole("generic", { name: "Vault Work" })).not.toBeInTheDocument());
    expect(screen.getByRole("generic", { name: "Vault Secrets" })).toBeInTheDocument();
  });

  it("Shared Vault detail shows role + member count, and hides owner-only actions for non-owners", async () => {
    const shared = vault({ id: "v-team", slug: "team", display_name: "Team", my_role: "member", member_count: 3 });
    const owned = vault({ id: "v-own", slug: "mine", display_name: "Mine", my_role: "owner", member_count: 1 });
    renderWithApi(<VaultsPage />, stubApi({ listVaults: async () => ({ vaults: [shared, owned] }) }));

    const team = await screen.findByRole("generic", { name: "Vault Team" });
    expect(within(team).getByLabelText("Role member")).toBeInTheDocument();
    expect(within(team).getByText("3 members")).toBeInTheDocument();
    expect(within(team).getByRole("button", { name: "Members of Team" })).toBeInTheDocument();
    expect(within(team).queryByRole("button", { name: "Delete Team" })).not.toBeInTheDocument();
    expect(within(team).queryByRole("button", { name: "Edit Team" })).not.toBeInTheDocument();
    expect(within(team).queryByRole("button", { name: /recovery kit/i })).not.toBeInTheDocument();

    const list = screen.getByRole("list", { name: "Vaults" });
    await userEvent.click(within(list).getByRole("button", { name: /Mine/ }));

    const mine = await screen.findByRole("generic", { name: "Vault Mine" });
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
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    const pane = await screen.findByRole("region", { name: "Create Vault" });
    await userEvent.type(within(pane).getByLabelText("Display name"), "Scraping");
    const policy = within(pane).getByLabelText("Unmatched host policy");
    expect(policy).toHaveValue("deny");
    await userEvent.selectOptions(policy, "passthrough");
    await userEvent.click(within(pane).getByRole("button", { name: "Create Vault" }));

    expect(api.createVault).toHaveBeenCalledWith(
      expect.objectContaining({ slug: "scraping", unmatched_host_policy: "passthrough" }),
      expect.any(AbortSignal),
    );
  });

  it("links to Services from the Vault ledger and keeps Create Vault as the sole header CTA", async () => {
    const api = stubApi({
      listVaults: async () => ({ vaults: [{ ...auto, service_count: 2 }, ram] }),
    });
    renderWithApi(<VaultsPage />, api);

    const detail = await screen.findByRole("generic", { name: "Vault Work" });
    expect(within(detail).getByText("2 services")).toBeInTheDocument();
    const openServices = within(detail).getByRole("link", { name: "Open Work services" });
    expect(openServices).toHaveTextContent("View Services");
    expect(openServices).toHaveAttribute("href", "/vaults/work/services?vault_id=v-auto");
    expect(screen.getByRole("button", { name: /create vault/i })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /add service/i })).not.toBeInTheDocument();
  });

  it("exits inline edit without saving when switching to another Vault in the index", async () => {
    const patchVault = vi.fn();
    renderWithApi(<VaultsPage />, stubApi({ listVaults: async () => ({ vaults: [auto, ram] }), patchVault }));

    await userEvent.click(await screen.findByRole("button", { name: "Edit Work" }));
    const editor = await screen.findByRole("region", { name: "Edit Work" });
    await userEvent.type(within(editor).getByLabelText("Display name"), " draft");

    const list = screen.getByRole("list", { name: "Vaults" });
    await userEvent.click(within(list).getByRole("button", { name: /Secrets/ }));

    expect(screen.queryByRole("region", { name: "Edit Work" })).not.toBeInTheDocument();
    expect(await screen.findByRole("generic", { name: "Vault Secrets" })).toBeInTheDocument();
    expect(patchVault).not.toHaveBeenCalled();
  });
});

describe("VaultsPage — Edit Vault", () => {
  async function openEdit(auto_lock_seconds: number | null, refuse?: ApiError) {
    const timed = { ...auto, auto_lock_seconds };
    const api = stubApi({
      listVaults: async () => ({ vaults: [timed] }),
      patchVault: async (_id: string, b: PatchVaultRequest) => {
        if (refuse) throw refuse;
        return { vault: { ...timed, ...b } };
      },
    });
    renderWithApi(<VaultsPage />, api);
    await userEvent.click(await screen.findByRole("button", { name: "Edit Work" }));
    const dialog = within(await screen.findByRole("region", { name: "Edit Work" }));
    const save = () => userEvent.click(dialog.getByRole("button", { name: /save changes/i }));
    return { api, dialog, save };
  }
  const sent = (api: Awaited<ReturnType<typeof openEdit>>["api"]) => vi.mocked(api.patchVault).mock.calls.map(([, b]) => b);

  it.each([90, 20])("renames a Vault without touching its %i second timer", async (seconds) => {
    const { api, dialog, save } = await openEdit(seconds);
    await userEvent.type(dialog.getByLabelText("Display name"), " 2");
    await save();
    expect(sent(api)).toEqual([{ display_name: "Work 2" }]);
  });

  it("disables the timer when it is cleared", async () => {
    const { api, dialog, save } = await openEdit(90);
    await userEvent.clear(dialog.getByLabelText(/idle auto-lock/i));
    await save();
    expect(sent(api)).toEqual([{ auto_lock_seconds: null }]);
  });

  it("sends nothing when nothing was edited", async () => {
    const { api, save } = await openEdit(90);
    await save();
    await waitFor(() => expect(screen.queryByRole("region", { name: "Edit Work" })).not.toBeInTheDocument());
    expect(sent(api)).toEqual([]);
  });

  it.each([
    [403, "forbidden"],
    [404, "not_found"],
  ] as const)("keeps the edit and says why when it is refused with %i", async (status, code) => {
    const { dialog, save } = await openEdit(null, new ApiError(status, code, "the server said no"));
    await userEvent.type(dialog.getByLabelText("Display name"), " 2");
    await save();
    expect(await dialog.findByRole("alert")).toHaveTextContent("the server said no");
    expect(dialog.getByLabelText("Display name")).toHaveValue("Work 2");
  });
});

describe("VaultsPage — roles and Vault Keys", () => {
  const show = (over: Partial<VaultDto>) => {
    renderWithApi(<VaultsPage />, stubApi({ listVaults: async () => ({ vaults: [{ ...auto, ...over }] }) }));
    return screen.findByRole("generic", { name: "Vault Work" });
  };

  it("lets a member unlock a Vault", async () => {
    const card = await show({ my_role: "member", unlocked: false });
    expect(within(card).getByRole("button", { name: "Unlock" })).toBeInTheDocument();
  });

  it("does not offer a member to lock it", async () => {
    const card = await show({ my_role: "member" });
    expect(within(card).queryByRole("button", { name: "Lock" })).not.toBeInTheDocument();
  });

  it("offers an editor to lock it, but no Recovery Kit", async () => {
    const card = await show({ my_role: "editor" });
    expect(within(card).getByRole("button", { name: "Lock" })).toBeInTheDocument();
    expect(within(card).queryByRole("button", { name: "Recovery Kit" })).not.toBeInTheDocument();
  });

  it.each<[string, Partial<VaultDto>]>([
    ["locked", { unlocked: false }],
    ["given a new Vault Key", { kek_version: 2 }],
  ])("drops a Recovery Kit on screen when the Vault is %s", async (_how, change) => {
    let vaults = [auto];
    renderWithApi(
      <VaultsPage />,
      stubApi({
        listVaults: async () => ({ vaults }),
        exportRecoveryKit: async () => ({
          suite_id: "suite",
          armored_kit: "ARMORED",
          recipient_public_key: "pub",
          recovery_secret_key: "ONE-TIME",
          created_at: 0,
        }),
      }),
    );
    await userEvent.click(await screen.findByRole("button", { name: "Recovery Kit" }));
    await userEvent.click(screen.getByRole("button", { name: "Generate Recovery Kit" }));
    expect(await screen.findByText("ONE-TIME")).toBeInTheDocument();
    vaults = [{ ...auto, ...change }];
    act(() => emitVaultsChanged());
    await waitFor(() => expect(screen.queryByText("ONE-TIME")).not.toBeInTheDocument());
    expect(screen.queryByText("ARMORED")).not.toBeInTheDocument();
  });

  it("drops the row of a delete that the server completed although it was cancelled", async () => {
    let vaults = [auto];
    renderWithApi(
      <VaultsPage />,
      stubApi({
        listVaults: async () => ({ vaults }),
        deleteVault: (_id: string, signal: AbortSignal) => {
          vaults = [];
          return new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason)));
        },
      }),
    );
    await userEvent.click(await screen.findByRole("button", { name: "Delete Work" }));
    await userEvent.type(screen.getByLabelText(/to confirm/i), "work");
    await userEvent.click(screen.getByRole("button", { name: "Delete Vault" }));
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(await screen.findByText("No Vaults yet")).toBeInTheDocument();
  });
});
