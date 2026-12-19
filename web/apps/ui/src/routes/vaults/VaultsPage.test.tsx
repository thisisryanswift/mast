import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithApi, stubApi, vault } from "@/test/utils";
import { VaultsPage } from "./VaultsPage";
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
    renderWithApi(<VaultsPage />, api);
    await screen.findByRole("generic", { name: "Vault Work" });

    await userEvent.click(screen.getByRole("button", { name: /panic lock/i }));
    const dialog = await screen.findByRole("dialog", { name: /panic lock/i });
    expect(api.panicLock).not.toHaveBeenCalled();
    await userEvent.click(within(dialog).getByRole("button", { name: /lock everything now/i }));

    expect(api.panicLock).toHaveBeenCalledTimes(1);
    expect(await within(dialog).findByText(/1 Vault locked/)).toBeInTheDocument();
    expect(await screen.findByLabelText("Vault locked")).toBeInTheDocument();
  });
});
