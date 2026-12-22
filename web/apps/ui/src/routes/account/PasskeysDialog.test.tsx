import { describe, expect, it, vi } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithApi, stubApi, user } from "@/test/utils";
import type { PasskeyDto } from "@/lib/types";
import { PasskeysDialog } from "./PasskeysDialog";

vi.mock("@/lib/webauthn", () => ({
  isWebAuthnAvailable: () => true,
  createPasskey: vi.fn(async () => ({ id: "cred", type: "public-key" })),
}));

const pk = (over: Partial<PasskeyDto>): PasskeyDto => ({
  id: "pk1",
  label: "iPhone",
  cose_alg: -7,
  last_used_at: null,
  created_at: 0,
  ...over,
});

const me = (passkeys: PasskeyDto[]) => async () => ({ user: user(), passkeys, step_up_valid_until: null });

describe("PasskeysDialog", () => {
  it("lists registered Passkeys with label and COSE algorithm", async () => {
    renderWithApi(
      <PasskeysDialog open onClose={() => {}} />,
      stubApi({ me: me([pk({}), pk({ id: "pk2", label: "YubiKey", cose_alg: -8, last_used_at: Date.now() - 60_000 })]) }),
    );
    const iphone = await screen.findByRole("listitem", { name: "Passkey iPhone" });
    expect(within(iphone).getByText("ES256")).toBeInTheDocument();
    expect(within(iphone).getByText(/used never/)).toBeInTheDocument();
    expect(within(screen.getByRole("listitem", { name: "Passkey YubiKey" })).getByText("EdDSA")).toBeInTheDocument();
  });

  it("deletes a Passkey only after confirmation", async () => {
    const api = stubApi({ me: me([pk({}), pk({ id: "pk2", label: "YubiKey" })]), deletePasskey: async () => undefined });
    renderWithApi(<PasskeysDialog open onClose={() => {}} />, api);

    await userEvent.click(await screen.findByRole("button", { name: "Delete Passkey YubiKey" }));
    expect(api.deletePasskey).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: "Confirm delete" }));

    expect(api.deletePasskey).toHaveBeenCalledWith("pk2");
    await waitFor(() => expect(screen.queryByRole("listitem", { name: "Passkey YubiKey" })).not.toBeInTheDocument());
    expect(screen.getByRole("listitem", { name: "Passkey iPhone" })).toBeInTheDocument();
  });

  it("registers a new Passkey and appends it to the list", async () => {
    const api = stubApi({
      me: me([]),
      passkeyRegisterStart: async () => ({ challenge_id: "c1", publicKey: {} }),
      passkeyRegisterFinish: async () => ({ passkey: pk({ id: "pk9", label: "Laptop" }) }),
    });
    renderWithApi(<PasskeysDialog open onClose={() => {}} />, api);

    expect(await screen.findByText("No Passkeys registered")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("New Passkey label"), "Laptop");
    await userEvent.click(screen.getByRole("button", { name: /register passkey/i }));

    expect(api.passkeyRegisterStart).toHaveBeenCalledWith("Laptop", "any");
    expect(api.passkeyRegisterFinish).toHaveBeenCalledWith({
      challenge_id: "c1",
      label: "Laptop",
      credential: { id: "cred", type: "public-key" },
    });
    expect(await screen.findByRole("listitem", { name: "Passkey Laptop" })).toBeInTheDocument();
  });

  it("sends authenticator_type security_key when Security Key (YubiKey) is selected", async () => {
    const api = stubApi({
      me: me([]),
      passkeyRegisterStart: async () => ({ challenge_id: "c2", publicKey: {} }),
      passkeyRegisterFinish: async () => ({ passkey: pk({ id: "pk10", label: "YubiKey 5C" }) }),
    });
    renderWithApi(<PasskeysDialog open onClose={() => {}} />, api);

    const group = await screen.findByRole("radiogroup", { name: "Key type" });
    expect(within(group).getByRole("radio", { name: "Any Passkey" })).toHaveAttribute("aria-checked", "true");
    await userEvent.click(within(group).getByRole("radio", { name: "Security Key (YubiKey)" }));
    expect(within(group).getByRole("radio", { name: "Security Key (YubiKey)" })).toHaveAttribute("aria-checked", "true");
    await userEvent.type(screen.getByLabelText("New Passkey label"), "YubiKey 5C");
    await userEvent.click(screen.getByRole("button", { name: /register passkey/i }));

    expect(api.passkeyRegisterStart).toHaveBeenCalledWith("YubiKey 5C", "security_key");
    expect(await screen.findByRole("listitem", { name: "Passkey YubiKey 5C" })).toBeInTheDocument();
  });
});
