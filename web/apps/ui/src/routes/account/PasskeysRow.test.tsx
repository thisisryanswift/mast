import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithApi, stubApi, user } from "@/test/utils";
import type { PasskeyDto } from "@/lib/types";
import { createPasskey } from "@/lib/webauthn";
import { AccountPage } from "./AccountPage";

vi.mock("@/lib/webauthn", async (original) => ({
  ...(await original<typeof import("@/lib/webauthn")>()),
  isWebAuthnAvailable: () => true,
  createPasskey: vi.fn(async () => ({ id: "cred", type: "public-key" })),
}));

const pk = (over: Partial<PasskeyDto>): PasskeyDto => ({
  id: "pk1",
  label: "iPhone",
  cose_alg: -7,
  last_used_at: null,
  created_at: 1_700_000_000_000,
  ...over,
});

const me = (passkeys: PasskeyDto[], mfa = { totp_enabled: false, recovery_codes_remaining: 0, require_strong_auth: false }) =>
  async () => ({ user: user(), passkeys, mfa, step_up_valid_until: Date.now() + 60_000 });

describe("PasskeysRow", () => {
  beforeEach(() => {
    vi.mocked(createPasskey).mockReset();
    vi.mocked(createPasskey).mockResolvedValue({ id: "cred", type: "public-key" } as never);
  });

  it("lists registered Passkeys with 'Never used', added timestamp, and COSE algorithm", async () => {
    renderWithApi(
      <AccountPage />,
      stubApi({ me: me([pk({}), pk({ id: "pk2", label: "YubiKey", cose_alg: -8, last_used_at: Date.now() - 60_000 })]) }),
      "/account",
    );
    const iphone = await screen.findByRole("listitem", { name: "Passkey iPhone" });
    expect(within(iphone).getByText("ES256")).toBeInTheDocument();
    expect(within(iphone).getByText("Never used")).toBeInTheDocument();
    expect(within(iphone).getByText(/added/i)).toBeInTheDocument();

    const yubikey = screen.getByRole("listitem", { name: "Passkey YubiKey" });
    expect(within(yubikey).getByText("EdDSA")).toBeInTheDocument();
    expect(within(yubikey).getByText(/last used/i)).toBeInTheDocument();
  });

  it("deletes a Passkey through ConfirmDialog, announces removal, and restores focus", async () => {
    const api = stubApi({ me: me([pk({}), pk({ id: "pk2", label: "YubiKey" })]), deletePasskey: async () => undefined });
    renderWithApi(<AccountPage />, api, "/account");

    await userEvent.click(await screen.findByRole("button", { name: "Delete Passkey YubiKey" }));
    const dialog = await screen.findByRole("dialog", { name: /remove passkey/i });
    expect(within(dialog).getByRole("button", { name: "Cancel" })).toHaveFocus();
    expect(api.deletePasskey).not.toHaveBeenCalled();

    await userEvent.click(within(dialog).getByRole("button", { name: "Confirm delete" }));
    expect(api.deletePasskey).toHaveBeenCalledWith("pk2", expect.any(AbortSignal));
    await waitFor(() => expect(screen.queryByRole("listitem", { name: "Passkey YubiKey" })).not.toBeInTheDocument());
    expect(screen.getByRole("status")).toHaveTextContent(/removed passkey “YubiKey”/i);
    expect(screen.getByRole("button", { name: /register passkey/i })).toHaveFocus();
  });

  it("disables Confirm delete when removing the last Passkey under strong auth with no 2FA", async () => {
    const api = stubApi({
      me: me([pk({ id: "pk1", label: "YubiKey" })], {
        totp_enabled: false,
        recovery_codes_remaining: 0,
        require_strong_auth: true,
      }),
    });
    renderWithApi(<AccountPage />, api, "/account");

    await userEvent.click(await screen.findByRole("button", { name: "Delete Passkey YubiKey" }));
    const dialog = await screen.findByRole("dialog", { name: /remove passkey/i });
    expect(within(dialog).getByRole("button", { name: "Confirm delete" })).toBeDisabled();
    expect(dialog).toHaveTextContent(/require 2fa or passkey/i);
  });

  it("opens progressive drawer, supports native Key type radios, validates >64-byte labels, and registers a Passkey", async () => {
    const api = stubApi({
      me: me([]),
      passkeyRegisterStart: async () => ({ challenge_id: "c2", publicKey: {} }),
      passkeyRegisterFinish: async () => ({ passkey: pk({ id: "pk10", label: "YubiKey 5C" }) }),
    });
    renderWithApi(<AccountPage />, api, "/account");

    await userEvent.click(await screen.findByRole("button", { name: /register passkey/i }));
    const group = screen.getByRole("group", { name: "Key type" });
    const anyRadio = within(group).getByRole("radio", { name: "Any Passkey" });
    const securityKeyRadio = within(group).getByRole("radio", { name: "Security Key (YubiKey)" });
    expect(anyRadio).toBeChecked();

    await userEvent.click(securityKeyRadio);
    expect(securityKeyRadio).toBeChecked();

    // Rejects >64-byte UTF-8 labels before calling the server.
    const labelInput = screen.getByLabelText("New Passkey label");
    await userEvent.type(labelInput, "a".repeat(65));
    expect(labelInput).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByRole("button", { name: /^register passkey$/i })).toBeDisabled();

    await userEvent.clear(labelInput);
    await userEvent.type(labelInput, "YubiKey 5C");
    await userEvent.click(screen.getByRole("button", { name: /^register passkey$/i }));

    expect(api.passkeyRegisterStart).toHaveBeenCalledWith("YubiKey 5C", "security_key", expect.any(AbortSignal));
    expect(api.passkeyRegisterFinish).toHaveBeenCalledWith(
      { challenge_id: "c2", label: "YubiKey 5C", credential: { id: "cred", type: "public-key" } },
      expect.any(AbortSignal),
    );
    expect(await screen.findByRole("listitem", { name: "Passkey YubiKey 5C" })).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(/registered passkey “YubiKey 5C”/i);
  });

  it("handles WebAuthn cancel quietly and translates InvalidStateError into plain guidance", async () => {
    const api = stubApi({
      me: me([]),
      passkeyRegisterStart: async () => ({ challenge_id: "c3", publicKey: {} }),
    });
    renderWithApi(<AccountPage />, api, "/account");

    await userEvent.click(await screen.findByRole("button", { name: /register passkey/i }));

    // Browser NotAllowedError (cancel) produces no danger alert.
    vi.mocked(createPasskey).mockRejectedValueOnce(
      new DOMException("The operation either timed out or was not allowed. See: https://www.w3.org/TR/webauthn-2/", "NotAllowedError"),
    );
    await userEvent.click(screen.getByRole("button", { name: /^register passkey$/i }));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();

    // InvalidStateError translates cleanly without leaking spec text.
    vi.mocked(createPasskey).mockRejectedValueOnce(
      new DOMException("The user attempted to register an authenticator that contains one of the credentials already registered", "InvalidStateError"),
    );
    await userEvent.click(screen.getByRole("button", { name: /^register passkey$/i }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/already registered for your user/i);
    expect(alert).not.toHaveTextContent(/w3\.org/i);
  });
});
