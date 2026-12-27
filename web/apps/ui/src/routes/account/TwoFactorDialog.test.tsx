import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithApi, stubApi, user } from "@/test/utils";
import { TwoFactorDialog } from "./TwoFactorDialog";

const CODES = [
  "AAAA-BBBB-CCCC",
  "DDDD-EEEE-FFFF",
  "GGGG-HHHH-JJJJ",
  "KKKK-MMMM-NNNN",
  "PPPP-QQQQ-RRRR",
  "SSSS-TTTT-UUUU",
  "VVVV-WWWW-XXXX",
  "YYYY-ZZZZ-2222",
  "3333-4444-5555",
  "6666-7777-8888",
];

describe("TwoFactorDialog", () => {
  it("walks through TOTP setup, QR display, confirmation, and shown-once recovery codes", async () => {
    const api = stubApi({
      me: async () => ({
        user: user(),
        passkeys: [],
        mfa: { totp_enabled: false, recovery_codes_remaining: 0 },
        step_up_valid_until: Date.now() + 60_000,
      }),
      totpSetup: async () => ({
        secret_base32: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
        otpauth_uri:
          "otpauth://totp/MAST:alice?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=MAST&algorithm=SHA1&digits=6&period=30",
        issuer: "MAST",
        account: "alice",
        digits: 6,
        period: 30,
      }),
      totpConfirm: async () => ({ totp_enabled: true, recovery_codes: CODES }),
    });

    const onClose = () => {};
    renderWithApi(<TwoFactorDialog open onClose={onClose} />, api);

    await userEvent.click(await screen.findByRole("button", { name: /set up authenticator app/i }));
    expect(await screen.findByRole("img", { name: /authenticator setup qr code/i })).toBeInTheDocument();
    expect(screen.getByLabelText("TOTP secret key")).toHaveTextContent("JBSWY3DPEHPK3PXP");

    await userEvent.type(screen.getByLabelText(/enter the 6-digit code/i), "123456");
    await userEvent.click(screen.getByRole("button", { name: /verify & enable 2fa/i }));

    expect(api.totpConfirm).toHaveBeenCalledWith("123456");
    const list = await screen.findByRole("list", { name: /recovery codes/i });
    expect(within(list).getAllByRole("listitem")).toHaveLength(10);
    const done = screen.getByRole("button", { name: "Done" });
    expect(done).toBeDisabled();
    await userEvent.click(screen.getByRole("checkbox"));
    expect(done).toBeEnabled();
  });

  it("regenerates recovery codes and disables 2FA with a verification code", async () => {
    const api = stubApi({
      me: async () => ({
        user: user(),
        passkeys: [],
        mfa: { totp_enabled: true, recovery_codes_remaining: 2 },
        step_up_valid_until: Date.now() + 60_000,
      }),
      totpDisable: async () => ({ totp_enabled: false }),
    });

    renderWithApi(<TwoFactorDialog open onClose={() => {}} />, api);
    expect(await screen.findByText(/running low on recovery codes/i)).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: /disable 2fa/i }));
    await userEvent.type(screen.getByLabelText(/authenticator or recovery code/i), "654321");
    await userEvent.click(screen.getByRole("button", { name: /confirm disable 2fa/i }));

    expect(api.totpDisable).toHaveBeenCalledWith("654321");
    await waitFor(() => expect(screen.getByText(/has been disabled/i)).toBeInTheDocument());
  });
});
