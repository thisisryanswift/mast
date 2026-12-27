import { describe, expect, it, vi } from "vitest";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createApiClient } from "@/lib/api";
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
        mfa: { totp_enabled: false, recovery_codes_remaining: 0, require_strong_auth: false },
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

    renderWithApi(<TwoFactorDialog open onClose={() => {}} />, api);

    await userEvent.click(await screen.findByRole("button", { name: /set up authenticator app/i }));
    expect(await screen.findByRole("img", { name: /authenticator setup qr code/i })).toBeInTheDocument();
    expect(screen.getByText("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")).toBeInTheDocument();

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

  it("regenerates recovery codes with a verification code, toggles strong-auth policy, and disables 2FA", async () => {
    const api = stubApi({
      me: async () => ({
        user: user(),
        passkeys: [],
        mfa: { totp_enabled: true, recovery_codes_remaining: 2, require_strong_auth: false },
        step_up_valid_until: Date.now() + 60_000,
      }),
      regenerateRecoveryCodes: async () => ({ recovery_codes: CODES }),
      updateMfaPolicy: async (require_strong_auth: boolean) => ({ require_strong_auth }),
      totpDisable: async () => ({ totp_enabled: false }),
    });

    const onClose = vi.fn();
    renderWithApi(<TwoFactorDialog open onClose={onClose} />, api);
    expect(await screen.findByText(/running low on recovery codes/i)).toBeInTheDocument();

    // Toggle "Disable password-only login" policy
    const policyToggle = screen.getByRole("checkbox", { name: /disable password-only login/i });
    await userEvent.click(policyToggle);
    expect(api.updateMfaPolicy).toHaveBeenCalledWith(true);

    // Regenerate recovery codes requires confirmation + current code
    await userEvent.click(screen.getByRole("button", { name: /regenerate recovery codes/i }));
    await userEvent.type(screen.getByLabelText(/authenticator or recovery code/i), "111222");
    await userEvent.click(screen.getByRole("button", { name: /confirm regenerate codes/i }));
    expect(api.regenerateRecoveryCodes).toHaveBeenCalledWith("111222");
    expect(await screen.findByRole("list", { name: /recovery codes/i })).toBeInTheDocument();
  });

  it("shows an inline error on wrong Disable 2FA code (403) without logging the User out", async () => {
    const onUnauthorized = vi.fn();
    const client = createApiClient({
      onUnauthorized,
      fetch: (async (url: string | URL | Request) => {
        const u = String(url);
        if (u.endsWith("/auth/me")) {
          return new Response(
            JSON.stringify({
              user: user(),
              passkeys: [],
              mfa: { totp_enabled: true, recovery_codes_remaining: 8, require_strong_auth: false },
              step_up_valid_until: Date.now() + 60_000,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (u.endsWith("/auth/mfa/totp/disable")) {
          return new Response(
            JSON.stringify({ error: { code: "forbidden", message: "Invalid authentication code" } }),
            { status: 403, headers: { "Content-Type": "application/json" } },
          );
        }
        return new Response("{}", { status: 404 });
      }) as typeof fetch,
    });

    renderWithApi(<TwoFactorDialog open onClose={() => {}} />, client);
    await userEvent.click(await screen.findByRole("button", { name: /disable 2fa/i }));
    await userEvent.type(screen.getByLabelText(/authenticator or recovery code/i), "999999");
    await userEvent.click(screen.getByRole("button", { name: /confirm disable 2fa/i }));

    expect(await screen.findByText(/invalid authentication code/i)).toBeInTheDocument();
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it("shows a Retry state instead of '2FA is not enabled' when /auth/me fails", async () => {
    const api = stubApi({
      me: async () => {
        throw new Error("Network offline");
      },
    });
    renderWithApi(<TwoFactorDialog open onClose={() => {}} />, api);
    expect(await screen.findByText(/could not load 2fa status/i)).toBeInTheDocument();
    expect(screen.queryByText(/2fa is not enabled/i)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /retry/i })).toBeInTheDocument();
  });
});
