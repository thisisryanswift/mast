import { describe, expect, it, vi } from "vitest";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createApiClient } from "@/lib/api";
import { renderWithApi, stubApi, user } from "@/test/utils";
import { AccountPage } from "./AccountPage";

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

describe("TwoFactorRow", () => {
  it("walks through TOTP setup with chunked Base32, client validation, shown-once codes, and focus restoration", async () => {
    const api = stubApi({
      me: async () => ({
        user: user({ username: "alice" }),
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

    renderWithApi(<AccountPage />, api, "/account");

    await userEvent.click(await screen.findByRole("button", { name: /set up authenticator app/i }));
    expect(await screen.findByRole("img", { name: /authenticator setup qr code/i })).toBeInTheDocument();
    expect(screen.getByText("JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP")).toBeInTheDocument();
    expect(screen.getByText(/expires in 15 minutes/i)).toBeInTheDocument();
    expect(screen.getByText(/MAST \(@alice\)/)).toBeInTheDocument();

    // Non-6-digit input is rejected client-side without calling the server.
    const codeInput = screen.getByLabelText(/enter the 6-digit code/i);
    await userEvent.type(codeInput, "abc");
    await userEvent.click(screen.getByRole("button", { name: /verify & enable 2fa/i }));
    expect(screen.getByRole("alert")).toHaveTextContent(/6-digit code/i);
    expect(api.totpConfirm).not.toHaveBeenCalled();

    // Valid 6 digits confirms setup and opens shown-once recovery codes.
    await userEvent.clear(codeInput);
    await userEvent.type(codeInput, "123 456");
    await userEvent.click(screen.getByRole("button", { name: /verify & enable 2fa/i }));

    expect(api.totpConfirm).toHaveBeenCalledWith("123456");
    const dialog = await screen.findByRole("dialog", { name: /save your recovery codes/i });
    expect(within(dialog).getAllByRole("listitem")).toHaveLength(10);
    // First-time setup does not mention invalidating previous recovery codes or an "offline vault".
    expect(dialog).not.toHaveTextContent(/previous recovery codes/i);
    expect(dialog).not.toHaveTextContent(/offline vault/i);

    const done = within(dialog).getByRole("button", { name: "Done" });
    expect(done).toBeDisabled();
    await userEvent.click(within(dialog).getByRole("checkbox"));
    expect(done).toBeEnabled();
    await userEvent.click(done);

    expect(screen.queryByRole("dialog", { name: /save your recovery codes/i })).not.toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent(/authenticator app \(2fa\) is enabled/i);
    expect(screen.getByRole("button", { name: /regenerate recovery codes/i })).toHaveFocus();
  });

  it("blocks Disable 2FA in the UI when Require 2FA or Passkey is active with zero Passkeys", async () => {
    const api = stubApi({
      me: async () => ({
        user: user(),
        passkeys: [],
        mfa: { totp_enabled: true, recovery_codes_remaining: 2, require_strong_auth: true },
        step_up_valid_until: Date.now() + 60_000,
      }),
    });

    renderWithApi(<AccountPage />, api, "/account");
    expect(await screen.findByText(/running low on recovery codes/i)).toBeInTheDocument();

    const disableBtn = screen.getByRole("button", { name: /disable 2fa/i });
    expect(disableBtn).toBeDisabled();
    expect(screen.getByRole("button", { name: /register a passkey/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /turn off the strong-auth requirement/i })).toBeInTheDocument();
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

    renderWithApi(<AccountPage />, client, "/account");
    await userEvent.click(await screen.findByRole("button", { name: /disable 2fa/i }));
    await userEvent.type(screen.getByLabelText("Authenticator code"), "999999");
    await userEvent.click(screen.getByRole("button", { name: /confirm disable 2fa/i }));

    expect(await screen.findByText(/invalid authentication code/i)).toBeInTheDocument();
    expect(onUnauthorized).not.toHaveBeenCalled();

    // Cancel restores focus cleanly back to Disable 2FA.
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("button", { name: /disable 2fa/i })).toHaveFocus();
  });

  it("offers an inline Start fresh setup action when TOTP confirmation returns 409 expired", async () => {
    let setupCalls = 0;
    const client = createApiClient({
      fetch: (async (url: string | URL | Request) => {
        const u = String(url);
        if (u.endsWith("/auth/me")) {
          return new Response(
            JSON.stringify({
              user: user(),
              passkeys: [],
              mfa: { totp_enabled: false, recovery_codes_remaining: 0, require_strong_auth: false },
              step_up_valid_until: Date.now() + 60_000,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (u.endsWith("/auth/mfa/totp/setup")) {
          setupCalls += 1;
          return new Response(
            JSON.stringify({
              secret_base32: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
              otpauth_uri: "otpauth://totp/MAST:alice?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
              issuer: "MAST",
              account: "alice",
              digits: 6,
              period: 30,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (u.endsWith("/auth/mfa/totp/confirm")) {
          return new Response(
            JSON.stringify({
              error: { code: "conflict", message: "Authenticator setup expired; start setup again" },
            }),
            { status: 409, headers: { "Content-Type": "application/json" } },
          );
        }
        return new Response("{}", { status: 404 });
      }) as typeof fetch,
    });

    renderWithApi(<AccountPage />, client, "/account");
    await userEvent.click(await screen.findByRole("button", { name: /set up authenticator app/i }));
    await userEvent.type(await screen.findByLabelText(/enter the 6-digit code/i), "123456");
    await userEvent.click(screen.getByRole("button", { name: /verify & enable 2fa/i }));

    const restartBtn = await screen.findByRole("button", { name: /start fresh setup/i });
    await userEvent.click(restartBtn);
    expect(setupCalls).toBe(2);
  });
});
