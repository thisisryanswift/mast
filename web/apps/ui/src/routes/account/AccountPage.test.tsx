import { describe, expect, it, vi } from "vitest";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { authStatus, renderWithApi, renderWithAuth, stubApi, user } from "@/test/utils";
import { AppRoutes } from "@/App";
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

describe("AccountPage & Dialog dismissal protection", () => {
  it("renders 2FA, Passkeys, and Change Password on a dedicated /account page", async () => {
    const api = stubApi({
      authStatus: async () => authStatus({ authenticated: true, user: user() }),
      listApprovals: async () => ({ approvals: [] }),
      approvalsStreamUrl: () => "/api/v1/approvals/stream",
      me: async () => ({
        user: user(),
        passkeys: [],
        mfa: { totp_enabled: false, recovery_codes_remaining: 0, require_strong_auth: false },
        step_up_valid_until: Date.now() + 60_000,
      }),
    });
    renderWithAuth(<AppRoutes />, api, "/account", "/*");
    expect(await screen.findByRole("heading", { name: "Account & Security" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /two-factor authentication/i })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Passkeys" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Change Password" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Appearance" })).toBeInTheDocument();
    expect(screen.getByRole("radio", { name: "System" })).toBeInTheDocument();
    expect(screen.getByRole("radio", { name: "Light" })).toBeInTheDocument();
    expect(screen.getByRole("radio", { name: "Dark" })).toBeInTheDocument();
    // Single shared /auth/me fetch for both 2FA and Passkeys sections
    expect(await screen.findByText(/no passkeys/i)).toBeInTheDocument();
    expect(api.me).toHaveBeenCalledTimes(1);
  });

  it("refuses accidental backdrop click and Escape while 2FA setup or recovery codes are open", async () => {
    const onClose = vi.fn();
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

    renderWithApi(<TwoFactorDialog open onClose={onClose} />, api);
    await userEvent.click(await screen.findByRole("button", { name: /set up authenticator app/i }));
    await screen.findByRole("img", { name: /authenticator setup qr code/i });

    // Backdrop click and Escape must NOT close an active setup flow
    const scrim = document.querySelector(".bg-scrim");
    expect(scrim).not.toBeNull();
    await userEvent.click(scrim!);
    await userEvent.keyboard("{Escape}");
    expect(onClose).not.toHaveBeenCalled();

    // Confirm and verify recovery codes also resist backdrop click and Escape even after ack
    await userEvent.type(screen.getByLabelText(/enter the 6-digit code/i), "123456");
    await userEvent.click(screen.getByRole("button", { name: /verify & enable 2fa/i }));
    const list = await screen.findByRole("list", { name: /recovery codes/i });
    expect(within(list).getAllByRole("listitem")).toHaveLength(10);

    await userEvent.click(screen.getByRole("checkbox"));
    await userEvent.click(document.querySelector(".bg-scrim")!);
    await userEvent.keyboard("{Escape}");
    expect(onClose).not.toHaveBeenCalled();

    // Only explicit Done closes the recovery codes view
    await userEvent.click(screen.getByRole("button", { name: "Done" }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("covers /account navigation with a non-dismissible overlay while shown-once recovery codes are active", async () => {
    const api = stubApi({
      authStatus: async () => authStatus({ authenticated: true, user: user() }),
      listApprovals: async () => ({ approvals: [] }),
      approvalsStreamUrl: () => "/api/v1/approvals/stream",
      me: async () => ({
        user: user(),
        passkeys: [],
        mfa: { totp_enabled: true, recovery_codes_remaining: 5, require_strong_auth: false },
        step_up_valid_until: Date.now() + 60_000,
      }),
      regenerateRecoveryCodes: async () => ({ recovery_codes: CODES }),
    });
    renderWithAuth(<AppRoutes />, api, "/account", "/*");
    await userEvent.click(await screen.findByRole("button", { name: /regenerate recovery codes/i }));
    await userEvent.type(screen.getByLabelText("Authenticator code"), "123456");
    await userEvent.click(screen.getByRole("button", { name: /confirm regenerate codes/i }));

    const overlay = await screen.findByRole("dialog", { name: /save your recovery codes/i });
    expect(within(overlay).getAllByRole("listitem")).toHaveLength(10);
    await userEvent.keyboard("{Escape}");
    expect(screen.getByRole("dialog", { name: /save your recovery codes/i })).toBeInTheDocument();
    expect(within(overlay).getByRole("button", { name: "Done" })).toBeDisabled();
    await userEvent.click(within(overlay).getByRole("checkbox"));
    await userEvent.click(within(overlay).getByRole("button", { name: "Done" }));
    expect(screen.queryByRole("dialog", { name: /save your recovery codes/i })).not.toBeInTheDocument();
  });
});
