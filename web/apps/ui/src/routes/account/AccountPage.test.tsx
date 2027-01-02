import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { authStatus, deferred, renderWithAuth, stubApi, user } from "@/test/utils";
import { AppRoutes } from "@/App";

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

function baseAccountApi(over: Parameters<typeof stubApi>[0] = {}) {
  return stubApi({
    authStatus: async () => authStatus({ authenticated: true, user: user() }),
    listApprovals: async () => ({ approvals: [] }),
    approvalsStreamUrl: () => "/api/v1/approvals/stream",
    listVaults: async () => ({ vaults: [] }),
    me: async () => ({
      user: user({ display_name: "Alice Admin", username: "alice", email: "alice@example.com", role: "admin" }),
      passkeys: [],
      mfa: { totp_enabled: false, recovery_codes_remaining: 0, require_strong_auth: false },
      step_up_valid_until: Date.now() + 60_000,
    }),
    ...over,
  });
}

describe("AccountPage Admiralty Ledger", () => {
  it("renders Profile, Sign-In Posture, Credentials, and Preferences with progressive disclosure and a single /auth/me fetch", async () => {
    const api = baseAccountApi();
    renderWithAuth(<AppRoutes />, api, "/account", "/*");

    expect(await screen.findByRole("heading", { name: "Account & Security" })).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: /profile & sign-in posture/i })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /credentials & factors/i })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /preferences/i })).toBeInTheDocument();

    // Profile shows formatted role and details; no warning role="alert" on empty Passkeys.
    expect(await screen.findByText("Alice Admin")).toBeInTheDocument();
    expect(screen.getByText("alice@example.com")).toBeInTheDocument();
    expect(screen.getAllByText("Admin").length).toBeGreaterThan(0);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();

    // Forms are progressively disclosed (collapsed at rest).
    expect(screen.queryByLabelText("Current password")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("New Passkey label")).not.toBeInTheDocument();
    expect(screen.getByRole("radio", { name: "System" })).toBeInTheDocument();
    expect(screen.getByRole("radio", { name: "Light" })).toBeInTheDocument();
    expect(screen.getByRole("radio", { name: "Dark" })).toBeInTheDocument();

    expect(api.me).toHaveBeenCalledTimes(1);
  });

  it("edits self profile via PATCH /users/:id, restores focus, and shows a dismissible receipt", async () => {
    const u = user({ id: "01USER", display_name: "Alice Admin", username: "alice", email: "alice@example.com" });
    const api = baseAccountApi({
      me: async () => ({
        user: u,
        passkeys: [],
        mfa: { totp_enabled: false, recovery_codes_remaining: 0, require_strong_auth: false },
        step_up_valid_until: Date.now() + 60_000,
      }),
      patchUser: async (_id: string, body: { display_name?: string; email?: string | null }) => ({
        user: { ...u, ...body },
      }),
    });
    renderWithAuth(<AppRoutes />, api, "/account", "/*");

    const editBtn = await screen.findByRole("button", { name: /edit profile/i });
    await userEvent.click(editBtn);

    const nameInput = screen.getByLabelText("Display name");
    await userEvent.clear(nameInput);
    await userEvent.type(nameInput, "Alice A.");
    const emailInput = screen.getByLabelText("Email");
    await userEvent.clear(emailInput);
    await userEvent.type(emailInput, "alice.new@example.com");
    await userEvent.click(screen.getByRole("button", { name: "Save profile" }));

    expect(api.patchUser).toHaveBeenCalledWith(
      "01USER",
      { display_name: "Alice A.", email: "alice.new@example.com" },
      expect.any(AbortSignal),
    );
    expect(await screen.findByText("Alice A.")).toBeInTheDocument();
    expect(screen.getByText("alice.new@example.com")).toBeInTheDocument();
    const status = screen.getByRole("status");
    expect(status).toHaveTextContent(/profile updated/i);
    expect(screen.getByRole("button", { name: /edit profile/i })).toHaveFocus();

    await userEvent.click(screen.getByRole("button", { name: /dismiss status message/i }));
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  it("confirms session revocation before enabling 'Require 2FA or Passkey' and prints unambiguous notices", async () => {
    const api = baseAccountApi({
      me: async () => ({
        user: user(),
        passkeys: [],
        mfa: { totp_enabled: true, recovery_codes_remaining: 10, require_strong_auth: false },
        step_up_valid_until: Date.now() + 60_000,
      }),
      updateMfaPolicy: async (require_strong_auth: boolean) => ({ require_strong_auth }),
    });
    renderWithAuth(<AppRoutes />, api, "/account", "/*");

    const checkbox = await screen.findByRole("checkbox", { name: /require 2fa or passkey/i });
    expect(checkbox).not.toBeChecked();

    await userEvent.click(checkbox);
    const dialog = await screen.findByRole("dialog", { name: /require 2fa or passkey/i });
    expect(dialog).toHaveTextContent(/other active sessions will be signed out/i);
    expect(api.updateMfaPolicy).not.toHaveBeenCalled();

    await userEvent.click(within(dialog).getByRole("button", { name: /enable requirement/i }));
    expect(api.updateMfaPolicy).toHaveBeenCalledWith(true, expect.any(AbortSignal));
    expect(await screen.findByRole("status")).toHaveTextContent(/strong auth is now required/i);
    expect(checkbox).toBeChecked();

    // Turning off prints an unambiguous positive notice.
    await userEvent.click(checkbox);
    expect(api.updateMfaPolicy).toHaveBeenCalledWith(false, expect.any(AbortSignal));
    expect(await screen.findByRole("status")).toHaveTextContent(/strong auth requirement turned off/i);
    expect(checkbox).not.toBeChecked();
  });

  it("shows a single top-level LoadError when /auth/me fails while keeping Preferences usable", async () => {
    const api = baseAccountApi({
      me: async () => {
        throw new Error("Network offline");
      },
    });
    renderWithAuth(<AppRoutes />, api, "/account", "/*");

    const alerts = await screen.findAllByRole("alert");
    expect(alerts).toHaveLength(1);
    expect(alerts[0]).toHaveTextContent(/could not load your user settings/i);
    expect(screen.getByRole("button", { name: /retry/i })).toBeInTheDocument();
    expect(screen.getByRole("radio", { name: "Dark" })).toBeInTheDocument();
  });

  it("preserves shown-once recovery codes across in-app navigation and supports Select all, Escape after ack, and manual copy fallback", async () => {
    const pendingRegen = deferred<{ recovery_codes: string[] }>();
    const api = baseAccountApi({
      me: async () => ({
        user: user(),
        passkeys: [],
        mfa: { totp_enabled: true, recovery_codes_remaining: 5, require_strong_auth: false },
        step_up_valid_until: Date.now() + 60_000,
      }),
      regenerateRecoveryCodes: () => pendingRegen.promise,
    });
    renderWithAuth(<AppRoutes />, api, "/account", "/*");

    await userEvent.click(await screen.findByRole("button", { name: /regenerate recovery codes/i }));
    await userEvent.type(screen.getByLabelText("Authenticator code"), "123456");
    await userEvent.click(screen.getByRole("button", { name: /confirm regenerate codes/i }));

    // Navigate away to /vaults while regeneration is still in flight.
    await userEvent.click(screen.getAllByRole("link", { name: "Vaults" })[0]!);
    expect(await screen.findByRole("heading", { name: "Vaults" })).toBeInTheDocument();

    // Server answers 200 OK after /account unmounted: RecoveryCodesProvider STILL surfaces the modal!
    pendingRegen.resolve({ recovery_codes: CODES });
    const overlay = await screen.findByRole("dialog", { name: /save your new recovery codes/i });
    expect(within(overlay).getAllByRole("listitem")).toHaveLength(10);
    expect(overlay).toHaveTextContent(/previous recovery codes are no longer valid/i);
    expect(overlay).not.toHaveTextContent(/offline vault/i);

    // Escape is blocked before acknowledgement.
    await userEvent.keyboard("{Escape}");
    expect(screen.getByRole("dialog", { name: /save your new recovery codes/i })).toBeInTheDocument();
    expect(within(overlay).getByRole("button", { name: "Done" })).toBeDisabled();

    // Select all renders a selectable newline textarea.
    await userEvent.click(within(overlay).getByRole("button", { name: /select all/i }));
    expect(within(overlay).getByLabelText(/recovery codes as plain text/i)).toHaveValue(CODES.join("\n"));

    // Once acknowledged, Escape dismisses cleanly without requiring extra Back clicks.
    await userEvent.click(within(overlay).getByRole("checkbox"));
    expect(within(overlay).getByRole("button", { name: "Done" })).toBeEnabled();
    await userEvent.keyboard("{Escape}");
    await waitFor(() =>
      expect(screen.queryByRole("dialog", { name: /save your new recovery codes/i })).not.toBeInTheDocument(),
    );
  });

  it("navigates to /account from the desktop sidebar and mobile More sheet, and logs out from Account", async () => {
    let authed = true;
    const api = baseAccountApi({
      authStatus: async () => authStatus({ authenticated: authed, user: authed ? user() : null }),
      logout: async () => {
        authed = false;
      },
    });
    renderWithAuth(<AppRoutes />, api, "/services", "/*");
    const sidebar = await screen.findByRole("complementary");
    expect(within(sidebar).getByRole("link", { name: "admin" })).toHaveAttribute("href", "/account");

    const mobile = screen.getByRole("navigation", { name: "Mobile" });
    await userEvent.click(within(mobile).getByRole("button", { name: "More" }));
    const moreNav = screen.getByRole("navigation", { name: "More navigation" });
    const link = within(moreNav).getByRole("link", { name: /account & security/i });
    expect(link).toHaveAttribute("href", "/account");
    await userEvent.click(link);

    expect(await screen.findByRole("heading", { name: "Account & Security" })).toBeInTheDocument();
    const prefs = screen.getByRole("heading", { name: /preferences/i }).closest("section")!;
    await userEvent.click(within(prefs).getByRole("button", { name: "Log out" }));
    expect(api.logout).toHaveBeenCalledTimes(1);
    expect(await screen.findByRole("heading", { name: /sign in/i })).toBeInTheDocument();
  });

  it("shows an inline error and clears pending state when Log out fails on /account", async () => {
    let authed = true;
    let fail = true;
    const api = baseAccountApi({
      authStatus: async () => authStatus({ authenticated: authed, user: authed ? user() : null }),
      logout: async () => {
        if (fail) throw new Error("Service unavailable");
        authed = false;
      },
    });
    renderWithAuth(<AppRoutes />, api, "/account", "/*");
    expect(await screen.findByRole("heading", { name: "Account & Security" })).toBeInTheDocument();

    const prefs = screen.getByRole("heading", { name: /preferences/i }).closest("section")!;
    const logoutBtn = within(prefs).getByRole("button", { name: "Log out" });
    await userEvent.click(logoutBtn);

    expect(await within(prefs).findByRole("alert")).toHaveTextContent(/could not log out: service unavailable/i);
    expect(logoutBtn).toBeEnabled();
    expect(logoutBtn).not.toHaveAttribute("aria-busy");

    fail = false;
    await userEvent.click(logoutBtn);
    expect(await screen.findByRole("heading", { name: /sign in/i })).toBeInTheDocument();
  });

  it("keeps /account and its Log out retry button mounted when MAST is completely unreachable", async () => {
    let offline = false;
    const api = baseAccountApi({
      authStatus: async () => {
        if (offline) throw new Error("Failed to fetch");
        return authStatus({ authenticated: true, user: user() });
      },
      logout: async () => {
        throw new Error("Failed to fetch");
      },
    });
    renderWithAuth(<AppRoutes />, api, "/account", "/*");
    expect(await screen.findByRole("heading", { name: "Account & Security" })).toBeInTheDocument();

    offline = true;
    const prefs = screen.getByRole("heading", { name: /preferences/i }).closest("section")!;
    const logoutBtn = within(prefs).getByRole("button", { name: "Log out" });
    await userEvent.click(logoutBtn);

    expect(await within(prefs).findByRole("alert")).toHaveTextContent(/could not log out: failed to fetch/i);
    expect(screen.getByRole("heading", { name: "Account & Security" })).toBeInTheDocument();
    expect(logoutBtn).toBeEnabled();
  });

  it.each(["admin", "member"] as const)(
    "discloses Passkey SPKI PEM verification key, credential_id, and rp_id for %s Users",
    async (role) => {
      const pem =
        "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtestspkipemkeymaterial==\n-----END PUBLIC KEY-----";
      const api = baseAccountApi({
        authStatus: async () => authStatus({ authenticated: true, user: user({ role }) }),
        me: async () => ({
          user: user({ display_name: "Sam Operator", username: "sam", email: "sam@example.com", role }),
          passkeys: [
            {
              id: "01PK1",
              label: "YubiKey 5C",
              cose_alg: -7,
              credential_id: "bWFzdC1zb2Z0LWVzMjU2LWNyZWQtaWQtMDE",
              rp_id: "mast.example.com",
              public_key_pem: pem,
              last_used_at: null,
              created_at: 1_700_000_000_000,
            },
          ],
          mfa: { totp_enabled: false, recovery_codes_remaining: 0, require_strong_auth: false },
          step_up_valid_until: Date.now() + 60_000,
        }),
      });
      renderWithAuth(<AppRoutes />, api, "/account", "/*");

      expect(await screen.findByText("YubiKey 5C")).toBeInTheDocument();
      const toggle = screen.getByRole("button", { name: "Verification key for YubiKey 5C" });
      expect(toggle).toHaveAttribute("aria-expanded", "false");
      expect(screen.queryByLabelText("Verification key details for YubiKey 5C")).not.toBeInTheDocument();

      await userEvent.click(toggle);
      expect(toggle).toHaveAttribute("aria-expanded", "true");
      const panel = screen.getByLabelText("Verification key details for YubiKey 5C");
      expect(within(panel).getByText("mast.example.com")).toBeInTheDocument();
      expect(within(panel).getByText("bWFzdC1zb2Z0LWVzMjU2LWNyZWQtaWQtMDE")).toBeInTheDocument();
      expect(within(panel).getByText(/BEGIN PUBLIC KEY/)).toBeInTheDocument();
      expect(within(panel).getByRole("button", { name: "Copy RP ID" })).toBeInTheDocument();
      expect(within(panel).getByRole("button", { name: "Copy Credential ID" })).toBeInTheDocument();
      expect(within(panel).getByRole("button", { name: "Copy PEM" })).toBeInTheDocument();

      await userEvent.click(toggle);
      expect(screen.queryByLabelText("Verification key details for YubiKey 5C")).not.toBeInTheDocument();
    },
  );
});
