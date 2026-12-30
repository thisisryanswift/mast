import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { leaveSpa } from "@/lib/navigation";
import { getPasskeyAssertion, isWebAuthnAvailable } from "@/lib/webauthn";
import { authStatus, renderWithAuth, stubApi, user } from "@/test/utils";
import { AppRoutes } from "@/App";
import { LoginPage } from "./Login";

vi.mock("@/lib/navigation", async (original) => ({
  ...(await original<typeof import("@/lib/navigation")>()),
  leaveSpa: vi.fn(),
}));

vi.mock("@/lib/webauthn", async (original) => ({
  ...(await original<typeof import("@/lib/webauthn")>()),
  isWebAuthnAvailable: vi.fn(() => true),
  getPasskeyAssertion: vi.fn(),
}));

describe("LoginPage", () => {
  beforeEach(() => {
    vi.mocked(leaveSpa).mockClear();
    vi.mocked(isWebAuthnAvailable).mockReturnValue(true);
    vi.mocked(getPasskeyAssertion).mockReset();
    sessionStorage.clear();
  });

  /** Signs in at `/login?next=<next>`. */
  async function signIn(next: string) {
    let signedIn = false;
    renderWithAuth(
      <LoginPage />,
      stubApi({
        authStatus: async () => (signedIn ? authStatus({ authenticated: true, user: user() }) : authStatus()),
        oidcProviders: async () => ({ providers: [] }),
        login: async () => {
          signedIn = true;
          return { user: user(), step_up_valid_until: Date.now() + 60_000 };
        },
      }),
      `/login?next=${encodeURIComponent(next)}`,
      "/login",
    );
    await userEvent.type(await screen.findByLabelText("Username"), "admin");
    await userEvent.type(screen.getByLabelText("Password"), "s3cret-pass");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
  }

  it("returns to the OAuth consent page that sent the User here", async () => {
    const next = "/oauth2/authorize?response_type=code&client_id=c&state=x%26y";
    await signIn(next);
    await waitFor(() => expect(leaveSpa).toHaveBeenCalledWith(next));
  });

  it("remembers the consent page across single sign-on", async () => {
    const next = "/oauth2/authorize?response_type=code&client_id=c";
    const api = stubApi({
      authStatus: async () => authStatus(),
      oidcProviders: async () => ({ providers: [{ id: "kanidm", display_name: "Kanidm" }] }),
    });
    const { unmount } = renderWithAuth(<LoginPage />, api, `/login?next=${encodeURIComponent(next)}`, "/login");
    const link = await screen.findByRole("link", { name: /sign in with kanidm/i });
    link.addEventListener("click", (e) => e.preventDefault());
    await userEvent.click(link);
    unmount();

    // The callback lands on /vaults with a session; the route guard resumes the consent.
    const signedIn = stubApi({
      authStatus: async () => authStatus({ authenticated: true, user: user() }),
      listVaults: async () => ({ vaults: [] }),
      listApprovals: async () => ({ approvals: [] }),
      approvalsStreamUrl: () => "/api/v1/approvals/stream",
    });
    renderWithAuth(<AppRoutes />, signedIn, "/vaults", "/*");
    await waitFor(() => expect(leaveSpa).toHaveBeenCalledWith(next));
    expect(leaveSpa).toHaveBeenCalledTimes(1);
    expect(sessionStorage).toHaveLength(0);
  });

  it.each(["https://evil.example.test/oauth2/authorize?x", "//evil.example.test", "/oauth2/authorize.evil", "/api/v1/ca/cert"])(
    "ignores next=%s",
    async (next) => {
      await signIn(next);
      expect(await screen.findByLabelText("location")).toHaveTextContent("/approvals");
      expect(leaveSpa).not.toHaveBeenCalled();
    },
  );

  it("renders 'Sign in with <Provider>' links for configured OIDC providers", async () => {
    renderWithAuth(
      <LoginPage />,
      stubApi({
        authStatus: async () => authStatus(),
        oidcProviders: async () => ({ providers: [{ id: "kanidm", display_name: "Kanidm" }] }),
      }),
      "/login",
      "/login",
    );
    const link = await screen.findByRole("link", { name: /sign in with kanidm/i });
    expect(link).toHaveAttribute("href", "/api/v1/auth/oidc/login?provider=kanidm");
    expect(screen.getByRole("link", { name: /register/i })).toHaveAttribute("href", "/register");
  });

  it("hides OIDC buttons when providers cannot be loaded", async () => {
    renderWithAuth(
      <LoginPage />,
      stubApi({
        authStatus: async () => authStatus(),
        oidcProviders: async () => {
          throw new Error("404");
        },
      }),
      "/login",
      "/login",
    );
    await screen.findByRole("heading", { name: "Sign in" });
    expect(screen.queryByRole("link", { name: /sign in with/i })).not.toBeInTheDocument();
    expect(screen.getByText(/have an invite/i)).toBeInTheDocument();
  });

  it("prompts for a 2FA code when password login returns mfa_required", async () => {
    let signedIn = false;
    const api = stubApi({
      authStatus: async () => (signedIn ? authStatus({ authenticated: true, user: user() }) : authStatus()),
      oidcProviders: async () => ({ providers: [] }),
      login: async () => ({
        mfa_required: true as const,
        mfa_challenge_id: "ch-123",
        methods: ["totp", "recovery_code"],
      }),
      verifyMfaLogin: async () => {
        signedIn = true;
        return { user: user(), step_up_valid_until: Date.now() + 60_000 };
      },
    });
    renderWithAuth(<LoginPage />, api, "/login", "/login");
    await userEvent.type(await screen.findByLabelText("Username"), "admin");
    await userEvent.type(screen.getByLabelText("Password"), "s3cret-pass");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));

    expect(await screen.findByRole("heading", { name: /two-factor verification/i })).toBeInTheDocument();
    const totpInput = screen.getByLabelText("Authenticator code");
    expect(totpInput).toHaveAttribute("autocomplete", "one-time-code");
    expect(totpInput).toHaveAttribute("name", "totp");
    await userEvent.type(totpInput, "123456");
    await userEvent.click(screen.getByRole("button", { name: /verify & sign in/i }));

    expect(api.verifyMfaLogin).toHaveBeenCalledWith({ challenge_id: "ch-123", code: "123456" });
    expect(await screen.findByLabelText("location")).toHaveTextContent("/approvals");
  });

  it("lets Users switch from Authenticator code to a dedicated Recovery code field", async () => {
    let signedIn = false;
    const api = stubApi({
      authStatus: async () => (signedIn ? authStatus({ authenticated: true, user: user() }) : authStatus()),
      oidcProviders: async () => ({ providers: [] }),
      login: async () => ({
        mfa_required: true as const,
        mfa_challenge_id: "ch-rec",
        methods: ["totp", "recovery_code"],
      }),
      verifyMfaLogin: async () => {
        signedIn = true;
        return { user: user(), step_up_valid_until: Date.now() + 60_000 };
      },
    });
    renderWithAuth(<LoginPage />, api, "/login", "/login");
    await userEvent.type(await screen.findByLabelText("Username"), "admin");
    await userEvent.type(screen.getByLabelText("Password"), "s3cret-pass");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));

    await screen.findByLabelText("Authenticator code");
    await userEvent.click(screen.getByRole("button", { name: /use a recovery code instead/i }));
    const recoveryInput = screen.getByLabelText("Recovery code");
    expect(recoveryInput).toHaveAttribute("autocomplete", "off");
    await userEvent.type(recoveryInput, "AAAA-BBBB-CCCC");
    await userEvent.click(screen.getByRole("button", { name: /verify & sign in/i }));

    expect(api.verifyMfaLogin).toHaveBeenCalledWith({ challenge_id: "ch-rec", code: "AAAA-BBBB-CCCC" });
    expect(await screen.findByLabelText("location")).toHaveTextContent("/approvals");
  });

  it("completes a Passkey-only second factor after password login without showing a TOTP input", async () => {
    let signedIn = false;
    const assertion = {
      id: "cred-1",
      rawId: "cred-1",
      type: "public-key" as const,
      response: { authenticatorData: "ad", clientDataJSON: "cd", signature: "sig", userHandle: null },
      clientExtensionResults: {},
    };
    vi.mocked(getPasskeyAssertion).mockResolvedValue(assertion);
    const api = stubApi({
      authStatus: async () => (signedIn ? authStatus({ authenticated: true, user: user() }) : authStatus()),
      oidcProviders: async () => ({ providers: [] }),
      login: async () => ({
        mfa_required: true as const,
        mfa_challenge_id: "ch-pk-only",
        methods: ["passkey"],
      }),
      mfaPasskeyStart: async () => ({
        webauthn_challenge_id: "wa-123",
        publicKey: { challenge: "abc" },
      }),
      mfaPasskeyFinish: async () => {
        signedIn = true;
        return { user: user(), step_up_valid_until: Date.now() + 60_000 };
      },
    });
    renderWithAuth(<LoginPage />, api, "/login", "/login");
    await userEvent.type(await screen.findByLabelText("Username"), "admin");
    await userEvent.type(screen.getByLabelText("Password"), "s3cret-pass");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));

    expect(await screen.findByRole("heading", { name: /two-factor verification/i })).toBeInTheDocument();
    expect(screen.queryByLabelText(/authenticator code/i)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/recovery code/i)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /verify with passkey/i }));

    expect(api.mfaPasskeyStart).toHaveBeenCalledWith("ch-pk-only");
    expect(api.mfaPasskeyFinish).toHaveBeenCalledWith({
      challenge_id: "ch-pk-only",
      webauthn_challenge_id: "wa-123",
      credential: assertion,
    });
    expect(await screen.findByLabelText("location")).toHaveTextContent("/approvals");
  });
});
