import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { leaveSpa } from "@/lib/navigation";
import { authStatus, renderWithAuth, stubApi, user } from "@/test/utils";
import { AppRoutes } from "@/App";
import { LoginPage } from "./Login";

vi.mock("@/lib/navigation", async (original) => ({
  ...(await original<typeof import("@/lib/navigation")>()),
  leaveSpa: vi.fn(),
}));

describe("LoginPage", () => {
  beforeEach(() => {
    vi.mocked(leaveSpa).mockClear();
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
      expect(await screen.findByLabelText("location")).toHaveTextContent("/vaults");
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
});
