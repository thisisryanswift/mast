import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AppRoutes } from "@/App";
import { StepUpProvider } from "@/app/StepUp";
import { ApiError, createApiClient } from "@/lib/api";
import { leaveSpa } from "@/lib/navigation";
import { authStatus, renderWithAuth, stubApi, user } from "@/test/utils";

vi.mock("@/lib/navigation", async (original) => ({
  ...(await original<typeof import("@/lib/navigation")>()),
  leaveSpa: vi.fn(),
}));

const ID = "a".repeat(43);
const CODE = "ABCD-2345";
const ROUTE = `/cli-login?id=${ID}&code=${CODE}`;
const signedIn = async () => authStatus({ authenticated: true, user: user() });
const open = (api: Parameters<typeof renderWithAuth>[1], route = ROUTE) =>
  renderWithAuth(<AppRoutes />, api, route, "/*");

describe("CliLoginPage", () => {
  beforeEach(() => {
    vi.mocked(leaveSpa).mockClear();
    sessionStorage.clear();
  });

  it("shows what is being approved and approves it", async () => {
    const api = stubApi({ authStatus: signedIn, approveCliLogin: async () => ({ status: "approved" }) });
    open(api, `${ROUTE}&label=test+laptop`);
    expect(await screen.findByLabelText("Login code")).toHaveTextContent(CODE);
    expect(screen.getByText("@admin")).toBeInTheDocument();
    expect(screen.getByText(/test laptop/)).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent(
      /only approve if you just ran mast login and the code matches your terminal/i,
    );
    expect(api.approveCliLogin).not.toHaveBeenCalled();

    await userEvent.click(screen.getByRole("button", { name: "Approve CLI login" }));
    expect(await screen.findByText("CLI login approved")).toBeInTheDocument();
    expect(api.approveCliLogin).toHaveBeenCalledExactlyOnceWith({ login_id: ID, user_code: CODE });
    expect(screen.queryByRole("button", { name: /approve|deny/i })).not.toBeInTheDocument();
  });

  it("denies", async () => {
    const api = stubApi({ authStatus: signedIn, denyCliLogin: async () => ({ status: "denied" }) });
    open(api);
    await userEvent.click(await screen.findByRole("button", { name: "Deny" }));
    expect(await screen.findByText("CLI login denied")).toBeInTheDocument();
    expect(api.denyCliLogin).toHaveBeenCalledExactlyOnceWith({ login_id: ID, user_code: CODE });
  });

  it("asks for a step-up and then approves", async () => {
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
    let steppedUp = false;
    const fetch = vi.fn(async (url: string) => {
      switch (url) {
        case "/api/v1/auth/status":
          return json(200, await signedIn());
        case "/api/v1/auth/step-up/password":
          steppedUp = true;
          return json(200, { step_up_valid_until: Date.now() + 300_000 });
        case "/api/v1/auth/cli/approve":
          return steppedUp
            ? json(200, { status: "approved" })
            : json(403, { error: { code: "step_up_required", message: "Step-up required" } });
        default:
          return json(404, {});
      }
    });
    renderWithAuth(
      <StepUpProvider>
        <AppRoutes />
      </StepUpProvider>,
      createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch }),
      ROUTE,
      "/*",
    );
    await userEvent.click(await screen.findByRole("button", { name: "Approve CLI login" }));
    const dialog = await screen.findByRole("dialog", { name: /confirm it’s you/i });
    await userEvent.type(within(dialog).getByLabelText(/account password/i), "s3cret-pass");
    await userEvent.click(within(dialog).getByRole("button", { name: /^verify$/i }));
    expect(await screen.findByText("CLI login approved")).toBeInTheDocument();
  });

  it.each([
    [404, "Login not found"],
    [409, "Already decided"],
    [410, "Login expired"],
  ])("ends on %i", async (status, title) => {
    const api = stubApi({
      authStatus: signedIn,
      approveCliLogin: async () => {
        throw new ApiError(status, "not_found", "gone");
      },
    });
    open(api);
    await userEvent.click(await screen.findByRole("button", { name: "Approve CLI login" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(title);
    expect(screen.queryByRole("button", { name: /approve|deny/i })).not.toBeInTheDocument();
  });

  it("can be retried after a temporary failure", async () => {
    const api = stubApi({
      authStatus: signedIn,
      approveCliLogin: async () => {
        throw new ApiError(429, "rate_limited", "Slow down");
      },
    });
    open(api);
    await userEvent.click(await screen.findByRole("button", { name: "Approve CLI login" }));
    expect(await screen.findByText("Slow down")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Approve CLI login" })).toBeEnabled();
  });

  it.each(["/cli-login", `/cli-login?id=${ID}`, `/cli-login?id=short&code=${CODE}`, `/cli-login?id=${ID}&code=nope`])(
    "refuses the incomplete link %s",
    async (route) => {
      open(stubApi({ authStatus: signedIn }), route);
      expect(await screen.findByText("Invalid link")).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /approve|deny/i })).not.toBeInTheDocument();
    },
  );

  it("comes back with its code after a password login", async () => {
    let authenticated = false;
    const api = stubApi({
      authStatus: async () => (authenticated ? signedIn() : authStatus()),
      oidcProviders: async () => ({ providers: [] }),
      login: async () => {
        authenticated = true;
        return { user: user(), step_up_valid_until: Date.now() + 60_000 };
      },
    });
    open(api);
    await userEvent.type(await screen.findByLabelText("Username"), "admin");
    await userEvent.type(screen.getByLabelText("Password"), "s3cret-pass");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByLabelText("Login code")).toHaveTextContent(CODE);
  });

  it("comes back with its code after single sign-on, which always lands on /vaults", async () => {
    const signedOut = stubApi({
      authStatus: async () => authStatus(),
      oidcProviders: async () => ({ providers: [{ id: "idp", display_name: "IdP" }] }),
    });
    const { unmount } = open(signedOut);
    const link = await screen.findByRole("link", { name: /sign in with idp/i });
    link.addEventListener("click", (e) => e.preventDefault());
    await userEvent.click(link);
    unmount();

    const api = stubApi({
      authStatus: signedIn,
      listVaults: async () => ({ vaults: [] }),
      listApprovals: async () => ({ approvals: [] }),
      approvalsStreamUrl: () => "/api/v1/approvals/stream",
    });
    open(api, "/vaults");
    await waitFor(() => expect(leaveSpa).toHaveBeenCalledExactlyOnceWith(ROUTE));
  });
});
