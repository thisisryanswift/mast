import { beforeEach, describe, expect, it, vi } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AppRoutes } from "@/App";
import { StepUpProvider } from "@/app/StepUp";
import { ApiError, createApiClient } from "@/lib/api";
import { leaveSpa } from "@/lib/navigation";
import type { CliLoginDto } from "@/lib/types";
import { authStatus, renderWithAuth, stubApi, user } from "@/test/utils";

vi.mock("@/lib/navigation", async (original) => ({
  ...(await original<typeof import("@/lib/navigation")>()),
  leaveSpa: vi.fn(),
}));

const ID = "a".repeat(43);
const CODE = "ABCD-2345";
const ROUTE = `/cli-login?id=${ID}&code=${CODE}`;
const TOKEN = "consent-admin";
const pending = (over: Partial<CliLoginDto> = {}): CliLoginDto => ({
  status: "pending",
  label: "test laptop",
  expires_in: 300,
  user: { id: "01USER", username: "admin", role: "admin" },
  consent_token: TOKEN,
  ...over,
});
const inspectCliLogin = async () => pending();
const signedIn = async () => authStatus({ authenticated: true, user: user() });
const open = (api: Parameters<typeof renderWithAuth>[1], route = ROUTE) =>
  renderWithAuth(<AppRoutes />, api, route, "/*");

describe("CliLoginPage", () => {
  beforeEach(() => {
    vi.mocked(leaveSpa).mockClear();
    sessionStorage.clear();
  });

  it("shows what is being approved and approves it", async () => {
    const api = stubApi({
      authStatus: signedIn,
      inspectCliLogin,
      approveCliLogin: async () => ({ status: "approved" }),
    });
    // Whatever else the address says is not what the server knows.
    open(api, `${ROUTE}&label=trusted+laptop&label=x&user=bob`);
    expect(await screen.findByLabelText("Login code")).toHaveTextContent(CODE);
    expect(screen.getByLabelText("Signs in as")).toHaveTextContent("@admin");
    expect(screen.getByText("test laptop").tagName).toBe("BDI");
    expect(screen.getByText(/not verified/)).toBeInTheDocument();
    expect(screen.queryByText(/trusted laptop/)).not.toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent(
      /only approve if you just ran mast login and the code matches your terminal/i,
    );
    expect(api.approveCliLogin).not.toHaveBeenCalled();

    await userEvent.click(screen.getByRole("button", { name: "Approve CLI login" }));
    expect(await screen.findByText("CLI login approved")).toBeInTheDocument();
    expect(api.approveCliLogin).toHaveBeenCalledExactlyOnceWith(
      { login_id: ID, user_code: CODE, consent_token: TOKEN },
      expect.any(AbortSignal),
    );
    expect(screen.queryByRole("button", { name: /approve|deny/i })).not.toBeInTheDocument();
  });

  it("denies", async () => {
    const api = stubApi({ authStatus: signedIn, inspectCliLogin, denyCliLogin: async () => ({ status: "denied" }) });
    open(api);
    await userEvent.click(await screen.findByRole("button", { name: "Deny" }));
    expect(await screen.findByText("CLI login denied")).toBeInTheDocument();
    expect(api.denyCliLogin).toHaveBeenCalledExactlyOnceWith(
      { login_id: ID, user_code: CODE, consent_token: TOKEN },
      expect.any(AbortSignal),
    );
  });

  it("asks for a step-up and then approves", async () => {
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
    let steppedUp = false;
    const fetch = vi.fn(async (url: string) => {
      switch (url) {
        case "/api/v1/auth/status":
          return json(200, await signedIn());
        case "/api/v1/auth/cli/inspect":
          return json(200, pending());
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
    await userEvent.type(await within(dialog).findByLabelText(/user password/i), "s3cret-pass");
    await userEvent.click(within(dialog).getByRole("button", { name: /^verify$/i }));
    expect(await screen.findByText("CLI login approved")).toBeInTheDocument();
  });

  it("shows the new account and asks again if the account changed, even during a step-up", async () => {
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
    // Admin opens the page; Bob signs in elsewhere while admin's step-up dialog is open.
    let current = "admin";
    const approvals: string[] = [];
    const fetch = vi.fn(async (url: string, init?: RequestInit) => {
      switch (url) {
        case "/api/v1/auth/status":
          return json(200, authStatus({ authenticated: true, user: user({ username: current }) }));
        case "/api/v1/auth/cli/inspect":
          return json(
            200,
            pending({ user: { id: current, username: current, role: "member" }, consent_token: `consent-${current}` }),
          );
        case "/api/v1/auth/step-up/password":
          current = "bob";
          return json(200, { step_up_valid_until: Date.now() + 300_000 });
        case "/api/v1/auth/cli/approve": {
          const { consent_token } = JSON.parse(String(init?.body)) as { consent_token: string };
          approvals.push(consent_token);
          if (consent_token !== `consent-${current}`)
            return json(409, {
              error: { code: "conflict", message: "changed", details: { consent_changed: true } },
            });
          return current === "bob"
            ? json(200, { status: "approved" })
            : json(403, { error: { code: "step_up_required", message: "Step-up required" } });
        }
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
    expect(await screen.findByLabelText("Signs in as")).toHaveTextContent("@admin");
    await userEvent.click(screen.getByRole("button", { name: "Approve CLI login" }));
    const dialog = await screen.findByRole("dialog", { name: /confirm it’s you/i });
    await userEvent.type(await within(dialog).findByLabelText(/user password/i), "s3cret-pass");
    await userEvent.click(within(dialog).getByRole("button", { name: /^verify$/i }));

    expect(await screen.findByText("The signed-in User changed")).toBeInTheDocument();
    expect(screen.getByLabelText("Signs in as")).toHaveTextContent("@bob");
    expect(screen.queryByText("CLI login approved")).not.toBeInTheDocument();
    expect(approvals).toEqual(["consent-admin", "consent-admin"]);

    await userEvent.click(screen.getByRole("button", { name: "Approve CLI login" }));
    expect(await screen.findByText("CLI login approved")).toBeInTheDocument();
    expect(approvals.at(-1)).toBe("consent-bob");
  });

  it("says so if the login already ended when the page opens, and can retry a failed load", async () => {
    let failures = 0;
    const api = stubApi({
      authStatus: signedIn,
      inspectCliLogin: async () => {
        failures += 1;
        throw failures === 1 ? new ApiError(429, "rate_limited", "Slow down") : new ApiError(410, "not_found", "gone");
      },
    });
    open(api);
    expect(await screen.findByText("Slow down")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /approve|deny/i })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("Login expired")).toBeInTheDocument();
  });

  it.each([
    [404, "Login not found"],
    [409, "Already decided"],
    [410, "Login expired"],
  ])("ends on %i", async (status, title) => {
    const api = stubApi({
      authStatus: signedIn,
      inspectCliLogin,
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
      inspectCliLogin,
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
      inspectCliLogin,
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
