import { describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { ApiProvider } from "@/app/ApiContext";
import { AuthProvider } from "@/app/AuthContext";
import { ThemeProvider } from "@/app/ThemeContext";
import { emitVaultsChanged } from "@/lib/events";
import { approvalList, authStatus, stubApi, user, vault } from "@/test/utils";
import { AppShell } from "./AppShell";

function renderApp(initialRoute: string, api = baseApi()) {
  return render(
    <ThemeProvider>
      <ApiProvider client={api}>
        <MemoryRouter initialEntries={[initialRoute]}>
          <AuthProvider>
            <Routes>
              <Route element={<AppShell />}>
                <Route path="/approvals" element={<div>Approvals view</div>} />
                <Route path="/approve/:id" element={<div>Approval detail view</div>} />
                <Route path="/services" element={<div>All Services view</div>} />
                <Route path="/vaults" element={<div>Vaults view</div>} />
                <Route path="/vaults/:slug/services" element={<div>Services view</div>} />
                <Route path="/bundles" element={<div>Bundles view</div>} />
                <Route path="/agents" element={<div>Agents view</div>} />
                <Route path="/grants" element={<div>Grants view</div>} />
                <Route path="/audit" element={<div>Audit view</div>} />
                <Route path="/users" element={<div>Users view</div>} />
              </Route>
              <Route path="/login" element={<div>Login view</div>} />
            </Routes>
          </AuthProvider>
        </MemoryRouter>
      </ApiProvider>
    </ThemeProvider>,
  );
}

function baseApi(vaults = [
  vault({ id: "01V1", slug: "work", display_name: "Work", unlocked: true }),
  vault({ id: "01V2", slug: "personal", display_name: "Personal", unlocked: false }),
]) {
  return stubApi({
    authStatus: async () => authStatus({ authenticated: true, user: user() }),
    listApprovals: async () => approvalList([]),
    approvalsStreamUrl: () => "/api/v1/approvals/stream",
    listVaults: async () => ({ vaults }),
  });
}

describe("AppShell expanding sidebar", () => {
  it("lists vaults under Vaults, highlights the active vault, and refreshes on VAULTS_CHANGED", async () => {
    let list = [
      vault({ id: "01V1", slug: "work", display_name: "Work", unlocked: true }),
      vault({ id: "01V2", slug: "personal", display_name: "Personal", unlocked: false }),
    ];
    const api = stubApi({
      authStatus: async () => authStatus({ authenticated: true, user: user() }),
      listApprovals: async () => approvalList([]),
      approvalsStreamUrl: () => "/api/v1/approvals/stream",
      listVaults: async () => ({ vaults: list }),
    });

    renderApp("/vaults", api);
    const nav = screen.getByRole("navigation", { name: "Primary" });
    const workLink = await within(nav).findByRole("link", { name: "Work" });
    const personalLink = within(nav).getByRole("link", { name: /Personal/ });
    expect(workLink).toHaveAttribute("href", "/vaults/work/services?vault_id=01V1");
    expect(within(personalLink).getByLabelText("Locked")).toBeInTheDocument();

    await userEvent.click(workLink);
    expect(workLink).toHaveAttribute("aria-current", "page");

    list = [...list, vault({ id: "01V3", slug: "media", display_name: "Media", unlocked: true })];
    act(() => emitVaultsChanged());
    expect(await within(nav).findByRole("link", { name: "Media" })).toBeInTheDocument();
  });

  it("shows Agents and Grants as flat peers under Access without nested sub-sections", async () => {
    renderApp("/agents");
    const nav = screen.getByRole("navigation", { name: "Primary" });
    const agents = await within(nav).findByRole("link", { name: "Agents" });
    const grants = within(nav).getByRole("link", { name: "Grants" });
    expect(agents).toHaveAttribute("aria-current", "page");
    expect(grants).not.toHaveAttribute("aria-current");
    expect(within(nav).queryByRole("link", { name: "Identities" })).not.toBeInTheDocument();
    expect(within(nav).queryByRole("link", { name: "Policies" })).not.toBeInTheDocument();

    await userEvent.click(grants);
    expect(await screen.findByText("Grants view")).toBeInTheDocument();
    expect(grants).toHaveAttribute("aria-current", "page");
    expect(agents).not.toHaveAttribute("aria-current");
  });

  it("expands Inbox, History, and Notification Channels under Approvals", async () => {
    renderApp("/approvals");
    const nav = screen.getByRole("navigation", { name: "Primary" });
    const inbox = await within(nav).findByRole("link", { name: "Inbox" });
    const history = within(nav).getByRole("link", { name: "History" });
    const channels = within(nav).getByRole("link", { name: "Notification Channels" });
    expect(inbox).toHaveAttribute("aria-current", "page");

    await userEvent.click(channels);
    await waitFor(() => expect(channels).toHaveAttribute("aria-current", "page"));
    expect(history).not.toHaveAttribute("aria-current");
  });

  it("keeps desktop Approvals active and expanded on /approve/:id while hiding the mobile bottom nav for focused review", async () => {
    renderApp("/approve/01APPROVAL");
    expect(await screen.findByText("Approval detail view")).toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "Primary" });
    const approvals = within(nav).getByRole("link", { name: "Approvals" });
    expect(approvals.className).toContain("bg-surface-2");
    expect(within(nav).getByRole("link", { name: "Inbox" })).toHaveAttribute("aria-current", "page");
    expect(within(nav).getByRole("link", { name: "History" })).toBeInTheDocument();
    expect(within(nav).getByRole("link", { name: "Notification Channels" })).toBeInTheDocument();
    expect(screen.queryByRole("navigation", { name: "Mobile" })).not.toBeInTheDocument();
  });

  it("orders Option A nav groups, makes MAST wordmarks link to /approvals, and toggles mobile More navigation", async () => {
    renderApp("/services");
    expect(await screen.findByText("All Services view")).toBeInTheDocument();

    const nav = screen.getByRole("navigation", { name: "Primary" });
    const links = within(nav).getAllByRole("link").map((el) => el.textContent?.trim());
    expect(links).toEqual(["Approvals", "Services", "Vaults", "Bundles", "Agents", "Grants", "Users", "Audit"]);
    expect(within(nav).getByText("Credentials")).toBeInTheDocument();
    expect(within(nav).getByText("Access")).toBeInTheDocument();
    expect(within(nav).getByText("Log")).toBeInTheDocument();

    // Both desktop and mobile wordmarks link back to /approvals
    const homeLinks = screen.getAllByRole("link", { name: "MAST home" });
    expect(homeLinks).toHaveLength(2);
    for (const link of homeLinks) expect(link).toHaveAttribute("href", "/approvals");

    await userEvent.click(homeLinks[0]!);
    expect(await screen.findByText("Approvals view")).toBeInTheDocument();

    // Mobile top bar stays minimal (MAST home + Panic Lock only; Account & Log out live in More and /account)
    const banner = screen.getByRole("banner");
    expect(within(banner).getByRole("link", { name: "MAST home" })).toBeInTheDocument();
    expect(within(banner).getByRole("button", { name: "Panic Lock" })).toBeInTheDocument();
    expect(within(banner).queryByRole("link", { name: "Account & Security" })).not.toBeInTheDocument();
    expect(within(banner).queryByRole("button", { name: "Log out" })).not.toBeInTheDocument();

    // Mobile bottom bar has 4 links + More button opening Approvals sub-pages, Access, Credentials & Log, and Account/Log out
    const mobile = screen.getByRole("navigation", { name: "Mobile" });
    expect(within(mobile).getAllByRole("link").map((el) => el.textContent?.trim())).toEqual([
      "Approvals",
      "Services",
      "Vaults",
      "Agents",
    ]);
    const moreBtn = within(mobile).getByRole("button", { name: "More" });
    expect(moreBtn).toHaveAttribute("aria-expanded", "false");

    await userEvent.click(moreBtn);
    expect(moreBtn).toHaveAttribute("aria-expanded", "true");
    const moreNav = screen.getByRole("navigation", { name: "More navigation" });
    expect(within(moreNav).getAllByRole("link").map((el) => el.textContent?.trim())).toEqual([
      "History",
      "Notification Channels",
      "Grants",
      "Users",
      "Bundles",
      "Audit",
      "Account & Security@admin",
    ]);
    expect(within(moreNav).getByRole("button", { name: "Log out" })).toBeInTheDocument();
    // Focus moves into the mobile sheet on open, and Escape restores focus to the trigger
    expect(moreNav.contains(document.activeElement)).toBe(true);
    await userEvent.keyboard("{Escape}");
    expect(screen.queryByRole("navigation", { name: "More navigation" })).not.toBeInTheDocument();
    expect(document.activeElement).toBe(moreBtn);

    await userEvent.click(moreBtn);
    const reopenedMore = screen.getByRole("navigation", { name: "More navigation" });
    await userEvent.click(within(reopenedMore).getByRole("link", { name: "Bundles" }));
    expect(await screen.findByText("Bundles view")).toBeInTheDocument();
    expect(screen.queryByRole("navigation", { name: "More navigation" })).not.toBeInTheDocument();
    expect(within(mobile).getByRole("button", { name: /more \(current: bundles\)/i })).toBeInTheDocument();

    // Navigating to History via More highlights More rather than double-highlighting Approvals
    await userEvent.click(within(mobile).getByRole("button", { name: /more/i }));
    await userEvent.click(within(screen.getByRole("navigation", { name: "More navigation" })).getByRole("link", { name: "History" }));
    expect(await screen.findByText("Approvals view")).toBeInTheDocument();
    expect(within(mobile).getByRole("button", { name: /more \(current: history\)/i })).toBeInTheDocument();
    expect(within(mobile).getByRole("link", { name: "Approvals" }).className).not.toContain("before:bg-accent");
  });

  it("tells Vaults of the same name apart", async () => {
    const team = { display_name: "Team", unlocked: true };
    renderApp("/vaults", baseApi([vault({ id: "01V1", slug: "ops", ...team }), vault({ id: "01V2", slug: "dev", ...team })]));
    expect(await screen.findByRole("link", { name: "Team (ops)" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Team (dev)" })).toBeInTheDocument();
  });

  it("shows Vaults as locked right after Panic Lock, before they are loaded again", async () => {
    let calls = 0;
    const api = stubApi({
      authStatus: async () => authStatus({ authenticated: true, user: user() }),
      listApprovals: async () => approvalList([]),
      approvalsStreamUrl: () => "/api/v1/approvals/stream",
      listVaults: () => (calls++ ? new Promise(() => {}) : Promise.resolve({ vaults: [vault({ id: "01V1", display_name: "Work" })] })),
      panicLock: async () => ({ locked_vault_ids: ["01V1"] }),
    });
    renderApp("/vaults", api);
    const work = await screen.findByRole("link", { name: "Work" });
    await userEvent.click(screen.getAllByRole("button", { name: "Panic Lock" })[0]!);
    await userEvent.click(screen.getByRole("button", { name: /engage panic lock/i }));
    expect(await within(work).findByLabelText("Locked")).toBeInTheDocument();
    expect(calls).toBe(2);
  });

  it("closes the More sheet when the screen gets wide enough for the sidebar", async () => {
    let widen!: (e: { matches: boolean }) => void;
    vi.stubGlobal("matchMedia", () => ({
      matches: false,
      addEventListener: (_type: string, listener: typeof widen) => (widen = listener),
      removeEventListener: () => {},
    }));
    try {
      renderApp("/services");
      await userEvent.click(await screen.findByRole("button", { name: "More" }));
      expect(screen.getByRole("navigation", { name: "More navigation" })).toBeInTheDocument();
      act(() => widen({ matches: true }));
      expect(screen.queryByRole("navigation", { name: "More navigation" })).not.toBeInTheDocument();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("offers Log out in the desktop sidebar and hides the top bar on desktop", async () => {
    let authed = true;
    const api = stubApi({
      authStatus: async () => authStatus({ authenticated: authed, user: authed ? user() : null }),
      listApprovals: async () => approvalList([]),
      approvalsStreamUrl: () => "/api/v1/approvals/stream",
      listVaults: async () => ({ vaults: [] }),
      logout: async () => {
        authed = false;
      },
    });
    renderApp("/services", api);
    expect(await screen.findByText("All Services view")).toBeInTheDocument();
    expect(screen.getByRole("banner").className).toContain("md:hidden");
    const sidebar = screen.getByRole("complementary");
    const panicBtn = within(sidebar).getByRole("button", { name: "Panic Lock" });
    expect(panicBtn.className).toContain("bg-deny-fill");
    expect(within(sidebar).queryByRole("group", { name: "Appearance" })).not.toBeInTheDocument();
    const accountLink = within(sidebar).getByRole("link", { name: "admin" });
    const logoutBtn = within(sidebar).getByRole("button", { name: "Log out" });
    expect(accountLink.className).toContain("text-[15px]");
    expect(logoutBtn.className).toContain("text-[15px]");
    await userEvent.click(logoutBtn);
    expect(api.logout).toHaveBeenCalledTimes(1);
    expect(await screen.findByText("Login view")).toBeInTheDocument();
  });

  it("surfaces an inline retryable error and stays on the current page when Log out fails while the session remains live", async () => {
    let authed = true;
    let fail = true;
    const api = stubApi({
      authStatus: async () => authStatus({ authenticated: authed, user: authed ? user() : null }),
      listApprovals: async () => approvalList([]),
      approvalsStreamUrl: () => "/api/v1/approvals/stream",
      listVaults: async () => ({ vaults: [] }),
      logout: async () => {
        if (fail) throw new Error("Service unavailable");
        authed = false;
      },
    });
    renderApp("/services", api);
    expect(await screen.findByText("All Services view")).toBeInTheDocument();

    const mobile = screen.getByRole("navigation", { name: "Mobile" });
    await userEvent.click(within(mobile).getByRole("button", { name: "More" }));
    await userEvent.click(within(screen.getByRole("navigation", { name: "More navigation" })).getByRole("button", { name: "Log out" }));

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/could not log out: service unavailable/i);
    expect(screen.getByText("All Services view")).toBeInTheDocument();
    const retryBtn = within(alert).getByRole("button", { name: "Retry" });
    expect(document.activeElement).toBe(retryBtn);

    fail = false;
    await userEvent.click(retryBtn);
    expect(await screen.findByText("Login view")).toBeInTheDocument();
  });
});
