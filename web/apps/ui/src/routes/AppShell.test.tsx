import { describe, expect, it } from "vitest";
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
                <Route path="/vaults" element={<div>Vaults view</div>} />
                <Route path="/vaults/:slug/services" element={<div>Services view</div>} />
                <Route path="/agents" element={<div>Agents view</div>} />
                <Route path="/approvals" element={<div>Approvals view</div>} />
              </Route>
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

  it("expands Identities and Policies under Agents", async () => {
    renderApp("/agents");
    const nav = screen.getByRole("navigation", { name: "Primary" });
    const identities = await within(nav).findByRole("link", { name: "Identities" });
    const policies = within(nav).getByRole("link", { name: "Policies" });
    expect(identities).toHaveAttribute("aria-current", "page");
    expect(policies).not.toHaveAttribute("aria-current");

    await userEvent.click(policies);
    await waitFor(() => expect(policies).toHaveAttribute("aria-current", "page"));
    expect(identities).not.toHaveAttribute("aria-current");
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
});
