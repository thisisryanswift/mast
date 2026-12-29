import { describe, expect, it } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { ApiProvider } from "@/app/ApiContext";
import { approval, stubApi } from "@/test/utils";
import { ApprovalsPage } from "./ApprovalsPage";
import { ApprovePage } from "./ApprovePage";

function renderPage(path: string, api: ReturnType<typeof stubApi>) {
  return render(
    <ApiProvider client={api}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/approve/:id" element={<ApprovePage />} />
          <Route path="/approvals" element={<ApprovalsPage />} />
        </Routes>
      </MemoryRouter>
    </ApiProvider>,
  );
}

describe("ApprovePage", () => {
  it.each([
    [3, "Vault master password or your account password"],
    [1, "Vault master password"],
  ])("asks for the right password on a Vault with %i members", async (member_count, label) => {
    const api = stubApi({
      getApproval: async () => ({ approval: approval({ vault_locked: true }) }),
      listVaults: async () => ({ vaults: [{ id: "01VAULT", member_count }] }),
    });
    renderPage("/approve/01APPROVAL", api);
    expect(await screen.findByLabelText(label)).toBeInTheDocument();
  });
});

describe("History", () => {
  it("lists summaries page by page and marks misleading capabilities", async () => {
    const listApprovals = async (_: unknown, page: { before?: string }) =>
      page.before
        ? { approvals: [approval({ id: "old", capability: "list_repos" })], next_before: null }
        : { approvals: [approval({ id: "new", capability: "send\u202eliam" })], next_before: "new" };
    const api = stubApi({ listApprovals });
    renderPage("/approvals?tab=history", api);
    const mark = await screen.findByText("[U+202E RLO]");
    expect(mark.closest("code")).toHaveClass("[unicode-bidi:isolate]");
    await userEvent.click(screen.getByRole("button", { name: "Show older requests" }));
    expect(await screen.findByText("list_repos")).toBeInTheDocument();
    expect(api.listApprovals).toHaveBeenLastCalledWith(undefined, { view: "summary", before: "new" });
    expect(within(screen.getByRole("list")).getAllByRole("link")).toHaveLength(2);
    expect(screen.queryByRole("button", { name: "Show older requests" })).not.toBeInTheDocument();
  });
});
