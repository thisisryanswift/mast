import { afterEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Link, MemoryRouter, Route, Routes } from "react-router-dom";
import { ApiProvider } from "@/app/ApiContext";
import { ApprovalsProvider } from "@/app/ApprovalsContext";
import { approval, approvalList, stubApi } from "@/test/utils";
import { ApprovalsPage } from "./ApprovalsPage";
import { ApprovePage } from "./ApprovePage";

function renderPage(path: string, api: ReturnType<typeof stubApi>) {
  return render(
    <ApiProvider client={api}>
      <MemoryRouter initialEntries={[path]}>
        <Link to="/approve/B">to B</Link>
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

  it("takes everything of a request off the page when it moves on to another", async () => {
    const detail = (id: string) => {
      const args = { note: `for ${id} only` };
      return approval({ id, call_args: args, call_args_canonical_json: JSON.stringify(args) });
    };
    let answerB: (fail: boolean) => void = () => {};
    const api = stubApi({
      listVaults: async () => ({ vaults: [] }),
      getApproval: (id: string) =>
        id === "A"
          ? Promise.resolve({ approval: detail("A") })
          : new Promise((resolve, reject) => {
              answerB = (fail) => (fail ? reject(new Error("B is not there")) : resolve({ approval: detail("B") }));
            }),
    });
    const expectNothingOfA = () => {
      expect(screen.queryByText("for A only")).not.toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /approve|deny|lease|promote/i })).not.toBeInTheDocument();
    };
    for (const fail of [false, true]) {
      const { unmount } = renderPage("/approve/A", api);
      expect(await screen.findByText("for A only")).toBeInTheDocument();
      await userEvent.click(screen.getByRole("link", { name: "to B" }));
      expectNothingOfA();
      expect(screen.getByText("Loading…")).toBeInTheDocument();
      await act(async () => answerB(fail));
      if (fail) {
        expect(await screen.findByText("B is not there")).toBeInTheDocument();
        expectNothingOfA();
      } else {
        expect(await screen.findByText("for B only")).toBeInTheDocument();
        expect(screen.queryByText("for A only")).not.toBeInTheDocument();
      }
      unmount();
    }
  });

  it("does not show an answer about another request", async () => {
    const api = stubApi({
      listVaults: async () => ({ vaults: [] }),
      getApproval: async () => ({ approval: approval({ id: "OTHER" }) }),
    });
    renderPage("/approve/A", api);
    expect(await screen.findByText(/answered with another request/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /approve/i })).not.toBeInTheDocument();
  });
});

describe("History", () => {
  it("lists summaries page by page and marks misleading capabilities", async () => {
    const listApprovals = async (_: unknown, page: { before?: string }) =>
      page.before
        ? approvalList([approval({ id: "old", capability: "list_repos" })])
        : approvalList([approval({ id: "new", capability: "send\u202eliam" })], { next_before: "new" });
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

  it("says next to a clipped name what is missing and whether anything is hidden", async () => {
    const names = [
      `${"a".repeat(200)}\ufe00`,
      `${"b".repeat(199)}🚀tail`,
      "c".repeat(200),
      `${"d".repeat(200)}tail\ufe00`,
    ];
    const listApprovals = async () => approvalList(names.map((capability, i) => approval({ id: `${i}`, capability })));
    renderPage("/approvals?tab=history", stubApi({ listApprovals }));
    // And one to another page.
    await waitFor(() => expect(screen.getAllByRole("link")).toHaveLength(names.length + 1));
    const shown = screen.getAllByRole("link").flatMap((link) => [...link.querySelectorAll("code")]);
    expect(shown.map((code) => [code.textContent, ...[...code.parentElement!.children].slice(1).map((e) => e.textContent)])).toEqual([
      [`${"a".repeat(200)}[U+FE00 VS]`, "hidden characters"],
      [`${"b".repeat(199)}🚀`, "…"],
      ["c".repeat(200)],
      ["d".repeat(200), "…", "hidden characters"],
    ]);
    // Only the name is clipped, never the notes about it.
    for (const code of shown) {
      expect(code).toHaveClass("truncate");
      expect(code.parentElement!.closest(".truncate")).toBeNull();
      for (const note of [...code.parentElement!.children].slice(1)) expect(note).toHaveClass("shrink-0");
    }
  });

  it("returns to History when opened from the History tab", async () => {
    const item = approval({ id: "hist-1", status: "denied", capability: "delete_repo" });
    const api = stubApi({
      listApprovals: async () => approvalList([item]),
      getApproval: async () => ({ approval: item }),
      listVaults: async () => ({ vaults: [] }),
    });
    renderPage("/approvals?tab=history", api);
    await userEvent.click(await screen.findByRole("link", { name: /delete_repo/i }));
    const back = await screen.findByRole("link", { name: "History" });
    expect(back).toHaveAttribute("href", "/approvals?tab=history");
  });

  it("renders human-readable scope labels and fixed-width status badges in History", async () => {
    const items = [
      approval({ id: "1", status: "consumed", decision_scope: "once", capability: "docs" }),
      approval({ id: "2", status: "consumed", decision_scope: "lease", capability: "list_repos" }),
      approval({ id: "3", status: "approved", decision_scope: "promote_allow", capability: "whoami" }),
      approval({ id: "4", status: "denied", decision_scope: null, capability: "delete_repo" }),
    ];
    renderPage("/approvals?tab=history", stubApi({ listApprovals: async () => approvalList(items) }));
    expect(await screen.findByText("Approved once")).toBeInTheDocument();
    expect(screen.getByText("Timed lease")).toBeInTheDocument();
    expect(screen.getByText("Promoted to Allow")).toBeInTheDocument();
    expect(screen.getByText("denied")).toHaveClass("w-22", "justify-center");
    expect(screen.getAllByText("consumed")[0]).toHaveClass("w-22", "justify-center");
  });
});

describe("a long Inbox", () => {
  afterEach(() => vi.unstubAllGlobals());

  /** `count` listed requests, and an API whose details have to be answered by hand. */
  function longInbox(count: number) {
    const signals = new Map<string, AbortSignal>();
    const answers = new Map<string, () => void>();
    const listed = Array.from({ length: count }, (_, i) =>
      approval({ id: `r${i}`, call_args: null, call_args_canonical_json: null }),
    );
    const api = stubApi({
      listVaults: async () => ({ vaults: [] }),
      listApprovals: async () => approvalList(listed),
      approvalsStreamUrl: () => "/stream",
      getApproval: (id: string, signal: AbortSignal) => {
        signals.set(id, signal);
        return new Promise((resolve) => answers.set(id, () => resolve({ approval: approval({ id }) })));
      },
    });
    const view = render(
      <ApiProvider client={api}>
        <MemoryRouter initialEntries={["/approvals"]}>
          <ApprovalsProvider>
            <ApprovalsPage />
          </ApprovalsProvider>
        </MemoryRouter>
      </ApiProvider>,
    );
    return { view, api, signals, answers };
  }

  it("loads a few requests at a time, lets each be denied meanwhile, and stops when it is left", async () => {
    const { view, signals, answers } = longInbox(30);
    await waitFor(() => expect(signals.size).toBe(4));
    expect(screen.getAllByRole("button", { name: "Deny" })).toHaveLength(30);
    for (const deny of screen.getAllByRole("button", { name: "Deny" })) expect(deny).toBeEnabled();
    for (const approve of screen.getAllByRole("button", { name: "Approve Once" })) expect(approve).toBeDisabled();

    await act(async () => answers.get("r1")!());
    await waitFor(() => expect(signals.size).toBe(5));
    expect([...signals.keys()]).toEqual(["r0", "r1", "r2", "r3", "r4"]);

    view.unmount();
    for (const id of ["r0", "r2", "r3", "r4"]) {
      expect(signals.get(id)!.aborted).toBe(true);
      answers.get(id)!();
    }
    await act(async () => {});
    expect(signals.size).toBe(5);
  });

  it("only loads what comes near the visible part of the page", async () => {
    const observed = new Map<Element, (visible: boolean) => void>();
    vi.stubGlobal(
      "IntersectionObserver",
      class {
        #report: IntersectionObserverCallback;
        constructor(report: IntersectionObserverCallback) {
          this.#report = report;
        }
        observe(target: Element) {
          const report = (isIntersecting: boolean) =>
            this.#report([{ isIntersecting } as IntersectionObserverEntry], this as unknown as IntersectionObserver);
          observed.set(target, report);
        }
        disconnect() {}
      },
    );
    const { signals, answers } = longInbox(10);
    await waitFor(() => expect(observed.size).toBe(10));
    expect(signals.size).toBe(0);
    const reports = [...observed.values()];
    await act(async () => {
      reports[0]!(false);
      reports[7]!(true);
    });
    await waitFor(() => expect([...signals.keys()]).toEqual(["r7"]));
    await act(async () => answers.get("r7")!());
    await waitFor(() => expect(screen.getAllByRole("button", { name: "Approve Once" })[7]).toBeEnabled());
    expect(screen.getAllByRole("button", { name: "Approve Once" })[6]).toBeDisabled();
  });
});
