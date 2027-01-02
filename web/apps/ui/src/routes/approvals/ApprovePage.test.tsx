import { afterEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Link, MemoryRouter, Route, Routes } from "react-router-dom";
import { ApiProvider } from "@/app/ApiContext";
import { ApprovalsProvider } from "@/app/ApprovalsContext";
import { approval, approvalList, stubApi } from "@/test/utils";
import type { ApprovalRequestDto, DecideRequest } from "@/lib/types";
import { ApprovalsPage } from "./ApprovalsPage";
import { ApprovePage } from "./ApprovePage";
import { reconcile } from "./exactArgs";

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
    [3, "Vault master password or your User password"],
    [1, "User password (or Vault master password)"],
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

  it("links to the next pending request when sibling approvals are queued", async () => {
    const api = stubApi({
      listVaults: async () => ({ vaults: [] }),
      listApprovals: async () => approvalList([approval({ id: "A" }), approval({ id: "B", capability: "delete_repo" })]),
      approvalsStreamUrl: () => "/stream",
      getApproval: async (id: string) => ({ approval: approval({ id }) }),
    });
    render(
      <ApiProvider client={api}>
        <MemoryRouter initialEntries={["/approve/A"]}>
          <ApprovalsProvider>
            <Routes>
              <Route path="/approve/:id" element={<ApprovePage />} />
            </Routes>
          </ApprovalsProvider>
        </MemoryRouter>
      </ApiProvider>,
    );
    const nextLink = await screen.findByRole("link", { name: /next pending \(1 more\)/i });
    expect(nextLink).toHaveAttribute("href", "/approve/B");
  });
});

describe("History", () => {
  it("lists summaries page by page, marks misleading capabilities, and filters by status", async () => {
    const listApprovals = async (status: string | undefined, page: { before?: string }) => {
      if (status === "denied") {
        return approvalList([approval({ id: "den-1", status: "denied", capability: "delete_repo" })]);
      }
      return page.before
        ? approvalList([approval({ id: "old", capability: "list_repos" })])
        : approvalList([approval({ id: "new", capability: "send\u202eliam", call_hash_hex: "12345678" + "a".repeat(120) })], {
            next_before: "new",
          });
    };
    const api = stubApi({ listApprovals });
    renderPage("/approvals?tab=history", api);
    const mark = await screen.findByText("[U+202E RLO]");
    expect(mark.closest("code")).toHaveClass("[unicode-bidi:isolate]");
    expect(screen.getByText("#12345678")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Show older requests" }));
    expect(await screen.findByText("list_repos")).toBeInTheDocument();
    expect(api.listApprovals).toHaveBeenLastCalledWith(undefined, { view: "summary", before: "new" });
    expect(within(screen.getByRole("list")).getAllByRole("link")).toHaveLength(2);
    expect(screen.queryByRole("button", { name: "Show older requests" })).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Denied" }));
    expect(await screen.findByText("delete_repo")).toBeInTheDocument();
    expect(api.listApprovals).toHaveBeenLastCalledWith("denied", { view: "summary" });
  });

  it("renders per-token attribution in approval history rows", async () => {
    const api = stubApi({
      listApprovals: async () =>
        approvalList([
          approval({
            id: "tok-1",
            status: "approved",
            agent_slug: "workstation-work",
            agent_token_id: "01TOK1",
            agent_token_prefix: "aaaaaaaaaaaa",
            agent_token_label: "codex",
          }),
        ]),
    });
    renderPage("/approvals?tab=history", api);
    expect(await screen.findByText(/workstation-work \(codex\) → personal\/github/)).toBeInTheDocument();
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
    const list = screen.getByRole("list");
    expect(within(list).getByText("Denied")).toHaveClass("w-22", "justify-center");
    expect(within(list).getAllByText("Consumed")[0]).toHaveClass("w-22", "justify-center");
  });
});

describe("Single-focus Inbox (Option B)", () => {
  afterEach(() => vi.unstubAllGlobals());

  function longInbox(count: number) {
    const signals = new Map<string, AbortSignal>();
    const answers = new Map<string, () => void>();
    const listed = Array.from({ length: count }, (_, i) =>
      approval({
        id: `r${i}`,
        capability: `tool_${i}`,
        call_args: null,
        call_args_canonical_json: null,
      }),
    );
    const api = stubApi({
      listVaults: async () => ({ vaults: [] }),
      listApprovals: async () => approvalList(listed),
      approvalsStreamUrl: () => "/stream",
      getApproval: (id: string, signal: AbortSignal) => {
        signals.set(id, signal);
        return new Promise((resolve) =>
          answers.set(id, () =>
            resolve({
              approval: approval({
                id,
                capability: listed.find((x) => x.id === id)?.capability ?? "tool_0",
                call_args: { note: `args for ${id}` },
                call_args_canonical_json: JSON.stringify({ note: `args for ${id}` }),
              }),
            }),
          ),
        );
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

  it("loads only the focused request, switches cleanly via strip or j/k keys, and aborts previous fetches", async () => {
    const { view, signals, answers } = longInbox(10);
    await waitFor(() => expect([...signals.keys()]).toEqual(["r0"]));

    // Only one warrant is mounted; Deny is immediately enabled while exact arguments load.
    expect(screen.getByRole("button", { name: "Deny" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Approve Once" })).toBeDisabled();
    expect(screen.getByLabelText("Request 1 of 10")).toHaveTextContent("1 of 10");

    // Stepping with `j` aborts r0's in-flight load and fetches r1 instead.
    await userEvent.keyboard("j");
    expect(signals.get("r0")!.aborted).toBe(true);
    await waitFor(() => expect([...signals.keys()]).toEqual(["r0", "r1"]));
    expect(screen.getByLabelText("Request 2 of 10")).toHaveTextContent("2 of 10");

    await act(async () => answers.get("r1")!());
    expect(await screen.findByText("args for r1")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Approve Once" })).toBeEnabled();

    // Selecting tab 7 directly via the top queue strip switches cleanly.
    const queue = screen.getByRole("list", { name: "Pending approvals inbox" });
    await userEvent.click(within(queue).getByRole("button", { name: "tool_7" }));
    await waitFor(() => expect([...signals.keys()]).toEqual(["r0", "r1", "r7"]));

    view.unmount();
    expect(signals.get("r7")!.aborted).toBe(true);
  });

  it("shows a dismissible plain-English receipt with Manage Policy link and advances to the next request", async () => {
    let pending: ApprovalRequestDto[] = [
      approval({ id: "a1", capability: "edit_item", service_id: "01SVC" }),
      approval({ id: "a2", capability: "delete_item", service_id: "01SVC" }),
    ];
    const api = stubApi({
      listVaults: async () => ({ vaults: [] }),
      listApprovals: async () => approvalList(pending),
      approvalsStreamUrl: () => "/stream",
      decideApproval: async (id: string, body: DecideRequest) => {
        pending = pending.filter((x) => x.id !== id);
        return {
          approval: approval({
            id,
            capability: "edit_item",
            service_id: "01SVC",
            status: "approved",
            decision_scope: body.decision === "approve_lease" ? "lease" : "once",
          }),
          lease_id: body.decision === "approve_lease" ? "01LEASE" : undefined,
        };
      },
    });
    render(
      <ApiProvider client={api}>
        <MemoryRouter initialEntries={["/approvals"]}>
          <ApprovalsProvider>
            <ApprovalsPage />
          </ApprovalsProvider>
        </MemoryRouter>
      </ApiProvider>,
    );

    expect(await screen.findByRole("heading", { level: 2, name: "edit_item" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Lease 15m" }));

    expect(await screen.findByRole("heading", { level: 2, name: "delete_item" })).toBeInTheDocument();
    expect(screen.getByText("Approved with 15m Lease · edit_item")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Manage Grant / Revoke" })).toHaveAttribute(
      "href",
      "/grants?agent_id=01AGENT&service_id=01SVC",
    );

    await userEvent.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByText("Approved with 15m Lease · edit_item")).not.toBeInTheDocument();
  });

  it("reports Approved once without a Manage Grant link in Inbox even when the server returns a single-use lease_id", async () => {
    let pending: ApprovalRequestDto[] = [approval({ id: "a1", capability: "edit_item", service_id: "01SVC" })];
    const api = stubApi({
      listVaults: async () => ({ vaults: [] }),
      listApprovals: async () => approvalList(pending),
      approvalsStreamUrl: () => "/stream",
      decideApproval: async (id: string) => {
        pending = [];
        return {
          approval: approval({
            id,
            capability: "edit_item",
            service_id: "01SVC",
            status: "approved",
            decision_scope: "once",
          }),
          lease_id: "01SINGLEUSE",
        };
      },
    });
    render(
      <ApiProvider client={api}>
        <MemoryRouter initialEntries={["/approvals"]}>
          <ApprovalsProvider>
            <ApprovalsPage />
          </ApprovalsProvider>
        </MemoryRouter>
      </ApiProvider>,
    );

    expect(await screen.findByRole("heading", { level: 2, name: "edit_item" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /^approve once$/i }));

    expect(await screen.findByText("Approved once · edit_item")).toBeInTheDocument();
    expect(screen.queryByText(/timed lease/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Manage Grant / Revoke" })).not.toBeInTheDocument();
  });

  it("shows a non-blocking warning banner when live refresh errors while pending items are displayed", async () => {
    let shouldFail = false;
    const api = stubApi({
      listVaults: async () => ({ vaults: [] }),
      listApprovals: async () => {
        if (shouldFail) throw new Error("network down");
        return approvalList([approval({ id: "a1", capability: "edit_item" })]);
      },
      approvalsStreamUrl: () => "/stream",
    });
    render(
      <ApiProvider client={api}>
        <MemoryRouter initialEntries={["/approvals"]}>
          <ApprovalsProvider>
            <ApprovalsPage />
          </ApprovalsProvider>
        </MemoryRouter>
      </ApiProvider>,
    );
    expect(await screen.findByRole("heading", { level: 2, name: "edit_item" })).toBeInTheDocument();
    shouldFail = true;
    // Simulate polling fallback refresh failing while an item is already displayed.
    await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText(/live refresh failed: network down/i)).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 2, name: "edit_item" })).toBeInTheDocument();
    shouldFail = false;
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(screen.queryByText(/live refresh failed/i)).not.toBeInTheDocument());
  });

  it("links the focused Inbox request title to its standalone /approve/:id page", async () => {
    const item = approval({ id: "req/1", capability: "gmail_create_draft" });
    const api = stubApi({
      listVaults: async () => ({ vaults: [] }),
      listApprovals: async () => approvalList([item]),
      getApproval: async () => ({ approval: item }),
      approvalsStreamUrl: () => "/stream",
    });
    render(
      <ApiProvider client={api}>
        <MemoryRouter initialEntries={["/approvals"]}>
          <ApprovalsProvider>
            <Routes>
              <Route path="/approvals" element={<ApprovalsPage />} />
              <Route path="/approve/:id" element={<ApprovePage />} />
            </Routes>
          </ApprovalsProvider>
        </MemoryRouter>
      </ApiProvider>,
    );

    const titleLink = await screen.findByRole("link", { name: "gmail_create_draft" });
    expect(titleLink).toHaveAttribute("href", "/approve/req%2F1");
    await userEvent.click(titleLink);

    expect(await screen.findByRole("heading", { level: 1, name: "Approval Request" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 2, name: "gmail_create_draft" })).toBeInTheDocument();
    // Standalone page should not wrap its own heading in another link.
    expect(screen.queryByRole("link", { name: "gmail_create_draft" })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Approvals" })).toHaveAttribute("href", "/approvals");
  });

  it("disambiguates same-capability queue tabs by distinct Agent tokens and falls back to args or call hash when one token submits multiple calls", async () => {
    const distinctTokens = [
      approval({
        id: "t1",
        capability: "delete_dns",
        agent_token_id: "01TOK_A",
        agent_token_prefix: "aaaaaaaaaaaa",
        agent_token_label: "codex",
        sanitized_args: { zone: "alpha.example" },
      }),
      approval({
        id: "t2",
        capability: "delete_dns",
        agent_token_id: "01TOK_B",
        agent_token_prefix: "bbbbbbbbbbbb",
        agent_token_label: "claude-code",
        sanitized_args: { zone: "beta.example" },
      }),
    ];
    const { unmount } = render(
      <ApiProvider
        client={stubApi({
          listVaults: async () => ({ vaults: [] }),
          listApprovals: async () => approvalList(distinctTokens),
          approvalsStreamUrl: () => "/stream",
        })}
      >
        <MemoryRouter initialEntries={["/approvals"]}>
          <ApprovalsProvider>
            <ApprovalsPage />
          </ApprovalsProvider>
        </MemoryRouter>
      </ApiProvider>,
    );
    const queue1 = await screen.findByRole("list", { name: "Pending approvals inbox" });
    expect(within(queue1).getByRole("button", { name: /delete_dns.*codex/i })).toBeInTheDocument();
    expect(within(queue1).getByRole("button", { name: /delete_dns.*claude-code/i })).toBeInTheDocument();
    unmount();

    // Two pending calls of the same capability from the SAME Agent token fall through to arg hints and #call_hash.
    const sameToken = [
      approval({
        id: "s1",
        capability: "delete_dns",
        agent_token_id: "01TOK_A",
        agent_token_prefix: "aaaaaaaaaaaa",
        agent_token_label: "codex",
        sanitized_args: { zone: "alpha.example" },
        call_hash_hex: `111111${"a".repeat(122)}`,
      }),
      approval({
        id: "s2",
        capability: "delete_dns",
        agent_token_id: "01TOK_A",
        agent_token_prefix: "aaaaaaaaaaaa",
        agent_token_label: "codex",
        sanitized_args: {},
        call_hash_hex: `222222${"b".repeat(122)}`,
      }),
    ];
    render(
      <ApiProvider
        client={stubApi({
          listVaults: async () => ({ vaults: [] }),
          listApprovals: async () => approvalList(sameToken),
          approvalsStreamUrl: () => "/stream",
        })}
      >
        <MemoryRouter initialEntries={["/approvals"]}>
          <ApprovalsProvider>
            <ApprovalsPage />
          </ApprovalsProvider>
        </MemoryRouter>
      </ApiProvider>,
    );
    const queue2 = await screen.findByRole("list", { name: "Pending approvals inbox" });
    expect(within(queue2).getByRole("button", { name: /delete_dns.*zone: alpha\.example/i })).toBeInTheDocument();
    expect(within(queue2).getByRole("button", { name: /delete_dns.*#222222/i })).toBeInTheDocument();
  });

  it("falls through to arg hints or call hash when two distinct Agent token labels share their first 22 characters", async () => {
    const collidingPrefixTokens = [
      approval({
        id: "c1",
        capability: "delete_dns",
        agent_token_id: "01TOK_C1",
        agent_token_prefix: "aaaaaaaaaaaa",
        agent_token_label: "development-workstation-codex",
        sanitized_args: { zone: "alpha.example" },
        call_hash_hex: `333333${"a".repeat(122)}`,
      }),
      approval({
        id: "c2",
        capability: "delete_dns",
        agent_token_id: "01TOK_C2",
        agent_token_prefix: "bbbbbbbbbbbb",
        agent_token_label: "development-workstation-claude",
        sanitized_args: { zone: "beta.example" },
        call_hash_hex: `444444${"b".repeat(122)}`,
      }),
    ];
    render(
      <ApiProvider
        client={stubApi({
          listVaults: async () => ({ vaults: [] }),
          listApprovals: async () => approvalList(collidingPrefixTokens),
          approvalsStreamUrl: () => "/stream",
        })}
      >
        <MemoryRouter initialEntries={["/approvals"]}>
          <ApprovalsProvider>
            <ApprovalsPage />
          </ApprovalsProvider>
        </MemoryRouter>
      </ApiProvider>,
    );
    const queue = await screen.findByRole("list", { name: "Pending approvals inbox" });
    const tabs = within(queue).getAllByRole("button");
    expect(tabs).toHaveLength(2);
    expect(tabs[0]!.textContent).not.toBe(tabs[1]!.textContent);
    expect(within(queue).getByRole("button", { name: /delete_dns.*zone: alpha\.example/i })).toBeInTheDocument();
    expect(within(queue).getByRole("button", { name: /delete_dns.*zone: beta\.example/i })).toBeInTheDocument();
  });

  it("reconciles mixed-constraint summary and detail approval_mode cleanly for staging vs prod while keeping mid-flight tightening fail-closed", async () => {
    // 1. Unit-level `reconcile` checks:
    const stagingSummary = approval({
      id: "stg-1",
      capability: "delete_record",
      approval_mode: "once_passkey",
      call_args: null,
      call_args_canonical_json: null,
      full_args_available: true,
    });
    const stagingDetail = approval({
      id: "stg-1",
      capability: "delete_record",
      approval_mode: "once",
      call_args: { zone: "staging" },
      call_args_canonical_json: '{"zone":"staging"}',
      full_args_available: true,
    });
    // Initial basis and unchanged re-poll with omitted args defer to exact detail's `once`:
    expect(reconcile(stagingSummary, { approval: stagingDetail, basis: stagingSummary })?.approval_mode).toBe("once");
    expect(
      reconcile({ ...stagingSummary }, { approval: stagingDetail, basis: stagingSummary })?.approval_mode,
    ).toBe("once");
    // For `zone=prod`, `once_passkey` stays enforced:
    const prodDetail = approval({
      id: "stg-1",
      capability: "delete_record",
      approval_mode: "once_passkey",
      call_args: { zone: "prod" },
      call_args_canonical_json: '{"zone":"prod"}',
      full_args_available: true,
    });
    expect(reconcile(stagingSummary, { approval: prodDetail, basis: stagingSummary })?.approval_mode).toBe(
      "once_passkey",
    );
    // If a newer summary poll observes a tightened mode relative to `loaded.basis`, fail closed:
    const basisOnce = { ...stagingSummary, approval_mode: "once" as const };
    const tightenedPoll = { ...stagingSummary, approval_mode: "once_passkey" as const };
    expect(reconcile(tightenedPoll, { approval: stagingDetail, basis: basisOnce })?.approval_mode).toBe(
      "once_passkey",
    );

    // 2. End-to-end Inbox test: staging (`once` detail after provisional `once_passkey` summary)
    //    offers ordinary Approve Once without a Passkey, then advances to prod (`once_passkey`).
    let pending: ApprovalRequestDto[] = [
      stagingSummary,
      approval({
        id: "prd-1",
        capability: "delete_record",
        approval_mode: "once_passkey",
        call_args: null,
        call_args_canonical_json: null,
        full_args_available: true,
      }),
    ];
    const api = stubApi({
      listVaults: async () => ({ vaults: [] }),
      listApprovals: async () => approvalList(pending.map((item) => ({ ...item }))),
      approvalsStreamUrl: () => "/stream",
      passkeyApproveStart: async () => {
        throw new Error("passkeyApproveStart must not be called for staging once");
      },
      getApproval: async (id: string) => ({
        approval:
          id === "stg-1"
            ? stagingDetail
            : approval({
                id: "prd-1",
                capability: "delete_record",
                approval_mode: "once_passkey",
                call_args: { zone: "prod" },
                call_args_canonical_json: '{"zone":"prod"}',
                full_args_available: true,
              }),
      }),
      decideApproval: async (id: string, body: DecideRequest) => {
        pending = pending.filter((x) => x.id !== id);
        return {
          approval: approval({
            id,
            capability: "delete_record",
            approval_mode: "once",
            status: body.decision === "deny" ? "denied" : "approved",
            decision_scope: "once",
          }),
          lease_id: "01STAGINGONCE",
        };
      },
    });

    render(
      <ApiProvider client={api}>
        <MemoryRouter initialEntries={["/approvals"]}>
          <ApprovalsProvider>
            <ApprovalsPage />
          </ApprovalsProvider>
        </MemoryRouter>
      </ApiProvider>,
    );

    // Staging loads exact arguments and reconciles to `once` -> ordinary Approve Once is enabled!
    expect(await screen.findByText("staging")).toBeInTheDocument();
    expect(screen.getByText("Once only")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /approve with passkey/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /lease/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /promote/i })).not.toBeInTheDocument();

    // Even after a background summary Refresh returning `{ ...stagingSummary }` (`once_passkey` omitted),
    // ordinary Approve Once remains active and approves staging without any Passkey!
    await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
    const approveOnceBtn = await screen.findByRole("button", { name: /^approve once$/i });
    expect(approveOnceBtn).toBeEnabled();
    await userEvent.click(approveOnceBtn);
    expect(api.decideApproval).toHaveBeenCalledWith("stg-1", { decision: "approve_once" });
    expect(api.passkeyApproveStart).not.toHaveBeenCalled();

    // Inbox advances to `prd-1` (`zone: "prod"`), where `once_passkey` remains enforced.
    expect(await screen.findByText("prod")).toBeInTheDocument();
    expect(screen.getByText("Passkey proof required")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^approve with passkey$/i })).toBeEnabled();
    expect(screen.queryByRole("button", { name: /^approve once$/i })).not.toBeInTheDocument();
  });
});
