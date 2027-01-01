import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { ApiProvider } from "@/app/ApiContext";
import { ApprovalsProvider, useApprovals } from "@/app/ApprovalsContext";
import { AuthProvider } from "@/app/AuthContext";
import { AppShell } from "@/routes/AppShell";
import { ApprovalsPage } from "@/routes/approvals/ApprovalsPage";
import type { ApiClient } from "@/lib/api";
import type { ApprovalRequestDto } from "@/lib/types";
import { approvalList, approval, authStatus, stubApi, user } from "@/test/utils";

/** What the Inbox is made from, without the cost of 200 cards. */
function Probe() {
  const { pending, pendingCount, hasMore, loadMore } = useApprovals();
  return (
    <>
      <output aria-label="count">{pendingCount}</output>
      <output aria-label="listed">{pending.map((a) => a.id).join(" ")}</output>
      {hasMore && (
        <button type="button" onClick={() => void loadMore()}>
          more
        </button>
      )}
    </>
  );
}

/** Minimal controllable EventSource double. */
class FakeEventSource {
  static instances: FakeEventSource[] = [];
  readonly url: string;
  readonly withCredentials: boolean;
  closed = false;
  #listeners = new Map<string, ((e: MessageEvent) => void)[]>();

  constructor(url: string, init?: EventSourceInit) {
    this.url = url;
    this.withCredentials = !!init?.withCredentials;
    FakeEventSource.instances.push(this);
  }
  addEventListener(type: string, fn: (e: MessageEvent) => void) {
    this.#listeners.set(type, [...(this.#listeners.get(type) ?? []), fn]);
  }
  removeEventListener() {}
  close() {
    this.closed = true;
  }
  emit(type: string, data?: unknown) {
    const e = new MessageEvent(type, { data: data === undefined ? undefined : JSON.stringify(data) });
    for (const fn of this.#listeners.get(type) ?? []) fn(e);
  }
}

function renderShell(api: ApiClient) {
  return render(
    <ApiProvider client={api}>
      <MemoryRouter initialEntries={["/approvals"]}>
        <AuthProvider>
          <Routes>
            <Route element={<AppShell />}>
              <Route path="/approvals" element={<ApprovalsPage />} />
            </Route>
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    </ApiProvider>,
  );
}

function shellApi(pending: () => ApprovalRequestDto[]) {
  return stubApi({
    authStatus: async () => authStatus({ authenticated: true, user: user() }),
    listApprovals: async () => approvalList(pending()),
    approvalsStreamUrl: () => "/api/v1/approvals/stream",
    listVaults: async () => ({ vaults: [] }),
  });
}

describe("ApprovalsProvider — live SSE approvals", () => {
  beforeEach(() => {
    FakeEventSource.instances = [];
    vi.stubGlobal("EventSource", FakeEventSource);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it("on pending_changed fetches once, pins active selection, and updates badge and queue together", async () => {
    let pending = [approval({ id: "a1", capability: "list_repos" })];
    const api = shellApi(() => pending);
    renderShell(api);

    expect(await screen.findByLabelText("1 pending approvals")).toHaveTextContent("1");
    expect(await screen.findByRole("heading", { level: 2, name: "list_repos" })).toBeInTheDocument();

    const [es] = FakeEventSource.instances;
    expect(es).toBeDefined();
    expect(es!.url).toBe("/api/v1/approvals/stream");
    expect(es!.withCredentials).toBe(true);
    expect(api.listApprovals).toHaveBeenCalledTimes(1);

    // Initial SSE `sync` snapshot with matching count does not cause a redundant second fetch.
    act(() => es!.emit("pending_changed", { pending_count: 1, action: "sync" }));
    await new Promise((r) => setTimeout(r, 150));
    expect(api.listApprovals).toHaveBeenCalledTimes(1);

    // A burst of parallel creations coalesces into one refresh and updates the top queue strip.
    pending = [approval({ id: "a2", capability: "delete_repo" }), ...pending];
    act(() => {
      es!.emit("pending_changed", { pending_count: 2, approval_id: "a2", action: "created" });
      es!.emit("pending_changed", { pending_count: 2, approval_id: "a2", action: "created" });
    });

    await waitFor(() => expect(screen.getByLabelText("2 pending approvals")).toHaveTextContent("2"));
    const inbox = screen.getByRole("list", { name: "Pending approvals inbox" });
    expect(within(inbox).getAllByRole("listitem")).toHaveLength(2);
    expect(within(inbox).getByText("delete_repo")).toBeInTheDocument();
    // Arrival of `a2` must not displace the active warrant (`a1` / `list_repos`) under the cursor.
    expect(screen.getByRole("heading", { level: 2, name: "list_repos" })).toBeInTheDocument();
    expect(api.listApprovals).toHaveBeenCalledTimes(2);
    expect(api.listApprovals).toHaveBeenLastCalledWith("pending", { view: "summary" });
  });

  it("closes the stream on unmount", async () => {
    const { unmount } = renderShell(shellApi(() => []));
    await screen.findByText("Inbox zero");
    unmount();
    expect(FakeEventSource.instances[0]!.closed).toBe(true);
  });

  it("falls back to a 5s poll when the stream errors, and stops polling once it reopens", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let pending: ApprovalRequestDto[] = [];
    const api = shellApi(() => pending);
    renderShell(api);
    await screen.findByText("Inbox zero");
    const es = FakeEventSource.instances[0]!;
    const base = vi.mocked(api.listApprovals).mock.calls.length;

    act(() => es.emit("error"));
    expect(screen.getByText(/reconnecting · polling/i)).toBeInTheDocument();
    pending = [approval({ id: "a3" })];
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_000);
    });
    await waitFor(() => expect(screen.getByLabelText("1 pending approvals")).toHaveTextContent("1"));
    expect(vi.mocked(api.listApprovals).mock.calls.length).toBe(base + 1);

    act(() => es.emit("open"));
    const afterOpen = vi.mocked(api.listApprovals).mock.calls.length;
    expect(afterOpen).toBe(base + 2); // catch-up fetch on reconnect
    await act(async () => {
      await vi.advanceTimersByTimeAsync(15_000);
    });
    expect(vi.mocked(api.listApprovals).mock.calls.length).toBe(afterOpen);
  });

  it("polls every 5s when EventSource is unavailable", async () => {
    vi.stubGlobal("EventSource", undefined);
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const api = shellApi(() => []);
    renderShell(api);
    await screen.findByText("Inbox zero");
    const base = vi.mocked(api.listApprovals).mock.calls.length;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10_000);
    });
    expect(vi.mocked(api.listApprovals).mock.calls.length).toBe(base + 2);
  });

  /** Pages of `size` over what `pending` returns, like the server's. */
  function pagedApi(pending: () => ApprovalRequestDto[], size: number) {
    return stubApi({
      authStatus: async () => authStatus({ authenticated: true, user: user() }),
      approvalsStreamUrl: () => "/api/v1/approvals/stream",
      listVaults: async () => ({ vaults: [] }),
      listApprovals: async (_: unknown, { before }: { before?: string }) => {
        const all = pending();
        const from = before ? all.findIndex((a) => a.id === before) + 1 : 0;
        const page = all.slice(from, from + size);
        const more = from + size < all.length;
        return approvalList(page, {
          next_before: more ? page.at(-1)!.id : null,
          total_pending: all.length,
          earliest_pending_expires_at: all.length ? Math.min(...all.map((a) => a.expires_at)) : null,
        });
      },
    });
  }
  const listed = () => screen.getByLabelText("listed").textContent!.split(" ");

  it("counts what the server counts, and loads the 201st request on demand", async () => {
    let pending = Array.from({ length: 201 }, (_, i) => approval({ id: `a${i}` }));
    render(
      <ApiProvider client={pagedApi(() => pending, 200)}>
        <ApprovalsProvider>
          <Probe />
        </ApprovalsProvider>
      </ApiProvider>,
    );
    await waitFor(() => expect(listed()).toHaveLength(200));
    expect(screen.getByLabelText("count")).toHaveTextContent("201");
    act(() => screen.getByRole("button", { name: "more" }).click());
    await waitFor(() => expect(listed()).toEqual(pending.map((a) => a.id)));
    expect(screen.queryByRole("button", { name: "more" })).not.toBeInTheDocument();

    // Requests come and go, which moves the others along: none is lost or listed twice.
    pending = [approval({ id: "new1" }), approval({ id: "new2" }), ...pending.slice(1)];
    act(() => FakeEventSource.instances[0]!.emit("pending_changed", { pending_count: 202, action: "created" }));
    await waitFor(() => expect(listed()).toEqual(pending.map((a) => a.id)));
    expect(screen.getByLabelText("count")).toHaveTextContent("202");
  });

  it("offers older requests in the Inbox while the badges show the full count", async () => {
    const pending = [1, 2, 3].map((i) => approval({ id: `a${i}`, capability: `tool_${i}` }));
    renderShell(pagedApi(() => pending, 2));
    expect(await screen.findByLabelText("3 pending approvals")).toHaveTextContent("3");
    expect(await screen.findByText("Showing the newest 2 of 3 pending requests.")).toBeInTheDocument();
    expect(screen.queryByText("tool_3")).not.toBeInTheDocument();
    act(() => screen.getByRole("button", { name: "Load more" }).click());
    expect(await screen.findByText("tool_3")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument();
  });

  it("notices a request that expires without any event", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const all = [
      approval({ id: "a1", expires_at: Date.now() + 30_000 }),
      approval({ id: "a2", expires_at: Date.now() + 90_000 }),
    ];
    const api = shellApi(() => all.filter((a) => a.expires_at > Date.now()));
    renderShell(api);
    expect(await screen.findByLabelText("2 pending approvals")).toHaveTextContent("2");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
    });
    expect(screen.getByLabelText("1 pending approvals")).toHaveTextContent("1");
    expect(api.listApprovals).toHaveBeenCalledTimes(2);
  });

  it("notices a request that expires on a page that was never loaded", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const all = [
      approval({ id: "newer", expires_at: Date.now() + 60_000 }),
      approval({ id: "older", expires_at: Date.now() + 5_000 }),
    ];
    const api = pagedApi(() => all.filter((a) => a.expires_at > Date.now()), 1);
    renderShell(api);
    expect(await screen.findByLabelText("2 pending approvals")).toHaveTextContent("2");
    expect(await screen.findByRole("button", { name: "Load more" })).toBeInTheDocument();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_000);
    });
    expect(screen.getByLabelText("1 pending approvals")).toHaveTextContent("1");
    expect(screen.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument();
    expect(api.listApprovals).toHaveBeenCalledTimes(2);
  });

  it("does not hammer the server if its clock is behind", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const api = shellApi(() => [approval({ id: "a1", expires_at: Date.now() - 1_000 })]);
    renderShell(api);
    expect(await screen.findByLabelText("1 pending approvals")).toHaveTextContent("1");
    const base = vi.mocked(api.listApprovals).mock.calls.length;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10_500);
    });
    expect(vi.mocked(api.listApprovals).mock.calls.length).toBeLessThanOrEqual(base + 3);
  });
});
