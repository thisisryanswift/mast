import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useApi } from "@/app/ApiContext";
import { errorMessage } from "@/lib/api";
import type { ApprovalRequestDto } from "@/lib/types";

export const APPROVALS_FALLBACK_POLL_MS = 5_000;

/** How soon to ask again about a request that should have expired, but was still listed. */
const EXPIRY_RETRY_MS = 5_000;

/** Coalesce bursty `pending_changed` events so parallel calls trigger one refresh instead of N. */
const SSE_COALESCE_MS = 100;

/** Minimum gap before a window focus / tab visibility wakeup triggers a catch-up refresh. */
const WAKE_MIN_AGE_MS = 2_000;

export type ApprovalsStreamStatus = "live" | "polling";

export type ApprovalsState = {
  /** The newest pending Approval Requests relevant to the signed-in User. */
  pending: ApprovalRequestDto[];
  /** How many there are altogether, as the server counts them. */
  pendingCount: number;
  /** Whether `loadMore` has older ones to add to `pending`. */
  hasMore: boolean;
  loadMore: () => Promise<void>;
  loading: boolean;
  error: string | null;
  /** Whether live SSE updates are connected or degraded to fallback polling. */
  streamStatus: ApprovalsStreamStatus;
  /** Re-fetch every page of `GET /approvals?status=pending&view=summary` that is shown. */
  refresh: () => Promise<void>;
};

const ApprovalsContext = createContext<ApprovalsState | null>(null);

function parsePendingEvent(raw: unknown): { action?: string; pending_count?: number } | null {
  if (typeof raw !== "string" || !raw) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? (parsed as { action?: string; pending_count?: number }) : null;
  } catch {
    return null;
  }
}

/**
 * Single source of truth for pending Approval Requests. Every consumer (sidebar badge,
 * Approvals Inbox, Approve deep link) reads the same state, so they update in the same render.
 *
 * Live updates come from the `GET /approvals/stream` SSE stream (`pending_changed`), coalesced
 * across bursts. When `EventSource` is unavailable or the stream drops, it falls back to a 5s
 * poll until the stream reconnects, and refreshes when returning to a hidden tab.
 */
export function ApprovalsProvider({ children }: { children: ReactNode }) {
  const api = useApi();
  const [{ pending, pendingCount, hasMore, nextExpiry }, setList] = useState({
    pending: [] as ApprovalRequestDto[],
    pendingCount: 0,
    hasMore: false,
    nextExpiry: null as number | null,
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [streamStatus, setStreamStatus] = useState<ApprovalsStreamStatus>("live");
  const alive = useRef(true);
  const seq = useRef(0);
  const pages = useRef(1);
  const inFlight = useRef(false);
  const lastFetchedAt = useRef(0);
  const lastSyncedCount = useRef<number | null>(null);

  const refresh = useCallback(async () => {
    const mine = ++seq.current;
    inFlight.current = true;
    try {
      // Without arguments: each view loads exact arguments for the active request. Always from the
      // start, because requests come and go, and a page depends on the ones before it.
      const found = new Map<string, ApprovalRequestDto>();
      let before: string | null | undefined;
      let total = 0;
      let nextExpiry: number | null = null;
      for (let page = 0; page < pages.current; page++) {
        const r = await api.listApprovals("pending", { view: "summary", ...(before ? { before } : {}) });
        // Drop out-of-order responses so a slow stale fetch cannot overwrite a newer one.
        if (!alive.current || mine !== seq.current) return;
        for (const a of r.approvals) found.set(a.id, a);
        total = r.total_pending;
        nextExpiry = r.earliest_pending_expires_at;
        before = r.next_before;
        if (!before) break;
      }
      lastSyncedCount.current = total;
      lastFetchedAt.current = Date.now();
      setList({ pending: [...found.values()], pendingCount: total, hasMore: !!before, nextExpiry });
      setError(null);
    } catch (e) {
      if (alive.current && mine === seq.current) setError(errorMessage(e));
    } finally {
      if (mine === seq.current) inFlight.current = false;
      if (alive.current) setLoading(false);
    }
  }, [api]);

  useEffect(() => {
    alive.current = true;
    const mountedAt = Date.now();
    let hadStreamError = false;
    let coalesceTimer: ReturnType<typeof setTimeout> | undefined;

    const scheduleRefresh = () => {
      if (coalesceTimer) clearTimeout(coalesceTimer);
      coalesceTimer = setTimeout(() => {
        coalesceTimer = undefined;
        if (alive.current) void refresh();
      }, SSE_COALESCE_MS);
    };

    const clearCoalesce = () => {
      if (coalesceTimer) clearTimeout(coalesceTimer);
      coalesceTimer = undefined;
    };

    void refresh();

    let poll: ReturnType<typeof setInterval> | undefined;
    const startPolling = () => {
      setStreamStatus("polling");
      if (!poll) poll = setInterval(() => void refresh(), APPROVALS_FALLBACK_POLL_MS);
    };
    const stopPolling = () => {
      if (poll) clearInterval(poll);
      poll = undefined;
      setStreamStatus("live");
    };

    let es: EventSource | undefined;
    if (typeof globalThis.EventSource === "function") {
      try {
        es = new EventSource(api.approvalsStreamUrl(), { withCredentials: true });
      } catch {
        es = undefined;
      }
    }

    if (!es) {
      startPolling();
    } else {
      setStreamStatus("live");
      const onChanged = (e: Event) => {
        const data = parsePendingEvent((e as MessageEvent).data);
        // The server immediately emits an initial `action: "sync"` snapshot when the SSE stream
        // opens. Skip the redundant refetch right after mount if our mount fetch already agrees
        // (or is still in flight); any count mismatch or real change still triggers a refresh.
        if (
          data?.action === "sync" &&
          !hadStreamError &&
          Date.now() - mountedAt < 3_000 &&
          (inFlight.current || (typeof data.pending_count === "number" && data.pending_count === lastSyncedCount.current))
        ) {
          return;
        }
        scheduleRefresh();
      };
      const onOpen = () => {
        // Catch anything missed while disconnected, then rely on the stream again.
        if (poll) {
          clearCoalesce();
          stopPolling();
          void refresh();
        }
      };
      const onError = () => {
        hadStreamError = true;
        startPolling();
      };
      es.addEventListener("pending_changed", onChanged);
      es.addEventListener("open", onOpen);
      es.addEventListener("error", onError);
    }

    const onWake = () => {
      if (document.visibilityState === "hidden") return;
      if (Date.now() - lastFetchedAt.current < WAKE_MIN_AGE_MS) return;
      scheduleRefresh();
    };
    window.addEventListener("focus", onWake);
    document.addEventListener("visibilitychange", onWake);

    return () => {
      alive.current = false;
      clearCoalesce();
      stopPolling();
      es?.close();
      window.removeEventListener("focus", onWake);
      document.removeEventListener("visibilitychange", onWake);
    };
  }, [api, refresh]);

  // Nothing announces an expiry, so ask again when the next one is due, listed or not.
  useEffect(() => {
    const due = [...pending.map((a) => a.expires_at), ...(nextExpiry === null ? [] : [nextExpiry])];
    if (!due.length) return;
    const now = Date.now();
    const delays = due.map((at) => (at > now ? at - now : EXPIRY_RETRY_MS));
    const t = setTimeout(() => void refresh(), Math.min(...delays));
    return () => clearTimeout(t);
  }, [pending, nextExpiry, refresh]);

  const loadMore = useCallback(() => {
    pages.current += 1;
    return refresh();
  }, [refresh]);

  const value = useMemo<ApprovalsState>(
    () => ({ pending, pendingCount, hasMore, loadMore, loading, error, streamStatus, refresh }),
    [pending, pendingCount, hasMore, loadMore, loading, error, streamStatus, refresh],
  );
  return <ApprovalsContext.Provider value={value}>{children}</ApprovalsContext.Provider>;
}

export function useApprovals(): ApprovalsState {
  const ctx = useContext(ApprovalsContext);
  if (!ctx) throw new Error("useApprovals must be used inside <ApprovalsProvider>");
  return ctx;
}

export function useOptionalApprovals(): ApprovalsState | null {
  return useContext(ApprovalsContext);
}
