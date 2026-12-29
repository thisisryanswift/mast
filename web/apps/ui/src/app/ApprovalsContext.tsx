import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useApi } from "@/app/ApiContext";
import { errorMessage } from "@/lib/api";
import type { ApprovalRequestDto } from "@/lib/types";

export const APPROVALS_FALLBACK_POLL_MS = 5_000;

/** How soon to ask again about a request that should have expired, but was still listed. */
const EXPIRY_RETRY_MS = 5_000;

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
  /** Re-fetch every page of `GET /approvals?status=pending&view=summary` that is shown. */
  refresh: () => Promise<void>;
};

const ApprovalsContext = createContext<ApprovalsState | null>(null);

/**
 * Single source of truth for pending Approval Requests. Every consumer (sidebar badge,
 * top-bar bell, Approvals Inbox) reads the same state, so they update in the same render.
 *
 * Live updates come from the `GET /approvals/stream` SSE stream (`pending_changed`).
 * When `EventSource` is unavailable or the stream drops, it falls back to a 5s poll
 * until the stream reconnects.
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
  const alive = useRef(true);
  const seq = useRef(0);
  const pages = useRef(1);

  const refresh = useCallback(async () => {
    const mine = ++seq.current;
    try {
      // Without arguments: each card of the Inbox loads its own. Always from the start, because
      // requests come and go, and a page depends on the ones before it.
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
      setList({ pending: [...found.values()], pendingCount: total, hasMore: !!before, nextExpiry });
      setError(null);
    } catch (e) {
      if (alive.current && mine === seq.current) setError(errorMessage(e));
    } finally {
      if (alive.current) setLoading(false);
    }
  }, [api]);

  useEffect(() => {
    alive.current = true;
    void refresh();

    let poll: ReturnType<typeof setInterval> | undefined;
    const startPolling = () => {
      if (!poll) poll = setInterval(() => void refresh(), APPROVALS_FALLBACK_POLL_MS);
    };
    const stopPolling = () => {
      if (poll) clearInterval(poll);
      poll = undefined;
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
      const onChanged = () => void refresh();
      const onOpen = () => {
        // Catch anything missed while disconnected, then rely on the stream again.
        if (poll) {
          stopPolling();
          void refresh();
        }
      };
      const onError = () => startPolling();
      es.addEventListener("pending_changed", onChanged);
      es.addEventListener("open", onOpen);
      es.addEventListener("error", onError);
    }

    return () => {
      alive.current = false;
      stopPolling();
      es?.close();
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
    () => ({ pending, pendingCount, hasMore, loadMore, loading, error, refresh }),
    [pending, pendingCount, hasMore, loadMore, loading, error, refresh],
  );
  return <ApprovalsContext.Provider value={value}>{children}</ApprovalsContext.Provider>;
}

export function useApprovals(): ApprovalsState {
  const ctx = useContext(ApprovalsContext);
  if (!ctx) throw new Error("useApprovals must be used inside <ApprovalsProvider>");
  return ctx;
}
