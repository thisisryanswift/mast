import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useApi } from "@/app/ApiContext";
import { errorMessage } from "@/lib/api";
import type { ApprovalRequestDto } from "@/lib/types";

export const APPROVALS_FALLBACK_POLL_MS = 5_000;

export type ApprovalsState = {
  /** Pending Approval Requests relevant to the signed-in User. */
  pending: ApprovalRequestDto[];
  pendingCount: number;
  loading: boolean;
  error: string | null;
  /** Re-fetch `GET /approvals?status=pending&view=summary` once. */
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
  const [pending, setPending] = useState<ApprovalRequestDto[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const alive = useRef(true);
  const seq = useRef(0);

  const refresh = useCallback(async () => {
    const mine = ++seq.current;
    try {
      // Without arguments: each card of the Inbox loads its own.
      const r = await api.listApprovals("pending", { view: "summary" });
      // Drop out-of-order responses so a slow stale fetch cannot overwrite a newer one.
      if (!alive.current || mine !== seq.current) return;
      setPending(r.approvals);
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

  const value = useMemo<ApprovalsState>(
    () => ({ pending, pendingCount: pending.length, loading, error, refresh }),
    [pending, loading, error, refresh],
  );
  return <ApprovalsContext.Provider value={value}>{children}</ApprovalsContext.Provider>;
}

export function useApprovals(): ApprovalsState {
  const ctx = useContext(ApprovalsContext);
  if (!ctx) throw new Error("useApprovals must be used inside <ApprovalsProvider>");
  return ctx;
}
