import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useLocation, useParams } from "react-router-dom";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { LoadError } from "@/components/Loaded";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useOptionalApprovals } from "@/app/ApprovalsContext";
import { errorMessage } from "@/lib/api";
import type { ApprovalRequestDto } from "@/lib/types";
import { isAbortError } from "@/lib/webauthn";
import { ApprovalCard } from "./ApprovalCard";
import { withoutArgs } from "./exactArgs";
import { useSharedVaults } from "./useSharedVaults";

export function ApprovePage() {
  const { id = "" } = useParams();
  const loc = useLocation();
  const approvals = useOptionalApprovals();
  const fromTab = (loc.state as { fromTab?: string } | null)?.fromTab;
  const backTo = fromTab === "history" ? "/approvals?tab=history" : "/approvals";
  const pendingList = approvals?.pending ?? [];
  const otherPending = pendingList.filter((a) => a.id !== id);
  const isCurrentInPending = pendingList.some((a) => a.id === id);
  const moreCount = approvals
    ? Math.max(otherPending.length, Math.max(0, approvals.pendingCount - (isCurrentInPending ? 1 : 0)))
    : otherPending.length;
  const nextPending = otherPending[0] ?? null;

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="mb-1.5 flex shrink-0 flex-wrap items-center justify-between gap-x-2 gap-y-0.5 md:mb-4 md:gap-y-3">
        <Link
          to={backTo}
          className="inline-flex min-h-11 items-center gap-1 py-1 text-sm text-muted hover:text-fg md:order-1 md:min-h-0 md:py-0 md:text-xs"
        >
          <ChevronLeft className="h-3.5 w-3.5 shrink-0" aria-hidden /> {fromTab === "history" ? "History" : "Approvals"}
        </Link>
        {nextPending && (
          <Link
            to={`/approve/${encodeURIComponent(nextPending.id)}`}
            className="inline-flex min-h-11 items-center gap-1 py-1 text-sm font-medium text-accent underline-offset-4 hover:underline md:order-2 md:min-h-0 md:py-0 md:text-xs"
          >
            Next pending ({moreCount} more) <ChevronRight className="h-3.5 w-3.5 shrink-0" aria-hidden />
          </Link>
        )}
        <h1 className="font-display text-[20px] font-normal leading-none text-muted md:order-3 md:w-full md:text-[32px] md:text-fg">
          Approval Request
        </h1>
      </div>
      {/* Nothing of one request may stay on the page of another, least of all its buttons. */}
      <OneApproval key={id} id={id} onDecided={() => void approvals?.refresh()} />
    </div>
  );
}

function OneApproval({ id, onDecided }: { id: string; onDecided?: () => void }) {
  const api = useApi();
  const shared = useSharedVaults();
  const [data, setData] = useState<ApprovalRequestDto | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);
  const [reloading, setReloading] = useState(false);
  const abortRef = useRef<AbortController | null>(null);

  const load = useCallback(
    async (isRetry: boolean) => {
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      if (isRetry) setReloading(true);
      setError(null);
      try {
        const res = await api.getApproval(id, controller.signal);
        if (controller.signal.aborted) return;
        setData(res.approval);
      } catch (err) {
        if (controller.signal.aborted || isAbortError(err)) return;
        setError(errorMessage(err));
      } finally {
        if (!controller.signal.aborted) setReloading(false);
      }
    },
    [api, id],
  );

  useEffect(() => {
    void load(false);
    return () => abortRef.current?.abort();
  }, [load]);

  const approval = data?.id === id ? data : undefined;
  if (error) {
    return (
      <div className="flex flex-col gap-3">
        <LoadError
          title="Could not load Approval Request"
          error={error}
          reloading={reloading}
          onRetry={() => void load(true)}
        />
        <Link
          to="/approvals"
          className="inline-flex min-h-11 w-fit items-center text-sm font-medium text-accent underline-offset-4 hover:underline md:min-h-0"
        >
          View all Approvals
        </Link>
      </div>
    );
  }
  if (data && !approval) {
    return (
      <Alert tone="danger">
        MAST answered with another request.{" "}
        <button
          type="button"
          onClick={() => void load(true)}
          className="font-medium underline underline-offset-2 hover:text-fg"
        >
          Reload request
        </button>
      </Alert>
    );
  }
  if (!approval) {
    return (
      <div role="status" aria-busy="true" className="py-4 text-sm text-muted">
        Loading…
      </div>
    );
  }
  return (
    <ApprovalCard
      approval={approval}
      sharedVault={shared.has(approval.vault_id)}
      focusedSheet
      eager
      onDecided={onDecided}
      onExpired={() => setData((a) => a && withoutArgs(a))}
    />
  );
}
