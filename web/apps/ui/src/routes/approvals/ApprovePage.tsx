import { Link, useLocation, useParams } from "react-router-dom";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useOptionalApprovals } from "@/app/ApprovalsContext";
import { useResource } from "@/lib/hooks";
import { ApprovalCard } from "./ApprovalCard";
import { withoutArgs } from "./exactArgs";
import { useSharedVaults } from "./useSharedVaults";

export function ApprovePage() {
  const { id = "" } = useParams();
  const loc = useLocation();
  const approvals = useOptionalApprovals();
  const fromTab = (loc.state as { fromTab?: string } | null)?.fromTab;
  const backTo = fromTab === "history" ? "/approvals?tab=history" : "/approvals";
  const otherPending = (approvals?.pending ?? []).filter((a) => a.id !== id);
  const nextPending = otherPending[0] ?? null;

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <Link to={backTo} className="inline-flex items-center gap-1 text-xs text-muted hover:text-fg">
          <ChevronLeft className="h-3.5 w-3.5" aria-hidden /> {fromTab === "history" ? "History" : "Approvals"}
        </Link>
        {nextPending && (
          <Link
            to={`/approve/${encodeURIComponent(nextPending.id)}`}
            className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline underline-offset-4"
          >
            Next pending ({otherPending.length} more) <ChevronRight className="h-3.5 w-3.5" aria-hidden />
          </Link>
        )}
      </div>
      <h1 className="mb-4 font-display text-[32px] font-normal leading-none text-fg">Approval Request</h1>
      {/* Nothing of one request may stay on the page of another, least of all its buttons. */}
      <OneApproval key={id} id={id} onDecided={() => void approvals?.refresh()} />
    </div>
  );
}

function OneApproval({ id, onDecided }: { id: string; onDecided?: () => void }) {
  const api = useApi();
  const r = useResource(() => api.getApproval(id).then((x) => x.approval), [id]);
  const shared = useSharedVaults();
  const approval = r.data?.id === id ? r.data : undefined;
  if (r.error) return <Alert tone="danger">{r.error}</Alert>;
  if (r.data && !approval) return <Alert tone="danger">MAST answered with another request. Reload the page.</Alert>;
  if (!approval) return <p className="text-sm text-muted">Loading…</p>;
  return (
    <ApprovalCard
      approval={approval}
      sharedVault={shared.has(approval.vault_id)}
      eager
      onDecided={onDecided}
      onExpired={() => r.setData((a) => a && withoutArgs(a))}
    />
  );
}
