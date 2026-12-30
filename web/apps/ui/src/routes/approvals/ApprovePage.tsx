import { Link, useLocation, useParams } from "react-router-dom";
import { ChevronLeft } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useResource } from "@/lib/hooks";
import { ApprovalCard } from "./ApprovalCard";
import { withoutArgs } from "./exactArgs";
import { useSharedVaults } from "./useSharedVaults";

export function ApprovePage() {
  const { id = "" } = useParams();
  const loc = useLocation();
  const fromTab = (loc.state as { fromTab?: string } | null)?.fromTab;
  const backTo = fromTab === "history" ? "/approvals?tab=history" : "/approvals";
  return (
    <div>
      <Link to={backTo} className="mb-3 inline-flex items-center gap-1 text-xs text-muted hover:text-fg">
        <ChevronLeft className="h-3 w-3" /> {fromTab === "history" ? "History" : "Approvals"}
      </Link>
      <h1 className="mb-4 text-[32px] leading-none">Approval Request</h1>
      {/* Nothing of one request may stay on the page of another, least of all its buttons. */}
      <OneApproval key={id} id={id} />
    </div>
  );
}

function OneApproval({ id }: { id: string }) {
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
      onExpired={() => r.setData((a) => a && withoutArgs(a))}
    />
  );
}
