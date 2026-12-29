import { Link, useParams } from "react-router-dom";
import { ChevronLeft } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useResource } from "@/lib/hooks";
import { ApprovalCard } from "./ApprovalCard";
import { withoutArgs } from "./exactArgs";
import { useSharedVaults } from "./useSharedVaults";

export function ApprovePage() {
  const { id = "" } = useParams();
  const api = useApi();
  const r = useResource(() => api.getApproval(id).then((x) => x.approval), [id]);
  const shared = useSharedVaults();
  return (
    <div className="mx-auto max-w-2xl">
      <Link to="/approvals" className="mb-3 inline-flex items-center gap-1 text-xs text-muted hover:text-fg">
        <ChevronLeft className="h-3 w-3" /> Approvals
      </Link>
      <h1 className="mb-4 text-[32px] leading-none">Approval Request</h1>
      {r.error && <Alert tone="danger">{r.error}</Alert>}
      {r.loading && !r.data && <p className="text-sm text-muted">Loading…</p>}
      {r.data && (
        <ApprovalCard
          key={r.data.id}
          approval={r.data}
          sharedVault={shared.has(r.data.vault_id)}
          onExpired={() => r.setData((a) => a && withoutArgs(a))}
        />
      )}
    </div>
  );
}
