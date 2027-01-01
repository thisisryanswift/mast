import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Plus } from "lucide-react";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { LoadError, LoadingSkeleton } from "@/components/Loaded";
import { PageHeader, EmptyState } from "@/components/PageHeader";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/cn";
import type { GrantDto, ServiceDto } from "@/lib/types";
import { GrantActionDialog, type GrantAction } from "./grants/GrantActionDialog";
import { GrantCreatePane } from "./grants/GrantCreatePane";
import { GrantDetail } from "./grants/GrantDetail";
import { GrantEditPane } from "./grants/GrantEditPane";
import { GrantPolicySection } from "./grants/GrantPolicySection";
import { GrantRail, type GrantGrouping } from "./grants/GrantRail";
import { InboundGrantDetail } from "./grants/InboundGrantDetail";
import { agentDisplay, type GrantNotice } from "./grants/grantMeta";
import { useDraftGuard } from "./grants/useDraftGuard";
import { useGrantsData } from "./grants/useGrantsData";
import { useGrantSelection } from "./grants/useGrantSelection";
import { useGrantWrites } from "./grants/useGrantWrites";
import { RestoreDialog } from "./RestoreDialog";

/**
 * 2-pane editorial master-detail Grants workbench (matching Services, Vaults, Bundles, and Agents).
 * Clicking a Grant opens a calm read-only View ledger; clicking Edit flips the right pane inline
 * into `PolicyEditor`, and `+ New Grant` opens an inline Agent + Service picker on the right.
 */
export function GrantsPage() {
  const navigate = useNavigate();
  const draft = useDraftGuard(navigate);
  const { resource, lookup } = useGrantsData();
  const [notice, setNotice] = useState<GrantNotice | null>(null);
  const selection = useGrantSelection({ data: resource.data, lookup, draft, onNavigate: () => setNotice(null) });
  const writes = useGrantWrites({ resource, selection, draft, setNotice });

  const [groupBy, setGroupBy] = useState<GrantGrouping>("agent");
  const [restoring, setRestoring] = useState<{ grant: GrantDto; service: ServiceDto } | null>(null);
  const [confirming, setConfirming] = useState<GrantAction | null>(null);

  const { data } = resource;
  const { mode, activeGrant, activeInbound, service, crossAgent, selectedAgentId, target } = selection;
  const hasAnyGrants = selection.allGrants.length > 0 || selection.allInbound.length > 0;
  const showWorkbench = hasAnyGrants || mode !== "view";

  const restoreActive = () => activeGrant && service && setRestoring({ grant: activeGrant, service });
  const revokeActive = () => activeGrant && setConfirming({ kind: "revoke", grant: activeGrant });
  const leaveNew = hasAnyGrants ? selection.cancelEditing : undefined;

  const policySection = mode !== "view" && selectedAgentId && service ? (
    <GrantPolicySection
      service={service}
      selection={selection}
      draft={draft}
      writes={writes}
      notice={notice}
      setNotice={setNotice}
      onCancel={mode === "edit" ? selection.cancelEditing : leaveNew}
    />
  ) : null;

  return (
    <div className="lg:flex lg:h-[calc(100dvh-5rem)] lg:flex-col">
      <div className="shrink-0">
        <PageHeader
          plate="seal"
          title="Grants"
          description="Explicit Agent-to-Service authorizations and their Policy Rules."
          actions={
            <Button variant="primary" className="min-h-11 sm:min-h-0" onClick={selection.openNew}>
              <Plus className="h-4 w-4 shrink-0" aria-hidden /> New Grant
            </Button>
          }
        />

        {resource.error && <LoadError error={resource.error} onRetry={resource.reload} />}
        {!!data?.failedVaults.length && (
          <Alert
            tone="danger"
            title={`Could not load the Services of ${data.failedVaults.join(", ")}`}
            className="mb-4"
          >
            They cannot be chosen below. Reload the page to try again.
          </Alert>
        )}
        {notice && notice.target !== target && (
          <Alert tone="danger" title={`The change to ${notice.label} was not saved`} className="mb-4">
            {notice.kind === "error" ? notice.message : "The Grant or its Service changed in the meantime."}
          </Alert>
        )}
      </div>

      {resource.loading && !data ? (
        <LoadingSkeleton what="Grants" rows={4} />
      ) : !data ? null : !showWorkbench ? (
        <EmptyState plate="seal" title="No Grants yet">
          Every Agent ↔ Service pair needs an explicit Grant. Without one, MAST refuses all calls.
        </EmptyState>
      ) : (
        <div className="grid grid-cols-1 rounded-sm border border-border bg-surface lg:min-h-0 lg:flex-1 lg:grid-cols-[284px_minmax(0,1fr)] lg:grid-rows-[minmax(0,1fr)] lg:overflow-hidden xl:grid-cols-[304px_minmax(0,1fr)]">
          <GrantRail selection={selection} lookup={lookup} groupBy={groupBy} onGroupByChange={setGroupBy} />

          {/* Right editorial pane: View, Inline Edit, Inline New Grant, or Inbound View */}
          <div
            className={cn(
              "flex min-h-0 min-w-0 flex-col bg-surface lg:overflow-y-auto",
              selection.showMobileDetail ? "flex" : "hidden lg:flex",
            )}
          >
            {activeInbound ? (
              <InboundGrantDetail grant={activeInbound} onBack={selection.closeDetail} />
            ) : mode === "new" ? (
              <GrantCreatePane
                data={data}
                grant={activeGrant}
                agentId={selectedAgentId}
                serviceId={selection.selectedServiceId}
                knownAgent={selection.knownAgent}
                onSelectPair={selection.selectPair}
                onCancel={leaveNew}
                onBack={selection.backToList}
              >
                {policySection}
              </GrantCreatePane>
            ) : mode === "edit" ? (
              <GrantEditPane
                grant={activeGrant}
                service={service}
                agentName={agentDisplay(selectedAgentId, activeGrant?.agent_slug ?? selectedAgentId, lookup)}
                crossAgent={crossAgent}
                onRestore={restoreActive}
                onRevoke={revokeActive}
                onCancel={selection.cancelEditing}
                onBack={selection.backToList}
              >
                {policySection}
              </GrantEditPane>
            ) : activeGrant ? (
              <GrantDetail
                grant={activeGrant}
                service={service}
                agentName={agentDisplay(activeGrant.agent_id, activeGrant.agent_slug, lookup)}
                crossAgent={crossAgent}
                syncedAt={service?.tools_synced_at}
                notice={notice?.target === target ? notice : null}
                onDismissNotice={() => setNotice(null)}
                onReload={() => void writes.reload()}
                onEdit={() => selection.startEditing(activeGrant)}
                onRestore={restoreActive}
                onRevoke={revokeActive}
                onDelete={() => setConfirming({ kind: "delete", grant: activeGrant })}
                onBack={selection.closeDetail}
              />
            ) : null}
          </div>
        </div>
      )}

      <RestoreDialog
        reviewed={restoring}
        unsavedEdits={draft.dirty}
        onClose={() => setRestoring(null)}
        onRestore={(reviewed) =>
          writes.restore(reviewed.grant.id, {
            revoked: false,
            expected_grant_revision: reviewed.grant.grant_revision,
            expected_service_revision: reviewed.service.service_revision,
          })
        }
      />

      <GrantActionDialog
        action={confirming}
        onClose={() => setConfirming(null)}
        onRevoke={writes.revoke}
        onDelete={writes.remove}
      />

      <ConfirmDialog
        open={draft.pendingDiscard}
        title="Discard your unsaved Grant changes?"
        confirmLabel="Discard changes"
        onClose={draft.cancelDiscard}
        onConfirm={async () => draft.confirmDiscard()}
      >
        <p className="text-muted">Your edits to this Grant have not been saved yet.</p>
      </ConfirmDialog>
    </div>
  );
}
