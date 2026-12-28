import { ConfirmDialog } from "@/components/ConfirmDialog";
import { EffectChip } from "@/components/badges";
import { Alert } from "@/components/ui/alert";
import { minifyJson, printable } from "@/lib/policy";
import type { GrantDto, ServiceDto } from "@/lib/types";

export type ReviewedRestore = { grant: GrantDto; service: ServiceDto };

/**
 * Shows the saved policy a revoked Grant would come back with, and where its calls would go.
 * Restoring is bound to exactly this Grant and Service.
 */
export function RestoreDialog({
  reviewed,
  unsavedEdits,
  onRestore,
  onClose,
}: {
  reviewed: ReviewedRestore | null;
  /** The editor holds changes, which restoring does not include. */
  unsavedEdits: boolean;
  onRestore: (reviewed: ReviewedRestore) => Promise<void>;
  onClose: () => void;
}) {
  const { grant, service } = reviewed ?? {};
  return (
    <ConfirmDialog
      open={!!reviewed}
      title="Restore this Grant?"
      confirmLabel="Restore Grant"
      onClose={onClose}
      onConfirm={() => onRestore(reviewed!)}
    >
      {grant && service && (
        <>
          <p>
            <code className="font-mono">{grant.agent_slug}</code> gets this access to{" "}
            <code className="font-mono">
              {grant.vault_slug}/{grant.service_slug}
            </code>{" "}
            again at once:
          </p>
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
            <dt className="text-muted">Calls go to</dt>
            <dd className="break-all font-mono">{service.upstream_url ?? "no endpoint"}</dd>
            <dt className="text-muted">Without a rule</dt>
            <dd>{grant.unknown_tool_action}</dd>
          </dl>
          {grant.rules.length === 0 ? (
            <p className="text-muted">The Grant has no Policy Rules.</p>
          ) : (
            <ul aria-label="Saved rules" className="max-h-60 overflow-y-auto rounded-sm border border-border p-2 text-xs">
              {grant.rules.map((r) => (
                <li key={r.id} className="flex items-center gap-2 py-0.5">
                  <EffectChip effect={r.effect} />
                  <code className="break-all font-mono">{printable(r.capability)}</code>
                  {minifyJson(r.constraints_json) !== "{}" && <span className="text-muted">for some arguments</span>}
                </li>
              ))}
            </ul>
          )}
          {unsavedEdits && (
            <Alert tone="warning" title="Your unsaved edits are not included">
              The Grant comes back with the saved rules above. Save your edits first to restore it with them.
            </Alert>
          )}
        </>
      )}
    </ConfirmDialog>
  );
}
