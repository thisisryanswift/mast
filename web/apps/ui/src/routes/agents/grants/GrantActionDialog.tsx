import { ConfirmDialog } from "@/components/ConfirmDialog";
import type { GrantDto } from "@/lib/types";

export type GrantAction = { kind: "revoke" | "delete"; grant: GrantDto };

/** Confirms revoking or deleting a Grant. A rejected write keeps the dialog open for an inline retry. */
export function GrantActionDialog({
  action,
  onClose,
  onRevoke,
  onDelete,
}: {
  action: GrantAction | null;
  onClose: () => void;
  onRevoke: (grant: GrantDto, signal: AbortSignal) => Promise<void>;
  onDelete: (grant: GrantDto, signal: AbortSignal) => Promise<void>;
}) {
  const deleting = action?.kind === "delete";
  return (
    <ConfirmDialog
      open={!!action}
      title={deleting ? "Delete Grant?" : "Revoke Grant?"}
      confirmLabel={deleting ? "Delete Grant" : "Revoke Grant"}
      onClose={onClose}
      onConfirm={async (signal) => {
        if (!action) return;
        await (deleting ? onDelete : onRevoke)(action.grant, signal);
      }}
    >
      <p className="text-muted">
        {deleting
          ? "Permanently deletes this Grant and its Policy Rules. This cannot be undone."
          : "The Agent will immediately lose all access to this Service and its active Leases will be revoked."}
      </p>
    </ConfirmDialog>
  );
}
