import { useState, type ReactNode } from "react";
import { Dialog } from "./ui/dialog";
import { Button } from "./ui/button";
import { Alert } from "./ui/alert";
import { Field, Input } from "./ui/input";
import { useDialogWrite } from "@/lib/useDialogWrite";

type ConfirmDialogProps = {
  open: boolean;
  title: string;
  children?: ReactNode;
  confirmLabel?: string;
  confirmText?: string;
  /** Closing the dialog aborts `signal`. */
  onConfirm: (signal: AbortSignal) => Promise<void>;
  /** It was closed while `onConfirm` was under way, which may have had its effect nevertheless. */
  onAborted?: () => void;
  /** What it is about is gone (`404`) or locked (`423`). The dialog stays, and shows the error. */
  onUnavailable?: () => void;
  onClose: () => void;
};

/**
 * Destructive-action confirmation. Optionally require typing `confirmText` (e.g. a slug)
 * before the action button enables. Errors from `onConfirm` render inline.
 */
export function ConfirmDialog(props: ConfirmDialogProps) {
  return props.open ? <OpenConfirmDialog {...props} /> : null;
}

function OpenConfirmDialog({
  title,
  children,
  confirmLabel = "Delete",
  confirmText,
  onConfirm,
  onAborted,
  onUnavailable,
  onClose,
}: ConfirmDialogProps) {
  const [typed, setTyped] = useState("");
  const confirm = useDialogWrite(onConfirm, { onDone: onClose, onAborted, onRefreshVaults: onUnavailable });

  return (
    <Dialog
      open
      onClose={onClose}
      size="sm"
      title={title}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button variant="danger" loading={confirm.pending} disabled={!!confirmText && typed !== confirmText} onClick={confirm.run}>
            {confirmLabel}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3 text-sm">
        {confirm.error && <Alert tone="danger">{confirm.error}</Alert>}
        {children}
        {confirmText && (
          <Field label={<>Type <code className="font-mono text-fg">{confirmText}</code> to confirm</>}>
            {(id) => <Input id={id} className="font-mono" autoComplete="off" value={typed} onChange={(e) => setTyped(e.target.value)} />}
          </Field>
        )}
      </div>
    </Dialog>
  );
}
