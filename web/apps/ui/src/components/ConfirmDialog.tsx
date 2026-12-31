import { useState, type ReactNode, type RefObject } from "react";
import { Dialog } from "./ui/dialog";
import { Button, type ButtonProps } from "./ui/button";
import { Alert } from "./ui/alert";
import { Field, Input } from "./ui/input";
import { useDialogWrite } from "@/lib/useDialogWrite";

type ConfirmDialogProps = {
  open: boolean;
  title: string;
  children?: ReactNode;
  confirmLabel?: string;
  confirmVariant?: ButtonProps["variant"];
  confirmText?: string;
  /** Disable confirmation when a precondition blocks the action. */
  confirmDisabled?: boolean;
  /** Closing the dialog aborts `signal`. */
  onConfirm: (signal: AbortSignal) => Promise<void>;
  /** It was closed while `onConfirm` was under way, which may have had its effect nevertheless. */
  onAborted?: () => void;
  /** What it is about is gone (`404`) or locked (`423`). The dialog stays, and shows the error. */
  onUnavailable?: () => void;
  /** Fallback element to focus on close if the triggering button was removed or swapped. */
  restoreFocusRef?: RefObject<HTMLElement | null>;
  onClose: () => void;
};

/**
 * Destructive or high-stakes action confirmation. Optionally require typing `confirmText`
 * (e.g. a slug) before the action button enables. Errors from `onConfirm` render inline.
 */
export function ConfirmDialog(props: ConfirmDialogProps) {
  return props.open ? <OpenConfirmDialog {...props} /> : null;
}

function OpenConfirmDialog({
  title,
  children,
  confirmLabel = "Delete",
  confirmVariant = "danger",
  confirmText,
  confirmDisabled = false,
  onConfirm,
  onAborted,
  onUnavailable,
  restoreFocusRef,
  onClose,
}: ConfirmDialogProps) {
  const [typed, setTyped] = useState("");
  const confirm = useDialogWrite(onConfirm, { onDone: onClose, onAborted, onRefreshVaults: onUnavailable });

  return (
    <Dialog
      open
      onClose={onClose}
      restoreFocusRef={restoreFocusRef}
      size="sm"
      title={title}
      footer={
        <>
          <Button
            variant="ghost"
            className="min-h-11 sm:min-h-0"
            autoFocus={confirmVariant === "danger" && !confirmText}
            onClick={onClose}
          >
            Cancel
          </Button>
          <Button
            variant={confirmVariant}
            className="min-h-11 sm:min-h-0"
            loading={confirm.pending}
            disabled={confirmDisabled || (!!confirmText && typed !== confirmText)}
            onClick={confirm.run}
          >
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
