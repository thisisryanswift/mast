import { useState, type ReactNode } from "react";
import { Dialog } from "./ui/dialog";
import { Button } from "./ui/button";
import { Alert } from "./ui/alert";
import { Field, Input } from "./ui/input";
import { errorMessage } from "@/lib/api";

/**
 * Destructive-action confirmation. Optionally require typing `confirmText` (e.g. a slug)
 * before the action button enables. Errors from `onConfirm` render inline.
 */
export function ConfirmDialog({
  open,
  title,
  children,
  confirmLabel = "Delete",
  confirmText,
  onConfirm,
  onClose,
}: {
  open: boolean;
  title: string;
  children?: ReactNode;
  confirmLabel?: string;
  confirmText?: string;
  onConfirm: () => Promise<void>;
  onClose: () => void;
}) {
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const close = () => {
    setTyped("");
    setError(null);
    onClose();
  };

  const confirm = async () => {
    setBusy(true);
    setError(null);
    try {
      await onConfirm();
      close();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onClose={close}
      size="sm"
      title={title}
      footer={
        <>
          <Button variant="ghost" onClick={close}>
            Cancel
          </Button>
          <Button variant="danger" loading={busy} disabled={!!confirmText && typed !== confirmText} onClick={confirm}>
            {confirmLabel}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-3 text-sm">
        {error && <Alert tone="danger">{error}</Alert>}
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
