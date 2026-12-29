import { useState, type ReactNode } from "react";
import { CopyButton } from "./CopyButton";
import { Button } from "./ui/button";
import { Dialog } from "./ui/dialog";

export type ShownOnce = {
  /** Replaces the dialog's title. */
  title: string;
  /** Why it matters, as an alert. */
  warning: ReactNode;
  /** Accessible name of the value. */
  label: string;
  value: string;
  copyLabel: string;
  /** What the User confirms before the dialog can close. */
  acknowledgement: string;
};

/**
 * A dialog whose form (`children`) yields a secret the server will never show again. Once
 * `secret` is set it takes the form's place, and nothing closes the dialog until the User
 * confirms having copied it. `onClose` must drop the secret.
 */
export function ShownOnceDialog({
  open,
  onClose,
  title,
  secret,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  secret: ShownOnce | null;
  children: ReactNode;
}) {
  const [copied, setCopied] = useState(false);
  const close = () => {
    setCopied(false);
    onClose();
  };
  return (
    <Dialog
      open={open}
      onClose={close}
      dismissible={!secret || copied}
      title={secret?.title ?? title}
      footer={secret ? <Button variant="primary" disabled={!copied} onClick={close}>Done</Button> : undefined}
    >
      {secret ? (
        <div className="flex flex-col gap-4">
          {secret.warning}
          <div className="flex items-center gap-2 rounded-sm border border-ask/40 bg-ask/5 p-3">
            <code aria-label={secret.label} className="min-w-0 flex-1 break-all font-mono text-xs">{secret.value}</code>
            <CopyButton value={secret.value} label={secret.copyLabel} />
          </div>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={copied} onChange={(e) => setCopied(e.target.checked)} />
            {secret.acknowledgement}
          </label>
        </div>
      ) : (
        children
      )}
    </Dialog>
  );
}
