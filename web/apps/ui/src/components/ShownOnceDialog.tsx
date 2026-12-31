import { useEffect, useRef, useState, type ReactNode } from "react";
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
  busy = false,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  secret: ShownOnce | null;
  /** Lock dismissal while a one-time secret creation request is in flight. */
  busy?: boolean;
  children: ReactNode;
}) {
  const [copied, setCopied] = useState(false);
  const [copyFailed, setCopyFailed] = useState(false);
  const codeRef = useRef<HTMLElement>(null);
  const copyBtnRef = useRef<HTMLButtonElement>(null);
  const hasSecret = Boolean(secret);

  // Move focus cleanly onto the Copy control when the form transitions to the one-time secret view.
  useEffect(() => {
    if (!open || !hasSecret) return;
    setCopyFailed(false);
    copyBtnRef.current?.focus();
  }, [open, hasSecret]);

  // Warn against accidental refresh/navigation while an uncopied one-time secret is visible.
  useEffect(() => {
    if (!open || !hasSecret || copied) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [open, hasSecret, copied]);

  const close = () => {
    setCopied(false);
    setCopyFailed(false);
    onClose();
  };

  const selectSecret = () => {
    setCopyFailed(true);
    const node = codeRef.current;
    if (!node || typeof window === "undefined") return;
    try {
      const sel = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(node);
      sel?.removeAllRanges();
      sel?.addRange(range);
    } catch {
      /* fallback: select-all class still lets the User click to select */
    }
  };

  return (
    <Dialog
      open={open}
      onClose={close}
      dismissible={!busy && (!secret || copied)}
      title={secret?.title ?? title}
      footer={
        secret ? (
          <Button variant="primary" className="min-h-11 sm:min-h-0" disabled={!copied} onClick={close}>
            Done
          </Button>
        ) : undefined
      }
    >
      {secret ? (
        <div className="flex flex-col gap-4">
          {secret.warning}
          <div className="flex flex-col gap-1.5">
            <div className="flex items-center gap-2 rounded-sm border border-ask/40 bg-ask/5 p-3">
              <code
                ref={codeRef}
                aria-label={secret.label}
                className="min-w-0 flex-1 select-all break-all font-mono text-xs"
              >
                {secret.value}
              </code>
              <CopyButton
                ref={copyBtnRef}
                value={secret.value}
                label={secret.copyLabel}
                className="min-h-11 shrink-0 sm:min-h-0"
                onCopyError={selectSecret}
              />
            </div>
            {copyFailed && (
              <p role="alert" className="text-xs font-medium text-deny-ink">
                Copy failed — the value above is selected so you can copy it manually.
              </p>
            )}
          </div>
          <label className="flex min-h-11 items-center gap-2 text-sm sm:min-h-0">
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
