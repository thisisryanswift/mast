import { useEffect, useId, useRef, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import { cn } from "@/lib/cn";

export type DialogProps = {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
  footer?: ReactNode;
  size?: "sm" | "md" | "lg";
  /** Prevent closing via Escape or close button (e.g. while a one-time secret is displayed). */
  dismissible?: boolean;
  /** Allow clicking the dimmed backdrop to close the dialog (defaults to false to prevent accidental loss). */
  closeOnBackdrop?: boolean;
};

const widths = { sm: "sm:max-w-sm", md: "sm:max-w-lg", lg: "sm:max-w-2xl" } as const;

/** Tracks open Dialog instances so Escape only ever targets the topmost modal. */
const openDialogStack: symbol[] = [];

/** Accessible modal: role=dialog, aria-modal, labelled, topmost-only Escape to close, focus moved inside. */
export function Dialog({
  open,
  onClose,
  title,
  description,
  children,
  footer,
  size = "md",
  dismissible = true,
  closeOnBackdrop = false,
}: DialogProps) {
  const titleId = useId();
  const descId = useId();
  const panel = useRef<HTMLDivElement>(null);
  const restore = useRef<Element | null>(null);
  // Keep latest callbacks/flags in refs so toggling `dismissible` (e.g. while saving or
  // ticking recovery-code acknowledgement) never re-runs the open focus effect.
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const dismissibleRef = useRef(dismissible);
  dismissibleRef.current = dismissible;

  useEffect(() => {
    if (!open) return;
    const token = Symbol("dialog");
    openDialogStack.push(token);
    restore.current = document.activeElement;
    const el = panel.current;
    const first = el?.querySelector<HTMLElement>(
      "[autofocus], input:not([disabled]), select, textarea, button:not([data-dialog-close])",
    );
    (first ?? el)?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (openDialogStack[openDialogStack.length - 1] !== token) return;
      if (dismissibleRef.current) {
        e.stopPropagation();
        onCloseRef.current();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      const idx = openDialogStack.lastIndexOf(token);
      if (idx >= 0) openDialogStack.splice(idx, 1);
      if (restore.current instanceof HTMLElement) restore.current.focus();
    };
  }, [open]);

  if (!open) return null;

  return createPortal(
    <div
      className="fixed inset-0 z-50 flex items-end justify-center p-4 sm:items-center"
      style={{ paddingLeft: "calc(1rem + var(--mast-sidebar-w, 0px))" }}
    >
      <div
        className="absolute inset-0 bg-scrim"
        aria-hidden
        onClick={() => dismissible && closeOnBackdrop && onClose()}
      />
      <div
        ref={panel}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={description ? descId : undefined}
        tabIndex={-1}
        className={cn(
          "plate z-10 flex max-h-[90dvh] w-full flex-col",
          widths[size],
        )}
      >
        <div className="flex items-start justify-between gap-4 border-b border-border px-5 py-4">
          <div className="flex flex-col gap-1">
            <h2 id={titleId} className="text-xl font-semibold leading-snug text-fg">
              {title}
            </h2>
            {description && (
              <p id={descId} className="text-sm text-muted">
                {description}
              </p>
            )}
          </div>
          {dismissible && (
            <button
              type="button"
              data-dialog-close
              onClick={onClose}
              className="rounded-sm p-1 text-muted hover:bg-surface-2 hover:text-fg"
              aria-label="Close"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>
        <div className="overflow-y-auto px-5 py-4">{children}</div>
        {footer && <div className="flex flex-wrap justify-end gap-2 border-t border-border px-5 py-3">{footer}</div>}
      </div>
    </div>,
    document.body,
  );
}
