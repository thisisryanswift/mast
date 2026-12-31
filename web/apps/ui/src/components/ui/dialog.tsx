import { useEffect, useId, useRef, type ReactNode, type RefObject } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import { cn } from "@/lib/cn";

type DialogProps = {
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
  /** Fallback element to focus on close if the triggering element unmounted. */
  restoreFocusRef?: RefObject<HTMLElement | null>;
};

const widths = { sm: "sm:max-w-sm", md: "sm:max-w-lg", lg: "sm:max-w-2xl" } as const;

const FOCUSABLE_SELECTOR =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function getFocusableDescendants(root: HTMLElement): HTMLElement[] {
  return Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => !el.hasAttribute("hidden") && el.closest("[hidden],[aria-hidden='true']") === null,
  );
}

/** Tracks open Dialog instances so Escape and Tab focus trapping only target the topmost modal. */
const openDialogStack: symbol[] = [];

/** Accessible modal: role=dialog, aria-modal, labelled, topmost-only Escape & Tab trap, focus restored. */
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
  restoreFocusRef,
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
  const restoreFallbackRef = useRef(restoreFocusRef);
  restoreFallbackRef.current = restoreFocusRef;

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
      if (openDialogStack[openDialogStack.length - 1] !== token) return;
      if (e.key === "Escape") {
        if (dismissibleRef.current) {
          e.stopPropagation();
          onCloseRef.current();
        }
        return;
      }
      if (e.key === "Tab" && panel.current) {
        const focusables = getFocusableDescendants(panel.current);
        if (focusables.length === 0) {
          e.preventDefault();
          panel.current.focus();
          return;
        }
        const firstEl = focusables[0]!;
        const lastEl = focusables[focusables.length - 1]!;
        const active = document.activeElement;
        if (!panel.current.contains(active)) {
          e.preventDefault();
          (e.shiftKey ? lastEl : firstEl).focus();
        } else if (e.shiftKey && (active === firstEl || active === panel.current)) {
          e.preventDefault();
          lastEl.focus();
        } else if (!e.shiftKey && active === lastEl) {
          e.preventDefault();
          firstEl.focus();
        }
      }
    };
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      const idx = openDialogStack.lastIndexOf(token);
      if (idx >= 0) openDialogStack.splice(idx, 1);
      const prev = restore.current;
      if (
        prev instanceof HTMLElement &&
        prev !== document.body &&
        prev !== document.documentElement &&
        prev.isConnected
      ) {
        prev.focus();
      } else {
        const fallback = restoreFallbackRef.current?.current;
        if (fallback?.isConnected) fallback.focus();
      }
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
              className="-mr-2 -mt-2 inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-sm text-muted hover:bg-surface-2 hover:text-fg sm:mr-0 sm:mt-0 sm:h-8 sm:w-8"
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
