import { useEffect, useId, useRef, useState, type ReactNode, type RefObject } from "react";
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

/**
 * Tracks the visible viewport so dialogs stay above mobile soft keyboards — including
 * after alt-tabbing away to an authenticator/password manager and returning on Android/iOS.
 */
function useVisualViewport(open: boolean): { top: number; height: number } | null {
  const [box, setBox] = useState<{ top: number; height: number } | null>(null);
  useEffect(() => {
    if (!open || typeof window === "undefined") {
      setBox(null);
      return;
    }
    const vv = window.visualViewport;
    if (!vv) {
      setBox(null);
      return;
    }
    let frame = 0;
    const sync = () => {
      const top = Math.max(0, Math.round(vv.offsetTop));
      const height = Math.round(vv.height);
      if (height <= 0) return;
      setBox((prev) => (prev && prev.top === top && prev.height === height ? prev : { top, height }));
    };
    const onReturn = () => {
      sync();
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(sync);
    };
    sync();
    vv.addEventListener("resize", sync);
    vv.addEventListener("scroll", sync);
    window.addEventListener("focus", onReturn);
    document.addEventListener("visibilitychange", onReturn);
    return () => {
      cancelAnimationFrame(frame);
      vv.removeEventListener("resize", sync);
      vv.removeEventListener("scroll", sync);
      window.removeEventListener("focus", onReturn);
      document.removeEventListener("visibilitychange", onReturn);
    };
  }, [open]);
  return box;
}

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
  const viewport = useVisualViewport(open);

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
    <>
      <div
        className="fixed inset-0 z-50 bg-scrim"
        aria-hidden
        onClick={() => dismissible && closeOnBackdrop && onClose()}
      />
      <div
        className="pointer-events-none fixed inset-x-0 z-50 flex items-center justify-center p-3 sm:p-4"
        style={
          viewport
            ? {
                top: `${viewport.top}px`,
                height: `${viewport.height}px`,
                paddingLeft: "calc(0.75rem + var(--mast-sidebar-w, 0px))",
              }
            : {
                top: 0,
                bottom: 0,
                paddingLeft: "calc(0.75rem + var(--mast-sidebar-w, 0px))",
              }
        }
      >
        <div
          ref={panel}
          role="dialog"
          aria-modal="true"
          aria-labelledby={titleId}
          aria-describedby={description ? descId : undefined}
          tabIndex={-1}
          className={cn(
            "plate pointer-events-auto z-10 flex max-h-full w-full flex-col sm:max-h-[min(100%,90dvh)]",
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
                className="-mr-2 -mt-2 inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-sm text-muted hover:bg-surface-2 hover:text-fg md:mr-0 md:mt-0 md:h-8 md:w-8"
                aria-label="Close"
              >
                <X className="h-4 w-4" />
              </button>
            )}
          </div>
          <div className="overflow-y-auto px-5 py-4">{children}</div>
          {footer && <div className="flex flex-wrap justify-end gap-2 border-t border-border px-5 py-3">{footer}</div>}
        </div>
      </div>
    </>,
    document.body,
  );
}
