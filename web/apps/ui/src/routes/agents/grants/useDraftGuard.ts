import { useCallback, useEffect, useRef, useState } from "react";
import type { useNavigate } from "react-router-dom";

/** Asks via ConfirmDialog before an unsaved Grant draft is lost to a selection change, link or page unload. */
export function useDraftGuard(navigate: ReturnType<typeof useNavigate>) {
  const [dirty, setDirty] = useState(false);
  const [pendingAction, setPendingAction] = useState<(() => void) | null>(null);
  /** The draft on screen right now, for requests that complete later. */
  const live = useRef({ dirty: false, signature: "" });
  const requestDiscard = useCallback((action: () => void) => {
    if (live.current.dirty) {
      setPendingAction(() => action);
      return;
    }
    live.current = { dirty: false, signature: "" };
    setDirty(false);
    action();
  }, []);
  const confirmDiscard = useCallback(() => {
    const action = pendingAction;
    setPendingAction(null);
    live.current = { dirty: false, signature: "" };
    setDirty(false);
    action?.();
  }, [pendingAction]);
  const cancelDiscard = useCallback(() => setPendingAction(null), []);

  useEffect(() => {
    if (!dirty) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    // Runs before the router sees the click.
    const onClick = (e: MouseEvent) => {
      const link = e.target instanceof Element && e.target.closest("a[href]");
      if (!link || link.getAttribute("target") === "_blank" || e.ctrlKey || e.metaKey || e.shiftKey) return;
      const href = link.getAttribute("href");
      if (!href) return;
      e.preventDefault();
      e.stopPropagation();
      setPendingAction(() => () => {
        if (href.startsWith("/") && !href.startsWith("//")) navigate(href);
        else window.location.assign(href);
      });
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    document.addEventListener("click", onClick, true);
    return () => {
      window.removeEventListener("beforeunload", onBeforeUnload);
      document.removeEventListener("click", onClick, true);
    };
  }, [dirty, navigate]);

  const clearDirty = useCallback(() => {
    live.current = { dirty: false, signature: "" };
    setDirty(false);
    setPendingAction(null);
  }, []);
  const onDraftChange = useCallback((draft: { dirty: boolean; signature: string }) => {
    live.current = draft;
    setDirty(draft.dirty);
  }, []);
  return {
    live,
    dirty,
    pendingDiscard: pendingAction !== null,
    onDraftChange,
    requestDiscard,
    confirmDiscard,
    cancelDiscard,
    clearDirty,
  };
}

export type DraftGuard = ReturnType<typeof useDraftGuard>;
