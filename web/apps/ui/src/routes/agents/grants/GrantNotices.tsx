import { X } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import type { GrantNotice } from "./grantMeta";

/** What came of the last write to the Grant being edited, and whether its tool catalog is out of date. */
export function GrantNotices({
  notice,
  target,
  outdated,
  onDismiss,
  onReload,
  onReloadTools,
}: {
  notice: GrantNotice | null;
  target: string;
  outdated: boolean;
  onDismiss: () => void;
  onReload: () => void;
  onReloadTools: () => void;
}) {
  const mine = notice?.target === target ? notice : null;
  return (
    <>
      {mine?.kind === "error" && <Alert tone="danger">{mine.message}</Alert>}
      {mine?.kind === "conflict" && (
        <Alert tone="danger" title="This Grant or its Service changed">
          <p>
            Nothing was saved or restored. Another User changed the Grant, its Service or its tools, or an approval was
            promoted to Allow. What is below is out of date; reloading replaces it, and any draft, with the current
            Grant.
          </p>
          <Button size="sm" className="mt-2 min-h-11 sm:min-h-0" onClick={onReload}>
            Discard draft and reload
          </Button>
        </Alert>
      )}
      {mine?.kind === "saved" && <GrantSavedStatus onDismiss={onDismiss} />}
      {outdated && (
        <Alert title="The tool catalog changed since this page loaded">
          <Button size="sm" className="min-h-11 sm:min-h-0" onClick={onReloadTools}>
            Reload tools
          </Button>
        </Alert>
      )}
    </>
  );
}

/** Dismissible receipt for a saved Grant. */
export function GrantSavedStatus({ onDismiss }: { onDismiss: () => void }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="flex items-center justify-between gap-3 rounded-sm border border-allow/35 bg-allow/10 px-3.5 py-2.5 text-sm text-allow-ink"
    >
      <span>Grant saved.</span>
      <button
        type="button"
        onClick={onDismiss}
        aria-label="Dismiss status message"
        className="inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-sm text-allow-ink/80 hover:bg-allow/15 hover:text-allow-ink sm:h-8 sm:w-8"
      >
        <X className="h-4 w-4" aria-hidden />
      </button>
    </div>
  );
}
