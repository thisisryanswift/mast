import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
  type RefObject,
} from "react";
import { Download, TextSelect } from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";

export type RecoveryCodesKind = "setup" | "regenerate";

export type RecoveryCodesEntry = {
  codes: string[];
  kind: RecoveryCodesKind;
  onAcknowledge?: () => void;
  restoreFocusRef?: RefObject<HTMLElement | null>;
};

type TrackOptions<T> = {
  kind: RecoveryCodesKind;
  onIssued?: (res: T) => void;
  onAcknowledge?: () => void;
  restoreFocusRef?: RefObject<HTMLElement | null>;
};

type RecoveryCodesApi = {
  /** True while shown-once recovery codes are either in flight or awaiting acknowledgement. */
  active: boolean;
  /**
   * Keeps an in-flight recovery-code issuance promise alive above route unmount so navigating
   * away from `/account` before the 200 response arrives still displays the one-time codes.
   */
  trackIssuance: <T extends { recovery_codes: string[] }>(promise: Promise<T>, opts: TrackOptions<T>) => Promise<T>;
  present: (entry: RecoveryCodesEntry) => void;
};

const RecoveryCodesContext = createContext<RecoveryCodesApi | null>(null);

/**
 * Holds newly issued one-time recovery codes in React memory above `<Outlet />` inside
 * `AppShell`. Never persists codes to browser storage, warns before tab reload/close while
 * issuance or acknowledgement is active, and guarantees codes cannot be silently lost to an
 * in-app sidebar click.
 */
export function RecoveryCodesProvider({ children }: { children: ReactNode }) {
  const [entry, setEntry] = useState<RecoveryCodesEntry | null>(null);
  const [pendingCount, setPendingCount] = useState(0);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const active = entry !== null || pendingCount > 0;

  useEffect(() => {
    if (!active) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [active]);

  const present = useCallback((next: RecoveryCodesEntry) => {
    if (!mounted.current) return;
    setEntry(next);
  }, []);

  const trackIssuance = useCallback(
    async <T extends { recovery_codes: string[] }>(promise: Promise<T>, opts: TrackOptions<T>): Promise<T> => {
      if (mounted.current) setPendingCount((n) => n + 1);
      try {
        const res = await promise;
        if (mounted.current) {
          setEntry({
            codes: res.recovery_codes,
            kind: opts.kind,
            onAcknowledge: opts.onAcknowledge,
            restoreFocusRef: opts.restoreFocusRef,
          });
        }
        opts.onIssued?.(res);
        return res;
      } finally {
        if (mounted.current) setPendingCount((n) => Math.max(0, n - 1));
      }
    },
    [],
  );

  const handleAcknowledge = useCallback(() => {
    setEntry((current) => {
      current?.onAcknowledge?.();
      return null;
    });
  }, []);

  const value = useMemo(
    () => ({ active, trackIssuance, present }),
    [active, trackIssuance, present],
  );

  return (
    <RecoveryCodesContext.Provider value={value}>
      {children}
      {entry && <RecoveryCodesDialog entry={entry} onAcknowledge={handleAcknowledge} />}
    </RecoveryCodesContext.Provider>
  );
}

/** Optional hook so isolated tests without `<AppShell>` can render `RecoveryCodesDialog` locally. */
export function useRecoveryCodes(): RecoveryCodesApi | null {
  return useContext(RecoveryCodesContext);
}

export function RecoveryCodesDialog({
  entry,
  onAcknowledge,
}: {
  entry: RecoveryCodesEntry;
  onAcknowledge: () => void;
}) {
  const [ack, setAck] = useState(false);
  const [selectMode, setSelectMode] = useState(false);
  const [copyFailed, setCopyFailed] = useState(false);
  const [downloaded, setDownloaded] = useState(false);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  const { codes, kind, restoreFocusRef } = entry;
  const joined = useMemo(() => codes.join("\n"), [codes]);
  const countLabel = `${codes.length} single-use recovery ${codes.length === 1 ? "code" : "codes"}`;

  useEffect(() => {
    if (selectMode && textareaRef.current) {
      textareaRef.current.focus();
      textareaRef.current.select();
    }
  }, [selectMode]);

  const dismiss = () => {
    if (!ack) return;
    onAcknowledge();
  };

  const downloadTxt = () => {
    const body = [
      "MAST Single-Use Recovery Codes",
      "Each code works once if you lose access to your authenticator app.",
      "Move these codes to a password manager or printed copy and delete this file.",
      "",
      joined,
      "",
    ].join("\n");
    const blob = new Blob([body], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    try {
      const a = document.createElement("a");
      a.href = url;
      a.download = "mast-recovery-codes.txt";
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setDownloaded(true);
    } finally {
      URL.revokeObjectURL(url);
    }
  };

  return (
    <Dialog
      open
      onClose={dismiss}
      dismissible={ack}
      closeOnBackdrop={false}
      restoreFocusRef={restoreFocusRef}
      title={kind === "regenerate" ? "Save your new recovery codes" : "Save your recovery codes"}
      description="Acknowledge and save these codes before continuing — they will not be shown again."
      footer={
        <Button variant="primary" className="min-h-11 sm:min-h-0" disabled={!ack} onClick={dismiss}>
          Done
        </Button>
      }
    >
      <div className="flex flex-col gap-4">
        <Alert
          tone="warning"
          title={
            kind === "regenerate"
              ? "Save your new recovery codes (shown once only)"
              : "Save your recovery codes (shown once only)"
          }
        >
          {kind === "regenerate"
            ? "Your previous recovery codes are no longer valid. Store these new codes in your password manager or a printed copy before continuing."
            : "Each code works once if you lose access to your authenticator app. Store these codes in your password manager or a printed copy before continuing."}
        </Alert>

        <div className="rounded-sm border border-border bg-bg p-3">
          <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-medium text-muted">{countLabel}</span>
            <div className="flex flex-wrap items-center gap-1.5">
              <CopyButton
                value={joined}
                label="Copy all"
                className="min-h-11 sm:min-h-0"
                onCopyError={() => {
                  setCopyFailed(true);
                  setSelectMode(true);
                }}
              />
              <Button
                size="sm"
                variant="secondary"
                className="min-h-11 sm:min-h-0"
                onClick={() => setSelectMode((v) => !v)}
              >
                <TextSelect className="h-3.5 w-3.5" aria-hidden />
                {selectMode ? "Grid view" : "Select all"}
              </Button>
              <Button
                size="sm"
                variant="secondary"
                className="min-h-11 sm:min-h-0"
                onClick={downloadTxt}
              >
                <Download className="h-3.5 w-3.5" aria-hidden />
                Download .txt
              </Button>
            </div>
          </div>

          {copyFailed && (
            <p role="alert" className="mb-2.5 text-xs text-deny-ink">
              Clipboard access was blocked. Select all codes below and copy manually, or use Download .txt.
            </p>
          )}

          {selectMode ? (
            <textarea
              ref={textareaRef}
              readOnly
              aria-label="Recovery codes as plain text"
              rows={Math.min(10, Math.max(4, codes.length))}
              value={joined}
              onFocus={(e) => e.currentTarget.select()}
              onClick={(e) => e.currentTarget.select()}
              className="w-full resize-none rounded-sm border border-border bg-surface p-2.5 font-mono text-xs leading-relaxed text-fg focus:outline-2 focus:outline-accent"
            />
          ) : (
            <ul aria-label="Recovery codes" className="grid grid-cols-2 gap-1.5 font-mono text-xs text-fg">
              {codes.map((c) => (
                <li key={c} className="rounded-sm bg-surface px-2 py-1.5 text-center">
                  {c}
                </li>
              ))}
            </ul>
          )}

          {downloaded && (
            <p role="status" className="mt-2.5 text-xs text-muted">
              Downloaded plaintext file <code className="font-mono text-fg">mast-recovery-codes.txt</code>. Move it
              into your password manager and delete the local copy once stored.
            </p>
          )}
        </div>

        <label className="flex min-h-11 cursor-pointer items-center gap-2.5 text-sm sm:min-h-0">
          <input
            type="checkbox"
            checked={ack}
            onChange={(e) => setAck(e.target.checked)}
            className="h-4 w-4 shrink-0"
          />
          <span>I have saved these recovery codes in a safe place.</span>
        </label>
      </div>
    </Dialog>
  );
}
