import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, errorMessage } from "@/lib/api";
import { isAbortError, isWebAuthnCancel } from "@/lib/webauthn";

export type AccountChangeOptions = {
  /**
   * When `false`, unmounting does not abort the underlying request (used for one-time
   * recovery-code issuance tracked above the route so codes cannot be silently lost).
   */
  abortOnUnmount?: boolean;
  /** Optional custom error mapper; returning `null` suppresses the error quietly. */
  formatError?: (err: unknown) => string | null;
};

/**
 * Runs one User security mutation at a time with a synchronous in-flight guard,
 * `AbortSignal` teardown on unmount, and quiet handling for explicit cancellations
 * (aborted requests, dismissed WebAuthn prompts, or cancelled step-up dialogs).
 */
export function useAccountChange() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inFlight = useRef(false);
  const mounted = useRef(true);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      abortRef.current?.abort();
      abortRef.current = null;
    };
  }, []);

  const attempt = useCallback(
    async (
      change: (signal: AbortSignal) => Promise<void>,
      opts: AccountChangeOptions = {},
    ): Promise<boolean> => {
      if (inFlight.current) return false;
      inFlight.current = true;

      const controller = new AbortController();
      const abortOnUnmount = opts.abortOnUnmount ?? true;
      if (abortOnUnmount) {
        abortRef.current?.abort();
        abortRef.current = controller;
      }

      if (mounted.current) {
        setBusy(true);
        setError(null);
      }

      try {
        await change(controller.signal);
        return true;
      } catch (err) {
        if (controller.signal.aborted || !mounted.current) return false;
        if (isAbortError(err) || isWebAuthnCancel(err)) return false;
        if (err instanceof ApiError && err.stepUpCancelled) return false;
        const formatted = opts.formatError ? opts.formatError(err) : errorMessage(err);
        if (formatted !== null && mounted.current) setError(formatted);
        return false;
      } finally {
        inFlight.current = false;
        if (abortRef.current === controller) abortRef.current = null;
        if (mounted.current) setBusy(false);
      }
    },
    [],
  );

  return { busy, error, setError, attempt };
}
