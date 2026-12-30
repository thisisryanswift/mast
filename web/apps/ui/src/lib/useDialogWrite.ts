import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, errorMessage } from "./api";

/**
 * A write made from a dialog. Cancelling it, or unmounting the dialog, aborts the request and a
 * step-up it waits for. Whatever the server refuses is shown as `error`, and never closes the
 * dialog: what was typed there is still the User's.
 */
export function useDialogWrite<R>(
  fn: (signal: AbortSignal) => Promise<R>,
  opts: {
    onDone?: (result: R) => void;
    /** It was cancelled while under way, and may have reached the server nevertheless. */
    onAborted?: () => void;
    /** The target is gone (`404`) or its Vault is locked (`423`), so the page is out of date. */
    onRefreshVaults?: () => void;
  } = {},
) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const active = useRef<AbortController | null>(null);
  const latest = useRef({ fn, opts });
  latest.current = { fn, opts };

  const cancel = useCallback(() => {
    active.current?.abort();
    active.current = null;
    setPending(false);
    setError(null);
  }, []);
  useEffect(() => () => active.current?.abort(), []);

  const run = useCallback(async () => {
    active.current?.abort();
    const controller = new AbortController();
    const { signal } = controller;
    active.current = controller;
    setPending(true);
    setError(null);
    let failure: unknown;
    let done: (() => void) | null = null;
    try {
      const result = await latest.current.fn(signal);
      done = () => latest.current.opts.onDone?.(result);
    } catch (e) {
      failure = e;
    }
    // How a cancelled request ends says nothing about what the server did.
    if (signal.aborted) return latest.current.opts.onAborted?.();
    active.current = null;
    setPending(false);
    if (done) return done();
    setError(errorMessage(failure));
    if (failure instanceof ApiError && (failure.status === 404 || failure.status === 423)) {
      latest.current.opts.onRefreshVaults?.();
    }
  }, []);

  return { run, cancel, pending, error };
}
