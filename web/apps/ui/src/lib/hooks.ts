import { useCallback, useEffect, useRef, useState } from "react";
import { errorMessage } from "./api";

export type Resource<T> = {
  data: T | undefined;
  error: string | null;
  loading: boolean;
  reload: () => Promise<void>;
  setData: (updater: (prev: T | undefined) => T | undefined) => void;
};

/** Minimal data loader: runs `fn` on mount / when `deps` change, optional polling. */
export function useResource<T>(fn: () => Promise<T>, deps: unknown[] = [], pollMs?: number): Resource<T> {
  const [data, setDataState] = useState<T | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  // Requests are numbered; anything at or below `settled` is superseded, either by a
  // newer response or because `deps` changed (or the component unmounted).
  const issued = useRef(0);
  const settled = useRef(0);

  const reload = useCallback(async () => {
    const mine = ++issued.current;
    const settle = (apply: () => void) => {
      if (mine <= settled.current) return;
      settled.current = mine;
      apply();
      setLoading(false);
    };
    try {
      const v = await fnRef.current();
      settle(() => {
        setDataState(v);
        setError(null);
      });
    } catch (e) {
      settle(() => setError(errorMessage(e)));
    }
  }, []);

  useEffect(() => {
    setLoading(true);
    void reload();
    let t: ReturnType<typeof setInterval> | undefined;
    if (pollMs) t = setInterval(() => void reload(), pollMs);
    return () => {
      settled.current = issued.current;
      if (t) clearInterval(t);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  const setData = useCallback((u: (prev: T | undefined) => T | undefined) => setDataState((p) => u(p)), []);
  return { data, error, loading, reload, setData };
}

/** Ticking clock for countdowns. */
export function useNow(intervalMs = 1000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(t);
  }, [intervalMs]);
  return now;
}

/** Wrap an async action with pending + error state. */
export function useAction<A extends unknown[], R>(fn: (...args: A) => Promise<R>) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = useCallback(
    async (...args: A): Promise<R | undefined> => {
      setPending(true);
      setError(null);
      try {
        return await fn(...args);
      } catch (e) {
        setError(errorMessage(e));
        return undefined;
      } finally {
        setPending(false);
      }
    },
    [fn],
  );
  return { run, pending, error, setError };
}
