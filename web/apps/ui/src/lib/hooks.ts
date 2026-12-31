import { useCallback, useEffect, useReducer, useRef, useState, type RefObject } from "react";
import { errorMessage } from "./api";

export type Resource<T> = {
  data: T | undefined;
  error: string | null;
  loading: boolean;
  reloading: boolean;
  reload: () => Promise<void>;
  setData: (updater: (prev: T | undefined) => T | undefined) => void;
};

/** Minimal data loader: runs `fn` on mount / when `deps` change, optional polling. */
export function useResource<T>(fn: () => Promise<T>, deps: unknown[] = [], pollMs?: number): Resource<T> {
  const [data, setDataState] = useState<T | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [reloading, setReloading] = useState(false);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  // Requests are numbered; anything at or below `settled` is superseded, either by a
  // newer response or because `deps` changed (or the component unmounted).
  const issued = useRef(0);
  const settled = useRef(0);

  const reload = useCallback(async () => {
    const mine = ++issued.current;
    setReloading(true);
    const settle = (apply: () => void) => {
      if (mine <= settled.current) return;
      settled.current = mine;
      apply();
      setLoading(false);
      setReloading(false);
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

  const setData = useCallback(
    (u: (prev: T | undefined) => T | undefined) => {
      // A reload that was under way may be older than this local write, so it starts over.
      const overtaken = issued.current > settled.current;
      settled.current = issued.current;
      setDataState((p) => u(p));
      if (overtaken) void reload();
    },
    [reload],
  );
  return { data, error, loading, reloading, reload, setData };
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

/** The longest delay `setTimeout` takes. */
const MAX_TIMEOUT_MS = 2 ** 31 - 1;

/**
 * Whether `at` (Unix ms) has passed. Changes at that very moment instead of with the next tick of
 * a clock, and catches up when a page that was in the background is looked at again.
 */
export function useExpired(at: number): boolean {
  const [, recheck] = useReducer((n: number) => n + 1, 0);
  const expired = Date.now() >= at;
  useEffect(() => {
    if (expired) return;
    const t = setTimeout(recheck, Math.min(Math.max(0, at - Date.now()), MAX_TIMEOUT_MS));
    window.addEventListener("focus", recheck);
    document.addEventListener("visibilitychange", recheck);
    return () => {
      clearTimeout(t);
      window.removeEventListener("focus", recheck);
      document.removeEventListener("visibilitychange", recheck);
    };
  }, [at, expired]);
  return expired;
}

/**
 * Whether the element is, or has been, near the visible part of the page. Always true where
 * `IntersectionObserver` is missing.
 */
export function useNearViewport<E extends Element>(margin = "600px"): [RefObject<E | null>, boolean] {
  const ref = useRef<E>(null);
  const [near, setNear] = useState(() => typeof globalThis.IntersectionObserver !== "function");
  useEffect(() => {
    if (near || !ref.current) return;
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) setNear(true);
      },
      { rootMargin: margin },
    );
    observer.observe(ref.current);
    return () => observer.disconnect();
  }, [near, margin]);
  return [ref, near];
}
