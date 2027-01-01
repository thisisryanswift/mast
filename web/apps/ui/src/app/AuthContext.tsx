import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import type { AuthStatusDto } from "@/lib/types";
import { useApi } from "./ApiContext";

type AuthState = {
  status: AuthStatusDto | null;
  loading: boolean;
  error: string | null;
  refresh: () => Promise<AuthStatusDto | null>;
  setStepUpValidUntil: (ms: number) => void;
  /** True after a mid-session `401` bounced the User back to /login. */
  sessionExpired: boolean;
};

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const api = useApi();
  const [status, setStatus] = useState<AuthStatusDto | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [sessionExpired, setSessionExpired] = useState(false);

  const refresh = useCallback(async (): Promise<AuthStatusDto | null> => {
    try {
      const next = await api.authStatus();
      setStatus(next);
      if (next.authenticated) setSessionExpired(false);
      setError(null);
      return next;
    } catch (e) {
      // Fail closed: unknown auth state is treated as unauthenticated.
      setStatus(null);
      setError(e instanceof Error ? e.message : "Unable to reach MAST");
      return null;
    } finally {
      setLoading(false);
    }
  }, [api]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // Mid-session 401 (cookie expired/revoked): re-read auth state so the fail-closed
  // route guard redirects to /login, remembering where the User was.
  useEffect(() => {
    api.setUnauthorizedHandler(() => {
      setSessionExpired(true);
      setStatus((s) => (s ? { ...s, authenticated: false, user: null, step_up_valid_until: null } : s));
      void refresh();
    });
    return () => api.setUnauthorizedHandler(undefined);
  }, [api, refresh]);

  const setStepUpValidUntil = useCallback(
    (ms: number) => setStatus((s) => (s ? { ...s, step_up_valid_until: ms } : s)),
    [],
  );

  const value = useMemo(
    () => ({ status, loading, error, refresh, setStepUpValidUntil, sessionExpired }),
    [status, loading, error, refresh, setStepUpValidUntil, sessionExpired],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}

/** Returns the auth context when rendered inside `<AuthProvider>`, or `null` in isolated tests. */
export function useOptionalAuth(): AuthState | null {
  return useContext(AuthContext);
}
