import { useCallback, useState } from "react";
import { useNavigate } from "react-router-dom";
import { errorMessage } from "@/lib/api";
import { useApi } from "./ApiContext";
import { useOptionalAuth } from "./AuthContext";

/**
 * Signs out through `POST /api/v1/auth/logout`, navigating to `/login` only after logout
 * succeeds or a status refresh confirms the session is already gone.
 */
export function useLogout() {
  const api = useApi();
  const auth = useOptionalAuth();
  const nav = useNavigate();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const logout = useCallback(async () => {
    setPending(true);
    setError(null);
    try {
      await api.logout();
      await auth?.refresh();
      nav("/login", { replace: true });
    } catch (e) {
      // Probe authStatus directly so an offline failure keeps this page and its Retry button mounted.
      let confirmedOut = false;
      try {
        const next = await api.authStatus();
        confirmedOut = !next.authenticated;
      } catch {
        confirmedOut = false;
      }
      if (confirmedOut) {
        await auth?.refresh();
        nav("/login", { replace: true });
        return;
      }
      setError(`Could not log out: ${errorMessage(e)}`);
    } finally {
      setPending(false);
    }
  }, [api, auth, nav]);

  const clearError = useCallback(() => setError(null), []);

  return { logout, pending, error, clearError };
}
