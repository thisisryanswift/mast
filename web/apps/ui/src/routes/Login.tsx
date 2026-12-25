import { useEffect, useState, type FormEvent } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";
import { Fingerprint, KeyRound, LogIn, UserPlus } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input, Field } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { errorMessage } from "@/lib/api";
import { useResource } from "@/lib/hooks";
import { consentReturnPath, leaveSpa, pendingConsent, rememberConsent } from "@/lib/navigation";
import { getPasskeyAssertion, isWebAuthnAvailable } from "@/lib/webauthn";
import { AuthLayout } from "./AuthLayout";

function LeaveSpa({ to }: { to: string }) {
  useEffect(() => {
    rememberConsent(null);
    leaveSpa(to);
  }, [to]);
  return null;
}

export function LoginPage() {
  const api = useApi();
  const auth = useAuth();
  const nav = useNavigate();
  const loc = useLocation();
  const from = (loc.state as { from?: string } | null)?.from ?? "/vaults";
  const oidcParam = new URLSearchParams(loc.search).get("oidc");
  // A failed single sign-on comes back without `next`.
  const consent = consentReturnPath(loc.search) ?? (oidcParam ? pendingConsent() : null);
  const oidcError =
    oidcParam === "unlinked"
      ? "Your SSO account is not linked to an existing MAST user. Ask an administrator or sign in with your password."
      : oidcParam === "error"
        ? "Single sign-on did not complete. Please try again or sign in with your password."
        : null;
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<"password" | "passkey" | null>(null);
  // Best-effort: OIDC SSO is optional, so any failure simply hides the buttons.
  const oidc = useResource(() => api.oidcProviders().then((r) => r.providers).catch(() => []), []);

  if (auth.status && !auth.status.initialized) return <Navigate to="/setup" replace />;
  if (auth.status?.authenticated) return consent ? <LeaveSpa to={consent} /> : <Navigate to={from} replace />;

  const done = async () => {
    setPassword("");
    await auth.refresh();
    if (!consent) nav(from, { replace: true });
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy("password");
    setError(null);
    try {
      await api.login({ username: username.trim(), password });
      await done();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const passkey = async () => {
    if (!username.trim()) return setError("Enter your username to sign in with a Passkey.");
    setBusy("passkey");
    setError(null);
    try {
      const start = await api.passkeyLoginStart(username.trim());
      const credential = await getPasskeyAssertion(start.publicKey);
      await api.passkeyLoginFinish({ challenge_id: start.challenge_id, credential });
      await done();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  return (
    <AuthLayout title="Sign in" subtitle="Unlock the MAST management console.">
      <form onSubmit={submit} className="flex flex-col gap-4">
        {auth.sessionExpired && !error && !oidcError && (
          <Alert tone="info" title="Session expired">Sign in again to continue where you left off.</Alert>
        )}
        {(error || oidcError) && <Alert tone="danger">{error ?? oidcError}</Alert>}
        <Field label="Username">
          {(id) => (
            <Input id={id} value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username webauthn" required />
          )}
        </Field>
        <Field label="Password">
          {(id) => (
            <Input id={id} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
          )}
        </Field>
        <Button type="submit" variant="primary" size="lg" loading={busy === "password"} disabled={!!busy || !password}>
          <LogIn className="h-4 w-4" /> Sign in
        </Button>
        {isWebAuthnAvailable() && (
          <Button size="lg" onClick={passkey} loading={busy === "passkey"} disabled={!!busy}>
            <Fingerprint className="h-4 w-4" /> Sign in with Passkey
          </Button>
        )}
      </form>
      {oidc.data && oidc.data.length > 0 && (
        <div className="mt-4 flex flex-col gap-2">
          <div className="flex items-center gap-3 text-[11px] uppercase tracking-wide text-muted">
            <span className="h-px flex-1 bg-border" /> or <span className="h-px flex-1 bg-border" />
          </div>
          {oidc.data.map((p) => (
            <a
              key={p.id}
              href={api.oidcLoginUrl(p.id)}
              onClick={() => rememberConsent(consent)}
              className="inline-flex h-11 items-center justify-center gap-2 rounded-md border border-border-strong px-5 text-[15px] text-fg hover:bg-surface-2"
            >
              <KeyRound className="h-4 w-4" aria-hidden /> Sign in with {p.display_name}
            </a>
          ))}
        </div>
      )}
      <p className="mt-6 text-center text-sm text-muted">
        Have an invite?{" "}
        <Link to="/register" className="inline-flex items-center gap-1 text-accent hover:underline">
          <UserPlus className="h-3.5 w-3.5" aria-hidden /> Register
        </Link>
      </p>
    </AuthLayout>
  );
}
