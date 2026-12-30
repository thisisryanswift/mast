import { useEffect, useState, type FormEvent } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";
import { ArrowLeft, Fingerprint, KeyRound, LogIn, ShieldCheck, UserPlus } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input, Field } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { ApiError, errorMessage } from "@/lib/api";
import { useResource } from "@/lib/hooks";
import { consentReturnPath, leaveSpa, pendingConsent, rememberConsent } from "@/lib/navigation";
import { getPasskeyAssertion, isWebAuthnAvailable } from "@/lib/webauthn";
import type { MfaMethod } from "@/lib/types";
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
  const from = (loc.state as { from?: string } | null)?.from ?? "/approvals";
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
  const [mfaChallenge, setMfaChallenge] = useState<{ id: string; methods: MfaMethod[] } | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<"password" | "passkey" | "mfa" | null>(null);
  // Best-effort: OIDC SSO is optional, so any failure simply hides the buttons.
  const oidc = useResource(() => api.oidcProviders().then((r) => r.providers).catch(() => []), []);

  if (auth.status && !auth.status.initialized) return <Navigate to="/setup" replace />;
  if (auth.status?.authenticated) return consent ? <LeaveSpa to={consent} /> : <Navigate to={from} replace />;

  const done = async () => {
    setPassword("");
    setMfaChallenge(null);
    setMfaCode("");
    setUseRecovery(false);
    await auth.refresh();
    if (!consent) nav(from, { replace: true });
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy("password");
    setError(null);
    try {
      const res = await api.login({ username: username.trim(), password });
      if (res.mfa_required) {
        setPassword("");
        setMfaChallenge({ id: res.mfa_challenge_id, methods: res.methods });
        setMfaCode("");
        setUseRecovery(false);
        return;
      }
      await done();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const isTerminalMfaError = (err: unknown, msg: string) =>
    (err instanceof ApiError && err.details?.challenge_expired === true) || /sign in again|expired/i.test(msg);

  const submitMfa = async (e: FormEvent) => {
    e.preventDefault();
    if (!mfaChallenge) return;
    setBusy("mfa");
    setError(null);
    try {
      await api.verifyMfaLogin({ challenge_id: mfaChallenge.id, code: mfaCode.trim() });
      await done();
    } catch (err) {
      const msg = errorMessage(err);
      setError(msg);
      // If the challenge expired, was burned after 5 failed attempts, or credentials changed,
      // return to the password form so the User is not stuck on a dead challenge.
      if (isTerminalMfaError(err, msg)) {
        setMfaChallenge(null);
        setMfaCode("");
        setUseRecovery(false);
      }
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

  const verifyMfaPasskey = async () => {
    if (!mfaChallenge) return;
    setBusy("passkey");
    setError(null);
    try {
      const start = await api.mfaPasskeyStart(mfaChallenge.id);
      const credential = await getPasskeyAssertion(start.publicKey);
      await api.mfaPasskeyFinish({
        challenge_id: mfaChallenge.id,
        webauthn_challenge_id: start.webauthn_challenge_id,
        credential,
      });
      await done();
    } catch (err) {
      const msg = errorMessage(err);
      setError(msg);
      if (isTerminalMfaError(err, msg)) {
        setMfaChallenge(null);
        setMfaCode("");
        setUseRecovery(false);
      }
    } finally {
      setBusy(null);
    }
  };

  if (mfaChallenge) {
    const hasTotp = mfaChallenge.methods.includes("totp");
    const hasRecovery = mfaChallenge.methods.includes("recovery_code");
    const hasPasskey = mfaChallenge.methods.includes("passkey");
    const webauthn = isWebAuthnAvailable();
    const backButton = (
      <Button
        variant="ghost"
        disabled={!!busy}
        onClick={() => {
          setMfaChallenge(null);
          setMfaCode("");
          setUseRecovery(false);
          setError(null);
        }}
      >
        <ArrowLeft className="h-4 w-4" /> Back to sign in
      </Button>
    );

    if (!hasTotp && !hasRecovery && hasPasskey) {
      return (
        <AuthLayout title="Two-Factor Verification" subtitle={`Confirm with your Passkey for @${username.trim()}.`}>
          <div className="flex flex-col gap-4">
            {error && <Alert tone="danger">{error}</Alert>}
            {webauthn ? (
              <Button variant="primary" size="lg" autoFocus onClick={verifyMfaPasskey} loading={busy === "passkey"} disabled={!!busy}>
                <Fingerprint className="h-4 w-4" /> Verify with Passkey
              </Button>
            ) : (
              <Alert tone="warning" title="Passkey unavailable in this browser">
                This account requires a Passkey second factor after password sign-in. Open MAST in a WebAuthn-capable browser.
              </Alert>
            )}
            {backButton}
          </div>
        </AuthLayout>
      );
    }

    const recoveryMode = useRecovery || !hasTotp;
    return (
      <AuthLayout title="Two-Factor Verification" subtitle={`Enter a code for @${username.trim()}.`}>
        <form onSubmit={submitMfa} className="flex flex-col gap-4">
          {error && <Alert tone="danger">{error}</Alert>}
          {recoveryMode ? (
            <Field label="Recovery code" hint="Enter one of your single-use recovery codes.">
              {(id) => (
                <Input
                  key="recovery"
                  id={id}
                  type="text"
                  name="recovery_code"
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  autoComplete="off"
                  placeholder="XXXX-XXXX-XXXX"
                  className="font-mono"
                  autoFocus
                  required
                />
              )}
            </Field>
          ) : (
            <Field label="Authenticator code" hint="Enter the 6-digit code from your authenticator app.">
              {(id) => (
                <Input
                  key="totp"
                  id={id}
                  type="text"
                  name="totp"
                  inputMode="numeric"
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  autoComplete="one-time-code"
                  placeholder="123456"
                  className="font-mono tracking-widest"
                  autoFocus
                  required
                />
              )}
            </Field>
          )}
          <Button type="submit" variant="primary" size="lg" loading={busy === "mfa"} disabled={!!busy || !mfaCode.trim()}>
            <ShieldCheck className="h-4 w-4" /> Verify &amp; Sign in
          </Button>
          {hasTotp && hasRecovery && (
            <Button
              size="sm"
              variant="ghost"
              disabled={!!busy}
              onClick={() => {
                setUseRecovery((r) => !r);
                setMfaCode("");
                setError(null);
              }}
            >
              {recoveryMode ? "Use an authenticator code instead" : "Use a recovery code instead"}
            </Button>
          )}
          {hasPasskey && webauthn && (
            <Button size="lg" onClick={verifyMfaPasskey} loading={busy === "passkey"} disabled={!!busy}>
              <Fingerprint className="h-4 w-4" /> Verify with Passkey
            </Button>
          )}
          {backButton}
        </form>
      </AuthLayout>
    );
  }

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
          <div className="flex items-center gap-3 text-xs text-muted">
            <span className="h-px flex-1 bg-border" /> or <span className="h-px flex-1 bg-border" />
          </div>
          {oidc.data.map((p) => (
            <a
              key={p.id}
              href={api.oidcLoginUrl(p.id)}
              onClick={() => rememberConsent(consent ?? (from.startsWith("/cli-login?") ? from : null))}
              className="inline-flex h-11 items-center justify-center gap-2 rounded-sm border border-control px-5 text-[15px] text-fg hover:bg-surface-2"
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
