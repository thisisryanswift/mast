import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";
import { ArrowLeft, Eye, EyeOff, Fingerprint, KeyRound, Loader2, LogIn, ShieldCheck, UserPlus } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input, Field } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { ApiError, errorMessage } from "@/lib/api";
import { useResource } from "@/lib/hooks";
import { consentReturnPath, leaveSpa, pendingConsent, rememberConsent, validReturnPath } from "@/lib/navigation";
import { describeWebAuthnError, getPasskeyAssertion, isWebAuthnAvailable, isWebAuthnCancel } from "@/lib/webauthn";
import type { MfaMethod } from "@/lib/types";
import { AuthLayout } from "./AuthLayout";

function LeaveSpa({ to }: { to: string }) {
  useEffect(() => {
    rememberConsent(null);
    leaveSpa(to);
  }, [to]);
  return (
    <AuthLayout title="Signing in" subtitle="Returning to your requested page.">
      <div role="status" className="flex items-center justify-center gap-2 py-6 text-sm text-muted">
        <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
        <span>Redirecting…</span>
      </div>
    </AuthLayout>
  );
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
      ? "Your SSO identity is not linked to an existing MAST User. Ask an Admin or sign in with your password."
      : oidcParam === "error"
        ? "Single sign-on did not complete. Please try again or sign in with your password."
        : null;
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [revealPassword, setRevealPassword] = useState(false);
  const [mfaChallenge, setMfaChallenge] = useState<{ id: string; methods: MfaMethod[] } | null>(null);
  const [mfaCode, setMfaCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [invalidField, setInvalidField] = useState<"username" | "password" | "mfa" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<"password" | "passkey" | "mfa" | null>(null);
  const webauthnAbort = useRef<AbortController | null>(null);
  // Best-effort: OIDC SSO is optional, so any failure simply hides the buttons.
  const oidc = useResource(() => api.oidcProviders().then((r) => r.providers).catch(() => []), []);

  useEffect(() => () => webauthnAbort.current?.abort(), []);

  if (auth.loading) {
    return (
      <AuthLayout title="Sign in" subtitle="Checking MAST status.">
        <div role="status" className="flex items-center justify-center gap-2 py-6 text-sm text-muted">
          <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
          <span>Loading…</span>
        </div>
      </AuthLayout>
    );
  }
  if (!auth.status) {
    return (
      <AuthLayout title="Sign in" subtitle="Unlock the MAST management console.">
        <div className="flex flex-col gap-4">
          <Alert tone="danger" title="Cannot reach MAST">
            {auth.error ?? "Unable to contact the MAST server."}
          </Alert>
          <Button variant="secondary" size="lg" className="min-h-11" onClick={() => void auth.refresh()}>
            Retry
          </Button>
        </div>
      </AuthLayout>
    );
  }
  if (!auth.status.initialized) return <Navigate to="/setup" replace />;
  if (auth.status.authenticated) return consent ? <LeaveSpa to={consent} /> : <Navigate to={from} replace />;

  const done = async () => {
    setPassword("");
    setMfaChallenge(null);
    setMfaCode("");
    setUseRecovery(false);
    setInvalidField(null);
    await auth.refresh();
    if (!consent) nav(from, { replace: true });
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    const trimmedUser = username.trim();
    if (!trimmedUser) {
      setInvalidField("username");
      setError("Enter your username.");
      return;
    }
    if (!password) {
      setInvalidField("password");
      setError("Enter your password.");
      return;
    }
    setBusy("password");
    setError(null);
    setInvalidField(null);
    try {
      const res = await api.login({ username: trimmedUser, password });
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
    if (busy || !mfaChallenge) return;
    const raw = mfaCode.trim();
    if (!raw) {
      setInvalidField("mfa");
      setError(useRecovery ? "Enter a recovery code." : "Enter the 6-digit code from your authenticator app.");
      return;
    }
    setBusy("mfa");
    setError(null);
    setInvalidField(null);
    try {
      await api.verifyMfaLogin({ challenge_id: mfaChallenge.id, code: raw });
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
    if (busy) return;
    if (!username.trim()) {
      setInvalidField("username");
      setError("Enter your username to sign in with a Passkey.");
      return;
    }
    webauthnAbort.current?.abort();
    const controller = new AbortController();
    webauthnAbort.current = controller;
    setBusy("passkey");
    setError(null);
    setInvalidField(null);
    try {
      const start = await api.passkeyLoginStart(username.trim());
      if (controller.signal.aborted) return;
      const credential = await getPasskeyAssertion(start.publicKey, controller.signal);
      if (controller.signal.aborted) return;
      await api.passkeyLoginFinish({ challenge_id: start.challenge_id, credential });
      await done();
    } catch (err) {
      if (controller.signal.aborted || isWebAuthnCancel(err)) return;
      setError(describeWebAuthnError(err, "verify") ?? errorMessage(err));
    } finally {
      if (webauthnAbort.current === controller) webauthnAbort.current = null;
      setBusy(null);
    }
  };

  const verifyMfaPasskey = async () => {
    if (busy || !mfaChallenge) return;
    webauthnAbort.current?.abort();
    const controller = new AbortController();
    webauthnAbort.current = controller;
    setBusy("passkey");
    setError(null);
    try {
      const start = await api.mfaPasskeyStart(mfaChallenge.id);
      if (controller.signal.aborted) return;
      const credential = await getPasskeyAssertion(start.publicKey, controller.signal);
      if (controller.signal.aborted) return;
      await api.mfaPasskeyFinish({
        challenge_id: mfaChallenge.id,
        webauthn_challenge_id: start.webauthn_challenge_id,
        credential,
      });
      await done();
    } catch (err) {
      if (controller.signal.aborted || isWebAuthnCancel(err)) return;
      const msg = describeWebAuthnError(err, "verify") ?? errorMessage(err);
      setError(msg);
      if (isTerminalMfaError(err, msg)) {
        setMfaChallenge(null);
        setMfaCode("");
        setUseRecovery(false);
      }
    } finally {
      if (webauthnAbort.current === controller) webauthnAbort.current = null;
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
        className="min-h-11 sm:min-h-0"
        disabled={!!busy}
        onClick={() => {
          webauthnAbort.current?.abort();
          setMfaChallenge(null);
          setMfaCode("");
          setUseRecovery(false);
          setError(null);
          setInvalidField(null);
        }}
      >
        <ArrowLeft className="h-4 w-4" aria-hidden /> Back to sign in
      </Button>
    );

    if (!hasTotp && !hasRecovery && hasPasskey) {
      return (
        <AuthLayout title="Two-Factor Verification" subtitle={`Confirm with your Passkey for @${username.trim()}.`}>
          <div className="flex flex-col gap-4">
            {error && <Alert tone="danger">{error}</Alert>}
            {webauthn ? (
              <Button
                variant="primary"
                size="lg"
                className="min-h-11"
                autoFocus
                onClick={verifyMfaPasskey}
                loading={busy === "passkey"}
                disabled={!!busy}
              >
                <Fingerprint className="h-4 w-4" aria-hidden /> Verify with Passkey
              </Button>
            ) : (
              <Alert tone="warning" title="Passkey unavailable in this browser">
                This User requires a Passkey second factor after password sign-in. Open MAST in a WebAuthn-capable
                browser.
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
        <form onSubmit={submitMfa} noValidate className="flex flex-col gap-4">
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
                  disabled={!!busy}
                  aria-invalid={invalidField === "mfa" || undefined}
                  onChange={(e) => {
                    setMfaCode(e.target.value);
                    if (error) setError(null);
                    if (invalidField === "mfa") setInvalidField(null);
                  }}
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
                  disabled={!!busy}
                  aria-invalid={invalidField === "mfa" || undefined}
                  onChange={(e) => {
                    setMfaCode(e.target.value);
                    if (error) setError(null);
                    if (invalidField === "mfa") setInvalidField(null);
                  }}
                  autoComplete="one-time-code"
                  placeholder="123456"
                  className="font-mono tracking-widest"
                  autoFocus
                  required
                />
              )}
            </Field>
          )}
          <Button type="submit" variant="primary" size="lg" className="min-h-11" loading={busy === "mfa"} disabled={!!busy}>
            <ShieldCheck className="h-4 w-4" aria-hidden /> Verify &amp; Sign in
          </Button>
          {hasTotp && hasRecovery && (
            <Button
              size="sm"
              variant="ghost"
              className="min-h-11 sm:min-h-0"
              disabled={!!busy}
              onClick={() => {
                setUseRecovery((r) => !r);
                setMfaCode("");
                setError(null);
                setInvalidField(null);
              }}
            >
              {recoveryMode ? "Use an authenticator code instead" : "Use a recovery code instead"}
            </Button>
          )}
          {hasPasskey && webauthn && (
            <Button size="lg" className="min-h-11" onClick={verifyMfaPasskey} loading={busy === "passkey"} disabled={!!busy}>
              <Fingerprint className="h-4 w-4" aria-hidden /> Verify with Passkey
            </Button>
          )}
          {backButton}
        </form>
      </AuthLayout>
    );
  }

  return (
    <AuthLayout title="Sign in" subtitle="Unlock the MAST management console.">
      <form onSubmit={submit} noValidate className="flex flex-col gap-4">
        {auth.sessionExpired && !error && !oidcError && (
          <Alert tone="info" title="Session expired">
            Sign in again to continue where you left off.
          </Alert>
        )}
        {(error || oidcError) && <Alert tone="danger">{error ?? oidcError}</Alert>}
        <Field label="Username">
          {(id) => (
            <Input
              id={id}
              className="min-h-11 md:min-h-0"
              value={username}
              disabled={!!busy}
              aria-invalid={invalidField === "username" || undefined}
              onChange={(e) => {
                setUsername(e.target.value);
                if (error) setError(null);
                if (invalidField === "username") setInvalidField(null);
              }}
              autoComplete="username webauthn"
              autoFocus
              required
            />
          )}
        </Field>
        <Field label="Password">
          {(id) => (
            <div className="relative flex items-center">
              <Input
                id={id}
                type={revealPassword ? "text" : "password"}
                className="min-h-11 pr-11 md:min-h-0"
                value={password}
                disabled={!!busy}
                aria-invalid={invalidField === "password" || undefined}
                onChange={(e) => {
                  setPassword(e.target.value);
                  if (error) setError(null);
                  if (invalidField === "password") setInvalidField(null);
                }}
                autoComplete="current-password"
              />
              <button
                type="button"
                aria-label={revealPassword ? "Hide password" : "Show password"}
                aria-pressed={revealPassword}
                onClick={() => setRevealPassword((r) => !r)}
                className="absolute right-0 inline-flex h-11 w-11 items-center justify-center rounded-sm text-muted hover:bg-surface-2 hover:text-fg md:right-1 md:h-9 md:w-9"
              >
                {revealPassword ? <EyeOff className="h-4 w-4" aria-hidden /> : <Eye className="h-4 w-4" aria-hidden />}
              </button>
            </div>
          )}
        </Field>
        <Button type="submit" variant="primary" size="lg" className="min-h-11" loading={busy === "password"} disabled={!!busy}>
          <LogIn className="h-4 w-4" aria-hidden /> Sign in
        </Button>
        {isWebAuthnAvailable() && (
          <Button size="lg" className="min-h-11" onClick={passkey} loading={busy === "passkey"} disabled={!!busy}>
            <Fingerprint className="h-4 w-4" aria-hidden /> Sign in with Passkey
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
              onClick={() => rememberConsent(consent ?? validReturnPath(from))}
              className="inline-flex h-11 items-center justify-center gap-2 rounded-sm border border-control px-5 text-[15px] text-fg hover:bg-surface-2"
            >
              <KeyRound className="h-4 w-4" aria-hidden /> Sign in with {p.display_name}
            </a>
          ))}
        </div>
      )}
      <p className="mt-5 text-center text-sm text-muted">
        Have an invite?{" "}
        <Link
          to="/register"
          className="inline-flex min-h-11 items-center gap-1 text-accent hover:underline sm:min-h-0"
        >
          <UserPlus className="h-3.5 w-3.5" aria-hidden /> Register
        </Link>
      </p>
    </AuthLayout>
  );
}
