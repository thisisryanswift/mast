import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { Eye, EyeOff, Fingerprint, KeyRound, Loader2 } from "lucide-react";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { errorMessage } from "@/lib/api";
import { consentReturnPath, leaveSpa, validReturnPath } from "@/lib/navigation";
import { describeWebAuthnError, getPasskeyAssertion, isWebAuthnAvailable, isWebAuthnCancel } from "@/lib/webauthn";
import { AuthLayout } from "./AuthLayout";

/**
 * Standalone step-up verification route (`/step-up?next=…`) used when a server-rendered flow
 * such as `GET /oauth2/authorize` needs a fresh step-up before displaying or submitting consent.
 */
export function StepUpPage() {
  const api = useApi();
  const auth = useAuth();
  const loc = useLocation();
  const nav = useNavigate();
  const nextConsent = consentReturnPath(loc.search);
  const nextPath = nextConsent ?? validReturnPath(new URLSearchParams(loc.search).get("next"));

  const [probing, setProbing] = useState(true);
  const [hasPasskeys, setHasPasskeys] = useState(false);
  const [totpEnabled, setTotpEnabled] = useState(false);
  const [requireStrongAuth, setRequireStrongAuth] = useState(false);
  const [password, setPassword] = useState("");
  const [revealPassword, setRevealPassword] = useState(false);
  const [totpCode, setTotpCode] = useState("");
  const [busy, setBusy] = useState<"passkey" | "password" | "totp" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const webauthn = isWebAuthnAvailable();

  useEffect(() => {
    const controller = new AbortController();
    api
      .me(controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return;
        setHasPasskeys(res.passkeys.length > 0);
        setTotpEnabled(res.mfa?.totp_enabled ?? false);
        setRequireStrongAuth(res.mfa?.require_strong_auth ?? false);
      })
      .catch(() => {
        /* fall back to password verification if /auth/me probe fails */
      })
      .finally(() => {
        if (!controller.signal.aborted) setProbing(false);
      });
    return () => {
      controller.abort();
      abortRef.current?.abort();
    };
  }, [api]);

  const finish = (validUntil: number) => {
    auth.setStepUpValidUntil(validUntil);
    if (nextConsent) {
      leaveSpa(nextConsent);
    } else if (nextPath) {
      nav(nextPath, { replace: true });
    } else {
      nav("/approvals", { replace: true });
    }
  };

  const viaPasskey = async () => {
    if (busy) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setBusy("passkey");
    setError(null);
    try {
      const start = await api.stepUpPasskeyStart();
      if (controller.signal.aborted) return;
      const credential = await getPasskeyAssertion(start.publicKey, controller.signal);
      if (controller.signal.aborted) return;
      const r = await api.stepUpPasskeyFinish({ challenge_id: start.challenge_id, credential });
      if (controller.signal.aborted) return;
      finish(r.step_up_valid_until);
    } catch (err) {
      if (controller.signal.aborted || isWebAuthnCancel(err)) return;
      setError(describeWebAuthnError(err, "verify") ?? errorMessage(err));
    } finally {
      if (abortRef.current === controller) abortRef.current = null;
      setBusy(null);
    }
  };

  const viaPassword = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    if (!password) {
      setError("Enter your User password.");
      return;
    }
    setBusy("password");
    setError(null);
    try {
      const r = await api.stepUpPassword(password);
      setPassword("");
      finish(r.step_up_valid_until);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const viaTotp = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    const compact = totpCode.replace(/[\s-]+/g, "");
    if (!/^\d{6}$/.test(compact)) {
      setError("Enter a 6-digit authenticator code.");
      return;
    }
    setBusy("totp");
    setError(null);
    try {
      const r = await api.stepUpTotp(compact);
      setTotpCode("");
      finish(r.step_up_valid_until);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const showPasskey = webauthn && hasPasskeys;
  const passwordAllowed = !totpEnabled && !requireStrongAuth;
  const showForm = totpEnabled || passwordAllowed;

  return (
    <AuthLayout
      title="Confirm it’s you"
      subtitle="Verify your identity to continue to this sensitive action."
    >
      {probing ? (
        <div role="status" className="flex items-center justify-center gap-2 py-6 text-sm text-muted">
          <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
          <span>Checking available verification methods…</span>
        </div>
      ) : (
        <div className="flex flex-col gap-4">
          {error && <Alert tone="danger">{error}</Alert>}

          {showPasskey && (
            <Button
              variant="primary"
              size="lg"
              className="min-h-11 w-full"
              onClick={viaPasskey}
              loading={busy === "passkey"}
              disabled={!!busy}
            >
              <Fingerprint className="h-4 w-4" aria-hidden /> Verify with Passkey
            </Button>
          )}

          {!showForm && !showPasskey && (
            <Alert tone="warning" title="Passkey required">
              Password-only step-up is disabled for this User, and no Passkey is available in this browser. Sign in from
              a device with a registered Passkey or ask an Admin to reset MFA.
            </Alert>
          )}

          {!showForm && showPasskey && (
            <Alert tone="info">
              Password-only step-up is disabled for this User. Verify with a registered Passkey above.
            </Alert>
          )}

          {showForm && (
            <form onSubmit={totpEnabled ? viaTotp : viaPassword} noValidate className="flex flex-col gap-3">
              {showPasskey && (
                <div className="flex items-center gap-3 text-xs text-muted">
                  <span className="h-px flex-1 bg-border" /> or verify with <span className="h-px flex-1 bg-border" />
                </div>
              )}

              {totpEnabled ? (
                <Field label="Authenticator code (6 digits)">
                  {(id) => (
                    <Input
                      id={id}
                      type="text"
                      name="totp"
                      inputMode="numeric"
                      pattern="[0-9]*"
                      autoComplete="one-time-code"
                      placeholder="123456"
                      maxLength={12}
                      className="min-h-11 font-mono tracking-widest md:min-h-0"
                      value={totpCode}
                      disabled={!!busy}
                      aria-invalid={Boolean(error) || undefined}
                      onChange={(e) => {
                        setTotpCode(e.target.value);
                        if (error) setError(null);
                      }}
                      autoFocus={!showPasskey}
                      required
                    />
                  )}
                </Field>
              ) : (
                <Field label="User password">
                  {(id) => (
                    <div className="relative flex items-center">
                      <Input
                        id={id}
                        type={revealPassword ? "text" : "password"}
                        name="password"
                        autoComplete="current-password"
                        className="min-h-11 pr-12 md:min-h-0 md:pr-11"
                        value={password}
                        disabled={!!busy}
                        aria-invalid={Boolean(error) || undefined}
                        onChange={(e) => {
                          setPassword(e.target.value);
                          if (error) setError(null);
                        }}
                        autoFocus={!showPasskey}
                        required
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
              )}

              <Button
                type="submit"
                variant={showPasskey ? "secondary" : "primary"}
                size="lg"
                className="min-h-11 w-full"
                loading={busy === (totpEnabled ? "totp" : "password")}
                disabled={!!busy}
              >
                <KeyRound className="h-4 w-4" aria-hidden /> Verify &amp; continue
              </Button>
            </form>
          )}

          <div className="pt-1 text-center">
            <Link
              to="/approvals"
              className="inline-flex min-h-11 items-center text-xs text-muted underline-offset-4 hover:text-fg hover:underline md:min-h-0"
            >
              Cancel and return to MAST
            </Link>
          </div>
        </div>
      )}
    </AuthLayout>
  );
}
