import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Eye, EyeOff, Fingerprint, KeyRound, Loader2, ShieldCheck } from "lucide-react";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input, Field } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { errorMessage } from "@/lib/api";
import {
  describeWebAuthnError,
  getPasskeyAssertion,
  isAbortError,
  isWebAuthnAvailable,
  isWebAuthnCancel,
} from "@/lib/webauthn";
import { useApi } from "./ApiContext";
import { useOptionalAuth } from "./AuthContext";

/**
 * Installs the API client's `step_up_required` handler: any 403 step_up_required
 * opens this modal, and the original request is retried once the User re-verifies.
 */
export function StepUpProvider({ children, onStepUp }: { children: ReactNode; onStepUp?: (validUntil: number) => void }) {
  const api = useApi();
  const auth = useOptionalAuth();
  const [open, setOpen] = useState(false);
  const waiters = useRef<((ok: boolean) => void)[]>([]);

  const settle = useCallback((ok: boolean) => {
    setOpen(false);
    const w = waiters.current;
    waiters.current = [];
    for (const r of w) r(ok);
  }, []);

  // Never leave a step-up modal orphaned over /login after a mid-session 401 redirect.
  const authenticated = auth?.status?.authenticated;
  useEffect(() => {
    if (authenticated === false && waiters.current.length > 0) {
      settle(false);
    }
  }, [authenticated, settle]);

  const requestStepUp = useCallback((signal?: AbortSignal) => {
    if (signal?.aborted) return Promise.resolve(false);
    setOpen(true);
    return new Promise<boolean>((resolve) => {
      waiters.current.push(resolve);
      const detach = () => {
        waiters.current = waiters.current.filter((w) => w !== resolve);
        if (waiters.current.length === 0) setOpen(false);
        resolve(false);
      };
      signal?.addEventListener("abort", detach, { once: true });
    });
  }, []);

  useEffect(() => {
    api.setStepUpHandler(requestStepUp);
    return () => api.setStepUpHandler(undefined);
  }, [api, requestStepUp]);

  return (
    <>
      {children}
      {open && (
        <StepUpDialog
          onCancel={() => settle(false)}
          onVerified={(until) => {
            onStepUp?.(until);
            settle(true);
          }}
        />
      )}
    </>
  );
}

function StepUpDialog({
  onCancel,
  onVerified,
}: {
  onCancel: () => void;
  onVerified: (validUntil: number) => void;
}) {
  const api = useApi();
  const [probing, setProbing] = useState(true);
  const [hasPasskeys, setHasPasskeys] = useState(false);
  const [totpEnabled, setTotpEnabled] = useState(false);
  const [requireStrongAuth, setRequireStrongAuth] = useState(false);
  const [mode, setMode] = useState<"password" | "totp">("password");
  const [password, setPassword] = useState("");
  const [revealPassword, setRevealPassword] = useState(false);
  const [totpCode, setTotpCode] = useState("");
  const [busy, setBusy] = useState<"passkey" | "password" | "totp" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const activeAbort = useRef<AbortController | null>(null);
  const inFlight = useRef(false);
  const webauthn = isWebAuthnAvailable();

  useEffect(() => {
    const controller = new AbortController();
    api
      .me(controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return;
        const hasTotp = res.mfa?.totp_enabled ?? false;
        const strong = res.mfa?.require_strong_auth ?? false;
        setHasPasskeys((res.passkeys?.length ?? 0) > 0);
        setTotpEnabled(hasTotp);
        setRequireStrongAuth(strong);
        setMode(hasTotp ? "totp" : "password");
      })
      .catch(() => {
        /* fallback to default password form if me() is unavailable */
      })
      .finally(() => {
        if (!controller.signal.aborted) setProbing(false);
      });
    return () => {
      controller.abort();
      activeAbort.current?.abort();
      activeAbort.current = null;
    };
  }, [api]);

  const viaPasskey = async () => {
    if (inFlight.current) return;
    inFlight.current = true;
    activeAbort.current?.abort();
    const controller = new AbortController();
    activeAbort.current = controller;
    setBusy("passkey");
    setError(null);
    try {
      const start = await api.stepUpPasskeyStart(controller.signal);
      if (controller.signal.aborted) return;
      const credential = await getPasskeyAssertion(start.publicKey, controller.signal);
      if (controller.signal.aborted) return;
      const r = await api.stepUpPasskeyFinish({ challenge_id: start.challenge_id, credential }, controller.signal);
      if (controller.signal.aborted) return;
      onVerified(r.step_up_valid_until);
    } catch (e) {
      if (controller.signal.aborted || isWebAuthnCancel(e)) return;
      setError(describeWebAuthnError(e, "verify") ?? errorMessage(e));
    } finally {
      inFlight.current = false;
      if (activeAbort.current === controller) activeAbort.current = null;
      setBusy(null);
    }
  };

  const viaPassword = async (e: FormEvent) => {
    e.preventDefault();
    if (inFlight.current) return;
    if (!password) {
      setError("Enter your User password.");
      return;
    }
    inFlight.current = true;
    activeAbort.current?.abort();
    const controller = new AbortController();
    activeAbort.current = controller;
    setBusy("password");
    setError(null);
    try {
      const r = await api.stepUpPassword(password, controller.signal);
      if (controller.signal.aborted) return;
      setPassword("");
      onVerified(r.step_up_valid_until);
    } catch (err) {
      if (controller.signal.aborted || isAbortError(err)) return;
      setError(errorMessage(err));
    } finally {
      inFlight.current = false;
      if (activeAbort.current === controller) activeAbort.current = null;
      setBusy(null);
    }
  };

  const viaTotp = async (e: FormEvent) => {
    e.preventDefault();
    if (inFlight.current) return;
    const compact = totpCode.replace(/[\s-]+/g, "");
    if (!/^\d{6}$/.test(compact)) {
      setError("Enter a 6-digit authenticator code.");
      return;
    }
    inFlight.current = true;
    activeAbort.current?.abort();
    const controller = new AbortController();
    activeAbort.current = controller;
    setBusy("totp");
    setError(null);
    try {
      const r = await api.stepUpTotp(compact, controller.signal);
      if (controller.signal.aborted) return;
      setTotpCode("");
      onVerified(r.step_up_valid_until);
    } catch (err) {
      if (controller.signal.aborted || isAbortError(err)) return;
      setError(errorMessage(err));
    } finally {
      inFlight.current = false;
      if (activeAbort.current === controller) activeAbort.current = null;
      setBusy(null);
    }
  };

  const showPasskey = webauthn && hasPasskeys;
  const passwordAllowed = !totpEnabled && !requireStrongAuth;
  const showForm = totpEnabled || passwordAllowed;

  return (
    <Dialog
      open
      onClose={onCancel}
      dismissible={!busy}
      size="sm"
      title={
        <span className="inline-flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-accent" aria-hidden /> Confirm it’s you
        </span>
      }
      description="This action is sensitive and requires a fresh step-up verification."
    >
      {probing ? (
        <div role="status" className="flex items-center justify-center gap-2 py-6 text-sm text-muted">
          <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
          <span>Checking verification methods…</span>
        </div>
      ) : (
        <div className="flex flex-col gap-4">
          {error && <Alert tone="danger">{error}</Alert>}
          {showPasskey && (
            <Button
              variant="primary"
              size="lg"
              className="min-h-11"
              onClick={viaPasskey}
              loading={busy === "passkey"}
              disabled={!!busy}
            >
              <Fingerprint className="h-4 w-4" aria-hidden /> Verify with Passkey
            </Button>
          )}
          {!showForm && (
            <div className="flex flex-col gap-3">
              {showPasskey ? (
                <Alert tone="info">
                  Password-only step-up is disabled for this User. Verify with a registered Passkey above.
                </Alert>
              ) : (
                <Alert tone="warning" title="Passkey required">
                  Password-only step-up is disabled for this User, and no Passkey is available in this browser.
                </Alert>
              )}
              <div className="flex justify-end">
                <Button variant="ghost" className="min-h-11 md:min-h-0" onClick={onCancel} disabled={!!busy}>
                  Cancel
                </Button>
              </div>
            </div>
          )}
          {showForm && (
            <form onSubmit={mode === "password" ? viaPassword : viaTotp} noValidate className="flex flex-col gap-3">
              {showPasskey && (
                <div className="flex items-center gap-3 text-xs text-muted">
                  <span className="h-px flex-1 bg-border" /> or verify with <span className="h-px flex-1 bg-border" />
                </div>
              )}
              {mode === "password" ? (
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
              ) : (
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
              )}
              <div className="flex items-center justify-end gap-2">
                <Button variant="ghost" className="min-h-11 md:min-h-0" onClick={onCancel} disabled={!!busy}>
                  Cancel
                </Button>
                <Button
                  type="submit"
                  variant={showPasskey ? "secondary" : "primary"}
                  className="min-h-11 md:min-h-0"
                  loading={busy === mode}
                  disabled={!!busy}
                >
                  <KeyRound className="h-4 w-4" aria-hidden /> Verify
                </Button>
              </div>
            </form>
          )}
        </div>
      )}
    </Dialog>
  );
}
