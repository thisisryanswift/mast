import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Fingerprint, KeyRound, ShieldCheck } from "lucide-react";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input, Field } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { errorMessage } from "@/lib/api";
import { describeWebAuthnError, getPasskeyAssertion, isWebAuthnAvailable, isWebAuthnCancel } from "@/lib/webauthn";
import { useApi } from "./ApiContext";

/**
 * Installs the API client's `step_up_required` handler: any 403 step_up_required
 * opens this modal, and the original request is retried once the User re-verifies.
 */
export function StepUpProvider({ children, onStepUp }: { children: ReactNode; onStepUp?: (validUntil: number) => void }) {
  const api = useApi();
  const [open, setOpen] = useState(false);
  const waiters = useRef<((ok: boolean) => void)[]>([]);

  const requestStepUp = useCallback((signal?: AbortSignal) => {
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

  const settle = useCallback((ok: boolean) => {
    setOpen(false);
    const w = waiters.current;
    waiters.current = [];
    w.forEach((r) => r(ok));
  }, []);

  useEffect(() => {
    api.setStepUpHandler(requestStepUp);
    return () => api.setStepUpHandler(undefined);
  }, [api, requestStepUp]);

  return (
    <>
      {children}
      <StepUpDialog
        open={open}
        onCancel={() => settle(false)}
        onVerified={(until) => {
          onStepUp?.(until);
          settle(true);
        }}
      />
    </>
  );
}

function StepUpDialog({
  open,
  onCancel,
  onVerified,
}: {
  open: boolean;
  onCancel: () => void;
  onVerified: (validUntil: number) => void;
}) {
  const api = useApi();
  const [totpEnabled, setTotpEnabled] = useState(false);
  const [requireStrongAuth, setRequireStrongAuth] = useState(false);
  const [mode, setMode] = useState<"password" | "totp">("password");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [busy, setBusy] = useState<"passkey" | "password" | "totp" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const passkeyAbort = useRef<AbortController | null>(null);
  const webauthn = isWebAuthnAvailable();

  useEffect(() => {
    if (!open) {
      passkeyAbort.current?.abort();
      passkeyAbort.current = null;
      setTotpEnabled(false);
      setRequireStrongAuth(false);
      setMode("password");
      setPassword("");
      setTotpCode("");
      setError(null);
      setBusy(null);
      return;
    }
    let cancelled = false;
    // Best-effort probe so we hide TOTP for unenrolled Users, default to TOTP when enabled,
    // and hide password-only step-up when strong auth is enforced.
    api
      .me()
      .then((res) => {
        if (cancelled) return;
        const hasTotp = res.mfa?.totp_enabled ?? false;
        const strong = res.mfa?.require_strong_auth ?? false;
        setTotpEnabled(hasTotp);
        setRequireStrongAuth(strong);
        setMode(hasTotp ? "totp" : "password");
      })
      .catch(() => {
        /* fallback to default password form if me() is unavailable */
      });
    return () => {
      cancelled = true;
    };
  }, [open, api]);

  useEffect(() => () => passkeyAbort.current?.abort(), []);

  const viaPasskey = async () => {
    passkeyAbort.current?.abort();
    const controller = new AbortController();
    passkeyAbort.current = controller;
    setBusy("passkey");
    setError(null);
    try {
      const start = await api.stepUpPasskeyStart();
      if (controller.signal.aborted) return;
      const credential = await getPasskeyAssertion(start.publicKey, controller.signal);
      if (controller.signal.aborted) return;
      const r = await api.stepUpPasskeyFinish({ challenge_id: start.challenge_id, credential });
      if (controller.signal.aborted) return;
      onVerified(r.step_up_valid_until);
    } catch (e) {
      if (controller.signal.aborted || isWebAuthnCancel(e)) return;
      setError(describeWebAuthnError(e, "verify") ?? errorMessage(e));
    } finally {
      if (passkeyAbort.current === controller) passkeyAbort.current = null;
      setBusy(null);
    }
  };

  const viaPassword = async (e: FormEvent) => {
    e.preventDefault();
    setBusy("password");
    setError(null);
    try {
      const r = await api.stepUpPassword(password);
      setPassword("");
      onVerified(r.step_up_valid_until);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const viaTotp = async (e: FormEvent) => {
    e.preventDefault();
    setBusy("totp");
    setError(null);
    try {
      const r = await api.stepUpTotp(totpCode.trim());
      setTotpCode("");
      onVerified(r.step_up_valid_until);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const passwordAllowed = !totpEnabled && !requireStrongAuth;
  const showForm = totpEnabled || passwordAllowed;

  return (
    <Dialog
      open={open}
      onClose={onCancel}
      size="sm"
      title={
        <span className="inline-flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-accent" /> Confirm it’s you
        </span>
      }
      description="This action is sensitive and requires a fresh step-up verification."
    >
      <div className="flex flex-col gap-4">
        {error && <Alert tone="danger">{error}</Alert>}
        {webauthn && (
          <Button variant="primary" size="lg" onClick={viaPasskey} loading={busy === "passkey"} disabled={!!busy}>
            <Fingerprint className="h-4 w-4" /> Verify with Passkey
          </Button>
        )}
        {!showForm && (
          <div className="flex flex-col gap-3">
            <Alert tone="info">
              Password-only step-up is disabled for this account. Verify with a registered Passkey.
            </Alert>
            <div className="flex justify-end">
              <Button variant="ghost" onClick={onCancel} disabled={!!busy}>
                Cancel
              </Button>
            </div>
          </div>
        )}
        {showForm && (
          <form onSubmit={mode === "password" ? viaPassword : viaTotp} className="flex flex-col gap-3">
            {webauthn && (
              <div className="flex items-center gap-3 text-xs text-muted">
                <span className="h-px flex-1 bg-border" /> or verify with <span className="h-px flex-1 bg-border" />
              </div>
            )}
            {mode === "password" ? (
              <Field label="Account password">
                {(id) => (
                  <Input
                    id={id}
                    type="password"
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    required
                  />
                )}
              </Field>
            ) : (
              <Field label="Authenticator code (6 digits)">
                {(id) => (
                  <Input
                    id={id}
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    placeholder="123456"
                    className="font-mono tracking-widest"
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    autoFocus
                    required
                  />
                )}
              </Field>
            )}
            <div className="flex items-center justify-end gap-2">
              <Button variant="ghost" onClick={onCancel} disabled={!!busy}>
                Cancel
              </Button>
              <Button
                type="submit"
                variant="secondary"
                loading={busy === mode}
                disabled={!!busy || (mode === "password" ? !password : !totpCode.trim())}
              >
                <KeyRound className="h-4 w-4" /> Verify
              </Button>
            </div>
          </form>
        )}
      </div>
    </Dialog>
  );
}
