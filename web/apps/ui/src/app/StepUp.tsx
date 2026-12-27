import { createContext, useCallback, useContext, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Fingerprint, KeyRound, ShieldCheck } from "lucide-react";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input, Field } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { errorMessage } from "@/lib/api";
import { getPasskeyAssertion, isWebAuthnAvailable } from "@/lib/webauthn";
import { useApi } from "./ApiContext";

type StepUpCtx = { requestStepUp: () => Promise<boolean> };
const Ctx = createContext<StepUpCtx | null>(null);

/**
 * Installs the API client's `step_up_required` handler: any 403 step_up_required
 * opens this modal, and the original request is retried once the User re-verifies.
 */
export function StepUpProvider({ children, onStepUp }: { children: ReactNode; onStepUp?: (validUntil: number) => void }) {
  const api = useApi();
  const [open, setOpen] = useState(false);
  const waiters = useRef<((ok: boolean) => void)[]>([]);

  const requestStepUp = useCallback(() => {
    setOpen(true);
    return new Promise<boolean>((resolve) => waiters.current.push(resolve));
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
    <Ctx.Provider value={{ requestStepUp }}>
      {children}
      <StepUpDialog
        open={open}
        onCancel={() => settle(false)}
        onVerified={(until) => {
          onStepUp?.(until);
          settle(true);
        }}
      />
    </Ctx.Provider>
  );
}

export function useStepUp(): StepUpCtx {
  const c = useContext(Ctx);
  if (!c) throw new Error("useStepUp must be used inside <StepUpProvider>");
  return c;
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
  const [mode, setMode] = useState<"password" | "totp">("password");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [busy, setBusy] = useState<"passkey" | "password" | "totp" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const webauthn = isWebAuthnAvailable();

  useEffect(() => {
    if (!open) {
      setMode("password");
      setPassword("");
      setTotpCode("");
      setError(null);
      setBusy(null);
    }
  }, [open]);

  const viaPasskey = async () => {
    setBusy("passkey");
    setError(null);
    try {
      const start = await api.stepUpPasskeyStart();
      const credential = await getPasskeyAssertion(start.publicKey);
      const r = await api.stepUpPasskeyFinish({ challenge_id: start.challenge_id, credential });
      onVerified(r.step_up_valid_until);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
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
                  required
                />
              )}
            </Field>
          )}
          <div className="flex items-center justify-between gap-2">
            <button
              type="button"
              className="text-xs text-accent hover:underline"
              onClick={() => {
                setMode((m) => (m === "password" ? "totp" : "password"));
                setError(null);
              }}
            >
              {mode === "password" ? "Use authenticator code" : "Use password"}
            </button>
            <div className="flex gap-2">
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
          </div>
        </form>
      </div>
    </Dialog>
  );
}
