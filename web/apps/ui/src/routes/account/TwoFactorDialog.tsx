import { useMemo, useState, type FormEvent } from "react";
import { RefreshCw, ShieldCheck, ShieldOff } from "lucide-react";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Alert } from "@/components/ui/alert";
import { Field, Input } from "@/components/ui/input";
import { CopyButton } from "@/components/CopyButton";
import { useApi } from "@/app/ApiContext";
import { useResource } from "@/lib/hooks";
import { errorMessage } from "@/lib/api";
import { encodeQrMatrix } from "@/lib/qrcode";
import type { TotpSetupResponse } from "@/lib/types";

function QrSvg({ value }: { value: string }) {
  const matrix = useMemo(() => {
    try {
      return encodeQrMatrix(value);
    } catch {
      return null;
    }
  }, [value]);
  if (!matrix) return null;
  const n = matrix.length;
  const pad = 4;
  const dim = n + pad * 2;
  return (
    <svg
      role="img"
      aria-label="Authenticator setup QR code"
      viewBox={`0 0 ${dim} ${dim}`}
      className="h-44 w-44 shrink-0 rounded-sm border border-border bg-surface p-1"
      shapeRendering="crispEdges"
    >
      <rect width={dim} height={dim} fill="#ffffff" />
      {matrix.map((row, r) =>
        row.map((dark, c) =>
          dark ? <rect key={`${r}-${c}`} x={c + pad} y={r + pad} width={1} height={1} fill="#111111" /> : null,
        ),
      )}
    </svg>
  );
}

/** Manages RFC 6238 TOTP 2FA and single-use recovery codes for the signed-in User. */
export function TwoFactorDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  if (!open) return null;
  return <TwoFactorPanel onClose={onClose} />;
}

function TwoFactorPanel({ onClose }: { onClose: () => void }) {
  const api = useApi();
  const me = useResource(() => api.me(), []);
  const [setup, setSetup] = useState<TotpSetupResponse | null>(null);
  const [code, setCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [ackCodes, setAckCodes] = useState(false);
  const [disabling, setDisabling] = useState(false);
  const [disableCode, setDisableCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const mfa = me.data?.mfa;
  const enabled = mfa?.totp_enabled ?? false;
  const remaining = mfa?.recovery_codes_remaining ?? 0;

  const close = () => {
    setSetup(null);
    setCode("");
    setRecoveryCodes(null);
    setAckCodes(false);
    setDisabling(false);
    setDisableCode("");
    onClose();
  };

  const startSetup = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      setSetup(await api.totpSetup());
      setCode("");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const confirmSetup = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api.totpConfirm(code.trim());
      setSetup(null);
      setCode("");
      setRecoveryCodes(r.recovery_codes);
      setAckCodes(false);
      me.setData((d) =>
        d ? { ...d, mfa: { totp_enabled: true, recovery_codes_remaining: r.recovery_codes.length } } : d,
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const regenerate = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const r = await api.regenerateRecoveryCodes();
      setRecoveryCodes(r.recovery_codes);
      setAckCodes(false);
      me.setData((d) =>
        d ? { ...d, mfa: { totp_enabled: true, recovery_codes_remaining: r.recovery_codes.length } } : d,
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const disable = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await api.totpDisable(disableCode.trim());
      setDisabling(false);
      setDisableCode("");
      setNotice("Two-factor authentication has been disabled.");
      me.setData((d) => (d ? { ...d, mfa: { totp_enabled: false, recovery_codes_remaining: 0 } } : d));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  if (recoveryCodes) {
    const joined = recoveryCodes.join("\n");
    return (
      <Dialog
        open
        onClose={close}
        dismissible={ackCodes}
        title="Save your recovery codes"
        description="Each code works once if you lose access to your authenticator app. They will not be shown again."
        footer={
          <Button variant="primary" disabled={!ackCodes} onClick={close}>
            Done
          </Button>
        }
      >
        <div className="flex flex-col gap-4">
          <Alert tone="warning" title="Shown once only">
            Store these codes in your password manager or offline vault. Previous recovery codes are no longer valid.
          </Alert>
          <div className="rounded-sm border border-border bg-bg p-3">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-xs font-medium text-muted">10 single-use recovery codes</span>
              <CopyButton value={joined} label="Copy all" />
            </div>
            <ul aria-label="Recovery codes" className="grid grid-cols-2 gap-1.5 font-mono text-xs text-fg">
              {recoveryCodes.map((c) => (
                <li key={c} className="rounded-sm bg-surface px-2 py-1 text-center">
                  {c}
                </li>
              ))}
            </ul>
          </div>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={ackCodes} onChange={(e) => setAckCodes(e.target.checked)} />
            I have saved these recovery codes in a safe place.
          </label>
        </div>
      </Dialog>
    );
  }

  return (
    <Dialog
      open
      onClose={close}
      title="Two-Factor Authentication (2FA)"
      description="Require a 6-digit authenticator app code after password sign-in."
    >
      <div className="flex flex-col gap-4">
        {(error || me.error) && <Alert tone="danger">{error ?? me.error}</Alert>}
        {notice && <Alert tone="success">{notice}</Alert>}

        {me.loading && !me.data ? (
          <p className="text-sm text-muted">Loading 2FA status…</p>
        ) : setup ? (
          <form onSubmit={confirmSetup} className="flex flex-col gap-4">
            <div className="flex flex-col items-center gap-4 sm:flex-row sm:items-start">
              <QrSvg value={setup.otpauth_uri} />
              <div className="flex min-w-0 flex-1 flex-col gap-2 text-sm">
                <p className="text-fg">Scan this QR code with Bitwarden, 1Password, Apple Passwords, or any TOTP app.</p>
                <p className="text-xs text-muted">Or enter the manual secret key:</p>
                <div className="flex items-center gap-2 rounded-sm border border-border bg-bg px-2.5 py-1.5">
                  <code aria-label="TOTP secret key" className="min-w-0 flex-1 break-all font-mono text-xs">
                    {setup.secret_base32}
                  </code>
                  <CopyButton value={setup.secret_base32} label="Copy" />
                </div>
              </div>
            </div>
            <Field label="Enter the 6-digit code to verify">
              {(id) => (
                <Input
                  id={id}
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  placeholder="123456"
                  className="font-mono tracking-widest"
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  required
                />
              )}
            </Field>
            <div className="flex justify-end gap-2">
              <Button variant="ghost" onClick={() => setSetup(null)} disabled={busy}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" loading={busy} disabled={!code.trim()}>
                <ShieldCheck className="h-4 w-4" /> Verify &amp; Enable 2FA
              </Button>
            </div>
          </form>
        ) : enabled ? (
          <>
            <div className="flex flex-wrap items-center gap-2 rounded-sm border border-border bg-bg px-3 py-2.5 text-sm">
              <ShieldCheck className="h-4 w-4 text-allow-ink" aria-hidden />
              <span className="font-medium text-fg">Authenticator app (TOTP)</span>
              <Badge tone="allow">Enabled</Badge>
              <span className="ml-auto text-xs text-muted">{remaining} recovery {remaining === 1 ? "code" : "codes"} left</span>
            </div>
            {remaining <= 2 && (
              <Alert tone="warning" title="Running low on recovery codes">
                Regenerate a fresh set of 10 recovery codes so you aren’t locked out if you lose your authenticator.
              </Alert>
            )}
            <div className="flex flex-wrap gap-2">
              <Button variant="secondary" loading={busy && !disabling} onClick={regenerate}>
                <RefreshCw className="h-4 w-4" /> Regenerate recovery codes
              </Button>
              {!disabling && (
                <Button variant="ghost" className="text-deny-ink hover:bg-deny-fill hover:text-on-deny-fill" onClick={() => setDisabling(true)}>
                  <ShieldOff className="h-4 w-4" /> Disable 2FA
                </Button>
              )}
            </div>
            {disabling && (
              <form onSubmit={disable} className="flex flex-col gap-3 border-t border-border pt-4">
                <Alert tone="warning">
                  Enter a current 6-digit authenticator code (or a recovery code) to disable 2FA and revoke all recovery codes.
                </Alert>
                <Field label="Authenticator or recovery code">
                  {(id) => (
                    <Input
                      id={id}
                      autoComplete="one-time-code"
                      placeholder="123456 or XXXX-XXXX-XXXX"
                      className="font-mono"
                      value={disableCode}
                      onChange={(e) => setDisableCode(e.target.value)}
                      required
                    />
                  )}
                </Field>
                <div className="flex justify-end gap-2">
                  <Button variant="ghost" onClick={() => { setDisabling(false); setDisableCode(""); }} disabled={busy}>
                    Cancel
                  </Button>
                  <Button type="submit" variant="danger" loading={busy} disabled={!disableCode.trim()}>
                    Confirm disable 2FA
                  </Button>
                </div>
              </form>
            )}
          </>
        ) : (
          <>
            <Alert tone="info" title="2FA is not enabled">
              Enable an authenticator app to require a 6-digit code on every password sign-in and CLI login. Passkeys continue to work directly.
            </Alert>
            <div className="flex justify-end">
              <Button variant="primary" loading={busy} onClick={startSetup}>
                <ShieldCheck className="h-4 w-4" /> Set up Authenticator App
              </Button>
            </div>
          </>
        )}
      </div>
    </Dialog>
  );
}
