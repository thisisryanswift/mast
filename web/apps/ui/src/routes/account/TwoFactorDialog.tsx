import { useEffect, useMemo, useState, type FormEvent } from "react";
import { RefreshCw, ShieldCheck, ShieldOff } from "lucide-react";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Alert } from "@/components/ui/alert";
import { Field, Input } from "@/components/ui/input";
import { CopyButton } from "@/components/CopyButton";
import { useApi } from "@/app/ApiContext";
import { useResource, type Resource } from "@/lib/hooks";
import { errorMessage } from "@/lib/api";
import { encodeQrMatrix } from "@/lib/qrcode";
import type { MeResponse, TotpSetupResponse } from "@/lib/types";

function QrSvg({ value }: { value: string }) {
  const matrix = useMemo(() => {
    try {
      return encodeQrMatrix(value);
    } catch {
      return null;
    }
  }, [value]);
  if (!matrix) {
    return (
      <Alert tone="warning" className="w-full sm:w-44">
        QR code could not be generated. Enter the manual secret key instead.
      </Alert>
    );
  }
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

/** Inline 2FA / MFA management section used on `/account` and inside `TwoFactorDialog`. */
export function TwoFactorSection({
  me,
  onDoneRecovery,
  onDirtyChange,
  recoveryOverlay = false,
}: {
  me: Resource<MeResponse>;
  onDoneRecovery?: () => void;
  onDirtyChange?: (dirty: boolean) => void;
  /** When rendered inline on `/account`, display shown-once recovery codes in a non-dismissible overlay so in-app navigation and Back cannot silently discard them. */
  recoveryOverlay?: boolean;
}) {
  const api = useApi();
  const [setup, setSetup] = useState<TotpSetupResponse | null>(null);
  const [code, setCode] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [ackCodes, setAckCodes] = useState(false);
  const [regenerating, setRegenerating] = useState(false);
  const [regenerateCode, setRegenerateCode] = useState("");
  const [disabling, setDisabling] = useState(false);
  const [disableCode, setDisableCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const mfa = me.data?.mfa;
  const enabled = mfa?.totp_enabled ?? false;
  const remaining = mfa?.recovery_codes_remaining ?? 0;
  const requireStrongAuth = mfa?.require_strong_auth ?? false;
  const passkeyCount = me.data?.passkeys.length ?? 0;
  const hasAnyStrongFactor = enabled || passkeyCount > 0;

  const activeFlow = busy || Boolean(setup || recoveryCodes || regenerating || disabling);
  useEffect(() => {
    onDirtyChange?.(activeFlow);
  }, [activeFlow, onDirtyChange]);

  // Prevent accidental browser Back from unmounting shown-once recovery codes before acknowledgement.
  useEffect(() => {
    if (!recoveryOverlay || !recoveryCodes) return;
    const url = window.location.href;
    window.history.pushState({ mastRecoveryCodesLock: true }, "", url);
    const onPopState = () => {
      window.history.pushState({ mastRecoveryCodesLock: true }, "", url);
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, [recoveryOverlay, recoveryCodes]);

  const dismissRecoveryCodes = () => {
    if (!ackCodes) return;
    setRecoveryCodes(null);
    setAckCodes(false);
    setNotice("Two-factor authentication is active and your recovery codes have been saved.");
    onDoneRecovery?.();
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
        d
          ? {
              ...d,
              mfa: {
                totp_enabled: true,
                recovery_codes_remaining: r.recovery_codes.length,
                require_strong_auth: d.mfa?.require_strong_auth ?? false,
              },
            }
          : d,
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const regenerate = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const r = await api.regenerateRecoveryCodes(regenerateCode.trim());
      setRegenerating(false);
      setRegenerateCode("");
      setRecoveryCodes(r.recovery_codes);
      setAckCodes(false);
      me.setData((d) =>
        d
          ? {
              ...d,
              mfa: {
                totp_enabled: true,
                recovery_codes_remaining: r.recovery_codes.length,
                require_strong_auth: d.mfa?.require_strong_auth ?? false,
              },
            }
          : d,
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
      me.setData((d) =>
        d
          ? {
              ...d,
              mfa: {
                totp_enabled: false,
                recovery_codes_remaining: 0,
                require_strong_auth: d.mfa?.require_strong_auth ?? false,
              },
            }
          : d,
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const toggleStrongAuth = async (next: boolean) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.updateMfaPolicy(next);
      me.setData((d) =>
        d
          ? {
              ...d,
              mfa: {
                totp_enabled: d.mfa?.totp_enabled ?? false,
                recovery_codes_remaining: d.mfa?.recovery_codes_remaining ?? 0,
                require_strong_auth: res.require_strong_auth,
              },
            }
          : d,
      );
      setNotice(
        res.require_strong_auth
          ? "Password-only login is now disabled for your account."
          : "Password-only login policy has been turned off.",
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  if (recoveryCodes) {
    const joined = recoveryCodes.join("\n");
    const content = (
      <div className="flex flex-col gap-4">
        <Alert tone="warning" title="Save your recovery codes (shown once only)">
          Each code works once if you lose access to your authenticator app. Store these codes in your password manager
          or offline vault before continuing — previous recovery codes are no longer valid.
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
        {!recoveryOverlay && (
          <div className="flex justify-end">
            <Button variant="primary" disabled={!ackCodes} onClick={dismissRecoveryCodes}>
              Done
            </Button>
          </div>
        )}
      </div>
    );
    if (recoveryOverlay) {
      return (
        <Dialog
          open
          onClose={dismissRecoveryCodes}
          dismissible={false}
          closeOnBackdrop={false}
          title="Save your recovery codes"
          description="Acknowledge and save these codes before leaving — they will not be shown again."
          footer={
            <Button variant="primary" disabled={!ackCodes} onClick={dismissRecoveryCodes}>
              Done
            </Button>
          }
        >
          {content}
        </Dialog>
      );
    }
    return content;
  }

  return (
    <div className="flex flex-col gap-4">
      {error && <Alert tone="danger">{error}</Alert>}
      {notice && <Alert tone="success">{notice}</Alert>}

      {me.loading && !me.data ? (
          <p className="text-sm text-muted">Loading 2FA status…</p>
        ) : me.error && !me.data ? (
          <div className="flex flex-col gap-3">
            <Alert tone="danger" title="Could not load 2FA status">
              {me.error}
            </Alert>
            <div className="flex justify-end">
              <Button variant="secondary" onClick={me.reload}>
                Retry
              </Button>
            </div>
          </div>
        ) : setup ? (
          <form onSubmit={confirmSetup} className="flex flex-col gap-4">
            <div className="flex flex-col items-center gap-4 sm:flex-row sm:items-start">
              <QrSvg value={setup.otpauth_uri} />
              <div className="flex min-w-0 flex-1 flex-col gap-2 text-sm">
                <p className="text-fg">Scan this QR code with Bitwarden, 1Password, Apple Passwords, or any TOTP app.</p>
                <p className="text-xs text-muted">Or enter the manual secret key:</p>
                <div className="flex items-center gap-2 rounded-sm border border-border bg-bg px-2.5 py-1.5">
                  <span className="sr-only">TOTP secret key</span>
                  <code className="min-w-0 flex-1 break-all font-mono text-xs">{setup.secret_base32}</code>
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
                  autoFocus
                  required
                />
              )}
            </Field>
            <div className="flex justify-end gap-2">
              <Button
                variant="ghost"
                onClick={() => {
                  setSetup(null);
                  setCode("");
                  setError(null);
                }}
                disabled={busy}
              >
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
              <span className="ml-auto text-xs text-muted">
                {remaining} recovery {remaining === 1 ? "code" : "codes"} left
              </span>
            </div>
            {remaining <= 2 && (
              <Alert tone="warning" title="Running low on recovery codes">
                Regenerate a fresh set of 10 recovery codes so you aren’t locked out if you lose your authenticator.
              </Alert>
            )}
            <div className="flex flex-wrap gap-2">
              {!regenerating && (
                <Button
                  variant="secondary"
                  disabled={busy || disabling}
                  onClick={() => {
                    setDisabling(false);
                    setDisableCode("");
                    setRegenerating(true);
                    setError(null);
                  }}
                >
                  <RefreshCw className="h-4 w-4" /> Regenerate recovery codes
                </Button>
              )}
              {!disabling && (
                <Button
                  variant="ghost"
                  className="text-deny-ink hover:bg-deny-fill hover:text-on-deny-fill"
                  disabled={busy || regenerating}
                  onClick={() => {
                    setRegenerating(false);
                    setRegenerateCode("");
                    setDisabling(true);
                    setError(null);
                  }}
                >
                  <ShieldOff className="h-4 w-4" /> Disable 2FA
                </Button>
              )}
            </div>
            {regenerating && (
              <form onSubmit={regenerate} className="flex flex-col gap-3 border-t border-border pt-4">
                <Alert tone="warning">
                  Generating new recovery codes immediately invalidates all existing recovery codes. Enter a current
                  6-digit authenticator code (or recovery code) to confirm.
                </Alert>
                <Field label="Authenticator or recovery code">
                  {(id) => (
                    <Input
                      id={id}
                      autoComplete="one-time-code"
                      placeholder="123456 or XXXX-XXXX-XXXX"
                      className="font-mono"
                      value={regenerateCode}
                      onChange={(e) => setRegenerateCode(e.target.value)}
                      autoFocus
                      required
                    />
                  )}
                </Field>
                <div className="flex justify-end gap-2">
                  <Button
                    variant="ghost"
                    onClick={() => {
                      setRegenerating(false);
                      setRegenerateCode("");
                      setError(null);
                    }}
                    disabled={busy}
                  >
                    Cancel
                  </Button>
                  <Button type="submit" variant="primary" loading={busy} disabled={!regenerateCode.trim()}>
                    Confirm regenerate codes
                  </Button>
                </div>
              </form>
            )}
            {disabling && (
              <form onSubmit={disable} className="flex flex-col gap-3 border-t border-border pt-4">
                <Alert tone="warning">
                  Enter a current 6-digit authenticator code (or a recovery code) to disable 2FA and revoke all recovery
                  codes.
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
                      autoFocus
                      required
                    />
                  )}
                </Field>
                <div className="flex justify-end gap-2">
                  <Button
                    variant="ghost"
                    onClick={() => {
                      setDisabling(false);
                      setDisableCode("");
                      setError(null);
                    }}
                    disabled={busy}
                  >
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
              Enable an authenticator app to require a 6-digit code on every password sign-in and CLI login. Passkeys
              and configured OIDC SSO continue to work directly.
            </Alert>
            <div className="flex justify-end">
              <Button variant="primary" loading={busy} onClick={startSetup}>
                <ShieldCheck className="h-4 w-4" /> Set up Authenticator App
              </Button>
            </div>
          </>
        )}

        {me.data && !setup && (
          <div className="border-t border-border pt-4">
            <label className="flex items-start gap-2.5 text-sm">
              <input
                type="checkbox"
                className="mt-0.5"
                checked={requireStrongAuth}
                disabled={busy || (!requireStrongAuth && !hasAnyStrongFactor)}
                onChange={(e) => toggleStrongAuth(e.target.checked)}
              />
              <span className="flex flex-col gap-0.5">
                <span className="font-medium text-fg">Disable password-only login</span>
                <span className="text-xs text-muted">
                  Require an authenticator code or Passkey second factor after password sign-in (direct Passkey sign-in
                  also stays available).{" "}
                  {!hasAnyStrongFactor && !requireStrongAuth
                    ? "Register a Passkey or enable 2FA first."
                    : "Configured OIDC SSO, if any, remains available."}
                </span>
              </span>
          </label>
        </div>
      )}
    </div>
  );
}

/** Manages RFC 6238 TOTP 2FA, single-use recovery codes, and strong-auth login policy. */
export function TwoFactorDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  if (!open) return null;
  return <TwoFactorModal onClose={onClose} />;
}

function TwoFactorModal({ onClose }: { onClose: () => void }) {
  const api = useApi();
  const me = useResource(() => api.me(), []);
  const [locked, setLocked] = useState(false);
  return (
    <Dialog
      open
      onClose={onClose}
      dismissible={!locked}
      title="Two-Factor Authentication (2FA)"
      description="Require a 6-digit authenticator app code after password sign-in."
    >
      <TwoFactorSection me={me} onDoneRecovery={onClose} onDirtyChange={setLocked} />
    </Dialog>
  );
}
