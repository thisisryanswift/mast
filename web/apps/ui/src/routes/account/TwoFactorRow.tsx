import {
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
  type RefObject,
} from "react";
import { RefreshCw, ShieldCheck, ShieldOff } from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { useApi } from "@/app/ApiContext";
import {
  RecoveryCodesDialog,
  useRecoveryCodes,
  type RecoveryCodesEntry,
} from "@/app/RecoveryCodesContext";
import { ApiError } from "@/lib/api";
import type { Resource } from "@/lib/hooks";
import { encodeQrMatrix } from "@/lib/qrcode";
import type { MeResponse, TotpSetupResponse } from "@/lib/types";
import { LEDGER_ROW_TOP } from "../services/serviceMeta";
import { useAccountChange } from "./useAccountChange";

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

/** Formats raw Base32 secrets in 4-character visual groups for easier manual entry. */
function chunkBase32(raw: string): string {
  return raw.replace(/\s+/g, "").replace(/(.{4})(?=.)/g, "$1 ");
}

/** Strips spaces/hyphens from a typed 6-digit TOTP code and returns it when valid. */
function parseTotpCode(raw: string): string | null {
  const compact = raw.replace(/[\s-]+/g, "");
  return /^\d{6}$/.test(compact) ? compact : null;
}

/** Validates a single-use recovery code shape (e.g. `XXXX-XXXX-XXXX`) before round-tripping. */
function parseRecoveryCode(raw: string): string | null {
  const trimmed = raw.trim();
  const compact = trimmed.replace(/[\s-]+/g, "");
  if (compact.length < 8 || compact.length > 24 || !/^[A-Za-z0-9]+$/.test(compact)) return null;
  return trimmed;
}

/** Asks for a current TOTP or recovery code before regenerating or disabling 2FA. */
function FactorCodeForm({
  code,
  onCode,
  error,
  onClearError,
  busy,
  submitLabel,
  variant,
  onSubmit,
  onCancel,
  children,
}: {
  code: string;
  onCode: (code: string) => void;
  error: string | null;
  onClearError: () => void;
  busy: boolean;
  submitLabel: string;
  variant: "primary" | "danger";
  onSubmit: (normalized: string, isRecovery: boolean) => void;
  onCancel: () => void;
  children: ReactNode;
}) {
  const [recoveryMode, setRecoveryMode] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);
  const shownError = validationError ?? error;

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (recoveryMode) {
      const parsed = parseRecoveryCode(code);
      if (!parsed) {
        setValidationError("Enter a valid recovery code (for example, XXXX-XXXX-XXXX).");
        return;
      }
      setValidationError(null);
      onSubmit(parsed, true);
    } else {
      const parsed = parseTotpCode(code);
      if (!parsed) {
        setValidationError("Enter a 6-digit authenticator code.");
        return;
      }
      setValidationError(null);
      onSubmit(parsed, false);
    }
  };

  return (
    <form
      onSubmit={handleSubmit}
      noValidate
      className="mt-4 flex max-w-lg flex-col gap-3 border-t border-border/70 pt-4"
    >
      <Alert tone="warning">{children}</Alert>
      {recoveryMode ? (
        <Field label="Recovery code">
          {(id) => (
            <Input
              key="recovery"
              id={id}
              type="text"
              name="recovery_code"
              autoComplete="off"
              placeholder="XXXX-XXXX-XXXX"
              className="font-mono"
              value={code}
              disabled={busy}
              aria-invalid={Boolean(shownError) || undefined}
              onChange={(e) => {
                onCode(e.target.value);
                if (validationError) setValidationError(null);
                if (error) onClearError();
              }}
              autoFocus
              required
            />
          )}
        </Field>
      ) : (
        <Field label="Authenticator code" hint="6 digits from your authenticator app.">
          {(id) => (
            <Input
              key="totp"
              id={id}
              type="text"
              name="totp"
              inputMode="numeric"
              autoComplete="one-time-code"
              placeholder="123456"
              maxLength={12}
              className="font-mono tracking-widest"
              value={code}
              disabled={busy}
              aria-invalid={Boolean(shownError) || undefined}
              onChange={(e) => {
                onCode(e.target.value);
                if (validationError) setValidationError(null);
                if (error) onClearError();
              }}
              autoFocus
              required
            />
          )}
        </Field>
      )}
      {shownError && <Alert tone="danger">{shownError}</Alert>}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Button
          size="sm"
          variant="ghost"
          className="min-h-11 sm:min-h-0"
          disabled={busy}
          onClick={() => {
            setRecoveryMode((r) => !r);
            onCode("");
            setValidationError(null);
            onClearError();
          }}
        >
          {recoveryMode ? "Use authenticator code" : "Use recovery code"}
        </Button>
        <div className="flex flex-wrap gap-2">
          <Button variant="ghost" className="min-h-11 sm:min-h-0" onClick={onCancel} disabled={busy}>
            Cancel
          </Button>
          <Button type="submit" variant={variant} className="min-h-11 sm:min-h-0" loading={busy} disabled={!code.trim()}>
            {submitLabel}
          </Button>
        </div>
      </div>
    </form>
  );
}

export function TwoFactorRow({
  me,
  primaryCta,
  setupTriggerRef,
  onDirtyChange,
  onNotice,
  onJumpToPasskeys,
  onJumpToPolicy,
}: {
  me: Resource<MeResponse>;
  /** True when the User has no strong factors yet, giving 2FA setup the page's single primary CTA. */
  primaryCta: boolean;
  setupTriggerRef: RefObject<HTMLButtonElement | null>;
  onDirtyChange?: (dirty: boolean) => void;
  onNotice: (message: string) => void;
  onJumpToPasskeys: () => void;
  onJumpToPolicy: () => void;
}) {
  const api = useApi();
  const recoveryCtx = useRecoveryCodes();
  const [localRecovery, setLocalRecovery] = useState<RecoveryCodesEntry | null>(null);
  const [setup, setSetup] = useState<TotpSetupResponse | null>(null);
  const [code, setCode] = useState("");
  const [setupExpired, setSetupExpired] = useState(false);
  const [flow, setFlow] = useState<"regenerate" | "disable" | null>(null);
  const [factorCode, setFactorCode] = useState("");
  const { busy, error, setError, attempt } = useAccountChange();

  const regenerateBtnRef = useRef<HTMLButtonElement | null>(null);
  const disableBtnRef = useRef<HTMLButtonElement | null>(null);
  const pendingFocus = useRef<"setup" | "regenerate" | "disable" | null>(null);
  const mounted = useRef(true);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const data = me.data!;
  const mfa = data.mfa;
  const enabled = mfa?.totp_enabled ?? false;
  const remaining = mfa?.recovery_codes_remaining ?? 0;
  const requireStrongAuth = mfa?.require_strong_auth ?? false;
  const passkeyCount = data.passkeys.length;
  const disableBlocked = requireStrongAuth && passkeyCount === 0;

  const activeFlow = busy || Boolean(setup || localRecovery || flow);
  useEffect(() => {
    onDirtyChange?.(activeFlow);
  }, [activeFlow, onDirtyChange]);

  useLayoutEffect(() => {
    const target = pendingFocus.current;
    if (!target) return;
    if (target === "setup" && !setup && !enabled) {
      pendingFocus.current = null;
      setupTriggerRef.current?.focus();
    } else if (target === "regenerate" && !flow && enabled) {
      pendingFocus.current = null;
      regenerateBtnRef.current?.focus();
    } else if (target === "disable" && !flow && enabled) {
      pendingFocus.current = null;
      if (disableBtnRef.current && !disableBtnRef.current.disabled) {
        disableBtnRef.current.focus();
      } else {
        regenerateBtnRef.current?.focus();
      }
    }
  }, [setup, flow, enabled, setupTriggerRef]);

  const updateMfa = (change: Partial<NonNullable<MeResponse["mfa"]>>) =>
    me.setData((d) =>
      d
        ? {
            ...d,
            mfa: {
              totp_enabled: false,
              recovery_codes_remaining: 0,
              require_strong_auth: false,
              ...d.mfa,
              ...change,
            },
          }
        : d,
    );

  const startSetup = () =>
    void attempt(async (signal) => {
      const res = await api.totpSetup(signal);
      setSetup(res);
      setCode("");
      setSetupExpired(false);
    });

  const cancelSetup = () => {
    pendingFocus.current = "setup";
    setSetup(null);
    setCode("");
    setSetupExpired(false);
    setError(null);
  };

  const confirmSetup = (e: FormEvent) => {
    e.preventDefault();
    const parsed = parseTotpCode(code);
    if (!parsed) {
      setError("Enter a 6-digit code from your authenticator app.");
      return;
    }
    setSetupExpired(false);
    void attempt(
      async () => {
        const promise = api.totpConfirm(parsed);
        const onIssued = (r: { recovery_codes: string[] }) => {
          if (!mounted.current) return;
          setSetup(null);
          setCode("");
          setSetupExpired(false);
          updateMfa({ totp_enabled: true, recovery_codes_remaining: r.recovery_codes.length });
        };
        const onAcknowledge = () => {
          if (mounted.current) {
            onNotice("Authenticator app (2FA) is enabled and your recovery codes have been saved.");
          }
        };
        try {
          if (recoveryCtx) {
            await recoveryCtx.trackIssuance(promise, {
              kind: "setup",
              onIssued,
              onAcknowledge,
              restoreFocusRef: regenerateBtnRef,
            });
          } else {
            const r = await promise;
            onIssued(r);
            if (mounted.current) {
              setLocalRecovery({
                codes: r.recovery_codes,
                kind: "setup",
                onAcknowledge,
                restoreFocusRef: regenerateBtnRef,
              });
            }
          }
        } catch (err) {
          if (mounted.current) {
            if (err instanceof ApiError && (err.status === 409 || /expired|start setup again/i.test(err.message))) {
              setSetupExpired(true);
            } else if (!(err instanceof ApiError) || err.status >= 500) {
              // Ambiguous transport/server outcome: reconcile live 2FA status.
              void me.reload();
            }
          }
          throw err;
        }
      },
      { abortOnUnmount: false },
    );
  };

  const openFlow = (next: "regenerate" | "disable") => {
    setFlow(next);
    setFactorCode("");
    setError(null);
  };

  const closeFlow = (restoreTo: "regenerate" | "disable") => {
    pendingFocus.current = restoreTo;
    setFlow(null);
    setFactorCode("");
    setError(null);
  };

  const regenerate = (normalized: string) =>
    void attempt(
      async () => {
        const promise = api.regenerateRecoveryCodes(normalized);
        const onIssued = (r: { recovery_codes: string[] }) => {
          if (!mounted.current) return;
          setFlow(null);
          setFactorCode("");
          updateMfa({ totp_enabled: true, recovery_codes_remaining: r.recovery_codes.length });
        };
        const onAcknowledge = () => {
          if (mounted.current) {
            onNotice("New recovery codes are active; previous recovery codes have been revoked.");
          }
        };
        try {
          if (recoveryCtx) {
            await recoveryCtx.trackIssuance(promise, {
              kind: "regenerate",
              onIssued,
              onAcknowledge,
              restoreFocusRef: regenerateBtnRef,
            });
          } else {
            const r = await promise;
            onIssued(r);
            if (mounted.current) {
              setLocalRecovery({
                codes: r.recovery_codes,
                kind: "regenerate",
                onAcknowledge,
                restoreFocusRef: regenerateBtnRef,
              });
            }
          }
        } catch (err) {
          if (mounted.current && (!(err instanceof ApiError) || err.status >= 500)) {
            void me.reload();
          }
          throw err;
        }
      },
      { abortOnUnmount: false },
    );

  const disable = (normalized: string) =>
    void attempt(async (signal) => {
      await api.totpDisable(normalized, signal);
      pendingFocus.current = "setup";
      setFlow(null);
      setFactorCode("");
      updateMfa({ totp_enabled: false, recovery_codes_remaining: 0 });
      onNotice("Authenticator app (2FA) has been disabled.");
    });

  return (
    <div id="two-factor" className={LEDGER_ROW_TOP}>
      <dt className="text-xs font-medium text-muted sm:pt-0.5">Authenticator app (2FA)</dt>
      <dd className="min-w-0">
        {/* Resting status header (stays mounted even while RecoveryCodesDialog is open) */}
        <div className="flex flex-col items-start gap-2.5 sm:flex-row sm:items-start sm:justify-between sm:gap-3">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={enabled ? "allow" : "neutral"}>{enabled ? "Enabled" : "Not enabled"}</Badge>
              {enabled && (
                <span className="text-xs text-muted">
                  {remaining} recovery {remaining === 1 ? "code" : "codes"} left
                </span>
              )}
            </div>
            <p className="mt-1 text-xs text-muted">
              {enabled ? (
                <>
                  Requires a 6-digit code on password sign-in and CLI login. Locked out? An Admin can reset MFA from
                  Users, or run <code className="font-mono text-fg">mast mfa disable</code> on the server.
                </>
              ) : (
                "Require a 6-digit code from an authenticator app after password sign-in. Passkeys and configured OIDC SSO continue to work directly."
              )}
            </p>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2">
            {!enabled && !setup && (
              <Button
                ref={setupTriggerRef}
                size="sm"
                variant={primaryCta ? "primary" : "secondary"}
                className="min-h-11 sm:min-h-8"
                loading={busy}
                onClick={startSetup}
              >
                <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden /> Set up Authenticator App
              </Button>
            )}
            {enabled && flow !== "regenerate" && (
              <Button
                ref={regenerateBtnRef}
                size="sm"
                variant="secondary"
                className="min-h-11 sm:min-h-8"
                disabled={busy || flow === "disable"}
                onClick={() => openFlow("regenerate")}
              >
                <RefreshCw className="h-3.5 w-3.5 shrink-0" aria-hidden /> Regenerate recovery codes
              </Button>
            )}
            {enabled && flow !== "disable" && (
              <Button
                ref={disableBtnRef}
                size="sm"
                variant="ghost"
                className="min-h-11 text-deny-ink hover:bg-deny-fill hover:text-on-deny-fill sm:min-h-8"
                disabled={busy || flow === "regenerate" || disableBlocked}
                onClick={() => openFlow("disable")}
              >
                <ShieldOff className="h-3.5 w-3.5 shrink-0" aria-hidden /> Disable 2FA
              </Button>
            )}
          </div>
        </div>

        {/* Non-flow error (e.g. totpSetup failure) */}
        {error && !setup && !flow && (
          <Alert tone="danger" className="mt-3">
            {error}
          </Alert>
        )}

        {/* Actionable explanation when Disable 2FA is blocked by strong-auth policy */}
        {enabled && disableBlocked && (
          <p className="mt-2.5 text-xs text-muted">
            To disable 2FA while <strong className="font-medium text-fg">Require 2FA or Passkey</strong> is enabled,{" "}
            <button
              type="button"
              onClick={onJumpToPasskeys}
              className="font-medium text-fg underline underline-offset-2 hover:text-accent"
            >
              register a Passkey
            </button>{" "}
            or{" "}
            <button
              type="button"
              onClick={onJumpToPolicy}
              className="font-medium text-fg underline underline-offset-2 hover:text-accent"
            >
              turn off the strong-auth requirement
            </button>{" "}
            first.
          </p>
        )}

        {enabled && remaining <= 2 && (
          <Alert tone="warning" title="Running low on recovery codes" className="mt-3">
            Regenerate a fresh set of recovery codes so you aren’t locked out if you lose your authenticator.
          </Alert>
        )}

        {/* Progressive-disclosure TOTP enrollment drawer */}
        {setup && (
          <form
            onSubmit={confirmSetup}
            noValidate
            className="mt-4 flex max-w-lg flex-col gap-4 border-t border-border/70 pt-4"
          >
            <div className="flex flex-col items-center gap-4 sm:flex-row sm:items-start">
              <QrSvg value={setup.otpauth_uri} />
              <div className="flex min-w-0 flex-1 flex-col gap-2 text-sm">
                <p className="text-fg">Scan this QR code with Bitwarden, 1Password, Apple Passwords, or any TOTP app.</p>
                <p className="text-xs text-muted">
                  Account:{" "}
                  <span className="font-medium text-fg">
                    {setup.issuer || "MAST"} (@{setup.account || data.user.username})
                  </span>
                </p>
                <p className="text-xs text-muted">Or enter the manual secret key:</p>
                <div className="flex items-center gap-2 rounded-sm border border-border bg-bg px-2.5 py-1.5">
                  <span className="sr-only">TOTP secret key</span>
                  <code className="min-w-0 flex-1 break-all font-mono text-xs tracking-wide text-fg">
                    {chunkBase32(setup.secret_base32)}
                  </code>
                  <CopyButton value={setup.secret_base32} label="Copy" className="min-h-11 sm:min-h-0" />
                </div>
                <p className="text-xs text-muted">
                  This setup code expires in 15 minutes. Enabling 2FA signs out your other active sessions.
                </p>
              </div>
            </div>

            <Field label="Enter the 6-digit code to verify">
              {(id) => (
                <Input
                  id={id}
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  placeholder="123456"
                  maxLength={12}
                  className="font-mono tracking-widest"
                  value={code}
                  disabled={busy}
                  aria-invalid={Boolean(error) || undefined}
                  onChange={(e) => {
                    setCode(e.target.value);
                    if (error) setError(null);
                  }}
                  autoFocus
                  required
                />
              )}
            </Field>

            {error && (
              <Alert tone="danger">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span>{error}</span>
                  {setupExpired && (
                    <Button
                      size="sm"
                      variant="secondary"
                      className="min-h-11 sm:min-h-0"
                      disabled={busy}
                      onClick={startSetup}
                    >
                      Start fresh setup
                    </Button>
                  )}
                </div>
              </Alert>
            )}

            <div className="flex flex-wrap justify-end gap-2">
              <Button variant="ghost" className="min-h-11 sm:min-h-0" onClick={cancelSetup} disabled={busy}>
                Cancel
              </Button>
              <Button
                type="submit"
                variant="primary"
                className="min-h-11 sm:min-h-0"
                loading={busy}
                disabled={!code.trim()}
              >
                <ShieldCheck className="h-4 w-4" aria-hidden /> Verify &amp; Enable 2FA
              </Button>
            </div>
          </form>
        )}

        {flow === "regenerate" && (
          <FactorCodeForm
            code={factorCode}
            onCode={setFactorCode}
            error={error}
            onClearError={() => setError(null)}
            busy={busy}
            submitLabel="Confirm regenerate codes"
            variant="primary"
            onSubmit={(normalized) => regenerate(normalized)}
            onCancel={() => closeFlow("regenerate")}
          >
            Generating new recovery codes immediately invalidates all existing recovery codes. Enter a current 6-digit
            authenticator code (or recovery code) to confirm.
          </FactorCodeForm>
        )}

        {flow === "disable" && (
          <FactorCodeForm
            code={factorCode}
            onCode={setFactorCode}
            error={error}
            onClearError={() => setError(null)}
            busy={busy}
            submitLabel="Confirm disable 2FA"
            variant="danger"
            onSubmit={(normalized) => disable(normalized)}
            onCancel={() => closeFlow("disable")}
          >
            Enter a current 6-digit authenticator code (or a recovery code) to disable 2FA and revoke all recovery codes.
          </FactorCodeForm>
        )}
      </dd>

      {/* Isolated fallback when rendered outside AppShell (e.g. unit tests) */}
      {!recoveryCtx && localRecovery && (
        <RecoveryCodesDialog
          entry={localRecovery}
          onAcknowledge={() => {
            const cb = localRecovery.onAcknowledge;
            setLocalRecovery(null);
            cb?.();
          }}
        />
      )}
    </div>
  );
}
