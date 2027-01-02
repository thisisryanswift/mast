import {
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type FormEvent,
  type RefObject,
} from "react";
import { ChevronDown, Fingerprint, KeyRound, Plus, Trash2 } from "lucide-react";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { CopyButton } from "@/components/CopyButton";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { useApi } from "@/app/ApiContext";
import { ApiError, errorMessage } from "@/lib/api";
import { cn } from "@/lib/cn";
import { formatTime, relativeTime } from "@/lib/format";
import type { Resource } from "@/lib/hooks";
import type { MeResponse, PasskeyAuthenticatorType, PasskeyDto } from "@/lib/types";
import { createPasskey, describeWebAuthnError, isWebAuthnAvailable } from "@/lib/webauthn";
import { LEDGER_ROW_TOP } from "../services/serviceMeta";
import { useAccountChange } from "./useAccountChange";

const AUTHENTICATOR_TYPES: {
  value: PasskeyAuthenticatorType;
  label: string;
  hint: string;
  defaultLabel: string;
  placeholder: string;
}[] = [
  {
    value: "any",
    label: "Any Passkey",
    hint: "Synced password managers, device biometrics, or security keys",
    defaultLabel: "Passkey",
    placeholder: "e.g. Bitwarden, iCloud Keychain",
  },
  {
    value: "security_key",
    label: "Security Key (YubiKey)",
    hint: "Hardware key; password-manager extensions step aside",
    defaultLabel: "Security Key",
    placeholder: "e.g. YubiKey 5C",
  },
  {
    value: "platform",
    label: "This Device",
    hint: "Built-in Touch ID, Windows Hello, or device authenticator",
    defaultLabel: "This Device",
    placeholder: "e.g. MacBook Touch ID",
  },
];

/** COSE algorithm identifiers (RFC 9053 / IANA) → human label. */
const COSE_ALG: Record<number, string> = {
  [-7]: "ES256",
  [-8]: "EdDSA",
  [-35]: "ES384",
  [-36]: "ES512",
  [-257]: "RS256",
};
const coseAlgLabel = (alg: number) => COSE_ALG[alg] ?? `COSE ${alg}`;

const MAX_LABEL_BYTES = 64;
const utf8Bytes = (s: string) => new TextEncoder().encode(s).length;

export function PasskeysRow({
  me,
  registerOpen,
  onRegisterOpenChange,
  registerBtnRef,
  onDirtyChange,
  onNotice,
  onJumpToTwoFactor,
  onJumpToPolicy,
}: {
  me: Resource<MeResponse>;
  registerOpen: boolean;
  onRegisterOpenChange: (open: boolean) => void;
  registerBtnRef: RefObject<HTMLButtonElement | null>;
  onDirtyChange?: (dirty: boolean) => void;
  onNotice: (message: string) => void;
  onJumpToTwoFactor: () => void;
  onJumpToPolicy: () => void;
}) {
  const api = useApi();
  const keyTypeName = useId();
  const keyTypeHintId = useId();
  const [label, setLabel] = useState("");
  const [authType, setAuthType] = useState<PasskeyAuthenticatorType>("any");
  const [deleting, setDeleting] = useState<PasskeyDto | null>(null);
  const [expandedKeyId, setExpandedKeyId] = useState<string | null>(null);
  const { busy, error, setError, attempt } = useAccountChange();
  const restoreRegisterFocus = useRef(false);

  const webauthn = isWebAuthnAvailable();
  const data = me.data!;
  const passkeys = data.passkeys;
  const totpEnabled = data.mfa?.totp_enabled ?? false;
  const requireStrongAuth = data.mfa?.require_strong_auth ?? false;
  const activeType = AUTHENTICATOR_TYPES.find((t) => t.value === authType) ?? AUTHENTICATOR_TYPES[0]!;
  const trimmedLabel = label.trim();
  const labelByteLength = utf8Bytes(trimmedLabel);
  const labelTooLong = labelByteLength > MAX_LABEL_BYTES;

  useEffect(() => {
    onDirtyChange?.(busy || registerOpen);
  }, [busy, registerOpen, onDirtyChange]);

  useLayoutEffect(() => {
    if (!registerOpen && restoreRegisterFocus.current) {
      restoreRegisterFocus.current = false;
      registerBtnRef.current?.focus();
    }
  }, [registerOpen, registerBtnRef]);

  const closeRegister = (restoreFocus: boolean) => {
    restoreRegisterFocus.current = restoreFocus;
    setError(null);
    setLabel("");
    onRegisterOpenChange(false);
  };

  const register = (e: FormEvent) => {
    e.preventDefault();
    if (labelTooLong) {
      setError(`Passkey label must be ${MAX_LABEL_BYTES} bytes or fewer (currently ${labelByteLength} bytes).`);
      return;
    }
    const chosenLabel = trimmedLabel || activeType.defaultLabel;
    void attempt(
      async (signal) => {
        const start = await api.passkeyRegisterStart(chosenLabel, authType, signal);
        const credential = await createPasskey(start.publicKey, signal);
        const r = await api.passkeyRegisterFinish(
          { challenge_id: start.challenge_id, label: chosenLabel, credential },
          signal,
        );
        me.setData((d) => (d ? { ...d, passkeys: [...d.passkeys, r.passkey] } : d));
        closeRegister(true);
        onNotice(`Registered Passkey “${r.passkey.label}”. It can now be used for sign-in and step-up approvals.`);
      },
      {
        formatError: (err) => describeWebAuthnError(err, "register") ?? errorMessage(err),
      },
    );
  };

  const deleteBlocked = Boolean(deleting && passkeys.length === 1 && requireStrongAuth && !totpEnabled);

  return (
    <div id="passkeys" className={LEDGER_ROW_TOP}>
      <dt className="text-xs font-medium text-muted sm:pt-0.5">Passkeys</dt>
      <dd className="min-w-0">
        <div className="flex flex-col items-start gap-2.5 sm:flex-row sm:items-start sm:justify-between sm:gap-3">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={passkeys.length > 0 ? "allow" : "neutral"}>
                {passkeys.length > 0
                  ? `${passkeys.length} registered`
                  : "None registered"}
              </Badge>
            </div>
            <p className="mt-1 text-xs text-muted">
              {passkeys.length === 0
                ? totpEnabled
                  ? "Add Face ID, Touch ID, Windows Hello, or a hardware security key so step-up approvals don’t require typing your 6-digit authenticator code."
                  : "Add Face ID, Touch ID, Windows Hello, or a hardware security key so step-up approvals don’t require your User password."
                : "Face ID, Touch ID, Windows Hello, or hardware security keys for sign-in and step-up approvals."}
            </p>
          </div>

          {!registerOpen && (
            <Button
              ref={registerBtnRef}
              size="sm"
              variant="secondary"
              className="min-h-11 shrink-0 sm:min-h-8"
              disabled={!webauthn || busy}
              onClick={() => {
                setError(null);
                onRegisterOpenChange(true);
              }}
            >
              <Plus className="h-3.5 w-3.5 shrink-0" aria-hidden /> Register Passkey
            </Button>
          )}
        </div>

        {!webauthn && (
          <p className="mt-2 text-xs text-muted">This browser does not support WebAuthn Passkeys.</p>
        )}

        {passkeys.length > 0 && (
          <ul
            aria-label="Registered Passkeys"
            className="mt-3 divide-y divide-border/70 rounded-sm border border-border bg-bg/45"
          >
            {passkeys.map((p) => {
              const hasVerificationMaterial = Boolean(p.public_key_pem || p.credential_id || p.rp_id);
              const isExpanded = expandedKeyId === p.id;
              return (
                <li
                  key={p.id}
                  aria-label={`Passkey ${p.label}`}
                  className="flex flex-col gap-2.5 px-3 py-2.5 text-sm"
                >
                  <div className="flex items-start justify-between gap-2 sm:gap-3">
                    <div className="flex min-w-0 flex-1 items-start gap-2.5">
                      <Fingerprint className="mt-0.5 h-4 w-4 shrink-0 text-muted" aria-hidden />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="min-w-0 break-words [overflow-wrap:anywhere] font-medium text-fg">
                            {p.label}
                          </span>
                          <Badge tone="neutral">{coseAlgLabel(p.cose_alg)}</Badge>
                        </div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-muted">
                          <span>
                            {p.last_used_at ? (
                              <>
                                Last used{" "}
                                <time
                                  dateTime={new Date(p.last_used_at).toISOString()}
                                  title={formatTime(p.last_used_at)}
                                >
                                  {relativeTime(p.last_used_at)}
                                </time>
                              </>
                            ) : (
                              "Never used"
                            )}
                          </span>
                          <span aria-hidden>·</span>
                          <span>
                            Added{" "}
                            <time dateTime={new Date(p.created_at).toISOString()} title={formatTime(p.created_at)}>
                              {relativeTime(p.created_at)}
                            </time>
                          </span>
                        </div>
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-1">
                      {hasVerificationMaterial && (
                        <Button
                          size="sm"
                          variant="ghost"
                          className="min-h-11 min-w-11 shrink-0 gap-1 px-2 text-xs text-muted hover:text-fg md:min-h-8 md:min-w-0"
                          aria-expanded={isExpanded}
                          aria-label={`Verification key for ${p.label}`}
                          onClick={() => setExpandedKeyId(isExpanded ? null : p.id)}
                        >
                          <KeyRound className="h-3.5 w-3.5 shrink-0" aria-hidden />
                          <span className="sr-only sm:not-sr-only">Verification key</span>
                          <ChevronDown
                            className={cn("h-3.5 w-3.5 shrink-0 transition-transform", isExpanded && "rotate-180")}
                            aria-hidden
                          />
                        </Button>
                      )}
                      <Button
                        size="icon"
                        variant="ghost"
                        className="h-11 w-11 shrink-0 text-muted hover:text-deny-ink sm:h-8 sm:w-8"
                        aria-label={`Delete Passkey ${p.label}`}
                        disabled={busy}
                        onClick={() => setDeleting(p)}
                      >
                        <Trash2 className="h-4 w-4" aria-hidden />
                      </Button>
                    </div>
                  </div>

                  {hasVerificationMaterial && isExpanded && (
                    <div
                      aria-label={`Verification key details for ${p.label}`}
                      className="flex min-w-0 flex-col gap-2.5 rounded-sm border border-border/75 bg-surface p-3 text-xs"
                    >
                      <p className="text-muted">
                        Public verification parameters for independent upstream{" "}
                        <code className="font-mono text-fg">X-MAST-Approval-Proof</code> checks:
                      </p>
                      {p.rp_id && (
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="min-w-0 flex-1">
                            <span className="font-medium text-muted">RP ID</span>
                            <code className="mt-0.5 block break-all font-mono text-fg">{p.rp_id}</code>
                          </div>
                          <CopyButton
                            value={p.rp_id}
                            label="Copy RP ID"
                            variant="ghost"
                            className="min-h-11 shrink-0 md:min-h-8"
                          />
                        </div>
                      )}
                      {p.credential_id && (
                        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/60 pt-2">
                          <div className="min-w-0 flex-1">
                            <span className="font-medium text-muted">Credential ID (base64url)</span>
                            <code className="mt-0.5 block break-all font-mono text-fg">{p.credential_id}</code>
                          </div>
                          <CopyButton
                            value={p.credential_id}
                            label="Copy Credential ID"
                            variant="ghost"
                            className="min-h-11 shrink-0 md:min-h-8"
                          />
                        </div>
                      )}
                      {p.public_key_pem && (
                        <div className="flex min-w-0 flex-col gap-1.5 border-t border-border/60 pt-2">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-medium text-muted">Public Key (SPKI PEM)</span>
                            <CopyButton
                              value={p.public_key_pem}
                              label="Copy PEM"
                              variant="ghost"
                              className="min-h-11 shrink-0 md:min-h-8"
                            />
                          </div>
                          <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-sm border border-border/70 bg-bg p-2.5 font-mono text-[11.5px] leading-relaxed text-fg">
                            {p.public_key_pem}
                          </pre>
                        </div>
                      )}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}

        {/* Progressive-disclosure Passkey registration drawer */}
        {registerOpen && (
          <form
            onSubmit={register}
            noValidate
            className="mt-4 flex max-w-lg flex-col gap-3.5 border-t border-border/70 pt-4"
          >
            {error && <Alert tone="danger">{error}</Alert>}

            <fieldset aria-describedby={keyTypeHintId} className="flex flex-col gap-1.5">
              <legend className="mb-1.5 text-xs font-medium text-muted">Key type</legend>
              <div className="grid grid-cols-3 overflow-hidden rounded-sm border border-border bg-bg text-xs">
                {AUTHENTICATOR_TYPES.map((t, index) => {
                  const checked = authType === t.value;
                  return (
                    <label
                      key={t.value}
                      className={cn(
                        "relative flex min-h-11 cursor-pointer items-center justify-center px-2 py-2 text-center text-xs font-medium transition-colors has-disabled:cursor-not-allowed has-disabled:opacity-60 sm:min-h-9",
                        index > 0 && "border-l border-border",
                        checked ? "bg-accent text-accent-fg" : "text-muted hover:bg-surface-2/60 hover:text-fg",
                        "has-focus-visible:outline-2 has-focus-visible:-outline-offset-2 has-focus-visible:outline-accent",
                      )}
                    >
                      <input
                        type="radio"
                        name={keyTypeName}
                        value={t.value}
                        checked={checked}
                        disabled={!webauthn || busy}
                        onChange={() => setAuthType(t.value)}
                        className="sr-only"
                      />
                      <span>{t.label}</span>
                    </label>
                  );
                })}
              </div>
              <p id={keyTypeHintId} className="text-xs text-muted">
                {activeType.hint}
              </p>
            </fieldset>

            <Field
              label="New Passkey label"
              hint={
                labelTooLong ? (
                  <span className="text-deny-ink">
                    {labelByteLength} / {MAX_LABEL_BYTES} bytes — shorten this label to continue.
                  </span>
                ) : (
                  `Leave blank to name it “${activeType.defaultLabel}” (up to ${MAX_LABEL_BYTES} bytes).`
                )
              }
            >
              {(id) => (
                <Input
                  id={id}
                  placeholder={activeType.placeholder}
                  value={label}
                  aria-invalid={labelTooLong || undefined}
                  onChange={(e) => {
                    setLabel(e.target.value);
                    if (error) setError(null);
                  }}
                  disabled={!webauthn || busy}
                  autoFocus
                />
              )}
            </Field>

            <div className="flex flex-wrap justify-end gap-2">
              <Button
                variant="ghost"
                className="min-h-11 sm:min-h-0"
                disabled={busy}
                onClick={() => closeRegister(true)}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                variant="primary"
                className="min-h-11 sm:min-h-0"
                loading={busy}
                disabled={!webauthn || busy || labelTooLong}
              >
                <Plus className="h-4 w-4" aria-hidden /> Register Passkey
              </Button>
            </div>
          </form>
        )}
      </dd>

      <ConfirmDialog
        open={deleting !== null}
        title="Remove Passkey"
        confirmLabel="Confirm delete"
        confirmVariant="danger"
        confirmDisabled={deleteBlocked}
        restoreFocusRef={registerBtnRef}
        onClose={() => setDeleting(null)}
        onConfirm={async (signal) => {
          if (!deleting) return;
          const target = deleting;
          try {
            await api.deletePasskey(target.id, signal);
            me.setData((d) => (d ? { ...d, passkeys: d.passkeys.filter((x) => x.id !== target.id) } : d));
            onNotice(`Removed Passkey “${target.label}”.`);
          } catch (err) {
            if (err instanceof ApiError && err.stepUpCancelled) {
              setDeleting(null);
              return;
            }
            throw err;
          }
        }}
      >
        {deleting && (
          <>
            <p className="text-muted">
              Remove Passkey{" "}
              <strong className="break-words [overflow-wrap:anywhere] font-medium text-fg">“{deleting.label}”</strong>?
              It will no longer work for sign-in or step-up approvals.
            </p>
            {deleteBlocked ? (
              <Alert tone="warning" title="Cannot remove your only strong factor">
                <p>
                  This is your last Passkey while <strong>Require 2FA or Passkey</strong> is enabled. Enable an
                  authenticator app or turn off the strong-auth requirement before removing it.
                </p>
                <div className="mt-2 flex flex-wrap gap-3">
                  <button
                    type="button"
                    onClick={() => {
                      setDeleting(null);
                      onJumpToTwoFactor();
                    }}
                    className="font-medium text-fg underline underline-offset-2 hover:text-accent"
                  >
                    Set up 2FA
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setDeleting(null);
                      onJumpToPolicy();
                    }}
                    className="font-medium text-fg underline underline-offset-2 hover:text-accent"
                  >
                    Go to Sign-in protection
                  </button>
                </div>
              </Alert>
            ) : passkeys.length === 1 ? (
              <Alert tone="info">
                {totpEnabled
                  ? "This is your last Passkey. Your authenticator app (2FA) will continue protecting sign-in and step-up."
                  : "This is your last Passkey. Future step-up approvals will require your User password."}
              </Alert>
            ) : null}
          </>
        )}
      </ConfirmDialog>
    </div>
  );
}
