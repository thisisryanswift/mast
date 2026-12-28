import { useEffect, useState, type FormEvent } from "react";
import { Fingerprint, Plus, Trash2 } from "lucide-react";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Alert } from "@/components/ui/alert";
import { Field, Input } from "@/components/ui/input";
import { useApi } from "@/app/ApiContext";
import { useResource, type Resource } from "@/lib/hooks";
import { errorMessage } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { createPasskey, isWebAuthnAvailable } from "@/lib/webauthn";
import { cn } from "@/lib/cn";
import type { MeResponse, PasskeyAuthenticatorType, PasskeyDto } from "@/lib/types";

export const AUTHENTICATOR_TYPES: { value: PasskeyAuthenticatorType; label: string; hint: string }[] = [
  { value: "any", label: "Any Passkey", hint: "Synced password managers, device biometrics, or keys" },
  { value: "security_key", label: "Security Key (YubiKey)", hint: "Hardware key; password-manager extensions step aside" },
  { value: "platform", label: "This Device", hint: "Built-in Touch ID, Windows Hello, or device authenticator" },
];

/** COSE algorithm identifiers (RFC 9053 / IANA) → human label. */
const COSE_ALG: Record<number, string> = { [-7]: "ES256", [-8]: "EdDSA", [-35]: "ES384", [-36]: "ES512", [-257]: "RS256" };
export const coseAlgLabel = (alg: number) => COSE_ALG[alg] ?? `COSE ${alg}`;

/** Inline Passkeys management section used on `/account` and inside `PasskeysDialog`. */
export function PasskeysSection({
  me,
  onDirtyChange,
}: {
  me: Resource<MeResponse>;
  onDirtyChange?: (dirty: boolean) => void;
}) {
  const api = useApi();
  const [label, setLabel] = useState("");
  const [authType, setAuthType] = useState<PasskeyAuthenticatorType>("any");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<PasskeyDto | null>(null);
  const webauthn = isWebAuthnAvailable();
  const passkeys = me.data?.passkeys ?? [];

  useEffect(() => {
    onDirtyChange?.(busy);
  }, [busy, onDirtyChange]);

  const register = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const l = label.trim() || "Passkey";
      const start = await api.passkeyRegisterStart(l, authType);
      const credential = await createPasskey(start.publicKey);
      const r = await api.passkeyRegisterFinish({ challenge_id: start.challenge_id, label: l, credential });
      me.setData((d) => (d ? { ...d, passkeys: [...d.passkeys, r.passkey] } : d));
      setNotice(`“${r.passkey.label}” can now be used for sign-in and step-up approvals.`);
      setLabel("");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const remove = async (p: PasskeyDto) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await api.deletePasskey(p.id);
      me.setData((d) => (d ? { ...d, passkeys: d.passkeys.filter((x) => x.id !== p.id) } : d));
      setDeleting(null);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      {error && <Alert tone="danger">{error}</Alert>}
      {notice && <Alert tone="success" title="Passkey registered">{notice}</Alert>}

      {me.loading && !me.data ? (
        <p className="text-sm text-muted">Loading Passkeys…</p>
      ) : me.error && !me.data ? (
        <div className="flex flex-col gap-3">
          <Alert tone="danger" title="Could not load Passkeys">
            {me.error}
          </Alert>
          <div className="flex justify-end">
            <Button variant="secondary" onClick={me.reload}>
              Retry
            </Button>
          </div>
        </div>
      ) : passkeys.length === 0 ? (
        <Alert tone="warning" title="No Passkeys registered">
          Register one so step-up approvals don’t require your master password.
        </Alert>
      ) : (
        <ul aria-label="Registered Passkeys" className="divide-y divide-border rounded-sm border border-border">
          {passkeys.map((p) => (
            <li key={p.id} aria-label={`Passkey ${p.label}`} className="flex flex-wrap items-center gap-2 px-3 py-2 text-sm">
              <Fingerprint className="h-4 w-4 text-muted" aria-hidden />
              <span className="font-medium">{p.label}</span>
              <Badge tone="pq">{coseAlgLabel(p.cose_alg)}</Badge>
              <span className="ml-auto text-[11px] text-muted">used {relativeTime(p.last_used_at)}</span>
              {deleting?.id === p.id ? (
                <span className="flex gap-1">
                  <Button size="sm" variant="danger" loading={busy} onClick={() => remove(p)}>
                    Confirm delete
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => setDeleting(null)}>
                    Cancel
                  </Button>
                </span>
              ) : (
                <Button size="icon" variant="ghost" aria-label={`Delete Passkey ${p.label}`} onClick={() => setDeleting(p)}>
                  <Trash2 className="h-4 w-4" />
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
      {deleting && passkeys.length === 1 && (
        <Alert tone="warning">
          {me.data?.mfa?.require_strong_auth && !me.data?.mfa?.totp_enabled
            ? "This is your last Passkey. Turn off “Disable password-only login” or enable an authenticator app before removing it."
            : me.data?.mfa?.totp_enabled
              ? "This is your last Passkey. You will still use your authenticator app (2FA) for sign-in and step-up."
              : "This is your last Passkey. You will need your master password for step-up."}
        </Alert>
      )}

      <form onSubmit={register} className="flex flex-col gap-2 border-t border-border pt-4">
        <fieldset className="flex flex-col gap-1.5">
          <legend className="mb-1.5 text-xs font-medium text-muted">Key type</legend>
          <div role="radiogroup" aria-label="Key type" className="grid grid-cols-3 gap-1 rounded-sm border border-border bg-bg p-1">
            {AUTHENTICATOR_TYPES.map((t) => (
              <button
                key={t.value}
                type="button"
                role="radio"
                aria-checked={authType === t.value}
                title={t.hint}
                disabled={!webauthn}
                onClick={() => setAuthType(t.value)}
                className={cn(
                  "rounded-sm px-2 py-1.5 text-xs font-medium transition-colors",
                  authType === t.value ? "bg-accent text-accent-fg" : "text-muted hover:text-fg",
                )}
              >
                {t.label}
              </button>
            ))}
          </div>
          <p className="text-[11px] text-muted">{AUTHENTICATOR_TYPES.find((t) => t.value === authType)?.hint}</p>
        </fieldset>
        <Field label="New Passkey label">
          {(id) => (
            <Input id={id} placeholder="e.g. iPhone, YubiKey" value={label} onChange={(e) => setLabel(e.target.value)} disabled={!webauthn} />
          )}
        </Field>
        {!webauthn && <p className="text-[11px] text-muted">This browser does not support WebAuthn.</p>}
        <Button type="submit" variant="primary" loading={busy && !deleting} disabled={!webauthn || busy}>
          <Plus className="h-4 w-4" /> Register Passkey
        </Button>
      </form>
    </div>
  );
}

/** Lists, registers, and deletes the signed-in User's Passkeys. */
export function PasskeysDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  if (!open) return null;
  return <PasskeysModal onClose={onClose} />;
}

function PasskeysModal({ onClose }: { onClose: () => void }) {
  const api = useApi();
  const me = useResource(() => api.me(), []);
  const [busy, setBusy] = useState(false);
  return (
    <Dialog
      open
      onClose={onClose}
      dismissible={!busy}
      title="Passkeys"
      description="Face ID, Touch ID, Windows Hello, or security keys for sign-in and step-up."
    >
      <PasskeysSection me={me} onDirtyChange={setBusy} />
    </Dialog>
  );
}
