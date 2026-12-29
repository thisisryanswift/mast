import { useState, type FormEvent } from "react";
import { FileKey2 } from "lucide-react";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import { Field, Textarea } from "@/components/ui/input";
import { PqBadge } from "@/components/badges";
import { DitherPlate } from "@/components/DitherPlate";
import { CopyButton } from "@/components/CopyButton";
import { useApi } from "@/app/ApiContext";
import { errorMessage } from "@/lib/api";
import { formatTime } from "@/lib/format";
import type { RecoveryKitResponse, VaultDto } from "@/lib/types";

export function RecoveryKitDialog({ vault, onClose }: { vault: VaultDto | null; onClose: () => void }) {
  const api = useApi();
  const [recipient, setRecipient] = useState("");
  const [kit, setKit] = useState<RecoveryKitResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [acknowledged, setAcknowledged] = useState(false);

  const close = () => {
    setKit(null); // drop the one-time secret from memory
    setRecipient("");
    setError(null);
    setAcknowledged(false);
    onClose();
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!vault) return;
    setBusy(true);
    setError(null);
    try {
      setKit(await api.exportRecoveryKit(vault.id, recipient.trim() || undefined));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const holdsSecret = !!kit?.recovery_secret_key;

  return (
    <Dialog
      open={!!vault}
      onClose={close}
      dismissible={!holdsSecret || acknowledged}
      size="lg"
      title={
        <span className="inline-flex items-center gap-2">
          <FileKey2 className="h-4 w-4 text-accent" /> Export PQ Recovery Kit — {vault?.display_name}
        </span>
      }
      description="An offline hybrid ML-KEM-768 + X25519 encrypted backup of this Vault's key material."
      footer={kit ? (
        <Button variant="primary" onClick={close} disabled={holdsSecret && !acknowledged}>
          I’ve stored it safely
        </Button>
      ) : undefined}
    >
      {!kit ? (
        <form onSubmit={submit} className="flex flex-col gap-4">
          {error && <Alert tone="danger">{error}</Alert>}
          <div className="flex flex-col items-start gap-4 sm:flex-row sm:items-center">
            <DitherPlate variant="seal" />
            <div className="flex flex-wrap gap-1.5">
              <PqBadge>ML-KEM-768</PqBadge>
            <PqBadge>X25519</PqBadge>
            <PqBadge>XChaCha20-Poly1305</PqBadge>
            </div>
          </div>
          <Field label="Recipient public key (optional)" hint="Leave blank and MAST will generate a fresh hybrid keypair and show its secret key once.">
            {(id) => <Textarea id={id} value={recipient} onChange={(e) => setRecipient(e.target.value)} placeholder="mast-pq1-pub-…" />}
          </Field>
          <div className="flex justify-end">
            <Button type="submit" variant="primary" loading={busy}>
              Generate Recovery Kit
            </Button>
          </div>
        </form>
      ) : (
        <div className="flex flex-col gap-4">
          <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
            <PqBadge>{kit.suite_id}</PqBadge>
            <span>Created {formatTime(kit.created_at)}</span>
          </div>
          {kit.recovery_secret_key && (
            <>
              <Alert tone="danger" title="This secret key will never be shown again">
                Store it offline (paper, hardware token, or air-gapped password manager). Anyone holding it plus the kit can
                recover this Vault. MAST does not keep a copy.
              </Alert>
              <section aria-label="Recovery secret key" className="flex flex-col gap-2">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-medium text-deny-ink">One-time secret key</h4>
                  <CopyButton value={kit.recovery_secret_key} label="Copy secret key" />
                </div>
                <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-sm border border-deny/40 bg-deny/5 p-3 font-mono text-xs">
                  {kit.recovery_secret_key}
                </pre>
              </section>
            </>
          )}
          <section aria-label="Armored recovery kit" className="flex flex-col gap-2">
            <div className="flex items-center justify-between">
              <h4 className="text-xs font-medium text-muted">Armored kit</h4>
              <CopyButton value={kit.armored_kit} label="Copy kit" />
            </div>
            <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded-sm border border-border bg-bg p-3 font-mono text-[11px]">
              {kit.armored_kit}
            </pre>
          </section>
          <section className="flex flex-col gap-1">
            <h4 className="text-xs font-medium text-muted">Recipient public key</h4>
            <code className="break-all font-mono text-[11px] text-muted">{kit.recipient_public_key}</code>
          </section>
          {holdsSecret && (
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} />
              I have copied the secret key and stored it offline.
            </label>
          )}
        </div>
      )}
    </Dialog>
  );
}
