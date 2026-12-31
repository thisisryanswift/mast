import { useEffect, useState } from "react";
import { FileKey2 } from "lucide-react";
import { ActionForm } from "@/components/ActionForm";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import { Field, Textarea } from "@/components/ui/input";
import { PqBadge } from "@/components/badges";
import { DitherPlate } from "@/components/DitherPlate";
import { CopyButton } from "@/components/CopyButton";
import { useApi } from "@/app/ApiContext";
import { formatTime } from "@/lib/format";
import { useAction } from "@/lib/hooks";
import type { RecoveryKitResponse, VaultDto } from "@/lib/types";

/** Keyed by the Vault Key the kit is for: locking or rotating it drops a kit that is on screen. */
export function RecoveryKitDialog({ vault, onClose }: { vault: VaultDto | null; onClose: () => void }) {
  if (!vault) return null;
  return <RecoveryKit key={`${vault.id}:${vault.kek_version}:${vault.unlocked}`} vault={vault} onClose={onClose} />;
}

function RecoveryKit({ vault, onClose }: { vault: VaultDto; onClose: () => void }) {
  const api = useApi();
  const [recipient, setRecipient] = useState("");
  const [kit, setKit] = useState<RecoveryKitResponse | null>(null);
  const generate = useAction(async () => setKit(await api.exportRecoveryKit(vault.id, recipient.trim() || undefined)));
  const [acknowledged, setAcknowledged] = useState(false);
  const [secretCopyFailed, setSecretCopyFailed] = useState(false);

  const holdsSecret = !!kit?.recovery_secret_key;

  useEffect(() => {
    if (!holdsSecret || acknowledged) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [holdsSecret, acknowledged]);

  return (
    <Dialog
      open
      onClose={onClose}
      dismissible={!generate.pending && (!holdsSecret || acknowledged)}
      size="lg"
      title={
        <span className="inline-flex items-center gap-2">
          <FileKey2 className="h-4 w-4 text-accent" aria-hidden /> Export PQ Recovery Kit — {vault.display_name}
        </span>
      }
      description="An offline hybrid ML-KEM-768 + X25519 encrypted backup of this Vault's key material."
      footer={kit ? (
        <Button variant="primary" className="min-h-11 sm:min-h-0" onClick={onClose} disabled={holdsSecret && !acknowledged}>
          I’ve stored it safely
        </Button>
      ) : undefined}
    >
      {!kit ? (
        <ActionForm action={generate} submit="Generate Recovery Kit" disabled={!vault.unlocked} onCancel={onClose}>
          {!vault.unlocked && <Alert tone="warning">This Vault is locked. Unlock it to export a Recovery Kit.</Alert>}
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
        </ActionForm>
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
                <div className="flex items-center justify-between gap-2">
                  <h4 className="text-xs font-medium text-deny-ink">One-time secret key</h4>
                  <CopyButton
                    value={kit.recovery_secret_key}
                    label="Copy secret key"
                    onCopyError={() => setSecretCopyFailed(true)}
                  />
                </div>
                {secretCopyFailed ? (
                  <>
                    <p className="text-xs text-deny-ink">
                      Clipboard access failed. Select the key below and copy it manually before closing.
                    </p>
                    <textarea
                      readOnly
                      aria-label="One-time secret key manual copy"
                      value={kit.recovery_secret_key}
                      onFocus={(e) => e.currentTarget.select()}
                      rows={4}
                      className="w-full rounded-sm border border-deny/40 bg-deny/5 p-3 font-mono text-xs text-fg focus:border-accent focus:outline-none"
                    />
                  </>
                ) : (
                  <pre className="select-all overflow-x-auto whitespace-pre-wrap break-all rounded-sm border border-deny/40 bg-deny/5 p-3 font-mono text-xs">
                    {kit.recovery_secret_key}
                  </pre>
                )}
              </section>
            </>
          )}
          <section aria-label="Armored recovery kit" className="flex flex-col gap-2">
            <div className="flex items-center justify-between gap-2">
              <h4 className="text-xs font-medium text-muted">Armored kit</h4>
              <CopyButton value={kit.armored_kit} label="Copy kit" />
            </div>
            <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded-sm border border-border bg-bg p-3 font-mono text-xs">
              {kit.armored_kit}
            </pre>
          </section>
          <section className="flex flex-col gap-1">
            <h4 className="text-xs font-medium text-muted">Recipient public key</h4>
            <code className="break-all font-mono text-xs text-muted">{kit.recipient_public_key}</code>
          </section>
          {holdsSecret && (
            <label className="flex min-h-11 items-center gap-2 text-sm sm:min-h-0">
              <input type="checkbox" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} />
              I have copied the secret key and stored it offline.
            </label>
          )}
        </div>
      )}
    </Dialog>
  );
}
