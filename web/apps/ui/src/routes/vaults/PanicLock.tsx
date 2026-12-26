import { useState } from "react";
import { ShieldAlert } from "lucide-react";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { errorMessage } from "@/lib/api";
import { emitVaultsChanged } from "@/lib/events";

export function PanicLockDialog({
  open,
  onClose,
  onLocked,
}: {
  open: boolean;
  onClose: () => void;
  onLocked?: (ids: string[]) => void;
}) {
  const api = useApi();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<string[] | null>(null);

  const close = () => {
    setError(null);
    setResult(null);
    onClose();
  };

  const fire = async () => {
    setBusy(true);
    setError(null);
    try {
      const r = await api.panicLock();
      setResult(r.locked_vault_ids);
      onLocked?.(r.locked_vault_ids);
      emitVaultsChanged();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onClose={close}
      size="sm"
      title={
        <span className="inline-flex items-center gap-2 text-deny-ink">
          <ShieldAlert className="h-4 w-4" /> Panic Lock
        </span>
      }
      description="Immediately zeroize every unlocked Vault Key in memory. All brokered execution for lockable Vaults halts until you explicitly unlock again."
      footer={
        result ? (
          <Button onClick={close}>Done</Button>
        ) : (
          <>
            <Button variant="ghost" onClick={close}>
              Cancel
            </Button>
            <Button variant="danger" onClick={fire} loading={busy}>
              <ShieldAlert className="h-4 w-4" /> Lock everything now
            </Button>
          </>
        )
      }
    >
      {error && <Alert tone="danger">{error}</Alert>}
      {result ? (
        <Alert tone="success" title="Panic Lock engaged">
          {result.length === 0
            ? "No Vaults were unlocked."
            : `${result.length} Vault${result.length === 1 ? "" : "s"} locked and keys zeroized.`}
        </Alert>
      ) : (
        !error && (
          <Alert tone="warning">
            Agents will receive <code className="font-mono">vault_locked</code> refusals until each Vault is re-unlocked.
          </Alert>
        )
      )}
    </Dialog>
  );
}
