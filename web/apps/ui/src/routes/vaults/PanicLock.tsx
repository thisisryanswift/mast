import { useRef, useState } from "react";
import { ShieldAlert } from "lucide-react";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { ApiError, errorMessage } from "@/lib/api";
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
  if (!open) return null;
  return <OpenPanicLockDialog onClose={onClose} onLocked={onLocked} />;
}

function OpenPanicLockDialog({
  onClose,
  onLocked,
}: {
  onClose: () => void;
  onLocked?: (ids: string[]) => void;
}) {
  const api = useApi();
  const [result, setResult] = useState<string[] | null>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inFlight = useRef(false);

  const runLock = async () => {
    if (inFlight.current) return;
    inFlight.current = true;
    setPending(true);
    setError(null);
    try {
      const r = await api.panicLock();
      setResult(r.locked_vault_ids);
      if (onLocked) onLocked(r.locked_vault_ids);
      else emitVaultsChanged();
    } catch (err) {
      if (!(err instanceof ApiError && err.stepUpCancelled)) {
        setError(errorMessage(err));
      }
    } finally {
      inFlight.current = false;
      setPending(false);
    }
  };

  return (
    <Dialog
      open
      onClose={onClose}
      dismissible={!pending}
      size="sm"
      title={
        <span className="inline-flex items-center gap-2 text-deny-ink">
          <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden /> Panic Lock
        </span>
      }
      description="Zeroizes in-memory keys and revokes active Leases on every RAM-locked Vault you own or edit. Auto-unlock Vaults remain unlocked."
      footer={
        result ? (
          <Button variant="primary" className="min-h-11 sm:min-h-0" autoFocus onClick={onClose}>
            Done
          </Button>
        ) : (
          <>
            <Button variant="ghost" className="min-h-11 sm:min-h-0" disabled={pending} onClick={onClose}>
              Cancel
            </Button>
            <Button variant="danger" className="min-h-11 sm:min-h-0" onClick={runLock} loading={pending}>
              <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden /> Engage Panic Lock
            </Button>
          </>
        )
      }
    >
      {error && <Alert tone="danger">{error}</Alert>}
      {result ? (
        result.length === 0 ? (
          <Alert tone="info" title="No RAM-locked Vaults were unlocked">
            Nothing needed to be locked. Auto-unlock Vaults stay unlocked and continue serving authorized Agents.
          </Alert>
        ) : (
          <Alert tone="success" title="Panic Lock engaged">
            {result.length} RAM-locked Vault{result.length === 1 ? "" : "s"} locked, keys zeroized, and active Leases
            revoked. Auto-unlock Vaults remain unlocked.
          </Alert>
        )
      ) : (
        !error && (
          <Alert tone="warning">
            Agents targeting your RAM-locked Vaults will receive <code className="font-mono">vault_locked</code>{" "}
            refusals until you unlock them again. Auto-unlock Vaults are unaffected.
          </Alert>
        )
      )}
    </Dialog>
  );
}
