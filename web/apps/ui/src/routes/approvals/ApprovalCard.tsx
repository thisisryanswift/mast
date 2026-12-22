import { useState } from "react";
import { ArrowUpCircle, Bot, Check, Clock, Hash, Lock, Timer, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardFooter } from "@/components/ui/card";
import { Input, Field } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { JsonBlock } from "@/components/PageHeader";
import { CopyButton } from "@/components/CopyButton";
import { useApi } from "@/app/ApiContext";
import { useNow } from "@/lib/hooks";
import { errorMessage } from "@/lib/api";
import { countdown, formatTime, truncateHash } from "@/lib/format";
import type { ApprovalRequestDto, DecideRequest, DecideResponse, Decision } from "@/lib/types";

export const LEASE_OPTIONS = [
  { label: "15m", seconds: 900 },
  { label: "1h", seconds: 3600 },
] as const;

const statusTone = { pending: "ask", approved: "allow", consumed: "allow", denied: "deny", expired: "neutral" } as const;

/**
 * Mobile-first JIT Approval card. When the target Vault is locked, a master-password
 * field lets the User Unlock & Approve in one step (the server unlocks, then decides).
 */
export function ApprovalCard({
  approval,
  onDecided,
  sharedVault = false,
}: {
  approval: ApprovalRequestDto;
  onDecided?: (r: DecideResponse) => void;
  /** Shared Vault: any member may unlock with their own account password (ADR-0006). */
  sharedVault?: boolean;
}) {
  const api = useApi();
  const now = useNow();
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DecideResponse | null>(null);

  const a = result?.approval ?? approval;
  const expired = a.expires_at <= now;
  const actionable = a.status === "pending" && !expired;
  const needsUnlock = a.vault_locked;
  const remainingMs = a.expires_at - now;
  const holdMs = a.hold_until ? a.hold_until - now : 0;
  const passwordLabel = sharedVault ? "Vault master password or your account password" : "Vault master password";

  const decide = async (decision: Decision, lease_ttl_seconds?: number) => {
    const key = lease_ttl_seconds ? `${decision}:${lease_ttl_seconds}` : decision;
    if (decision !== "deny" && needsUnlock && !password) {
      setError(
        sharedVault
          ? "Enter the Vault master password or your account password to unlock and approve."
          : "Enter the Vault master password to unlock and approve.",
      );
      return;
    }
    setBusy(key);
    setError(null);
    try {
      const body: DecideRequest = { decision };
      if (lease_ttl_seconds) body.lease_ttl_seconds = lease_ttl_seconds;
      if (decision !== "deny" && needsUnlock) body.vault_master_password = password;
      const r = await api.decideApproval(a.id, body);
      setPassword("");
      setResult(r);
      onDecided?.(r);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(null);
    }
  };

  const approveVerb = needsUnlock ? "Unlock & Approve" : "Approve";

  return (
    <Card aria-label={`Approval request ${a.capability}`} className="overflow-hidden">
      <div className="flex items-center justify-between gap-2 border-b border-border bg-surface-2/50 px-4 py-2.5">
        <Badge tone={statusTone[a.status]}>{expired && a.status === "pending" ? "expired" : a.status}</Badge>
        {a.status === "pending" && (
          <span
            className={`inline-flex items-center gap-1 font-mono text-sm tabular-nums ${remainingMs < 60_000 ? "text-rose-300" : "text-amber-300"}`}
            aria-label="Time remaining"
            role="timer"
          >
            <Timer className="h-3.5 w-3.5" aria-hidden /> {countdown(a.expires_at, now)}
          </span>
        )}
      </div>
      <CardContent className="flex flex-col gap-4">
        {actionable && !result && (
          holdMs > 0 ? (
            <span
              className="inline-flex w-fit items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-medium tabular-nums text-emerald-200"
              aria-label="Agent hold status"
            >
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-emerald-400" aria-hidden />
              Agent waiting live · {Math.ceil(holdMs / 1000)}s
            </span>
          ) : (
            <span
              className="inline-flex w-fit items-center gap-1.5 rounded-full border border-border bg-surface-2 px-2.5 py-0.5 text-xs text-muted"
              aria-label="Agent hold status"
            >
              Ticket mode · agent will retry
            </span>
          )
        )}
        <div className="flex flex-col gap-1">
          <p className="text-xs uppercase tracking-wider text-muted">Capability</p>
          <code className="break-all font-mono text-lg font-semibold text-amber-200">{a.capability}</code>
        </div>
        <dl className="grid grid-cols-2 gap-3 text-sm">
          <div>
            <dt className="text-xs text-muted">Agent</dt>
            <dd className="flex items-center gap-1 font-mono"><Bot className="h-3.5 w-3.5 text-muted" />{a.agent_slug}</dd>
          </div>
          <div>
            <dt className="text-xs text-muted">Target</dt>
            <dd className="font-mono">{a.vault_slug}/{a.service_slug}</dd>
          </div>
          <div>
            <dt className="text-xs text-muted">Requested</dt>
            <dd className="flex items-center gap-1"><Clock className="h-3.5 w-3.5 text-muted" />{formatTime(a.created_at)}</dd>
          </div>
          <div>
            <dt className="text-xs text-muted">Call hash (SHA-512)</dt>
            <dd className="flex items-center gap-1 font-mono text-xs" title={a.call_hash_hex}>
              <Hash className="h-3.5 w-3.5 text-muted" />{truncateHash(a.call_hash_hex, 10, 6)}
            </dd>
          </div>
        </dl>
        <div className="flex flex-col gap-1.5">
          <p className="text-xs text-muted">Arguments (scrubbed)</p>
          <JsonBlock value={a.sanitized_args} label="Sanitized arguments" />
        </div>

        {actionable && needsUnlock && (
          <div className="flex flex-col gap-2 rounded-lg border border-rose-500/40 bg-rose-500/5 p-3">
            <p className="flex items-center gap-2 text-sm font-medium text-rose-200">
              <Lock className="h-4 w-4" /> Vault “{a.vault_slug}” is locked
            </p>
            <Field label={passwordLabel}>
              {(id) => (
                <Input id={id} type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
              )}
            </Field>
          </div>
        )}

        {error && <Alert tone="danger">{error}</Alert>}
        {result && (
          <Alert tone={result.approval.status === "denied" ? "warning" : "success"} title={`Decision recorded: ${result.approval.status}`}>
            {result.vault_unlocked && <span className="block">Vault unlocked.</span>}
            {result.lease_id && (
              <span className="inline-flex items-center gap-2">
                Lease <code className="font-mono">{truncateHash(result.lease_id, 8, 4)}</code>
                <CopyButton value={result.lease_id} label="Copy" />
              </span>
            )}
          </Alert>
        )}
      </CardContent>
      {actionable && !result && (
        <CardFooter className="grid grid-cols-2 gap-2 sm:flex">
          <Button variant="success" size="lg" className="col-span-2 sm:col-span-1" loading={busy === "approve_once"} disabled={!!busy} onClick={() => decide("approve_once")}>
            <Check className="h-4 w-4" /> {approveVerb} Once
          </Button>
          {LEASE_OPTIONS.map((o) => (
            <Button key={o.seconds} variant="secondary" size="lg" loading={busy === `approve_lease:${o.seconds}`} disabled={!!busy} onClick={() => decide("approve_lease", o.seconds)}>
              Lease {o.label}
            </Button>
          ))}
          <Button variant="outline" size="lg" loading={busy === "promote_allow"} disabled={!!busy} onClick={() => decide("promote_allow")}>
            <ArrowUpCircle className="h-4 w-4" /> Promote to Allow
          </Button>
          <Button variant="danger" size="lg" className="sm:ml-auto" loading={busy === "deny"} disabled={!!busy} onClick={() => decide("deny")}>
            <X className="h-4 w-4" /> Deny
          </Button>
        </CardFooter>
      )}
    </Card>
  );
}
