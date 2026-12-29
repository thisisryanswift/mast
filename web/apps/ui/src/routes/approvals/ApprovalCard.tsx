import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ArrowUpCircle, Bot, Check, Clock, Hash, Lock, Timer, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardFooter } from "@/components/ui/card";
import { Input, Field } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { CopyButton } from "@/components/CopyButton";
import { useApi } from "@/app/ApiContext";
import { plainLabel } from "@/lib/argsInspect";
import { useExpired, useNearViewport, useNow } from "@/lib/hooks";
import { createRequestQueue } from "@/lib/requestQueue";
import { errorMessage } from "@/lib/api";
import { countdown, formatTime, truncateHash } from "@/lib/format";
import type { ApprovalRequestDto, DecideRequest, DecideResponse, Decision } from "@/lib/types";
import { ApprovalArgsView, ArgsBoundary, StringValue } from "./ApprovalArgsView";
import { listedState, readArgs, reconcile, withoutArgs, type Loaded } from "./exactArgs";

/** Shared by all cards, so that a long Inbox does not ask for everything at once. */
const enqueueDetail = createRequestQueue(4);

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
  onExpired,
  sharedVault = false,
}: {
  approval: ApprovalRequestDto;
  onDecided?: (r: DecideResponse) => void;
  /** Called once the request expired, when its exact arguments must be dropped everywhere. */
  onExpired?: (id: string) => void;
  /** Shared Vault: any member may unlock with their own account password (ADR-0006). */
  sharedVault?: boolean;
}) {
  const api = useApi();
  const now = useNow();
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DecideResponse | null>(null);

  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [displayFailed, setDisplayFailed] = useState(false);
  /** The form of the request in which its Vault was locked before it was unlocked here. */
  const [unlockedIn, setUnlockedIn] = useState<ApprovalRequestDto | null>(null);
  const [card, near] = useNearViewport<HTMLDivElement>();

  // What the server said last, and what else it said about this request before.
  const merged = useMemo(() => {
    if (result) return result.approval;
    return loaded ? reconcile(approval, loaded) : approval;
  }, [approval, loaded, result]);
  const latest = merged ?? withoutArgs(approval);
  const expired = useExpired(latest.expires_at);
  const a = useMemo(() => (expired ? withoutArgs(latest) : latest), [latest, expired]);
  const read = useMemo(() => readArgs(a), [a]);
  // An answer about another call is of no use, nor is a complete one that still leaves it out.
  const args =
    !expired && (!merged || (read.status === "omitted" && loaded)) ? ({ status: "invalid" } as const) : read;

  const shouldLoad = near && !expired && !loaded && !result && (args.status === "omitted" || attempt > 0);
  const listed = useRef(approval);
  listed.current = approval;
  // An answer to a question from before any of this changed says nothing about now: ask again.
  const state = listedState(approval);
  useEffect(() => {
    if (!shouldLoad) return;
    const abort = new AbortController();
    setLoadError(null);
    enqueueDetail((signal) => api.getApproval(approval.id, signal), abort.signal).then(
      (r) => {
        if (!abort.signal.aborted && listedState(listed.current) === state) {
          setLoaded({ approval: r.approval, basis: listed.current });
        }
      },
      (e: unknown) => {
        if (!abort.signal.aborted) setLoadError(errorMessage(e));
      },
    );
    return () => abort.abort();
  }, [api, approval.id, state, shouldLoad, attempt]);

  useEffect(() => {
    if (!expired) return;
    setLoaded(null);
    setResult((r) => r && { ...r, approval: withoutArgs(r.approval) });
    onExpired?.(approval.id);
    // Once, whatever the identity of `onExpired`.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [expired, approval.id]);

  const actionable = a.status === "pending" && !expired;
  const needsUnlock = a.vault_locked && unlockedIn !== approval;
  const lockedByHand = needsUnlock && a.vault_lock_policy === "auto_unlock";
  const needsPassword = needsUnlock && !lockedByHand;
  /** Nobody can approve what they were not shown. */
  const reviewable = args.status === "exact" && !displayFailed;
  const cannotApprove = !!busy || !reviewable || lockedByHand;
  const remainingMs = a.expires_at - now;
  const holdMs = a.hold_until ? a.hold_until - now : 0;
  const passwordLabel = sharedVault ? "Vault master password or your account password" : "Vault master password";

  const decide = async (decision: Decision, lease_ttl_seconds?: number) => {
    const key = lease_ttl_seconds ? `${decision}:${lease_ttl_seconds}` : decision;
    if (decision !== "deny" && needsPassword && !password) {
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
      if (decision !== "deny" && needsPassword) body.vault_master_password = password;
      const r = await api.decideApproval(a.id, body);
      setPassword("");
      setResult(r);
      onDecided?.(r);
    } catch (e) {
      setError(errorMessage(e));
      setUnlockedIn(null);
    } finally {
      setBusy(null);
    }
  };

  const unlock = async () => {
    setBusy("unlock");
    setError(null);
    try {
      await api.unlockVault(a.vault_id);
      setUnlockedIn(listed.current);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(null);
    }
  };

  const reload = useCallback(() => {
    setLoaded(null);
    setLoadError(null);
    setAttempt((n) => n + 1);
  }, []);

  const approveVerb = needsPassword ? "Unlock & Approve" : "Approve";

  return (
    <Card ref={card} variant="plate" aria-label={`Approval request ${plainLabel(a.capability)}`}>
      <div className="flex items-center justify-between gap-2 border-b border-border bg-surface-2/50 px-4 py-2.5">
        <Badge tone={statusTone[a.status]}>{expired && a.status === "pending" ? "expired" : a.status}</Badge>
        {a.status === "pending" && (
          <span
            className={`inline-flex items-center gap-1 font-mono text-sm tabular-nums ${remainingMs < 60_000 ? "text-deny-ink" : "text-ask-ink"}`}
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
              className="inline-flex w-fit items-center gap-1.5 rounded-sm border border-allow/40 bg-allow/10 px-2.5 py-0.5 text-xs font-medium tabular-nums text-allow-ink"
              aria-label="Agent hold status"
            >
              <span className="h-1.5 w-1.5 rounded-full motion-safe:animate-pulse bg-allow" aria-hidden />
              Agent waiting live · {Math.ceil(holdMs / 1000)}s
            </span>
          ) : (
            <span
              className="inline-flex w-fit items-center gap-1.5 rounded-sm border border-border bg-surface-2 px-2.5 py-0.5 text-xs text-muted"
              aria-label="Agent hold status"
            >
              Ticket mode · agent will retry
            </span>
          )
        )}
        <div className="flex flex-col gap-1">
          <p className="text-[13px] font-medium text-muted">Capability</p>
          <div className="break-all font-mono text-lg font-medium text-ask-ink">
            <StringValue key={a.capability} text={a.capability} unfolded singleLine />
          </div>
        </div>
        <dl className="grid grid-cols-2 gap-3.5 text-sm">
          <div>
            <dt className="text-[13px] text-muted">Agent</dt>
            <dd className="flex items-center gap-1.5 font-mono"><Bot className="h-3.5 w-3.5 text-muted" />{a.agent_slug}</dd>
          </div>
          <div>
            <dt className="text-[13px] text-muted">Target</dt>
            <dd className="font-mono">{a.vault_slug}/{a.service_slug}</dd>
          </div>
          <div>
            <dt className="text-[13px] text-muted">Requested</dt>
            <dd className="flex items-center gap-1.5"><Clock className="h-3.5 w-3.5 text-muted" />{formatTime(a.created_at)}</dd>
          </div>
          <div>
            <dt className="text-[13px] text-muted">Call hash (SHA-512)</dt>
            <dd className="flex items-center gap-1.5 font-mono text-[13px]" title={a.call_hash_hex}>
              <Hash className="h-3.5 w-3.5 text-muted" />{truncateHash(a.call_hash_hex, 10, 6)}
            </dd>
          </div>
        </dl>
        <ArgsBoundary key={`${a.id}:${attempt}`} onError={() => setDisplayFailed(true)}>
          <ApprovalArgsView
            args={args}
            summary={a.sanitized_args}
            actionable={actionable}
            loadError={loadError}
            onReload={reload}
          />
        </ArgsBoundary>

        {actionable && lockedByHand && (
          <div className="flex flex-wrap items-center gap-2 rounded-sm border border-deny/40 bg-deny/5 p-3">
            <p className="flex min-w-0 flex-1 items-center gap-2 text-sm font-medium text-deny-ink">
              <Lock className="h-4 w-4 shrink-0" /> Vault “{a.vault_slug}” was locked by hand. Unlock it to approve.
            </p>
            <Button loading={busy === "unlock"} disabled={!!busy} onClick={unlock}>
              Unlock Vault
            </Button>
          </div>
        )}

        {actionable && needsPassword && (
          <div className="flex flex-col gap-2 rounded-sm border border-deny/40 bg-deny/5 p-3">
            <p className="flex items-center gap-2 text-sm font-medium text-deny-ink">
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
          <Button variant="success" size="lg" className="col-span-2 sm:col-span-1" loading={busy === "approve_once"} disabled={cannotApprove} onClick={() => decide("approve_once")}>
            <Check className="h-4 w-4" /> {approveVerb} Once
          </Button>
          {LEASE_OPTIONS.map((o) => (
            <Button key={o.seconds} variant="secondary" size="lg" loading={busy === `approve_lease:${o.seconds}`} disabled={cannotApprove} onClick={() => decide("approve_lease", o.seconds)}>
              Lease {o.label}
            </Button>
          ))}
          <Button variant="outline" size="lg" loading={busy === "promote_allow"} disabled={cannotApprove} onClick={() => decide("promote_allow")}>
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
