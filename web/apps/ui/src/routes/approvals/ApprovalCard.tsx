import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { Link, useInRouterContext } from "react-router-dom";
import { ArrowUpRight, Check, ChevronDown, ChevronUp, Fingerprint, Hash, Lock, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input, Field } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { CopyButton } from "@/components/CopyButton";
import { useApi } from "@/app/ApiContext";
import { plainLabel } from "@/lib/argsInspect";
import { cn } from "@/lib/cn";
import { useExpired, useNearViewport, useNow } from "@/lib/hooks";
import { createRequestQueue } from "@/lib/requestQueue";
import { errorMessage } from "@/lib/api";
import { formatDuration, formatShortTime, formatTime, truncateHash } from "@/lib/format";
import { describeWebAuthnError, getPasskeyAssertion, isWebAuthnCancel } from "@/lib/webauthn";
import type { ApprovalRequestDto, DecideRequest, DecideResponse, Decision } from "@/lib/types";
import { ApprovalArgsView, ArgsBoundary, StringValue } from "./ApprovalArgsView";
import { listedState, readArgs, reconcile, withoutArgs, type Loaded } from "./exactArgs";

/** Shared by all cards, so that multiple mounts do not ask for everything at once. */
const enqueueDetail = createRequestQueue(4);

const MOBILE_QUERY = "(max-width: 767px)";

function useIsMobile(): boolean {
  const [mobile, setMobile] = useState(() =>
    typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? window.matchMedia(MOBILE_QUERY).matches
      : false,
  );
  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mql = window.matchMedia(MOBILE_QUERY);
    const onChange = (e: MediaQueryListEvent) => setMobile(e.matches);
    setMobile(mql.matches);
    mql.addEventListener("change", onChange);
    return () => mql.removeEventListener("change", onChange);
  }, []);
  return mobile;
}

export const LEASE_OPTIONS = [
  { label: "15m", seconds: 900 },
  { label: "1h", seconds: 3600 },
] as const;

export type DecisionReceiptInfo = {
  decision: Decision;
  leaseTtlSeconds?: number;
};

const statusTone = { pending: "ask", approved: "allow", consumed: "allow", denied: "deny", expired: "neutral" } as const;

export function hasOngoingScope(r: DecideResponse, info?: DecisionReceiptInfo): boolean {
  const scope = r.approval.decision_scope;
  if (scope === "lease" || scope === "promote_allow") return true;
  if (scope === "once") return false;
  return info?.decision === "approve_lease" || info?.decision === "promote_allow";
}

export function describeDecision(r: DecideResponse, info?: DecisionReceiptInfo): string {
  if (r.approval.status === "denied" || info?.decision === "deny") return "Denied";
  const scope = r.approval.decision_scope;
  if (scope === "promote_allow" || (!scope && info?.decision === "promote_allow")) {
    return "Approved and promoted to Allow";
  }
  if (scope === "lease" || (!scope && info?.decision === "approve_lease")) {
    const opt = LEASE_OPTIONS.find((o) => o.seconds === info?.leaseTtlSeconds);
    return opt ? `Approved with ${opt.label} Lease` : "Approved with timed Lease";
  }
  return "Approved once";
}

/** Formats the snapshotted AgentToken attribution badge (label, or `prefix…` when unlabeled). */
export function agentTokenBadge(
  a: Pick<ApprovalRequestDto, "agent_token_id" | "agent_token_prefix" | "agent_token_label">,
): { display: string; title: string } | null {
  const rawLabel = a.agent_token_label?.trim() ?? "";
  const rawPrefix = a.agent_token_prefix?.trim() ?? "";
  const rawId = a.agent_token_id?.trim() ?? "";
  if (!rawLabel && !rawPrefix && !rawId) return null;
  const label = rawLabel ? plainLabel(rawLabel, 64) : "";
  const prefix = rawPrefix ? plainLabel(rawPrefix, 24) : "";
  const display = label || (prefix ? `${prefix}…` : truncateHash(rawId, 6, 4));
  const parts = ["Agent token"];
  if (label) parts.push(label);
  if (prefix) parts.push(`${prefix}…`);
  if (rawId) parts.push(`(${plainLabel(rawId, 64)})`);
  return { display, title: parts.join(" · ") };
}

/**
 * Editorial JIT Approval warrant. When the target Vault is locked, an inline `<form>`
 * lets the User Unlock & Approve in one step (the server unlocks, then decides).
 * Permanent policy promotion (`promote_allow`) is always gated behind `<ConfirmDialog>`.
 */
export function ApprovalCard({
  approval,
  onDecided,
  onExpired,
  sharedVault = false,
  variant = "plate",
  focusedSheet = false,
  detailHref,
  suppressReceipt = false,
  eager = false,
}: {
  approval: ApprovalRequestDto;
  onDecided?: (r: DecideResponse, info: DecisionReceiptInfo) => void;
  /** Called once the request expired, when its exact arguments must be dropped everywhere. */
  onExpired?: (id: string) => void;
  /** Shared Vault: any member may unlock with their own account password (ADR-0006). */
  sharedVault?: boolean;
  /** `"embedded"` omits the outer `.plate` frame when seated inside the Inbox single-focus shell. */
  variant?: "plate" | "embedded";
  /** Full-height mobile sheet on `/approve/:id`: body scrolls internally while the decision bar stays docked. */
  focusedSheet?: boolean;
  /** Optional link to the standalone `/approve/:id` page when rendered inside the Inbox. */
  detailHref?: string;
  /** Suppresses the inline decision receipt when the parent Inbox displays a dismissible banner. */
  suppressReceipt?: boolean;
  /** Load exact arguments immediately without waiting for viewport intersection (single-focus Inbox). */
  eager?: boolean;
}) {
  const api = useApi();
  const inRouter = useInRouterContext();
  const isMobile = useIsMobile();
  const now = useNow();
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ response: DecideResponse; info: DecisionReceiptInfo } | null>(null);
  const [hashOpen, setHashOpen] = useState(false);
  const [moreOpen, setMoreOpen] = useState(false);
  const [promoteOpen, setPromoteOpen] = useState(false);
  const [hasMoreBelow, setHasMoreBelow] = useState(false);
  const bodyRef = useRef<HTMLDivElement | null>(null);
  const passwordInputRef = useRef<HTMLInputElement | null>(null);
  const errorRef = useRef<HTMLDivElement | null>(null);
  const moreBtnRef = useRef<HTMLButtonElement | null>(null);
  const moreMenuRef = useRef<HTMLDivElement | null>(null);
  const moreMenuId = useId();

  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [displayFailed, setDisplayFailed] = useState(false);
  const [argsFolded, setArgsFolded] = useState(false);
  /** The form of the request in which its Vault was locked before it was unlocked here. */
  const [unlockedIn, setUnlockedIn] = useState<ApprovalRequestDto | null>(null);
  const [card, near] = useNearViewport<HTMLElement>();

  // What the server said last, and what else it said about this request before.
  const merged = useMemo(() => {
    if (result) return result.response.approval;
    return loaded ? reconcile(approval, loaded) : approval;
  }, [approval, loaded, result]);
  const latest = merged ?? withoutArgs(approval);
  const expired = useExpired(latest.expires_at);
  const a = useMemo(() => (expired ? withoutArgs(latest) : latest), [latest, expired]);
  const read = useMemo(() => readArgs(a), [a]);
  // An answer about another call is of no use, nor is a complete one that still leaves it out.
  const args =
    !expired && (!merged || (read.status === "omitted" && loaded)) ? ({ status: "invalid" } as const) : read;

  const shouldLoad = (eager || near) && !expired && !loaded && !result && (args.status === "omitted" || attempt > 0);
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
    setMoreOpen(false);
    setPromoteOpen(false);
    setResult((r) => r && { ...r, response: { ...r.response, approval: withoutArgs(r.response.approval) } });
    onExpired?.(approval.id);
    // Once, whatever the identity of `onExpired`.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [expired, approval.id]);

  const actionable = a.status === "pending" && !expired;
  const approvalMode = a.approval_mode ?? "any";
  const allowBroaderScope = approvalMode === "any";
  const requiresPasskeyProof = approvalMode === "once_passkey";
  const needsUnlock = a.vault_locked && unlockedIn !== approval;
  const lockedByHand = needsUnlock && a.vault_lock_policy === "auto_unlock";
  const needsPassword = needsUnlock && !lockedByHand;
  /** Nobody can approve what they were not shown or while any exact argument remains folded. */
  const reviewable = args.status === "exact" && !displayFailed;
  const cannotApprove = !!busy || !reviewable || lockedByHand || argsFolded;

  const closeMore = useCallback((restoreFocus = false) => {
    setMoreOpen(false);
    if (restoreFocus) moreBtnRef.current?.focus();
  }, []);

  useEffect(() => {
    if (!isMobile || !actionable || result || cannotApprove || !allowBroaderScope) setMoreOpen(false);
  }, [isMobile, actionable, result, cannotApprove, allowBroaderScope]);

  useEffect(() => {
    if (!moreOpen) return;
    const menu = moreMenuRef.current;
    const items = menu ? Array.from(menu.querySelectorAll<HTMLButtonElement>('[role="menuitem"]:not([disabled])')) : [];
    items[0]?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        closeMore(true);
        return;
      }
      if (e.key === "Tab") {
        setMoreOpen(false);
        return;
      }
      if (!items.length) return;
      const idx = items.indexOf(document.activeElement as HTMLButtonElement);
      if (e.key === "ArrowDown") {
        e.preventDefault();
        items[(idx + 1 + items.length) % items.length]?.focus();
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        items[(idx - 1 + items.length) % items.length]?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [moreOpen, closeMore]);

  useEffect(() => {
    if (!focusedSheet) {
      setHasMoreBelow(false);
      return;
    }
    const el = bodyRef.current;
    if (!el) return;
    const check = () => {
      setHasMoreBelow(el.scrollHeight - el.clientHeight - el.scrollTop > 4);
    };
    check();
    el.addEventListener("scroll", check, { passive: true });
    const ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(check) : null;
    ro?.observe(el);
    const mo = typeof MutationObserver !== "undefined" ? new MutationObserver(check) : null;
    mo?.observe(el, { childList: true, subtree: true, characterData: true });
    window.addEventListener("resize", check);
    return () => {
      el.removeEventListener("scroll", check);
      ro?.disconnect();
      mo?.disconnect();
      window.removeEventListener("resize", check);
    };
  }, [focusedSheet, a.id, args.status]);
  const remainingMs = a.expires_at - now;
  const holdMs = a.hold_until ? a.hold_until - now : 0;
  const passwordLabel = sharedVault
    ? "Vault master password or your User password"
    : "User password (or Vault master password)";

  const checkPassword = () => {
    if (needsPassword && !password) {
      setError(
        sharedVault
          ? "Enter the Vault master password or your User password to unlock and approve."
          : "Enter your User password (or the Vault master password) to unlock and approve.",
      );
      passwordInputRef.current?.scrollIntoView?.({ block: "nearest" });
      passwordInputRef.current?.focus();
      return false;
    }
    return true;
  };

  useEffect(() => {
    if (error && focusedSheet) {
      errorRef.current?.scrollIntoView?.({ block: "nearest" });
    }
  }, [error, focusedSheet]);

  const decide = async (decision: Decision, lease_ttl_seconds?: number, throwOnError = false) => {
    const key = lease_ttl_seconds ? `${decision}:${lease_ttl_seconds}` : decision;
    if (decision !== "deny" && !checkPassword()) return;
    setBusy(key);
    setError(null);
    try {
      if (decision === "approve_once" && requiresPasskeyProof) {
        const start = await api.passkeyApproveStart(a.id);
        const credential = await getPasskeyAssertion(start.publicKey);
        const r = await api.passkeyApproveFinish(a.id, {
          challenge_id: start.challenge_id,
          credential,
          ...(needsPassword ? { vault_master_password: password } : {}),
        });
        const info: DecisionReceiptInfo = { decision };
        setPassword("");
        setResult({ response: r, info });
        onDecided?.(r, info);
        return;
      }
      const body: DecideRequest = { decision };
      if (lease_ttl_seconds) body.lease_ttl_seconds = lease_ttl_seconds;
      if (decision !== "deny" && needsPassword) body.vault_master_password = password;
      const r = await api.decideApproval(a.id, body);
      const info: DecisionReceiptInfo = { decision, leaseTtlSeconds: lease_ttl_seconds };
      setPassword("");
      setResult({ response: r, info });
      onDecided?.(r, info);
    } catch (e) {
      setUnlockedIn(null);
      if (isWebAuthnCancel(e)) return;
      if (throwOnError) throw e;
      setError(describeWebAuthnError(e, "verify") ?? errorMessage(e));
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

  const openPromote = () => {
    if (cannotApprove) return;
    if (!checkPassword()) return;
    setError(null);
    setPromoteOpen(true);
  };

  const approveVerb = needsPassword ? "Unlock & Approve" : "Approve";
  const displayStatus = expired && a.status === "pending" ? "expired" : a.status;
  const tokenBadge = useMemo(() => agentTokenBadge(a), [a]);
  // Avoid nesting StringValue's fold controls inside a Link for unusually long or multi-line capability names.
  const linkTitle = Boolean(detailHref && inRouter && a.capability.length <= 300 && !/[\r\n]/.test(a.capability));
  const grantHref = `/grants?agent_id=${encodeURIComponent(a.agent_id)}&service_id=${encodeURIComponent(a.service_id)}`;
  const showManageLink = Boolean(result && hasOngoingScope(result.response, result.info));

  return (
    <article
      ref={card}
      aria-label={`Approval request ${plainLabel(a.capability)}`}
      className={cn(
        variant === "plate" ? "plate" : "flex min-w-0 flex-col bg-surface",
        focusedSheet && "flex min-h-0 flex-1 flex-col md:flex-none",
      )}
    >
      <div
        ref={bodyRef}
        className={cn(
          "flex flex-col gap-2.5 p-3.5 sm:gap-5 sm:p-6",
          focusedSheet && "min-h-0 flex-1 overflow-y-auto overscroll-y-contain md:flex-none md:overflow-visible",
        )}
      >
        {/* Editorial header — mirrors Vaults & Services */}
        <div className="flex flex-col gap-1">
          {displayStatus !== "pending" && (
            <div className="mb-0.5">
              <Badge tone={statusTone[displayStatus]}>
                {displayStatus.charAt(0).toUpperCase() + displayStatus.slice(1)}
              </Badge>
            </div>
          )}
          <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-0.5">
            <h2 className="min-w-0 break-all font-display text-[22px] font-normal leading-tight text-fg sm:text-[30px]">
              {linkTitle && detailHref ? (
                <Link
                  to={detailHref}
                  title="Open standalone Approval Request page"
                  className="group inline-flex min-h-11 max-w-full items-center gap-1.5 rounded-sm text-fg decoration-border-strong underline-offset-4 hover:text-accent hover:underline md:min-h-0"
                >
                  <span className="min-w-0">
                    <StringValue key={a.capability} text={a.capability} unfolded singleLine />
                  </span>
                  <ArrowUpRight
                    className="h-4 w-4 shrink-0 text-muted transition-colors group-hover:text-accent sm:h-5 sm:w-5"
                    aria-hidden
                  />
                </Link>
              ) : (
                <StringValue key={a.capability} text={a.capability} unfolded singleLine />
              )}
            </h2>
            <div className="flex shrink-0 items-center gap-1">
              {detailHref && inRouter && !linkTitle && (
                <Link
                  to={detailHref}
                  aria-label="Open standalone Approval Request page"
                  title="Open standalone Approval Request page"
                  className="inline-flex h-11 w-11 items-center justify-center rounded-sm text-muted transition-colors hover:bg-surface-2 hover:text-fg md:h-8 md:w-8"
                >
                  <ArrowUpRight className="h-4 w-4 shrink-0" aria-hidden />
                </Link>
              )}
              <Button
                size="sm"
                variant="ghost"
                aria-expanded={hashOpen}
                aria-label="Call hash (SHA-512)"
                onClick={() => setHashOpen((open) => !open)}
                className="min-h-11 w-fit shrink-0 gap-1 px-1.5 text-xs text-muted hover:text-fg sm:px-3 md:min-h-8"
              >
                <Hash className="h-3.5 w-3.5 shrink-0" aria-hidden />
                <span className="font-mono">{truncateHash(a.call_hash_hex, 8, 4)}</span>
                <ChevronDown className={cn("h-3.5 w-3.5 shrink-0 transition-transform", hashOpen && "rotate-180")} aria-hidden />
              </Button>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12.5px] text-muted sm:text-[13px]">
              <span className="break-all font-mono text-xs text-fg" title="Agent">
                {a.agent_slug}
              </span>
              {tokenBadge && (
                <Badge
                  tone="info"
                  title={tokenBadge.title}
                  aria-label={`Agent token ${tokenBadge.display}`}
                  className="max-w-full min-w-0 whitespace-normal break-all border border-border/80 font-mono text-[11.5px] [overflow-wrap:anywhere]"
                >
                  {tokenBadge.display}
                </Badge>
              )}
              <span aria-hidden className="text-border-strong">
                →
              </span>
              <span className="break-all font-mono text-xs text-fg" title="Service">
                {a.vault_slug}/{a.service_slug}
              </span>
              <span aria-hidden className="text-border-strong">
                ·
              </span>
              <time dateTime={new Date(a.created_at).toISOString()} title={formatTime(a.created_at)} className="tabular-nums">
                {formatShortTime(a.created_at, now)}
              </time>
              {approvalMode !== "any" && (
                <>
                  <span aria-hidden className="text-border-strong">
                    ·
                  </span>
                  <Badge tone="ask">
                    {requiresPasskeyProof ? "Passkey proof required" : "Once only"}
                  </Badge>
                </>
              )}
              {actionable && !result && (
                <>
                  <span aria-hidden className="text-border-strong">
                    ·
                  </span>
                  {holdMs > 0 ? (
                    <span
                      aria-label="Agent hold status"
                      className={cn(
                        "inline-flex items-center gap-1.5 font-medium tabular-nums",
                        holdMs <= 15_000 ? "text-ask-ink" : "text-allow-ink",
                      )}
                    >
                      <span
                        className={cn(
                          "h-1.5 w-1.5 rounded-full",
                          holdMs <= 15_000 ? "bg-ask" : "bg-allow motion-safe:animate-pulse",
                        )}
                        aria-hidden
                      />
                      Live wait · {formatDuration(holdMs, "ceil")}
                    </span>
                  ) : (
                    <span
                      aria-label="Agent hold status"
                      title="The live hold ended. Approve before expiry so the Agent can retry with this decision."
                    >
                      Waiting for retry<span className="sr-only sm:not-sr-only"> · approve before expiry</span>
                    </span>
                  )}
                  <span aria-hidden className="text-border-strong">
                    ·
                  </span>
                  <span
                    role="timer"
                    aria-label="Time remaining"
                    className={cn(
                      "font-mono text-xs tabular-nums",
                      remainingMs < 60_000 ? "font-medium text-deny-ink" : "text-muted",
                    )}
                  >
                    Expires in {formatDuration(remainingMs, "floor")}
                  </span>
                </>
              )}
          </div>
        </div>

        {hashOpen && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-sm border border-border bg-bg px-3.5 py-2.5 text-xs">
            <div className="min-w-0 flex-1">
              <p className="font-medium text-fg">Call hash (SHA-512)</p>
              <p className="mt-0.5 text-muted">
                Binds your decision to these exact canonical arguments. Altered arguments are rejected by MAST.
              </p>
              <code className="mt-1.5 block break-all font-mono text-[11.5px] text-fg">{a.call_hash_hex}</code>
            </div>
            <CopyButton value={a.call_hash_hex} label="Copy hash" variant="ghost" className="shrink-0" />
          </div>
        )}

        <ArgsBoundary key={`${a.id}:${attempt}`} onError={() => setDisplayFailed(true)}>
          <ApprovalArgsView
            args={args}
            summary={a.sanitized_args}
            actionable={actionable}
            loadError={loadError}
            onReload={reload}
            onFoldedChange={setArgsFolded}
          />
        </ArgsBoundary>

        {actionable && lockedByHand && (
          <div className="flex flex-wrap items-center gap-3 rounded-sm border border-ask/45 bg-ask/10 p-3.5">
            <p className="flex min-w-0 flex-1 items-center gap-2 text-sm font-medium text-ask-ink">
              <Lock className="h-4 w-4 shrink-0" aria-hidden />
              <span className="min-w-0 [overflow-wrap:anywhere]">
                Vault “{a.vault_slug}” was locked by hand. Unlock it to approve.
              </span>
            </p>
            <Button className="min-h-11 md:min-h-0" loading={busy === "unlock"} disabled={!!busy} onClick={unlock}>
              Unlock Vault
            </Button>
          </div>
        )}

        {actionable && needsPassword && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (!cannotApprove) void decide("approve_once");
            }}
            className="flex flex-col gap-2.5 rounded-sm border border-ask/45 bg-ask/10 p-3.5"
          >
            <p className="flex min-w-0 items-center gap-2 text-sm font-medium text-ask-ink">
              <Lock className="h-4 w-4 shrink-0" aria-hidden />
              <span className="min-w-0 [overflow-wrap:anywhere]">Vault “{a.vault_slug}” is locked</span>
            </p>
            <Field label={passwordLabel}>
              {(id) => (
                <Input
                  ref={passwordInputRef}
                  id={id}
                  type="password"
                  autoComplete="current-password"
                  className="min-h-11 md:min-h-0"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              )}
            </Field>
          </form>
        )}

        {error && (
          <div ref={errorRef}>
            <Alert tone="danger">{error}</Alert>
          </div>
        )}

        {result && !suppressReceipt && (
          <Alert
            tone={result.response.approval.status === "denied" ? "warning" : "success"}
            title={describeDecision(result.response, result.info)}
          >
            {result.response.vault_unlocked && <span className="block">Vault unlocked.</span>}
            {showManageLink && inRouter && (
              <Link
                to={grantHref}
                className="mt-1 inline-flex min-h-11 items-center text-xs font-medium underline underline-offset-4 hover:opacity-80 md:min-h-6"
              >
                Manage Grant / Revoke →
              </Link>
            )}
          </Alert>
        )}
      </div>

      {/* Decision bar: compact 3-button row with upward More menu on mobile; flat 5-button row on desktop */}
      {actionable && !result && (
        <div
          className={cn(
            "relative shrink-0 border-t border-border bg-surface/95 px-2.5 py-2.5 transition-[box-shadow,border-color] sm:px-6 sm:py-3.5 md:backdrop-blur-xs",
            variant === "embedded" && "md:sticky md:bottom-0 md:z-10",
            focusedSheet && hasMoreBelow && "border-border-strong shadow-[0_-8px_16px_-10px_rgb(23_25_27/0.35)] md:border-border md:shadow-none",
            moreOpen && "z-40",
          )}
        >
          {isMobile ? (
            <>
              {allowBroaderScope && moreOpen && (
                <>
                  <div
                    className="fixed inset-0 z-40 bg-scrim/40"
                    aria-hidden="true"
                    onClick={() => closeMore(true)}
                  />
                  <div
                    ref={moreMenuRef}
                    id={moreMenuId}
                    role="menu"
                    aria-label="More approval options"
                    className="absolute inset-x-2.5 bottom-[calc(100%+0.5rem)] z-50 flex flex-col gap-0.5 rounded-sm border border-border-strong bg-surface p-1.5 shadow-lg"
                  >
                    <div className="border-b border-border/60 px-2.5 pb-1.5 pt-1 text-[11px] font-medium uppercase tracking-[0.08em] text-muted">
                      Broader approval scope
                    </div>
                    {LEASE_OPTIONS.map((o) => (
                      <button
                        key={o.seconds}
                        type="button"
                        role="menuitem"
                        disabled={cannotApprove}
                        onClick={() => {
                          setMoreOpen(false);
                          void decide("approve_lease", o.seconds);
                        }}
                        className="flex min-h-11 w-full flex-col items-start justify-center rounded-sm px-2.5 py-2 text-left transition-colors hover:bg-surface-2 focus-visible:bg-surface-2 disabled:opacity-50"
                      >
                        <span className="text-sm font-medium text-fg">Lease {o.label}</span>
                        <span className="text-xs text-muted">
                          Approve now and auto-approve this capability for {o.label === "15m" ? "15 minutes" : "1 hour"}
                        </span>
                      </button>
                    ))}
                    <div className="my-0.5 border-t border-border/60" role="separator" />
                    <button
                      type="button"
                      role="menuitem"
                      disabled={cannotApprove}
                      onClick={() => {
                        setMoreOpen(false);
                        openPromote();
                      }}
                      className="flex min-h-11 w-full flex-col items-start justify-center rounded-sm px-2.5 py-2 text-left transition-colors hover:bg-surface-2 focus-visible:bg-surface-2 disabled:opacity-50"
                    >
                      <span className="text-sm font-medium text-ask-ink">Promote to Allow…</span>
                      <span className="text-xs text-muted">
                        Permanently change the Policy Rule to allow (confirms first)
                      </span>
                    </button>
                  </div>
                </>
              )}
              <div className={cn("relative flex items-center gap-1.5 sm:gap-2", moreOpen && "z-50")}>
                <Button
                  variant="danger"
                  size="md"
                  className="min-h-11 min-w-0 flex-1 gap-1.5 px-2.5 text-[13px] sm:text-sm"
                  loading={busy === "deny"}
                  disabled={!!busy}
                  onClick={() => {
                    setMoreOpen(false);
                    void decide("deny");
                  }}
                >
                  <X className="h-4 w-4 shrink-0" aria-hidden /> Deny
                </Button>
                {allowBroaderScope && (
                  <Button
                    ref={moreBtnRef}
                    variant="secondary"
                    size="md"
                    className={cn(
                      "min-h-11 shrink-0 gap-1 px-2.5 text-[13px] sm:text-sm",
                      moreOpen && "border-accent bg-accent text-accent-fg hover:bg-accent/90 hover:text-accent-fg",
                    )}
                    aria-haspopup="menu"
                    aria-expanded={moreOpen}
                    aria-controls={moreOpen ? moreMenuId : undefined}
                    loading={busy?.startsWith("approve_lease:") ?? false}
                    disabled={cannotApprove}
                    onClick={() => setMoreOpen((open) => !open)}
                  >
                    More
                    <ChevronUp className={cn("h-3.5 w-3.5 shrink-0 transition-transform", moreOpen && "rotate-180")} aria-hidden />
                  </Button>
                )}
                <Button
                  variant="success"
                  size="md"
                  className="min-h-11 min-w-fit flex-1 gap-1.5 px-2.5 text-[13px] sm:text-sm"
                  loading={busy === "approve_once"}
                  disabled={cannotApprove}
                  onClick={() => {
                    setMoreOpen(false);
                    void decide("approve_once");
                  }}
                >
                  {requiresPasskeyProof ? (
                    <Fingerprint className="h-4 w-4 shrink-0" aria-hidden />
                  ) : (
                    <Check className="h-4 w-4 shrink-0" aria-hidden />
                  )}{" "}
                  {requiresPasskeyProof
                    ? needsPassword
                      ? "Unlock & Passkey"
                      : "Approve with Passkey"
                    : needsPassword
                      ? "Unlock & Approve"
                      : "Approve Once"}
                </Button>
              </div>
            </>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="success"
                size="md"
                loading={busy === "approve_once"}
                disabled={cannotApprove}
                onClick={() => decide("approve_once")}
              >
                {requiresPasskeyProof ? (
                  <Fingerprint className="h-4 w-4 shrink-0" aria-hidden />
                ) : (
                  <Check className="h-4 w-4 shrink-0" aria-hidden />
                )}{" "}
                {requiresPasskeyProof ? `${approveVerb} with Passkey` : `${approveVerb} Once`}
              </Button>
              {allowBroaderScope &&
                LEASE_OPTIONS.map((o) => (
                  <Button
                    key={o.seconds}
                    variant="secondary"
                    size="md"
                    title={`Approve this call and auto-approve future calls to this capability for ${o.label}`}
                    loading={busy === `approve_lease:${o.seconds}`}
                    disabled={cannotApprove}
                    onClick={() => decide("approve_lease", o.seconds)}
                  >
                    Lease {o.label}
                  </Button>
                ))}
              {allowBroaderScope && (
                <Button
                  variant="ghost"
                  size="md"
                  className="text-muted hover:text-fg"
                  loading={busy === "promote_allow"}
                  disabled={cannotApprove}
                  onClick={openPromote}
                >
                  Promote to Allow…
                </Button>
              )}
              <Button
                variant="danger"
                size="md"
                className="ml-auto"
                loading={busy === "deny"}
                disabled={!!busy}
                onClick={() => decide("deny")}
              >
                <X className="h-4 w-4 shrink-0" aria-hidden /> Deny
              </Button>
            </div>
          )}
        </div>
      )}

      {allowBroaderScope && (
        <ConfirmDialog
          open={promoteOpen}
          title="Promote to Allow?"
          confirmLabel={needsPassword ? "Unlock, Approve & Promote" : "Approve & Promote"}
          onClose={() => setPromoteOpen(false)}
          onConfirm={async () => {
            await decide("promote_allow", undefined, true);
          }}
        >
          <p className="text-muted">
            Approves this request and permanently changes the Policy Rule for{" "}
            <code className="break-all font-mono text-xs text-fg">{plainLabel(a.capability)}</code> on{" "}
            <code className="font-mono text-xs text-fg">
              {a.vault_slug}/{a.service_slug}
            </code>{" "}
            to <strong className="text-fg">allow</strong>.
          </p>
          <Alert tone="warning">
            Future calls from <strong className="font-mono">{a.agent_slug}</strong> to this capability will run without asking,
            with any arguments. For a temporary burst, prefer <strong>Lease 15m</strong> or <strong>Lease 1h</strong>.
          </Alert>
        </ConfirmDialog>
      )}
    </article>
  );
}
