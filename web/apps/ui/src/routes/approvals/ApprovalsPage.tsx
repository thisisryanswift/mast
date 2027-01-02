import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ChevronLeft, ChevronRight, RefreshCw } from "lucide-react";
import { LoadError, LoadingSkeleton } from "@/components/Loaded";
import { PageHeader, EmptyState } from "@/components/PageHeader";
import { Badge } from "@/components/ui/badge";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { useApi } from "@/app/ApiContext";
import { useApprovals, useOptionalApprovals } from "@/app/ApprovalsContext";
import { plainLabel } from "@/lib/argsInspect";
import { cn } from "@/lib/cn";
import type { ApprovalRequestDto, ApprovalStatus, DecideResponse, DecisionScope } from "@/lib/types";
import { useAction, useNow, useResource } from "@/lib/hooks";
import { formatDuration, formatShortTime, formatTime, relativeTime } from "@/lib/format";
import {
  ApprovalCard,
  agentTokenBadge,
  describeDecision,
  hasOngoingScope,
  type DecisionReceiptInfo,
} from "./ApprovalCard";
import { ChannelsPanel } from "./ChannelsPanel";
import { InspectedPreview } from "./ApprovalArgsView";
import { useSharedVaults } from "./useSharedVaults";

type Tab = "pending" | "history" | "channels";

/** Extracts one safe, human-scannable identifier from `sanitized_args` (ignoring scrubbed placeholders). */
function safeSummaryHint(summary: Record<string, unknown> | null | undefined): string | null {
  if (!summary || typeof summary !== "object") return null;
  for (const [k, v] of Object.entries(summary)) {
    if (k.startsWith("[") || k.endsWith("_length")) continue;
    if (typeof v !== "string") continue;
    const trimmed = v.trim();
    if (!trimmed || trimmed.startsWith("[")) continue;
    const short = trimmed.length > 32 ? `${trimmed.slice(0, 31)}…` : trimmed;
    return `${k}: ${short}`;
  }
  return null;
}

function visibleTokenSuffix(a: ApprovalRequestDto): string | null {
  const token = agentTokenBadge(a);
  return token ? plainLabel(token.display, 22) : null;
}

/** Returns the capability label and an optional distinguishing suffix for duplicate sibling calls. */
function queueTabParts(a: ApprovalRequestDto, all: ApprovalRequestDto[]): { cap: string; suffix: string | null } {
  const cap = plainLabel(a.capability, 32);
  const siblings = all.filter((other) => other.id !== a.id && other.capability === a.capability);
  if (!siblings.length) return { cap, suffix: null };
  const tokenSuffix = visibleTokenSuffix(a);
  if (tokenSuffix && siblings.every((other) => visibleTokenSuffix(other) !== tokenSuffix)) {
    return { cap, suffix: tokenSuffix };
  }
  const hint = safeSummaryHint(a.sanitized_args);
  if (hint) return { cap, suffix: plainLabel(hint, 22) };
  return { cap, suffix: `#${a.call_hash_hex.slice(0, 6)}` };
}

export function ApprovalsPage() {
  const [params] = useSearchParams();
  const approvals = useOptionalApprovals();
  const pendingCount = approvals?.pendingCount ?? 0;
  const streamStatus = approvals?.streamStatus ?? "live";
  const paramTab = params.get("tab");
  const tab: Tab = paramTab === "history" ? "history" : paramTab === "channels" ? "channels" : "pending";

  const headerStatus =
    tab !== "pending" || !approvals ? null : streamStatus === "polling" ? (
      <div className="flex items-center gap-2 text-xs text-muted">
        <span className="inline-flex items-center gap-1.5 text-ask-ink">
          <span className="h-2 w-2 rounded-full bg-ask" aria-hidden /> Reconnecting · polling
        </span>
        <Button size="sm" variant="ghost" className="min-h-11 md:min-h-0" onClick={() => void approvals.refresh()}>
          <RefreshCw className="h-3.5 w-3.5 shrink-0" aria-hidden /> Refresh
        </Button>
      </div>
    ) : pendingCount > 0 ? (
      <div className="inline-flex items-center gap-1.5 text-xs tabular-nums text-muted">
        <span className="h-2 w-2 rounded-full bg-allow" aria-hidden />
        <span>{pendingCount} pending</span>
      </div>
    ) : null;

  const headerMeta =
    tab === "history"
      ? { title: "Approval History", description: "Past Approval Requests and decisions." }
      : tab === "channels"
        ? { title: "Notification Channels", description: "Push alerts when an Agent waits for approval." }
        : { title: "Approvals", description: "Just-in-time decisions bound to the exact call hash." };

  return (
    <>
      <PageHeader
        plate="seal"
        title={headerMeta.title}
        description={headerMeta.description}
        actions={headerStatus}
      />
      {tab === "pending" && <PendingInbox />}
      {tab === "history" && <History />}
      {tab === "channels" && <ChannelsPanel />}
    </>
  );
}

type ReceiptBanner = {
  id: string;
  text: string;
  tone: "success" | "warning";
  manageHref?: string;
};

function PendingInbox() {
  const api = useApi();
  const now = useNow();
  const { pending, pendingCount, hasMore, loadMore, loading, error, refresh } = useApprovals();
  const more = useAction(loadMore);
  const shared = useSharedVaults();
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [receipt, setReceipt] = useState<ReceiptBanner | null>(null);
  const [enabledChannels, setEnabledChannels] = useState<number | null>(null);
  const warrantRegionRef = useRef<HTMLDivElement | null>(null);

  // Pin selection to the active request so SSE arrivals never yank the warrant under the cursor.
  useEffect(() => {
    if (!pending.length) {
      if (selectedId !== null) setSelectedId(null);
      return;
    }
    if (!selectedId || !pending.some((a) => a.id === selectedId)) {
      setSelectedId(pending[0]!.id);
    }
  }, [pending, selectedId]);

  const activeIndex = useMemo(() => {
    if (!pending.length) return -1;
    const idx = selectedId ? pending.findIndex((a) => a.id === selectedId) : -1;
    return idx >= 0 ? idx : 0;
  }, [pending, selectedId]);
  const active = activeIndex >= 0 ? pending[activeIndex]! : null;

  // Check whether any Notification Channels exist only when Inbox zero is shown.
  useEffect(() => {
    if (loading || pending.length > 0) return;
    let cancelled = false;
    api
      .listChannels()
      .then((res) => {
        if (!cancelled) setEnabledChannels(res.channels.filter((c) => c.enabled).length);
      })
      .catch(() => {
        if (!cancelled) setEnabledChannels(null);
      });
    return () => {
      cancelled = true;
    };
  }, [api, loading, pending.length]);

  // Keyboard queue stepping (`j` next / `k` previous), ignoring inputs and open dialogs.
  useEffect(() => {
    if (pending.length <= 1) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key !== "j" && e.key !== "k") return;
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable)
      ) {
        return;
      }
      if (document.querySelector('[role="dialog"]')) return;
      e.preventDefault();
      const nextIdx = e.key === "j" ? Math.min(activeIndex + 1, pending.length - 1) : Math.max(activeIndex - 1, 0);
      const targetItem = pending[nextIdx];
      if (targetItem) setSelectedId(targetItem.id);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [pending, activeIndex]);

  const receiptBanner = receipt && (
    <div
      role="status"
      className={cn(
        "mb-4 flex flex-wrap items-center justify-between gap-2 rounded-sm border px-4 py-2.5 text-[13px]",
        receipt.tone === "warning"
          ? "border-deny/35 bg-deny/10 text-deny-ink"
          : "border-allow/35 bg-allow/10 text-allow-ink",
      )}
    >
      <span className="min-w-0 font-medium">{receipt.text}</span>
      <span className="flex shrink-0 items-center gap-2 text-xs">
        {receipt.manageHref && (
          <Link
            to={receipt.manageHref}
            className="inline-flex min-h-11 items-center px-1 font-medium underline underline-offset-4 hover:opacity-80 md:min-h-6"
          >
            Manage Grant / Revoke
          </Link>
        )}
        <button
          type="button"
          onClick={() => setReceipt(null)}
          className="inline-flex min-h-11 min-w-11 items-center justify-center px-1 font-medium underline underline-offset-4 hover:opacity-80 md:min-h-6 md:min-w-0"
        >
          Dismiss
        </button>
      </span>
    </div>
  );

  if (error && !pending.length) {
    return (
      <>
        {receiptBanner}
        <Alert tone="danger">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>{error}</span>
            <Button size="sm" variant="ghost" className="min-h-11 md:min-h-0" onClick={() => void refresh()}>
              Retry
            </Button>
          </div>
        </Alert>
      </>
    );
  }
  if (loading && !pending.length) return <LoadingSkeleton what="Approval Requests" rows={3} />;

  if (!active) {
    return (
      <>
        {receiptBanner}
        <EmptyState plate="mast" title="Inbox zero">
          {enabledChannels === 0 ? (
            <p>
              No pending Approval Requests.{" "}
              <Link to="/approvals?tab=channels" className="font-medium text-accent underline-offset-4 hover:underline">
                Add a Notification Channel
              </Link>{" "}
              to get alerts when an Agent waits for approval.
            </p>
          ) : (
            <p>No pending Approval Requests. New requests appear here automatically.</p>
          )}
          <p className="mt-3 text-[13px]">
            Need to add an MCP server or API token?{" "}
            <Link to="/services" className="font-medium text-accent underline-offset-4 hover:underline">
              Go to Services
            </Link>
            .
          </p>
        </EmptyState>
      </>
    );
  }

  const showStrip = pending.length > 1 || hasMore;

  const handleDecided = (r: DecideResponse, info: DecisionReceiptInfo) => {
    const nextItem = pending[activeIndex + 1] ?? pending[activeIndex - 1] ?? null;
    setSelectedId(nextItem && nextItem.id !== r.approval.id ? nextItem.id : null);

    const summary = describeDecision(r, info);
    const unlockedNote = r.vault_unlocked ? " (Vault unlocked)" : "";
    const ongoing = hasOngoingScope(r, info);

    setReceipt({
      id: r.approval.id,
      text: `${summary} · ${plainLabel(r.approval.capability, 60)}${unlockedNote}`,
      tone: r.approval.status === "denied" ? "warning" : "success",
      manageHref: ongoing
        ? `/grants?agent_id=${encodeURIComponent(r.approval.agent_id)}&service_id=${encodeURIComponent(r.approval.service_id)}`
        : undefined,
    });
    void refresh();
    // Move focus back into the warrant shell so screen readers and keyboard users never drop to body.
    requestAnimationFrame(() => warrantRegionRef.current?.focus());
  };

  return (
    <div>
      <div className="sr-only" role="status" aria-live="polite">
        {pendingCount} pending approval {pendingCount === 1 ? "request" : "requests"}
      </div>

      {error && (
        <Alert tone="warning" className="mb-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>Live refresh failed: {error}</span>
            <Button size="sm" variant="ghost" className="min-h-11 md:min-h-0" onClick={() => void refresh()}>
              Retry
            </Button>
          </div>
        </Alert>
      )}

      {receiptBanner}

      <div
        ref={warrantRegionRef}
        tabIndex={-1}
        className="rounded-sm border border-border bg-surface focus:outline-none"
      >
        {showStrip && (
          <div className="flex flex-col gap-2 border-b border-border bg-bg/40 px-4 py-2.5 sm:flex-row sm:items-center sm:justify-between sm:px-6">
            <ul
              aria-label="Pending approvals inbox"
              className="flex min-w-0 flex-1 flex-nowrap items-center gap-1 overflow-x-auto sm:flex-wrap sm:overflow-visible"
            >
              {pending.map((item) => {
                const selected = item.id === active.id;
                const holdMs = item.hold_until ? item.hold_until - now : 0;
                const dotClass =
                  holdMs > 0 ? (holdMs <= 15_000 ? "bg-ask" : "bg-allow") : "bg-border-strong";
                const dotTitle =
                  holdMs > 0
                    ? holdMs <= 15_000
                      ? "Agent hold expiring soon"
                      : "Agent waiting live"
                    : "Agent hold window elapsed";
                const { cap, suffix } = queueTabParts(item, pending);
                return (
                  <li key={item.id} className="shrink-0">
                    <button
                      type="button"
                      aria-current={selected ? "true" : undefined}
                      title={dotTitle}
                      onClick={() => setSelectedId(item.id)}
                      className={cn(
                        "inline-flex min-h-11 max-w-[260px] items-center gap-1.5 rounded-sm px-2.5 py-1.5 text-xs transition-colors md:min-h-0",
                        selected
                          ? "bg-surface-2 font-medium text-fg"
                          : "text-muted hover:bg-surface-2/60 hover:text-fg",
                      )}
                    >
                      <span className={cn("h-1.5 w-1.5 shrink-0 rounded-full", dotClass)} aria-hidden />
                      <span className="min-w-0 truncate font-mono">{cap}</span>
                      {suffix && <span className="shrink-0 font-mono text-[11px] text-muted">{suffix}</span>}
                    </button>
                  </li>
                );
              })}
            </ul>

            <div className="flex shrink-0 items-center justify-end gap-1.5 text-xs tabular-nums text-muted">
              <span aria-label={`Request ${activeIndex + 1} of ${pendingCount}`}>
                {activeIndex + 1} of {pendingCount}
              </span>
              <Button
                size="icon"
                variant="ghost"
                className="h-11 w-11 border border-border bg-surface text-fg md:h-7 md:w-7"
                aria-label="Previous request"
                disabled={activeIndex <= 0}
                onClick={() => {
                  const prev = pending[activeIndex - 1];
                  if (prev) setSelectedId(prev.id);
                }}
              >
                <ChevronLeft className="h-3.5 w-3.5" aria-hidden />
              </Button>
              <Button
                size="icon"
                variant="ghost"
                className="h-11 w-11 border border-border bg-surface text-fg md:h-7 md:w-7"
                aria-label="Next request"
                disabled={activeIndex >= pending.length - 1}
                onClick={() => {
                  const next = pending[activeIndex + 1];
                  if (next) setSelectedId(next.id);
                }}
              >
                <ChevronRight className="h-3.5 w-3.5" aria-hidden />
              </Button>
            </div>
          </div>
        )}

        {hasMore && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/70 bg-bg/25 px-4 py-2 text-xs text-muted sm:px-6">
            <span>
              Showing the newest {pending.length} of {pendingCount} pending requests.
            </span>
            <Button size="sm" variant="ghost" className="min-h-11 md:min-h-0" loading={more.pending} onClick={() => more.run()}>
              Load more
            </Button>
          </div>
        )}

        <ApprovalCard
          key={active.id}
          approval={active}
          sharedVault={shared.has(active.vault_id)}
          variant="embedded"
          detailHref={`/approve/${encodeURIComponent(active.id)}`}
          suppressReceipt
          eager
          onDecided={handleDecided}
          onExpired={() => void refresh()}
        />
      </div>
    </div>
  );
}

const tone = { pending: "ask", approved: "allow", consumed: "allow", denied: "deny", expired: "neutral" } as const;
const scopeLabel: Record<DecisionScope, string> = {
  once: "Approved once",
  lease: "Timed lease",
  promote_allow: "Promoted to Allow",
};

const HISTORY_FILTERS: { key: ApprovalStatus | "all"; label: string }[] = [
  { key: "all", label: "All" },
  { key: "consumed", label: "Consumed" },
  { key: "approved", label: "Approved" },
  { key: "denied", label: "Denied" },
  { key: "expired", label: "Expired" },
];

function History() {
  const api = useApi();
  const now = useNow();
  const [statusFilter, setStatusFilter] = useState<ApprovalStatus | "all">("all");
  const apiStatus = statusFilter === "all" ? undefined : statusFilter;
  const r = useResource(() => api.listApprovals(apiStatus, { view: "summary" }), [apiStatus]);
  const more = useAction(async (before: string) => {
    const page = await api.listApprovals(apiStatus, { view: "summary", before });
    r.setData((prev) => prev && { ...page, approvals: [...prev.approvals, ...page.approvals] });
  });
  const nextBefore = r.data?.next_before;

  return (
    <div className="flex flex-col gap-3">
      <div role="group" aria-label="Filter history by status" className="flex flex-wrap items-center gap-1">
        {HISTORY_FILTERS.map((f) => {
          const active = statusFilter === f.key;
          return (
            <button
              key={f.key}
              type="button"
              aria-pressed={active}
              onClick={() => setStatusFilter(f.key)}
              className={cn(
                "min-h-11 min-w-11 rounded-sm px-2.5 py-1 text-xs font-medium transition-colors md:min-h-0 md:min-w-0",
                active ? "bg-surface-2 text-fg" : "text-muted hover:bg-surface-2/60 hover:text-fg",
              )}
            >
              {f.label}
            </button>
          );
        })}
      </div>

      {r.error ? (
        <LoadError title="Could not load Approval history" error={r.error} reloading={r.reloading} onRetry={r.reload} />
      ) : r.loading && !r.data ? (
        <LoadingSkeleton what="Approval history" rows={4} />
      ) : (
        <ul className="divide-y divide-border rounded-sm border border-border bg-surface">
          {r.data?.approvals.length === 0 && (
            <li className="p-5 text-sm text-muted">
              {statusFilter === "all" ? "No Approval Requests yet." : `No ${statusFilter} Approval Requests.`}
            </li>
          )}
          {r.data?.approvals.map((a) => {
            const hint = safeSummaryHint(a.sanitized_args);
            const tokenBadge = agentTokenBadge(a);
            return (
              <li key={a.id}>
                <Link
                  to={`/approve/${encodeURIComponent(a.id)}`}
                  state={{ fromTab: "history" }}
                  className="flex items-start gap-3 px-4 py-3.5 hover:bg-surface-2 sm:items-center sm:px-5"
                >
                  <Badge tone={tone[a.status]} className="mt-0.5 w-22 shrink-0 justify-center sm:mt-0">
                    {a.status.charAt(0).toUpperCase() + a.status.slice(1)}
                  </Badge>
                  <div className="flex min-w-0 flex-1 flex-col gap-1.5 sm:flex-row sm:items-center sm:gap-3">
                    <div className="min-w-0 flex-1">
                      <div className="text-[15px]">
                        <InspectedPreview text={a.capability} max={200} />
                      </div>
                      <span className="mt-0.5 flex flex-wrap items-center gap-x-1.5 gap-y-0.5 break-words text-[13px] text-muted">
                        <span className="break-all font-mono text-xs [overflow-wrap:anywhere]">
                          {a.agent_slug}
                          {tokenBadge ? ` (${tokenBadge.display})` : ""} → {a.vault_slug}/{a.service_slug}
                        </span>
                        {hint && (
                          <>
                            <span aria-hidden>·</span>
                            <span className="truncate">{plainLabel(hint, 40)}</span>
                          </>
                        )}
                        <span aria-hidden>·</span>
                        <span className="font-mono text-xs" title={a.call_hash_hex}>
                          #{a.call_hash_hex.slice(0, 8)}
                        </span>
                        <span aria-hidden>·</span>
                        <time dateTime={new Date(a.created_at).toISOString()} title={formatTime(a.created_at)}>
                          {relativeTime(a.created_at, now)} · {formatShortTime(a.created_at, now)}
                        </time>
                      </span>
                    </div>
                    {a.status === "pending" && (
                      <span className="w-fit shrink-0 font-mono text-xs tabular-nums text-ask-ink">
                        {formatDuration(a.expires_at - now, "floor")}
                      </span>
                    )}
                    {a.decision_scope && <Badge className="w-fit shrink-0">{scopeLabel[a.decision_scope]}</Badge>}
                  </div>
                  <ChevronRight className="mt-1 h-4 w-4 shrink-0 text-muted sm:mt-0" aria-hidden />
                </Link>
              </li>
            );
          })}
          {nextBefore && (
            <li className="flex items-center gap-3 px-5 py-3.5">
              <Button size="sm" loading={more.pending} onClick={() => more.run(nextBefore)}>
                Show older requests
              </Button>
              {more.error && <span className="text-sm text-deny-ink">{more.error}</span>}
            </li>
          )}
        </ul>
      )}
    </div>
  );
}
