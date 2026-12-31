import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Bot, ChevronRight, Link2, RefreshCw, Search, Server, SlidersHorizontal, UserRound, X } from "lucide-react";
import { LoadError, LoadingSkeleton } from "@/components/Loaded";
import { EmptyState, PageHeader } from "@/components/PageHeader";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useApi } from "@/app/ApiContext";
import { useOptionalAuth } from "@/app/AuthContext";
import { errorMessage } from "@/lib/api";
import { cn } from "@/lib/cn";
import { formatShortTime, formatTime, truncateHash } from "@/lib/format";
import { useResource } from "@/lib/hooks";
import type { AuditDecision, AuditEventDto, AuditListResponse, AuditQuery, AuditVerifyResponse, ServiceDto } from "@/lib/types";
import { useVaults, vaultDisplayLabel } from "@/lib/vaults";
import { AuditInspector } from "./AuditInspector";
import { AuditVerifyBanner } from "./AuditVerifyBanner";
import {
  DECISION_LABEL,
  DECISIONS,
  DEFAULT_PAGE_SIZE,
  DISCOVERY_EVENTS,
  DecisionBadge,
  EVENT_CATEGORIES,
  KNOWN_EVENT_GROUP_VALUES,
  NOISE_EXCLUSION,
  PAGE_SIZES,
  PROXY_EVENTS,
  formatClock,
  isAuditDecision,
  matchesQuickSearch,
  parsePageSize,
  parsePositiveInt,
  resolveActor,
  type AuditNameMaps,
  type PageSize,
} from "./auditMeta";

function isAbortError(e: unknown): boolean {
  return (e instanceof DOMException || e instanceof Error) && e.name === "AbortError";
}

function ActorKindIcon({ kind }: { kind: AuditEventDto["actor_kind"] }) {
  if (kind === "agent") return <Bot className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />;
  if (kind === "user") return <UserRound className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />;
  return <Server className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />;
}

export function AuditPage() {
  const api = useApi();
  const auth = useOptionalAuth();
  const me = auth?.status?.user ?? null;
  const isAdmin = me?.role === "admin";
  const isMember = me !== null && me.role !== "admin";
  const [searchParams, setSearchParams] = useSearchParams();
  const filtersPanelId = useId();
  const beforeSeqId = useId();
  const pageSizeId = useId();

  // URL-synced filters
  const eventType = searchParams.get("event_type") ?? "";
  const rawDecision = searchParams.get("decision");
  const decision: AuditDecision | "" = isAuditDecision(rawDecision) ? rawDecision : "";
  const serviceId = searchParams.get("service_id") ?? "";
  const actorId = searchParams.get("agent_id") ?? "";
  const hideNoise = searchParams.get("hide_noise") === "1";
  const beforeSeq = parsePositiveInt(searchParams.get("before_seq"));
  const pageSize: PageSize = parsePageSize(searchParams.get("limit"));
  const quickQuery = searchParams.get("q") ?? "";

  const [beforeInput, setBeforeInput] = useState(beforeSeq ? String(beforeSeq) : "");
  const [mobileFiltersOpen, setMobileFiltersOpen] = useState(false);

  useEffect(() => {
    setBeforeInput(beforeSeq ? String(beforeSeq) : "");
  }, [beforeSeq]);

  const updateParams = useCallback(
    (patch: Record<string, string | null | undefined>) => {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          for (const [k, v] of Object.entries(patch)) {
            if (v === null || v === undefined || v === "") next.delete(k);
            else next.set(k, v);
          }
          return next;
        },
        { replace: true },
      );
    },
    [setSearchParams],
  );

  const showExplicit = eventType === PROXY_EVENTS || eventType === DISCOVERY_EVENTS;
  const serverFilters = useMemo<AuditQuery>(
    () => ({
      limit: pageSize,
      event_type: eventType || undefined,
      exclude_event_types: hideNoise && !showExplicit ? NOISE_EXCLUSION : undefined,
      decision: decision || undefined,
      service_id: serviceId || undefined,
      agent_id: actorId || undefined,
      before_seq: beforeSeq,
    }),
    [pageSize, eventType, hideNoise, showExplicit, decision, serviceId, actorId, beforeSeq],
  );

  const activeFilterCount =
    Number(Boolean(eventType)) +
    Number(Boolean(decision)) +
    Number(Boolean(serviceId)) +
    Number(Boolean(actorId)) +
    Number(hideNoise) +
    Number(beforeSeq !== undefined) +
    Number(Boolean(quickQuery.trim()));
  const hasAnyFilter = activeFilterCount > 0;
  const hasServerFilter = Boolean(eventType || decision || serviceId || actorId || (hideNoise && !showExplicit) || beforeSeq !== undefined);

  const clearFilters = useCallback(() => {
    setBeforeInput("");
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        for (const k of ["event_type", "decision", "service_id", "agent_id", "hide_noise", "before_seq", "q"]) {
          next.delete(k);
        }
        return next;
      },
      { replace: true },
    );
  }, [setSearchParams]);

  // Shared Vaults + lookup resources
  const vaultsState = useVaults();
  const vaults = useMemo(() => vaultsState.vaults ?? [], [vaultsState.vaults]);
  const vaultIdsKey = useMemo(() => vaults.map((v) => v.id).join(","), [vaults]);

  // Directory access is optional; unresolved actors keep their full identifiers in tooltips/inspector.
  const directory = useResource(() => api.directory(), [api]);
  const ownAgents = useResource(() => api.listAgents(), [api]);
  const adminUsers = useResource(
    async () => (isAdmin ? (await api.listUsers()).users : null),
    [api, isAdmin],
  );
  const serviceLookups = useResource(async () => {
    if (!vaults.length) return { services: [] as ServiceDto[], incomplete: false };
    const results = await Promise.allSettled(vaults.map((v) => api.listServices(v.id)));
    return {
      services: results.flatMap((r) => (r.status === "fulfilled" ? r.value.services : [])),
      incomplete: results.some((r) => r.status === "rejected"),
    };
  }, [api, vaultIdsKey]);

  const userLabels = useMemo(() => {
    const labels = new Map<string, string>();
    directory.data?.users.forEach((u) => labels.set(u.id, `@${u.username}`));
    adminUsers.data?.forEach((u) => {
      labels.set(u.id, u.disabled_at ? `@${u.username} (disabled)` : `@${u.username}`);
    });
    return labels;
  }, [directory.data, adminUsers.data]);

  const agentLabels = useMemo(() => {
    const labels = new Map<string, string>();
    ownAgents.data?.agents.forEach((a) => {
      labels.set(a.id, a.disabled_at ? `${a.slug} (disabled)` : a.slug);
    });
    directory.data?.agents.forEach((a) => {
      if (!labels.has(a.id)) labels.set(a.id, `@${a.owner_username}/${a.slug}`);
    });
    return labels;
  }, [ownAgents.data, directory.data]);

  const vaultLabels = useMemo(() => {
    const labels = new Map<string, string>();
    vaults.forEach((v) => labels.set(v.id, vaultDisplayLabel(v, vaults)));
    return labels;
  }, [vaults]);

  const serviceLabels = useMemo(() => {
    const labels = new Map<string, string>();
    serviceLookups.data?.services.forEach((s) => labels.set(s.id, `${s.vault_slug}/${s.slug}`));
    return labels;
  }, [serviceLookups.data]);

  const names = useMemo<AuditNameMaps>(
    () => ({ users: userLabels, agents: agentLabels, vaults: vaultLabels, services: serviceLabels }),
    [userLabels, agentLabels, vaultLabels, serviceLabels],
  );

  const servicesByVault = useMemo(() => {
    const grouped = new Map<string, { key: string; label: string; services: ServiceDto[] }>();
    for (const v of vaults) {
      grouped.set(v.id, { key: v.id, label: vaultLabels.get(v.id) ?? v.display_name, services: [] });
    }
    for (const s of serviceLookups.data?.services ?? []) {
      const bucket = grouped.get(s.vault_id);
      if (bucket) {
        bucket.services.push(s);
      } else {
        const key = `other:${s.vault_slug}`;
        const existing = grouped.get(key) ?? { key, label: s.vault_slug, services: [] };
        existing.services.push(s);
        grouped.set(key, existing);
      }
    }
    return Array.from(grouped.values()).filter((g) => g.services.length > 0);
  }, [vaults, vaultLabels, serviceLookups.data]);

  // Chain verification state (preserves prior receipt on re-verify/error; aborts on unmount)
  const [verify, setVerify] = useState<AuditVerifyResponse | null>(null);
  const [verifiedAt, setVerifiedAt] = useState<number | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [liveStatus, setLiveStatus] = useState("");
  const verifyAbortRef = useRef<AbortController | null>(null);

  useEffect(() => () => verifyAbortRef.current?.abort(), []);

  const runVerify = useCallback(async () => {
    verifyAbortRef.current?.abort();
    const controller = new AbortController();
    verifyAbortRef.current = controller;
    setVerifying(true);
    setVerifyError(null);
    setLiveStatus("Verifying SHA-512 audit chain…");
    try {
      const res = await api.verifyAudit(controller.signal);
      if (controller.signal.aborted) return;
      setVerify(res);
      setVerifiedAt(Date.now());
      setLiveStatus(
        res.valid
          ? `Audit chain valid: ${res.checked_count.toLocaleString()} ${res.checked_count === 1 ? "event" : "events"} checked.`
          : `Audit chain broken at sequence #${res.first_invalid_seq?.toLocaleString() ?? "unknown"}.`,
      );
    } catch (e) {
      if (controller.signal.aborted || isAbortError(e)) return;
      const msg = errorMessage(e);
      setVerifyError(msg);
      setLiveStatus(`Chain verification failed: ${msg}`);
    } finally {
      if (verifyAbortRef.current === controller) setVerifying(false);
    }
  }, [api]);

  // Audit ledger data (smooth filter transitions with AbortSignal + race-isolated pagination)
  const [ledger, setLedger] = useState<AuditListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [lastUpdatedAt, setLastUpdatedAt] = useState<number | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);
  const [loadingMore, setLoadingMore] = useState(false);
  const [loadMoreError, setLoadMoreError] = useState<string | null>(null);

  const [selectedSeq, setSelectedSeq] = useState<number | null>(null);
  const [mobileDetailOpen, setMobileDetailOpen] = useState(false);
  const [highlightSeq, setHighlightSeq] = useState<number | null>(null);
  const pendingJumpSeqRef = useRef<number | null>(null);
  const rowRefs = useRef<Map<number, HTMLTableRowElement | null>>(new Map());
  const loadMoreAbortRef = useRef<AbortController | null>(null);
  const loadingMoreRef = useRef(false);
  const queryGenRef = useRef(0);

  const filterKey = useMemo(() => JSON.stringify(serverFilters), [serverFilters]);

  useEffect(() => {
    const gen = ++queryGenRef.current;
    loadMoreAbortRef.current?.abort();
    loadMoreAbortRef.current = null;
    loadingMoreRef.current = false;
    setLoadingMore(false);
    setLoadMoreError(null);

    const controller = new AbortController();
    setLoading(true);
    setLoadError(null);

    api
      .listAudit(serverFilters, controller.signal)
      .then((res) => {
        if (controller.signal.aborted || gen !== queryGenRef.current) return;
        setLedger(res);
        setLastUpdatedAt(Date.now());
        setLoadError(null);
        const jumpTarget = pendingJumpSeqRef.current;
        if (jumpTarget !== null) {
          pendingJumpSeqRef.current = null;
          if (res.events.some((ev) => ev.seq === jumpTarget)) {
            setSelectedSeq(jumpTarget);
            setHighlightSeq(jumpTarget);
            setMobileDetailOpen(true);
          }
        }
      })
      .catch((e) => {
        if (controller.signal.aborted || isAbortError(e) || gen !== queryGenRef.current) return;
        setLoadError(errorMessage(e));
      })
      .finally(() => {
        if (!controller.signal.aborted && gen === queryGenRef.current) setLoading(false);
      });

    return () => {
      controller.abort();
      loadMoreAbortRef.current?.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api, filterKey, refreshTick]);

  const refreshLedger = useCallback(() => {
    setRefreshTick((n) => n + 1);
    setLiveStatus("Refreshing Audit Log…");
  }, []);

  const events = useMemo(() => ledger?.events ?? [], [ledger]);
  const cursor = ledger?.next_before_seq ?? null;

  const visibleEvents = useMemo(
    () => (quickQuery.trim() ? events.filter((ev) => matchesQuickSearch(ev, quickQuery, names)) : events),
    [events, quickQuery, names],
  );

  // Keep desktop selection pinned to an existing visible row, or default to the newest visible row.
  const activeEvent = useMemo(
    () => visibleEvents.find((ev) => ev.seq === selectedSeq) ?? visibleEvents[0] ?? null,
    [visibleEvents, selectedSeq],
  );
  const activeSeq = activeEvent?.seq ?? null;
  const showMobileDetail = mobileDetailOpen && activeEvent !== null;

  // Scroll highlighted jump target into view once rendered.
  useEffect(() => {
    if (highlightSeq === null) return;
    const row = rowRefs.current.get(highlightSeq);
    if (row && typeof row.scrollIntoView === "function") {
      row.scrollIntoView({ block: "center" });
    }
  }, [highlightSeq, visibleEvents]);

  const loadMore = useCallback(async () => {
    if (cursor === null || loadingMoreRef.current) return;
    const gen = queryGenRef.current;
    loadingMoreRef.current = true;
    setLoadingMore(true);
    setLoadMoreError(null);
    loadMoreAbortRef.current?.abort();
    const controller = new AbortController();
    loadMoreAbortRef.current = controller;
    try {
      const older = await api.listAudit({ ...serverFilters, before_seq: cursor }, controller.signal);
      if (controller.signal.aborted || gen !== queryGenRef.current) return;
      setLedger((prev) => {
        if (!prev) return older;
        const seen = new Set(prev.events.map((ev) => ev.seq));
        return {
          events: [...prev.events, ...older.events.filter((ev) => !seen.has(ev.seq))],
          next_before_seq: older.next_before_seq,
        };
      });
      setLastUpdatedAt(Date.now());
    } catch (e) {
      if (controller.signal.aborted || isAbortError(e) || gen !== queryGenRef.current) return;
      setLoadMoreError(errorMessage(e));
    } finally {
      if (loadMoreAbortRef.current === controller) {
        loadMoreAbortRef.current = null;
        loadingMoreRef.current = false;
        setLoadingMore(false);
      }
    }
  }, [api, cursor, serverFilters]);

  const jumpToSeq = useCallback(
    (seq: number) => {
      pendingJumpSeqRef.current = seq;
      setHighlightSeq(seq);
      setBeforeInput(String(seq + 1));
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          for (const k of ["event_type", "decision", "service_id", "agent_id", "hide_noise", "q"]) {
            next.delete(k);
          }
          next.set("before_seq", String(seq + 1));
          return next;
        },
        { replace: true },
      );
      setLiveStatus(`Jumping to Audit Event #${seq.toLocaleString()}.`);
    },
    [setSearchParams],
  );

  // Keyboard shortcuts: j (next), k (previous), r (refresh) — ignoring form inputs & dialogs.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key !== "j" && e.key !== "k" && e.key !== "r") return;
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
      if (e.key === "r") {
        e.preventDefault();
        refreshLedger();
        return;
      }
      if (visibleEvents.length === 0) return;
      e.preventDefault();
      const idx = activeSeq !== null ? visibleEvents.findIndex((ev) => ev.seq === activeSeq) : -1;
      const nextIdx =
        e.key === "j"
          ? Math.min(idx < 0 ? 0 : idx + 1, visibleEvents.length - 1)
          : Math.max(idx < 0 ? 0 : idx - 1, 0);
      const nextEvent = visibleEvents[nextIdx];
      if (nextEvent) {
        setSelectedSeq(nextEvent.seq);
        const row = rowRefs.current.get(nextEvent.seq);
        if (row && typeof row.scrollIntoView === "function") row.scrollIntoView({ block: "nearest" });
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [visibleEvents, activeSeq, refreshLedger]);

  const applyBeforeSeq = (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = parsePositiveInt(beforeInput);
    updateParams({ before_seq: parsed ? String(parsed) : null });
  };

  const selectRow = (seq: number, openMobile: boolean) => {
    setSelectedSeq(seq);
    if (openMobile) setMobileDetailOpen(true);
  };

  const seqSpan =
    visibleEvents.length > 0
      ? visibleEvents.length === 1
        ? `#${visibleEvents[0]!.seq.toLocaleString()}`
        : `#${visibleEvents[0]!.seq.toLocaleString()}–#${visibleEvents[visibleEvents.length - 1]!.seq.toLocaleString()}`
      : null;

  const customEventOption = Boolean(eventType) && !KNOWN_EVENT_GROUP_VALUES.has(eventType);
  const brokenSeq = verify && !verify.valid ? verify.first_invalid_seq : null;

  return (
    <>
      <PageHeader
        plate="ledger"
        title="Audit Log"
        description={
          isMember
            ? "Showing your Audit Events; chain verification covers the full instance ledger."
            : "Review decisions and Vault activity. Verify the full live chain regardless of filters."
        }
        actions={
          <>
            <Button
              variant="secondary"
              className="min-h-11 sm:min-h-0"
              loading={loading && ledger !== null}
              onClick={refreshLedger}
            >
              <RefreshCw className="h-4 w-4" aria-hidden /> Refresh
            </Button>
            <Button variant="primary" className="min-h-11 sm:min-h-0" loading={verifying} onClick={runVerify}>
              <Link2 className="h-4 w-4" aria-hidden /> {verifying ? "Verifying chain…" : "Verify SHA-512 Chain"}
            </Button>
          </>
        }
      />

      <span role="status" aria-live="polite" className="sr-only">
        {liveStatus}
      </span>

      <AuditVerifyBanner
        verify={verify}
        verifiedAt={verifiedAt}
        verifyError={verifyError}
        verifying={verifying}
        isMember={isMember}
        onRetry={runVerify}
        onDismissReceipt={() => {
          setVerify(null);
          setVerifiedAt(null);
          setHighlightSeq(null);
        }}
        onDismissError={() => setVerifyError(null)}
        onJumpToSeq={jumpToSeq}
      />

      {/* Mobile collapsible filter header */}
      <div className={cn("mb-3 flex items-center justify-between gap-2 md:hidden", showMobileDetail && "hidden")}>
        <Button
          variant="secondary"
          className="min-h-11 flex-1 justify-between"
          aria-expanded={mobileFiltersOpen}
          aria-controls={filtersPanelId}
          onClick={() => setMobileFiltersOpen((open) => !open)}
        >
          <span className="inline-flex items-center gap-2">
            <SlidersHorizontal className="h-4 w-4 shrink-0" aria-hidden />
            Filters{activeFilterCount > 0 ? ` (${activeFilterCount})` : ""}
          </span>
          <span className="text-xs text-muted">{mobileFiltersOpen ? "Hide" : "Show"}</span>
        </Button>
        {hasAnyFilter && (
          <Button variant="ghost" className="min-h-11 shrink-0" onClick={clearFilters}>
            <X className="h-4 w-4" aria-hidden /> Clear
          </Button>
        )}
      </div>

      {/* Filter panel: always visible on md+, toggled on mobile */}
      <div
        id={filtersPanelId}
        className={cn(
          "mb-4 rounded-sm border border-border bg-surface p-4",
          mobileFiltersOpen ? "block" : "hidden md:block",
        )}
      >
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Field label="Event">
            {(id) => (
              <Select
                id={id}
                className="h-11 sm:h-10"
                value={eventType}
                onChange={(e) => updateParams({ event_type: e.target.value })}
              >
                <option value="">All Audit Events</option>
                {customEventOption && <option value={eventType}>Custom: {eventType}</option>}
                {EVENT_CATEGORIES.map((cat) => (
                  <optgroup key={cat.label} label={cat.label}>
                    {cat.options.map((opt) => (
                      <option key={opt.label} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </optgroup>
                ))}
              </Select>
            )}
          </Field>

          <Field label="Decision">
            {(id) => (
              <Select
                id={id}
                className="h-11 sm:h-10"
                value={decision}
                onChange={(e) => updateParams({ decision: e.target.value })}
              >
                <option value="">All Decisions</option>
                {DECISIONS.map((d) => (
                  <option key={d} value={d}>
                    {DECISION_LABEL[d]}
                  </option>
                ))}
              </Select>
            )}
          </Field>

          <Field label="Service">
            {(id) => (
              <Select
                id={id}
                className="h-11 sm:h-10"
                value={serviceId}
                onChange={(e) => updateParams({ service_id: e.target.value })}
              >
                <option value="">All Services</option>
                {serviceId && !serviceLabels.has(serviceId) && (
                  <option value={serviceId}>{truncateHash(serviceId, 6, 4)}</option>
                )}
                {servicesByVault.map((group) => (
                  <optgroup key={group.key} label={group.label}>
                    {group.services.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.vault_slug}/{s.slug}
                      </option>
                    ))}
                  </optgroup>
                ))}
              </Select>
            )}
          </Field>

          <Field label="Actor">
            {(id) => (
              <Select
                id={id}
                className="h-11 sm:h-10"
                value={actorId}
                onChange={(e) => updateParams({ agent_id: e.target.value })}
              >
                <option value="">All Actors</option>
                {actorId && !userLabels.has(actorId) && !agentLabels.has(actorId) && (
                  <option value={actorId}>{truncateHash(actorId, 6, 4)}</option>
                )}
                {userLabels.size > 0 && (
                  <optgroup label="Users">
                    {Array.from(userLabels, ([idVal, label]) => (
                      <option key={`u:${idVal}`} value={idVal}>
                        {label}
                      </option>
                    ))}
                  </optgroup>
                )}
                {agentLabels.size > 0 && (
                  <optgroup label="Agents">
                    {Array.from(agentLabels, ([idVal, label]) => (
                      <option key={`a:${idVal}`} value={idVal}>
                        {label}
                      </option>
                    ))}
                  </optgroup>
                )}
              </Select>
            )}
          </Field>
        </div>

        {/* Secondary forensic controls: Quick search, Before seq #, Page size, Hide noise */}
        <div className="mt-3 flex flex-col gap-2.5 border-t border-border pt-3 lg:flex-row lg:items-center lg:gap-4">
          <div className="relative min-w-0 flex-1 lg:max-w-sm">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted"
              aria-hidden
            />
            <Input
              type="search"
              aria-label="Search loaded events"
              placeholder="Search loaded events…"
              value={quickQuery}
              onChange={(e) => updateParams({ q: e.target.value })}
              className="h-11 bg-bg pl-8 text-[13px] sm:h-9"
            />
          </div>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 lg:ml-auto">
            <form onSubmit={applyBeforeSeq} className="inline-flex items-center gap-1.5">
              <label htmlFor={beforeSeqId} className="text-xs font-medium whitespace-nowrap text-muted">
                Before seq #
              </label>
              <Input
                id={beforeSeqId}
                type="text"
                inputMode="numeric"
                pattern="[0-9]*"
                placeholder="Latest"
                value={beforeInput}
                onChange={(e) => setBeforeInput(e.target.value.replace(/[^\d]/g, ""))}
                className="h-11 w-24 bg-bg font-mono text-[13px] tabular-nums sm:h-9"
              />
              <Button type="submit" size="sm" variant="secondary" className="min-h-11 sm:min-h-9">
                Go
              </Button>
              {beforeSeq !== undefined && (
                <Button
                  size="sm"
                  variant="ghost"
                  className="min-h-11 sm:min-h-9"
                  onClick={() => {
                    setBeforeInput("");
                    setHighlightSeq(null);
                    updateParams({ before_seq: null });
                  }}
                >
                  Latest
                </Button>
              )}
            </form>

            <div className="inline-flex items-center gap-1.5">
              <label htmlFor={pageSizeId} className="text-xs font-medium whitespace-nowrap text-muted">
                Rows
              </label>
              <Select
                id={pageSizeId}
                value={String(pageSize)}
                onChange={(e) => {
                  const next = parsePageSize(e.target.value);
                  updateParams({ limit: next === DEFAULT_PAGE_SIZE ? null : String(next) });
                }}
                className="h-11 w-21 text-[13px] tabular-nums sm:h-9"
              >
                {PAGE_SIZES.map((sz) => (
                  <option key={sz} value={String(sz)}>
                    {sz}
                  </option>
                ))}
              </Select>
            </div>

            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px]">
              <label
                title="Excludes HTTP proxy calls and MCP discovery."
                className="inline-flex min-h-11 cursor-pointer items-center gap-2 font-medium whitespace-nowrap has-disabled:cursor-not-allowed has-disabled:text-muted sm:min-h-7"
              >
                <input
                  type="checkbox"
                  className="size-4 accent-accent"
                  checked={hideNoise && !showExplicit}
                  onChange={(e) => updateParams({ hide_noise: e.target.checked ? "1" : null })}
                  disabled={showExplicit}
                />
                Hide polling &amp; discovery
              </label>
              {showExplicit && <span className="text-xs text-muted">Paused for this event group.</span>}
            </div>
          </div>
        </div>
      </div>

      {/* Partial lookup warnings with Retry */}
      {(vaultsState.error || serviceLookups.error || serviceLookups.data?.incomplete) && (
        <Alert tone="warning" className="mb-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>Some Services could not be loaded. The Service filter is incomplete.</span>
            <Button
              size="sm"
              variant="secondary"
              className="min-h-11 sm:min-h-0"
              onClick={() => {
                if (vaultsState.error) void vaultsState.refresh();
                void serviceLookups.reload();
              }}
            >
              Retry
            </Button>
          </div>
        </Alert>
      )}
      {ownAgents.error && (
        <Alert tone="warning" className="mb-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>The Actor filter may be incomplete.</span>
            <Button size="sm" variant="secondary" className="min-h-11 sm:min-h-0" onClick={() => void ownAgents.reload()}>
              Retry
            </Button>
          </div>
        </Alert>
      )}

      {/* Load error */}
      {loadError && (
        <LoadError
          title="Could not load Audit Events"
          error={loadError}
          reloading={loading}
          onRetry={refreshLedger}
        />
      )}

      {/* Initial loading skeleton */}
      {loading && ledger === null ? (
        <LoadingSkeleton what="Audit Events" rows={6} />
      ) : ledger === null ? null : visibleEvents.length === 0 ? (
        hasAnyFilter ? (
          <div
            role="status"
            className="flex flex-col items-center gap-3 rounded-sm border border-dashed border-border bg-surface px-6 py-10 text-center text-sm text-muted"
          >
            <p>
              {quickQuery.trim() && events.length > 0
                ? `No loaded Audit Events match “${quickQuery.trim()}”.`
                : "No Audit Events match these filters."}
            </p>
            <Button variant="secondary" size="sm" className="min-h-11 sm:min-h-0" onClick={clearFilters}>
              Clear filters
            </Button>
          </div>
        ) : (
          <EmptyState plate="ledger" title="No Audit Events yet">
            <p>Decisions, logins, and Vault activity will appear here as they happen.</p>
          </EmptyState>
        )
      ) : (
        <>
          {/* Compact ledger status bar */}
          <div
            className={cn(
              "mb-2 flex flex-wrap items-center justify-between gap-2 text-xs tabular-nums text-muted",
              showMobileDetail && "hidden xl:flex",
            )}
          >
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <span>
                {quickQuery.trim()
                  ? `Showing ${visibleEvents.length.toLocaleString()} of ${events.length.toLocaleString()} loaded events`
                  : `Showing ${events.length.toLocaleString()} ${events.length === 1 ? "event" : "events"}`}
              </span>
              {seqSpan && (
                <>
                  <span aria-hidden>·</span>
                  <span className="font-mono">{seqSpan}</span>
                </>
              )}
              {beforeSeq !== undefined && (
                <>
                  <span aria-hidden>·</span>
                  <span>before #{beforeSeq.toLocaleString()}</span>
                </>
              )}
              {loading && (
                <>
                  <span aria-hidden>·</span>
                  <span className="text-fg">Updating…</span>
                </>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {hasAnyFilter && (
                <Button
                  size="sm"
                  variant="ghost"
                  className="min-h-11 px-2 text-xs sm:h-7 sm:min-h-0"
                  onClick={clearFilters}
                >
                  Clear filters
                </Button>
              )}
              {lastUpdatedAt != null && (
                <time dateTime={new Date(lastUpdatedAt).toISOString()} title={formatTime(lastUpdatedAt)}>
                  Updated {formatClock(lastUpdatedAt)}
                </time>
              )}
            </div>
          </div>

          {/* 2-pane Admiralty Ledger workbench (xl+) + drill-down (mobile & compact) */}
          <div className="grid grid-cols-1 items-stretch rounded-sm border border-border bg-surface xl:grid-cols-[minmax(0,1fr)_356px] 2xl:grid-cols-[minmax(0,1fr)_430px]">
            {/* Left ledger pane */}
            <div
              aria-busy={loading || undefined}
              className={cn(
                "flex min-w-0 flex-col border-border transition-opacity xl:border-r",
                loading && "opacity-60",
                showMobileDetail ? "hidden xl:flex" : "flex",
              )}
            >
              {/* Mobile stacked card list (<md, 0px horizontal overflow) */}
              <ul aria-label="Audit Events" className="divide-y divide-border md:hidden">
                {visibleEvents.map((e) => {
                  const selected = activeSeq === e.seq;
                  const flagged = brokenSeq === e.seq || highlightSeq === e.seq;
                  const actor = resolveActor(e, names);
                  const occurredIso = new Date(e.occurred_at).toISOString();
                  return (
                    <li key={e.seq}>
                      <button
                        type="button"
                        aria-label={`Inspect Audit Event #${e.seq}`}
                        aria-current={selected ? "true" : undefined}
                        onClick={() => selectRow(e.seq, true)}
                        className={cn(
                          "flex min-h-11 w-full items-start gap-2.5 px-3.5 py-3 text-left transition-colors",
                          flagged
                            ? "bg-deny/10 ring-1 ring-inset ring-deny/60"
                            : selected
                              ? "bg-surface-2"
                              : "hover:bg-surface-2/60",
                        )}
                      >
                        <div className="flex min-w-0 flex-1 flex-col gap-1">
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <DecisionBadge decision={e.decision} />
                              <span className="font-mono text-xs tabular-nums text-muted">
                                #{e.seq.toLocaleString()}
                              </span>
                            </div>
                            <time
                              dateTime={occurredIso}
                              title={formatTime(e.occurred_at)}
                              className="shrink-0 text-xs tabular-nums text-muted"
                            >
                              {formatShortTime(e.occurred_at)}
                            </time>
                          </div>
                          <div className="break-all font-mono text-[13px] font-semibold leading-snug text-fg">
                            {e.event_type}
                          </div>
                          <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs text-muted">
                            <span>{e.actor_kind}</span>
                            {e.actor_id && (
                              <span className="truncate font-mono text-fg" title={actor.title}>
                                {actor.label}
                              </span>
                            )}
                            {e.capability && (
                              <>
                                <span aria-hidden>·</span>
                                <span className="truncate font-mono" title={e.capability}>
                                  {e.capability}
                                </span>
                              </>
                            )}
                          </div>
                        </div>
                        <ChevronRight className="mt-1 h-4 w-4 shrink-0 text-muted" aria-hidden />
                      </button>
                    </li>
                  );
                })}
              </ul>

              {/* Desktop & tablet fixed-column ledger (md+) */}
              <table
                aria-label="Audit Events"
                className="hidden w-full table-fixed text-sm tabular-nums md:table"
              >
                <colgroup>
                  <col className="w-[4.5rem]" />
                  <col className="w-[6.25rem]" />
                  <col className="w-[4.75rem]" />
                  <col />
                  <col className="hidden w-[13.5rem] 2xl:table-column" />
                  <col className="w-[10.5rem] 2xl:w-[13rem]" />
                </colgroup>
                <thead className="border-b-[3px] border-double border-border-strong text-left font-mono text-[11px] uppercase tracking-wider text-muted">
                  <tr>
                    <th scope="col" className="px-2.5 py-2.5 text-right font-medium">
                      Seq
                    </th>
                    <th scope="col" className="px-2 py-2.5 font-medium">
                      Time
                    </th>
                    <th scope="col" className="px-2 py-2.5 font-medium">
                      Decision
                    </th>
                    <th scope="col" className="px-2 py-2.5 font-medium">
                      Event
                    </th>
                    <th scope="col" className="hidden px-2 py-2.5 font-medium 2xl:table-cell">
                      Target
                    </th>
                    <th scope="col" className="px-2.5 py-2.5 font-medium">
                      Actor
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {visibleEvents.map((e) => {
                    const selected = activeSeq === e.seq;
                    const flagged = brokenSeq === e.seq || highlightSeq === e.seq;
                    const actor = resolveActor(e, names);
                    const targetLabel = e.service_id
                      ? (names.services.get(e.service_id) ?? truncateHash(e.service_id, 6, 4))
                      : e.vault_id
                        ? (names.vaults.get(e.vault_id) ?? truncateHash(e.vault_id, 6, 4))
                        : null;
                    const occurredIso = new Date(e.occurred_at).toISOString();
                    return (
                      <tr
                        key={e.seq}
                        ref={(el) => {
                          if (el) rowRefs.current.set(e.seq, el);
                          else rowRefs.current.delete(e.seq);
                        }}
                        data-selected={selected ? "true" : undefined}
                        onClick={() => {
                          const sel = window.getSelection();
                          if (sel && sel.type === "Range" && sel.toString().length > 0) return;
                          selectRow(e.seq, true);
                        }}
                        className={cn(
                          "cursor-pointer transition-colors",
                          flagged
                            ? "bg-deny/10 ring-1 ring-inset ring-deny/60"
                            : selected
                              ? "bg-surface-2"
                              : "hover:bg-surface-2/60",
                        )}
                      >
                        <td className="whitespace-nowrap px-2.5 py-2.5 text-right font-mono text-xs text-muted">
                          {e.seq.toLocaleString()}
                        </td>
                        <td className="whitespace-nowrap px-2 py-2.5 text-xs text-muted">
                          <time dateTime={occurredIso} title={formatTime(e.occurred_at)}>
                            {formatShortTime(e.occurred_at)}
                          </time>
                        </td>
                        <td className="whitespace-nowrap px-2 py-2.5">
                          <DecisionBadge decision={e.decision} />
                        </td>
                        <td className="min-w-0 px-2 py-2.5">
                          <button
                            type="button"
                            aria-label={`Inspect Audit Event #${e.seq}`}
                            aria-current={selected ? "true" : undefined}
                            onClick={(ev) => {
                              ev.stopPropagation();
                              selectRow(e.seq, true);
                            }}
                            className="block w-full truncate text-left font-mono text-[13px] font-medium text-fg focus-visible:outline-2 focus-visible:outline-accent"
                            title={e.event_type}
                          >
                            {e.event_type}
                          </button>
                          {e.capability && (
                            <span
                              className="block truncate font-mono text-xs text-muted"
                              title={e.capability}
                            >
                              {e.capability}
                            </span>
                          )}
                        </td>
                        <td
                          className="hidden min-w-0 whitespace-nowrap px-2 py-2.5 font-mono text-xs text-muted 2xl:table-cell"
                          title={targetLabel ?? undefined}
                        >
                          <span className="block truncate">{targetLabel ?? "—"}</span>
                        </td>
                        <td className="min-w-0 whitespace-nowrap px-2.5 py-2.5 text-xs" title={actor.title}>
                          <div className="flex min-w-0 items-center gap-1.5">
                            <ActorKindIcon kind={e.actor_kind} />
                            <span className="sr-only">{e.actor_kind} </span>
                            <span className="truncate font-mono text-fg">
                              {e.actor_id ? actor.label : e.actor_kind}
                            </span>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>

              {/* Pagination footer + inline pagination error + end-of-log cue */}
              <div className="mt-auto flex flex-col gap-2.5 border-t border-border bg-bg/35 px-4 py-3">
                {loadMoreError && (
                  <Alert tone="danger" title="Could not load older events">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span>{loadMoreError}</span>
                      <div className="flex items-center gap-1.5">
                        <Button
                          size="sm"
                          variant="secondary"
                          className="min-h-11 sm:min-h-0"
                          loading={loadingMore}
                          onClick={loadMore}
                        >
                          Retry
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          className="min-h-11 sm:min-h-0"
                          onClick={() => setLoadMoreError(null)}
                        >
                          Dismiss
                        </Button>
                      </div>
                    </div>
                  </Alert>
                )}

                {cursor !== null ? (
                  <div className="flex items-center justify-between gap-3">
                    <span className="text-xs text-muted">
                      Next page starts before <code className="font-mono">#{cursor.toLocaleString()}</code>
                    </span>
                    <Button
                      variant="secondary"
                      size="sm"
                      className="min-h-11 sm:min-h-0"
                      loading={loadingMore}
                      onClick={loadMore}
                    >
                      Load older events
                    </Button>
                  </div>
                ) : (
                  <p className="text-center text-xs text-muted">
                    {hasServerFilter
                      ? "End of matching Audit Events."
                      : verify?.checkpoint_seq != null
                        ? `Start of live Audit Log reached (archive checkpoint #${verify.checkpoint_seq.toLocaleString()}).`
                        : "Start of live Audit Log reached."}
                  </p>
                )}
              </div>
            </div>

            {/* Sticky right inspector pane (xl+) / full-width detail view (mobile & compact) */}
            <aside
              aria-label="Audit Event details"
              className={cn(
                "min-w-0 flex-col xl:sticky xl:top-6 xl:flex xl:self-start xl:max-h-[calc(100dvh-3rem)] xl:overflow-y-auto",
                showMobileDetail ? "flex" : "hidden xl:flex",
              )}
            >
              <AuditInspector
                event={activeEvent}
                names={names}
                flaggedInvalid={activeEvent !== null && brokenSeq === activeEvent.seq}
                onMobileBack={() => setMobileDetailOpen(false)}
              />
            </aside>
          </div>
        </>
      )}
    </>
  );
}
