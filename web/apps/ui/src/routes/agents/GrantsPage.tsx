import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { ChevronLeft, ChevronRight, Inbox, Pencil, Plus, Search, Trash2, UserRoundPlus, X, XCircle } from "lucide-react";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { LoadError, LoadingSkeleton } from "@/components/Loaded";
import { PageHeader, EmptyState } from "@/components/PageHeader";
import { EffectChip } from "@/components/badges";
import { CopyButton } from "@/components/CopyButton";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useApi } from "@/app/ApiContext";
import { cn } from "@/lib/cn";
import { useResource } from "@/lib/hooks";
import { ApiError, errorMessage } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { groupByVault } from "@/lib/services";
import { loadVaultServicesSettled } from "@/lib/useVaultServices";
import { vaultDisplayLabel } from "@/lib/vaults";
import { asNewRules, minifyJson, printable } from "@/lib/policy";
import type { AgentDto, DirectoryAgentDto, GrantDto, PatchGrantRequest, ServiceDto } from "@/lib/types";
import { LEDGER_ROW, proxyPath } from "../services/serviceMeta";
import { PolicyEditor, type EvaluateDraft, type PolicyDraft } from "./PolicyEditor";
import { RestoreDialog } from "./RestoreDialog";

const DISCARD = "Discard your unsaved Grant changes?";

/** Agent-plane endpoint path for a Grant, respecting Service kind and cross-User prefixes. */
function grantEndpointPath(grant: GrantDto | null, service: ServiceDto | null): string | null {
  if (grant?.mcp_endpoint_path !== undefined) {
    if (grant.mcp_endpoint_path === "") return null;
    if (grant.mcp_endpoint_path.startsWith("/proxy/")) {
      return grant.mcp_endpoint_path.endsWith("/") ? grant.mcp_endpoint_path : `${grant.mcp_endpoint_path}/`;
    }
    return grant.mcp_endpoint_path;
  }
  if (!service) return null;
  if (service.service_kind === "http_upstream") return proxyPath(service);
  if (service.service_kind === "mcp_remote") return service.mcp_endpoint_path;
  return null;
}

/** Asks via ConfirmDialog before an unsaved Grant draft is lost to a selection change, link or page unload. */
function useDraftGuard(navigate: ReturnType<typeof useNavigate>) {
  const [dirty, setDirty] = useState(false);
  const [pendingAction, setPendingAction] = useState<(() => void) | null>(null);
  /** The draft on screen right now, for requests that complete later. */
  const live = useRef({ dirty: false, signature: "" });
  const requestDiscard = useCallback((action: () => void) => {
    if (live.current.dirty) {
      setPendingAction(() => action);
      return;
    }
    live.current = { dirty: false, signature: "" };
    setDirty(false);
    action();
  }, []);
  const confirmDiscard = useCallback(() => {
    const action = pendingAction;
    setPendingAction(null);
    live.current = { dirty: false, signature: "" };
    setDirty(false);
    action?.();
  }, [pendingAction]);
  const cancelDiscard = useCallback(() => setPendingAction(null), []);

  useEffect(() => {
    if (!dirty) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    // Runs before the router sees the click.
    const onClick = (e: MouseEvent) => {
      const link = e.target instanceof Element && e.target.closest("a[href]");
      if (!link || link.getAttribute("target") === "_blank" || e.ctrlKey || e.metaKey || e.shiftKey) return;
      const href = link.getAttribute("href");
      if (!href) return;
      e.preventDefault();
      e.stopPropagation();
      setPendingAction(() => () => {
        if (href.startsWith("/") && !href.startsWith("//")) navigate(href);
        else window.location.assign(href);
      });
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    document.addEventListener("click", onClick, true);
    return () => {
      window.removeEventListener("beforeunload", onBeforeUnload);
      document.removeEventListener("click", onClick, true);
    };
  }, [dirty, navigate]);

  const clearDirty = useCallback(() => {
    live.current = { dirty: false, signature: "" };
    setDirty(false);
    setPendingAction(null);
  }, []);
  const onDraftChange = useCallback((draft: { dirty: boolean; signature: string }) => {
    live.current = draft;
    setDirty(draft.dirty);
  }, []);
  return {
    live,
    dirty,
    pendingDiscard: pendingAction !== null,
    onDraftChange,
    requestDiscard,
    confirmDiscard,
    cancelDiscard,
    clearDirty,
  };
}

/** Shown with the Grant it is about, even if another one is selected by then. */
type Notice = { target: string; label: string } & (
  | { kind: "saved" | "conflict" }
  | { kind: "error"; message: string }
);

function grantMatchesQuery(
  g: GrantDto,
  query: string,
  ownById: ReadonlyMap<string, AgentDto>,
  crossById: ReadonlyMap<string, DirectoryAgentDto>,
  serviceById: ReadonlyMap<string, ServiceDto>,
): boolean {
  if (!query) return true;
  const q = query.toLowerCase();
  const own = ownById.get(g.agent_id);
  const cross = crossById.get(g.agent_id);
  const svc = serviceById.get(g.service_id);
  return [
    g.agent_slug,
    own?.display_name ?? "",
    cross?.owner_username ?? "",
    g.owner_username ?? "",
    g.vault_slug,
    g.service_slug,
    `${g.vault_slug}/${g.service_slug}`,
    svc?.display_name ?? "",
    g.status,
  ].some((s) => s.toLowerCase().includes(q));
}

function agentDisplay(
  agentId: string,
  fallbackSlug: string,
  ownById: ReadonlyMap<string, AgentDto>,
  crossById: ReadonlyMap<string, DirectoryAgentDto>,
): string {
  const cross = crossById.get(agentId);
  if (cross) return `@${cross.owner_username} / ${cross.slug}`;
  return ownById.get(agentId)?.display_name ?? fallbackSlug;
}

/**
 * 2-pane editorial master-detail Grants workbench (matching Services, Vaults, Bundles, and Agents).
 * Clicking a Grant opens a calm read-only View ledger; clicking Edit flips the right pane inline
 * into `PolicyEditor`, and `+ New Grant` opens an inline Agent + Service picker on the right.
 */
export function GrantsPage() {
  const api = useApi();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const draft = useDraftGuard(navigate);

  const loadServices = async () => {
    const { vaults } = await api.listVaults();
    const { byVault, errors } = await loadVaultServicesSettled(api, vaults);
    return {
      services: vaults.flatMap((v) => byVault.get(v.id) ?? []),
      failedVaults: vaults.filter((v) => errors.has(v.id)).map((v) => vaultDisplayLabel(v, vaults)),
    };
  };

  const data = useResource(async () => {
    const [{ agents }, { services, failedVaults }, { grants }, directory] = await Promise.all([
      api.listAgents(),
      loadServices(),
      api.listGrants(),
      // Best-effort: without the directory only own Agents are offered.
      api.directory().catch(() => null),
    ]);
    const own = new Set(agents.map((a) => a.id));
    const crossAgents: DirectoryAgentDto[] = (directory?.agents ?? []).filter((a) => !own.has(a.id));
    const inbound = grants.filter((g) => g.direction === "inbound");
    return {
      agents,
      services,
      failedVaults,
      grants: grants.filter((g) => g.direction !== "inbound"),
      inbound,
      crossAgents,
    };
  }, []);

  const paramAgentId = params.get("agent_id");
  const paramServiceId = params.get("service_id");

  const [railScope, setRailScope] = useState<"mine" | "shared">("mine");
  const [groupBy, setGroupBy] = useState<"agent" | "vault">("agent");
  const [query, setQuery] = useState("");
  const [mode, setMode] = useState<"view" | "edit" | "new">(() =>
    paramAgentId || paramServiceId ? "new" : "view",
  );
  const [agentId, setAgentId] = useState(() => paramAgentId ?? "");
  const [serviceId, setServiceId] = useState(() => paramServiceId ?? "");
  const [selectedInboundId, setSelectedInboundId] = useState<string | null>(null);
  const [mobileDetailOpen, setMobileDetailOpen] = useState(() => Boolean(paramAgentId || paramServiceId));
  const [saving, setSaving] = useState<string | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [restoring, setRestoring] = useState<{ grant: GrantDto; service: ServiceDto } | null>(null);
  const [confirmGrantAction, setConfirmGrantAction] = useState<{ kind: "revoke" | "delete"; grant: GrantDto } | null>(
    null,
  );
  // Bumped to restart PolicyEditor from the latest Grant, discarding its draft.
  const [revision, setRevision] = useState(0);
  const rightPaneRef = useRef<HTMLDivElement>(null);

  const ownById = useMemo(() => new Map((data.data?.agents ?? []).map((a) => [a.id, a])), [data.data]);
  const crossById = useMemo(() => new Map((data.data?.crossAgents ?? []).map((a) => [a.id, a])), [data.data]);
  const serviceById = useMemo(() => new Map((data.data?.services ?? []).map((s) => [s.id, s])), [data.data]);
  const syncedAt = useMemo(() => new Map(data.data?.services.map((s) => [s.id, s.tools_synced_at])), [data.data]);
  const servicesByVault = useMemo(() => groupByVault(data.data?.services ?? []), [data.data]);

  // Apply URL deep-link params once data loads (and when URL search params change).
  const appliedParamKey = useRef<string | null>(null);
  const paramKey = `${paramAgentId ?? ""}/${paramServiceId ?? ""}`;
  useEffect(() => {
    if (!data.data) return;
    if (appliedParamKey.current === paramKey) return;
    appliedParamKey.current = paramKey;

    if (paramAgentId || paramServiceId) {
      setQuery("");
      if (paramAgentId && paramServiceId) {
        const existing = data.data.grants.find((g) => g.agent_id === paramAgentId && g.service_id === paramServiceId);
        if (existing) {
          setRailScope("mine");
          setAgentId(existing.agent_id);
          setServiceId(existing.service_id);
          setMode("view");
          setMobileDetailOpen(true);
          return;
        }
        setRailScope("mine");
        setAgentId(paramAgentId);
        setServiceId(paramServiceId);
        setMode("new");
        setMobileDetailOpen(true);
        return;
      }
      if (paramAgentId) {
        setRailScope("mine");
        setAgentId(paramAgentId);
        setServiceId("");
        setMode("new");
        setMobileDetailOpen(true);
        return;
      }
      if (paramServiceId) {
        const existing = data.data.grants.find((g) => g.service_id === paramServiceId);
        if (existing) {
          setRailScope("mine");
          setAgentId(existing.agent_id);
          setServiceId(existing.service_id);
          setMode("view");
          setMobileDetailOpen(true);
        } else {
          setRailScope("mine");
          setAgentId("");
          setServiceId(paramServiceId);
          setMode("new");
          setMobileDetailOpen(true);
        }
      }
      return;
    }

    // No URL deep-link: default to the first Grant (or Shared if the User only has inbound Grants).
    if (data.data.grants.length === 0 && data.data.inbound.length > 0) {
      setRailScope("shared");
      setSelectedInboundId(data.data.inbound[0]!.id);
    }
  }, [data.data, paramAgentId, paramServiceId, paramKey]);

  const allGrants = data.data?.grants ?? [];
  const allInbound = data.data?.inbound ?? [];
  const trimmedQuery = query.trim();

  const filteredGrants = useMemo(
    () =>
      trimmedQuery
        ? allGrants.filter((g) => grantMatchesQuery(g, trimmedQuery, ownById, crossById, serviceById))
        : allGrants,
    [allGrants, trimmedQuery, ownById, crossById, serviceById],
  );
  const filteredInbound = useMemo(
    () =>
      trimmedQuery
        ? allInbound.filter((g) => grantMatchesQuery(g, trimmedQuery, ownById, crossById, serviceById))
        : allInbound,
    [allInbound, trimmedQuery, ownById, crossById, serviceById],
  );

  // In view mode on "mine", fall back to the first matching Grant if nothing explicit is chosen yet.
  const activeGrant = useMemo(() => {
    if (railScope !== "mine") return null;
    if (mode !== "view") {
      return allGrants.find((g) => g.agent_id === agentId && g.service_id === serviceId) ?? null;
    }
    const exact = filteredGrants.find((g) => g.agent_id === agentId && g.service_id === serviceId);
    return exact ?? filteredGrants[0] ?? null;
  }, [railScope, mode, allGrants, filteredGrants, agentId, serviceId]);

  const activeInbound = useMemo(() => {
    if (railScope !== "shared") return null;
    return filteredInbound.find((g) => g.id === selectedInboundId) ?? filteredInbound[0] ?? null;
  }, [railScope, filteredInbound, selectedInboundId]);

  // Effective Agent + Service for PolicyEditor and actions.
  const effectiveAgentId = mode === "view" ? (activeGrant?.agent_id ?? "") : agentId;
  const effectiveServiceId = mode === "view" ? (activeGrant?.service_id ?? "") : serviceId;

  const service = useMemo(
    () => (effectiveServiceId ? (serviceById.get(effectiveServiceId) ?? null) : null),
    [serviceById, effectiveServiceId],
  );
  const ownAgent = useMemo(
    () => (effectiveAgentId ? (ownById.get(effectiveAgentId) ?? null) : null),
    [ownById, effectiveAgentId],
  );
  const crossAgent = useMemo(
    () => (effectiveAgentId ? (crossById.get(effectiveAgentId) ?? null) : null),
    [crossById, effectiveAgentId],
  );
  const knownAgent = Boolean(ownAgent || crossAgent);

  // In "new" mode, resolve against loaded options so a stale/unlisted Agent ID cannot create a Grant blindly.
  // In "edit" mode, keep the opened pair pinned even if the Grant vanishes mid-reload so PolicyEditor reports stale.
  const selectedAgentId =
    mode === "edit" ? effectiveAgentId : knownAgent || activeGrant ? effectiveAgentId : "";
  const selectedServiceId = service ? service.id : "";
  const target = `${selectedAgentId}/${selectedServiceId}`;
  const targetRef = useRef(target);
  targetRef.current = target;

  // Escape exits inline edit mode cleanly (ignoring Escape inside left-rail search or open dialogs).
  useEffect(() => {
    if (mode !== "edit") return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || document.querySelector('[role="dialog"]')) return;
      const el = e.target;
      if (
        el instanceof Node &&
        el !== document.body &&
        el !== document.documentElement &&
        !rightPaneRef.current?.contains(el)
      ) {
        return;
      }
      draft.requestDiscard(() => {
        setMode("view");
        setNotice(null);
      });
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [mode, draft]);

  const openExistingGrant = (g: GrantDto) => {
    if (
      railScope === "mine" &&
      mode === "view" &&
      activeGrant?.id === g.id
    ) {
      setMobileDetailOpen(true);
      return;
    }
    draft.requestDiscard(() => {
      setRailScope("mine");
      setAgentId(g.agent_id);
      setServiceId(g.service_id);
      setMode("view");
      setMobileDetailOpen(true);
      setNotice(null);
    });
  };

  const openNewGrant = () => {
    if (mode === "new") {
      setMobileDetailOpen(true);
      return;
    }
    draft.requestDiscard(() => {
      setRailScope("mine");
      setAgentId("");
      setServiceId("");
      setMode("new");
      setMobileDetailOpen(true);
      setNotice(null);
    });
  };

  const selectPairInNew = (nextAgent: string, nextService: string) => {
    if (nextAgent === selectedAgentId && nextService === selectedServiceId) return;
    draft.requestDiscard(() => {
      setAgentId(nextAgent);
      setServiceId(nextService);
      setNotice(null);
    });
  };

  const startEditing = (g: GrantDto) => {
    setAgentId(g.agent_id);
    setServiceId(g.service_id);
    setMode("edit");
    setNotice(null);
  };

  const cancelEditing = () => {
    draft.requestDiscard(() => {
      setNotice(null);
      if (mode === "new" && activeGrant === null && allGrants.length > 0) {
        setAgentId(allGrants[0]!.agent_id);
        setServiceId(allGrants[0]!.service_id);
      }
      setMode("view");
    });
  };

  const backToGrantList = () => {
    draft.requestDiscard(() => {
      setNotice(null);
      if (mode !== "view") {
        if (mode === "new" && activeGrant === null && allGrants.length > 0) {
          setAgentId(allGrants[0]!.agent_id);
          setServiceId(allGrants[0]!.service_id);
        }
        setMode("view");
      }
      setMobileDetailOpen(false);
    });
  };

  // Load presets only when editing or creating a Grant with a selected MCP/HTTP Service.
  const editorVisible = (mode === "edit" || mode === "new") && Boolean(selectedAgentId && service);
  const presetsFor = `${selectedServiceId}/${revision}`;
  const hasPresets =
    editorVisible && (service?.service_kind === "mcp_remote" || service?.service_kind === "http_upstream");
  const presets = useResource(async () => {
    if (!hasPresets) return null;
    try {
      return { key: presetsFor, value: await api.getServicePresets(selectedServiceId), error: null };
    } catch (e) {
      return { key: presetsFor, value: undefined, error: errorMessage(e) };
    }
  }, [presetsFor, hasPresets]);
  const loaded = presets.data?.key === presetsFor ? presets.data : null;
  const outdated = !!loaded?.value && loaded.value.service_revision !== service?.service_revision;
  const presetsUnavailable = outdated
    ? "the tool catalog changed since this page loaded."
    : service?.enabled === false
      ? "this Service is disabled."
      : (loaded?.error ?? null);

  const evaluate = useCallback<EvaluateDraft>(
    (grant_id, unknown_tool_action, rules) =>
      api.previewPolicy(
        selectedServiceId,
        grant_id === null
          ? { unknown_tool_action, rules: asNewRules(rules) }
          : { grant_id, unknown_tool_action, rules },
      ),
    [api, selectedServiceId],
  );

  const label = activeGrant
    ? `${activeGrant.agent_slug} → ${activeGrant.vault_slug}/${activeGrant.service_slug}`
    : "the new Grant";
  const failed = (e: unknown): Notice =>
    e instanceof ApiError && e.status === 409
      ? { kind: "conflict", target, label }
      : { kind: "error", message: errorMessage(e), target, label };
  const restart = () => {
    if (targetRef.current === target) setRevision((n) => n + 1);
  };
  const upsert = (g: GrantDto) =>
    data.setData((d) => (d ? { ...d, grants: [...d.grants.filter((x) => x.id !== g.id), g] } : d));

  const onSave = async (submitted: PolicyDraft) => {
    const updates = submitted.operation === "update" ? submitted.grant_id : null;
    if ((activeGrant?.id ?? null) !== updates) return setNotice({ kind: "conflict", target, label });
    if (submitted.operation === "create" && (!knownAgent || !selectedServiceId)) {
      return setNotice({ kind: "error", target, label, message: "Select an available Agent and Service." });
    }
    setSaving(target);
    setNotice(null);
    const { settings, expected_service_revision } = submitted;
    try {
      const r =
        submitted.operation === "update"
          ? await api.putGrantRules(submitted.grant_id, {
              ...settings,
              rules: submitted.rules,
              expected_grant_revision: submitted.expected_grant_revision,
              expected_service_revision,
            })
          : await api.createGrant({
              agent_id: selectedAgentId,
              service_id: selectedServiceId,
              ...settings,
              rules: submitted.rules,
              expected_service_revision,
            });
      upsert(r.grant);
      if (trimmedQuery && !grantMatchesQuery(r.grant, trimmedQuery, ownById, crossById, serviceById)) {
        setQuery("");
      }
      const { dirty, signature } = draft.live.current;
      if (targetRef.current !== target) return;
      if (!dirty || signature === submitted.signature) {
        draft.clearDirty();
        restart();
        setAgentId(r.grant.agent_id);
        setServiceId(r.grant.service_id);
        setMode("view");
        setNotice({ kind: "saved", target, label });
      } else {
        setNotice({ kind: "conflict", target, label });
      }
    } catch (e) {
      setNotice(failed(e));
    } finally {
      setSaving((s) => (s === target ? null : s));
    }
  };

  /** Replaces the draft with the server's current policy. A failed load keeps the draft. */
  const reloadGrant = async () => {
    const before = draft.live.current.signature;
    try {
      const [{ grants }, fresh] = await Promise.all([
        api.listGrants({ agent_id: selectedAgentId, service_id: selectedServiceId }),
        api.getService(selectedServiceId),
      ]);
      data.setData((d) =>
        d
          ? {
              ...d,
              services: d.services.map((s) => (s.id === selectedServiceId ? fresh.service : s)),
              grants: [
                ...d.grants.filter((g) => g.agent_id !== selectedAgentId || g.service_id !== selectedServiceId),
                ...grants,
              ],
            }
          : d,
      );
      if (targetRef.current !== target || draft.live.current.signature !== before) return;
      restart();
      setNotice(null);
    } catch (e) {
      setNotice(failed(e));
    }
  };

  /** Used by RestoreDialog; 409 surfaces the page's Discard & reload banner. */
  const restoreGrant = async (id: string, request: PatchGrantRequest) => {
    try {
      const res = await api.patchGrant(id, request);
      upsert(res.grant);
      setNotice(null);
      if (!draft.live.current.dirty) restart();
    } catch (e) {
      setNotice(failed(e));
    }
  };

  // Grouped rail sections for "My Services" Grants (sticky headers eliminate repeating Agent/Vault names).
  const groupedMine = useMemo(() => {
    const map = new Map<string, { heading: string; items: GrantDto[] }>();
    for (const g of filteredGrants) {
      const cross = crossById.get(g.agent_id);
      const key = groupBy === "agent" ? g.agent_id : g.vault_slug;
      const heading =
        groupBy === "agent"
          ? cross
            ? `@${cross.owner_username} / ${g.agent_slug}`
            : (ownById.get(g.agent_id)?.display_name ?? g.agent_slug)
          : g.vault_slug;
      const bucket = map.get(key);
      if (bucket) bucket.items.push(g);
      else map.set(key, { heading, items: [g] });
    }
    return [...map.values()].sort((a, b) => a.heading.localeCompare(b.heading));
  }, [filteredGrants, groupBy, ownById, crossById]);

  const hasAnyGrants = allGrants.length > 0 || allInbound.length > 0;
  const showWorkbench = hasAnyGrants || mode !== "view";
  const showMobileDetail = mobileDetailOpen && Boolean(mode !== "view" || activeGrant || activeInbound);

  return (
    <div className="lg:flex lg:h-[calc(100dvh-5rem)] lg:flex-col">
      <div className="shrink-0">
        <PageHeader
          plate="seal"
          title="Grants"
          description="Explicit Agent-to-Service authorizations and their Policy Rules."
          actions={
            <Button variant="primary" className="min-h-11 sm:min-h-0" onClick={openNewGrant}>
              <Plus className="h-4 w-4 shrink-0" aria-hidden /> New Grant
            </Button>
          }
        />

        {data.error && <LoadError error={data.error} onRetry={data.reload} />}
        {!!data.data?.failedVaults.length && (
          <Alert
            tone="danger"
            title={`Could not load the Services of ${data.data.failedVaults.join(", ")}`}
            className="mb-4"
          >
            They cannot be chosen below. Reload the page to try again.
          </Alert>
        )}
        {notice && notice.target !== target && (
          <Alert tone="danger" title={`The change to ${notice.label} was not saved`} className="mb-4">
            {notice.kind === "error" ? notice.message : "The Grant or its Service changed in the meantime."}
          </Alert>
        )}
      </div>

      {data.loading && !data.data ? (
        <LoadingSkeleton what="Grants" rows={4} />
      ) : !data.data ? null : !showWorkbench ? (
        <EmptyState plate="seal" title="No Grants yet">
          Every Agent ↔ Service pair needs an explicit Grant. Without one, MAST refuses all calls.
        </EmptyState>
      ) : (
        <div className="grid grid-cols-1 rounded-sm border border-border bg-surface lg:min-h-0 lg:flex-1 lg:grid-cols-[284px_minmax(0,1fr)] lg:grid-rows-[minmax(0,1fr)] lg:overflow-hidden xl:grid-cols-[304px_minmax(0,1fr)]">
          {/* Left index rail */}
          <div
            className={cn(
              "flex min-h-0 min-w-0 flex-col border-border bg-bg/35 lg:border-r",
              showMobileDetail ? "hidden lg:flex" : "flex",
            )}
          >
            <div className="flex shrink-0 flex-col gap-2 border-b border-border p-3">
              {allInbound.length > 0 && (
                <div
                  role="group"
                  aria-label="Grant scope"
                  className="grid grid-cols-2 overflow-hidden rounded-sm border border-border bg-surface text-xs"
                >
                  <button
                    type="button"
                    aria-pressed={railScope === "mine"}
                    onClick={() => {
                      if (railScope === "mine") return;
                      draft.requestDiscard(() => {
                        setRailScope("mine");
                        setMode("view");
                        setNotice(null);
                      });
                    }}
                    className={cn(
                      "min-h-11 px-2 py-1.5 font-medium transition-colors sm:min-h-0",
                      railScope === "mine" ? "bg-surface-2 text-fg" : "text-muted hover:text-fg",
                    )}
                  >
                    My Services ({allGrants.length})
                  </button>
                  <button
                    type="button"
                    aria-pressed={railScope === "shared"}
                    onClick={() => {
                      if (railScope === "shared") return;
                      draft.requestDiscard(() => {
                        setRailScope("shared");
                        setMode("view");
                        setNotice(null);
                      });
                    }}
                    className={cn(
                      "min-h-11 border-l border-border px-2 py-1.5 font-medium transition-colors sm:min-h-0",
                      railScope === "shared" ? "bg-surface-2 text-fg" : "text-muted hover:text-fg",
                    )}
                  >
                    Shared ({allInbound.length})
                  </button>
                </div>
              )}

              <div className="relative">
                <Search
                  className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted"
                  aria-hidden
                />
                <Input
                  type="search"
                  aria-label="Search grants"
                  placeholder="Search grants…"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  className="h-11 bg-surface pl-8 text-[13px] sm:h-8"
                />
              </div>

              {railScope === "mine" && allGrants.length > 0 && (
                <div
                  role="group"
                  aria-label="Group grants by"
                  className="grid grid-cols-2 overflow-hidden rounded-sm border border-border bg-surface text-xs"
                >
                  <button
                    type="button"
                    aria-pressed={groupBy === "agent"}
                    onClick={() => setGroupBy("agent")}
                    className={cn(
                      "min-h-11 px-2 py-1 font-medium transition-colors sm:min-h-0",
                      groupBy === "agent" ? "bg-surface-2 text-fg" : "text-muted hover:text-fg",
                    )}
                  >
                    By Agent
                  </button>
                  <button
                    type="button"
                    aria-pressed={groupBy === "vault"}
                    onClick={() => setGroupBy("vault")}
                    className={cn(
                      "min-h-11 border-l border-border px-2 py-1 font-medium transition-colors sm:min-h-0",
                      groupBy === "vault" ? "bg-surface-2 text-fg" : "text-muted hover:text-fg",
                    )}
                  >
                    By Vault
                  </button>
                </div>
              )}
            </div>

            <div className="min-h-0 flex-1 lg:overflow-y-auto">
              {railScope === "shared" ? (
                filteredInbound.length === 0 ? (
                  <div className="flex flex-col items-start gap-2 px-4 py-6 text-xs text-muted">
                    <p>{trimmedQuery ? `No shared Grants match “${trimmedQuery}”.` : "No shared Grants."}</p>
                    {trimmedQuery && (
                      <Button size="sm" variant="ghost" onClick={() => setQuery("")}>
                        Clear search
                      </Button>
                    )}
                  </div>
                ) : (
                  <ul aria-label="Shared With My Agents" className="divide-y divide-border/55">
                    {filteredInbound.map((g) => {
                      const active = activeInbound?.id === g.id;
                      return (
                        <li key={g.id}>
                          <button
                            type="button"
                            aria-current={active ? "true" : undefined}
                            aria-label={`@${g.owner_username ?? "unknown"} · ${g.vault_slug}/${g.service_slug} → ${g.agent_slug}`}
                            onClick={() => {
                              setSelectedInboundId(g.id);
                              setMobileDetailOpen(true);
                            }}
                            className={cn(
                              "flex min-h-11 w-full items-center gap-2.5 px-3.5 py-2.5 text-left transition-colors sm:min-h-0",
                              active ? "bg-surface-2 text-fg" : "text-fg hover:bg-surface-2/55",
                            )}
                          >
                            <div className="min-w-0 flex-1">
                              <div className="truncate text-[13.5px] font-semibold leading-snug">
                                {g.vault_slug}/{g.service_slug}
                              </div>
                              <div className="truncate text-xs tabular-nums text-muted">
                                @{g.owner_username ?? "unknown"} → {g.agent_slug}
                                {g.status !== "active" && (
                                  <>
                                    {" · "}
                                    <span className="font-medium capitalize text-deny-ink">{g.status}</span>
                                  </>
                                )}
                              </div>
                            </div>
                            {active && <ChevronRight className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />}
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                )
              ) : filteredGrants.length === 0 ? (
                <div className="flex flex-col items-start gap-2 px-4 py-6 text-xs text-muted">
                  <p>{trimmedQuery ? `No Grants match “${trimmedQuery}”.` : "No Grants on your Services yet."}</p>
                  {trimmedQuery && (
                    <Button size="sm" variant="ghost" onClick={() => setQuery("")}>
                      Clear search
                    </Button>
                  )}
                </div>
              ) : (
                <div aria-label="My Services’ Grants">
                  {groupedMine.map((group, idx) => (
                    <div key={group.heading}>
                      <div
                        className={cn(
                          "sticky top-0 z-10 flex items-center justify-between border-b border-border/70 bg-bg/95 px-3.5 py-1.5 text-xs font-semibold uppercase tracking-[0.06em] text-muted",
                          idx > 0 && "border-t",
                        )}
                      >
                        <span className="truncate">{group.heading}</span>
                        <span className="shrink-0 font-mono tabular-nums">{group.items.length}</span>
                      </div>
                      <ul className="divide-y divide-border/55">
                        {group.items.map((g) => {
                          const active = mode !== "new" && activeGrant?.id === g.id;
                          const cross = crossById.get(g.agent_id);
                          const agentLabel = cross ? `@${cross.owner_username} / ${g.agent_slug}` : g.agent_slug;
                          const title =
                            groupBy === "agent" ? `${g.vault_slug}/${g.service_slug}` : `${agentLabel} → ${g.service_slug}`;
                          return (
                            <li key={g.id}>
                              <button
                                type="button"
                                aria-current={active ? "true" : undefined}
                                aria-label={`${agentLabel} → ${g.vault_slug}/${g.service_slug}`}
                                onClick={() => openExistingGrant(g)}
                                className={cn(
                                  "flex min-h-11 w-full items-center gap-2.5 px-3.5 py-2.5 text-left transition-colors sm:min-h-0",
                                  active ? "bg-surface-2 text-fg" : "text-fg hover:bg-surface-2/55",
                                )}
                              >
                                <div className="min-w-0 flex-1">
                                  <div className="truncate text-[13.5px] font-semibold leading-snug">{title}</div>
                                  <div className="truncate text-xs tabular-nums text-muted">
                                    {g.status === "active" ? (
                                      <span>
                                        {g.rules.length} {g.rules.length === 1 ? "rule" : "rules"}
                                      </span>
                                    ) : (
                                      <span className="font-medium capitalize text-deny-ink">{g.status}</span>
                                    )}
                                    {" · "}
                                    <span>unknown → {g.unknown_tool_action}</span>
                                    {cross && (
                                      <>
                                        {" · "}
                                        <span className="font-medium text-ask-ink">cross-user</span>
                                      </>
                                    )}
                                    {!!g.unreviewed_tool_count && g.status === "active" && (
                                      <>
                                        {" · "}
                                        <span
                                          className="font-medium text-ask-ink"
                                          title={`${g.unreviewed_tool_count} ${g.unreviewed_tool_count === 1 ? "tool" : "tools"} without a rule · last synced ${relativeTime(syncedAt.get(g.service_id))}`}
                                        >
                                          {g.unreviewed_tool_count} unreviewed
                                        </span>
                                      </>
                                    )}
                                  </div>
                                </div>
                                {active && <ChevronRight className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />}
                              </button>
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Right editorial pane: View, Inline Edit, Inline New Grant, or Inbound View */}
          <div
            ref={rightPaneRef}
            className={cn(
              "flex min-h-0 min-w-0 flex-col bg-surface lg:overflow-y-auto",
              showMobileDetail ? "flex" : "hidden lg:flex",
            )}
          >
            {railScope === "shared" && activeInbound ? (
              <InboundGrantDetail
                grant={activeInbound}
                onBack={() => setMobileDetailOpen(false)}
              />
            ) : mode === "new" ? (
              <div
                className={cn(
                  "flex min-h-full flex-col gap-5 px-5 pt-5 sm:px-6 sm:pt-6",
                  selectedAgentId && service ? "pb-0" : "pb-5 sm:pb-6",
                )}
                aria-label="New Grant"
              >
                <button
                  type="button"
                  onClick={backToGrantList}
                  className="-my-2 inline-flex min-h-11 w-fit items-center gap-1 text-xs font-medium text-muted hover:text-fg sm:my-0 sm:min-h-0 lg:hidden"
                >
                  <ChevronLeft className="h-3.5 w-3.5" aria-hidden /> All Grants
                </button>

                <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                  <div className="min-w-0 flex-1">
                    <h2 className="break-words [overflow-wrap:anywhere] font-display text-[30px] font-normal leading-tight text-fg">
                      {activeGrant ? "Edit Grant" : "New Grant"}
                    </h2>
                    <p className="mt-1 text-xs text-muted">
                      Choose an Agent and a Service to configure its Policy Rules.
                    </p>
                  </div>
                  {hasAnyGrants && (
                    <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-0" onClick={cancelEditing}>
                      Cancel
                    </Button>
                  )}
                </div>

                <div className="grid gap-3 sm:grid-cols-2">
                  <Field label="Agent">
                    {(id) => (
                      <Select
                        id={id}
                        value={selectedAgentId}
                        onChange={(e) => selectPairInNew(e.target.value, selectedServiceId)}
                      >
                        <option value="">Select an Agent…</option>
                        <optgroup label="My Agents">
                          {data.data?.agents.map((a) => (
                            <option key={a.id} value={a.id}>
                              {a.display_name} ({a.slug})
                            </option>
                          ))}
                        </optgroup>
                        {data.data && data.data.crossAgents.length > 0 && (
                          <optgroup label="Other Users’ Agents — Cross-User Opt-In Grant">
                            {data.data.crossAgents.map((a) => (
                              <option key={a.id} value={a.id}>
                                @{a.owner_username} / {a.slug}
                              </option>
                            ))}
                          </optgroup>
                        )}
                        {!knownAgent && activeGrant && (
                          <option value={activeGrant.agent_id}>{activeGrant.agent_slug}</option>
                        )}
                      </Select>
                    )}
                  </Field>
                  <Field label="Service">
                    {(id) => (
                      <Select
                        id={id}
                        value={selectedServiceId}
                        onChange={(e) => selectPairInNew(selectedAgentId, e.target.value)}
                      >
                        <option value="">Select a Service…</option>
                        {servicesByVault.map(([vault, list]) => (
                          <optgroup key={vault} label={vault}>
                            {list.map((s) => (
                              <option key={s.id} value={s.id}>
                                {s.display_name}
                              </option>
                            ))}
                          </optgroup>
                        ))}
                      </Select>
                    )}
                  </Field>
                </div>

                {selectedAgentId && service ? (
                  <>
                    {crossAgent && (
                      <Alert tone="warning" title="Cross-User Opt-In Grant">
                        You are granting{" "}
                        <code className="font-mono">
                          @{crossAgent.owner_username} / {crossAgent.slug}
                        </code>{" "}
                        — an Agent owned by another User — access to your Service{" "}
                        <code className="font-mono">
                          {service.vault_slug}/{service.slug}
                        </code>
                        . Prefer <b>ask</b> rules so every call needs your approval. Revoke at any time.
                      </Alert>
                    )}
                    <GrantNotices
                      notice={notice}
                      target={target}
                      outdated={outdated}
                      onDismiss={() => setNotice(null)}
                      onReload={() => void reloadGrant()}
                      onReloadTools={() => draft.requestDiscard(() => void reloadGrant())}
                    />
                    <PolicyEditor
                      key={`${selectedAgentId}/${selectedServiceId}/${revision}`}
                      service={service}
                      grant={activeGrant}
                      presets={outdated ? undefined : loaded?.value}
                      presetsUnavailable={presetsUnavailable}
                      evaluate={evaluate}
                      onSave={onSave}
                      onCancel={hasAnyGrants ? cancelEditing : undefined}
                      onStale={() => setNotice({ kind: "conflict", target, label })}
                      onDraftChange={draft.onDraftChange}
                      saving={saving === target}
                    />
                  </>
                ) : (
                  <p className="border-t border-border/70 py-6 text-sm text-muted">
                    Select an Agent and a Service above. Without an explicit Grant, MAST refuses all calls.
                  </p>
                )}
              </div>
            ) : mode === "edit" && service ? (
              <div
                className="flex min-h-full flex-col gap-5 px-5 pt-5 pb-0 sm:px-6 sm:pt-6"
                aria-label={`Edit Grant ${activeGrant ? `${activeGrant.agent_slug} to ${activeGrant.service_slug}` : ""}`}
              >
                <button
                  type="button"
                  onClick={backToGrantList}
                  className="-my-2 inline-flex min-h-11 w-fit items-center gap-1 text-xs font-medium text-muted hover:text-fg sm:my-0 sm:min-h-0 lg:hidden"
                >
                  <ChevronLeft className="h-3.5 w-3.5" aria-hidden /> All Grants
                </button>

                <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                  <div className="min-w-0 flex-1">
                    <h2 className="break-words [overflow-wrap:anywhere] font-display text-[28px] font-normal leading-tight text-fg">
                      {agentDisplay(
                        selectedAgentId,
                        activeGrant?.agent_slug ?? selectedAgentId,
                        ownById,
                        crossById,
                      )}{" "}
                      → {service.display_name}
                    </h2>
                    {(() => {
                      const editEndpointPath = grantEndpointPath(activeGrant, service);
                      return (
                        (editEndpointPath || crossAgent) && (
                          <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted">
                            {editEndpointPath && <code className="break-all font-mono">{editEndpointPath}</code>}
                            {crossAgent && (
                              <Badge tone="ask">
                                <UserRoundPlus className="h-3 w-3" aria-hidden /> Cross-User Opt-In Grant
                              </Badge>
                            )}
                          </div>
                        )
                      );
                    })()}
                  </div>
                  <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                    {activeGrant?.manageable && activeGrant.revoked_at && (
                      <Button size="sm" variant="secondary" className="min-h-11 sm:min-h-0" onClick={() => setRestoring({ grant: activeGrant, service })}>
                        Restore Grant
                      </Button>
                    )}
                    {activeGrant?.manageable && !activeGrant.revoked_at && (
                      <Button
                        size="sm"
                        variant="ghost"
                        className="min-h-11 text-deny-ink sm:min-h-0"
                        onClick={() => setConfirmGrantAction({ kind: "revoke", grant: activeGrant })}
                      >
                        <XCircle className="h-3.5 w-3.5 shrink-0" aria-hidden /> Revoke Grant
                      </Button>
                    )}
                  </div>
                </div>

                {crossAgent && (
                  <Alert tone="warning" title="Cross-User Opt-In Grant">
                    You are granting{" "}
                    <code className="font-mono">
                      @{crossAgent.owner_username} / {crossAgent.slug}
                    </code>{" "}
                    — an Agent owned by another User — access to your Service{" "}
                    <code className="font-mono">
                      {service.vault_slug}/{service.slug}
                    </code>
                    . Prefer <b>ask</b> rules so every call needs your approval. Revoke at any time.
                  </Alert>
                )}

                <GrantNotices
                  notice={notice}
                  target={target}
                  outdated={outdated}
                  onDismiss={() => setNotice(null)}
                  onReload={() => void reloadGrant()}
                  onReloadTools={() => draft.requestDiscard(() => void reloadGrant())}
                />

                <PolicyEditor
                  key={`${selectedAgentId}/${selectedServiceId}/${revision}`}
                  service={service}
                  grant={activeGrant}
                  presets={outdated ? undefined : loaded?.value}
                  presetsUnavailable={presetsUnavailable}
                  evaluate={evaluate}
                  onSave={onSave}
                  onCancel={cancelEditing}
                  onStale={() => setNotice({ kind: "conflict", target, label })}
                  onDraftChange={draft.onDraftChange}
                  saving={saving === target}
                />
              </div>
            ) : mode === "edit" ? (
              <div className="flex flex-col gap-4 p-5 sm:p-6">
                <Alert tone="warning" title="Service unavailable">
                  This Service could not be loaded, so its Policy Rules cannot be edited right now.
                </Alert>
                <div>
                  <Button size="sm" variant="ghost" onClick={cancelEditing}>
                    Back
                  </Button>
                </div>
              </div>
            ) : activeGrant ? (
              <GrantDetail
                grant={activeGrant}
                service={service}
                agentName={agentDisplay(activeGrant.agent_id, activeGrant.agent_slug, ownById, crossById)}
                crossAgent={crossAgent}
                syncedAt={syncedAt.get(activeGrant.service_id)}
                notice={notice?.target === target ? notice : null}
                onDismissNotice={() => setNotice(null)}
                onReload={() => void reloadGrant()}
                onEdit={() => startEditing(activeGrant)}
                onRestore={() => service && setRestoring({ grant: activeGrant, service })}
                onRevoke={() => setConfirmGrantAction({ kind: "revoke", grant: activeGrant })}
                onDelete={() => setConfirmGrantAction({ kind: "delete", grant: activeGrant })}
                onBack={() => setMobileDetailOpen(false)}
              />
            ) : null}
          </div>
        </div>
      )}

      <RestoreDialog
        reviewed={restoring}
        unsavedEdits={draft.dirty}
        onClose={() => setRestoring(null)}
        onRestore={(reviewed) =>
          restoreGrant(reviewed.grant.id, {
            revoked: false,
            expected_grant_revision: reviewed.grant.grant_revision,
            expected_service_revision: reviewed.service.service_revision,
          })
        }
      />

      <ConfirmDialog
        open={!!confirmGrantAction}
        title={confirmGrantAction?.kind === "delete" ? "Delete Grant?" : "Revoke Grant?"}
        confirmLabel={confirmGrantAction?.kind === "delete" ? "Delete Grant" : "Revoke Grant"}
        onClose={() => setConfirmGrantAction(null)}
        onConfirm={async (signal) => {
          if (!confirmGrantAction) return;
          const targetGrant = confirmGrantAction.grant;
          if (confirmGrantAction.kind === "revoke") {
            // Never conditional: revoking has to work however out of date this page is.
            // Let errors propagate so ConfirmDialog stays open for inline retry.
            const res = await api.patchGrant(targetGrant.id, { revoked: true }, signal);
            upsert(res.grant);
            setNotice(null);
            if (!draft.live.current.dirty) restart();
          } else {
            await api.deleteGrant(targetGrant.id, signal);
            data.setData((d) => (d ? { ...d, grants: d.grants.filter((x) => x.id !== targetGrant.id) } : d));
            draft.clearDirty();
            setMode("view");
            setMobileDetailOpen(false);
            restart();
          }
        }}
      >
        <p className="text-muted">
          {confirmGrantAction?.kind === "delete"
            ? "Permanently deletes this Grant and its Policy Rules. This cannot be undone."
            : "The Agent will immediately lose all access to this Service and its active Leases will be revoked."}
        </p>
      </ConfirmDialog>

      <ConfirmDialog
        open={draft.pendingDiscard}
        title={DISCARD}
        confirmLabel="Discard changes"
        onClose={draft.cancelDiscard}
        onConfirm={async () => draft.confirmDiscard()}
      >
        <p className="text-muted">Your edits to this Grant have not been saved yet.</p>
      </ConfirmDialog>
    </div>
  );
}

function GrantNotices({
  notice,
  target,
  outdated,
  onDismiss,
  onReload,
  onReloadTools,
}: {
  notice: Notice | null;
  target: string;
  outdated: boolean;
  onDismiss: () => void;
  onReload: () => void;
  onReloadTools: () => void;
}) {
  const mine = notice?.target === target ? notice : null;
  return (
    <>
      {mine?.kind === "error" && <Alert tone="danger">{mine.message}</Alert>}
      {mine?.kind === "conflict" && (
        <Alert tone="danger" title="This Grant or its Service changed">
          <p>
            Nothing was saved or restored. Another User changed the Grant, its Service or its tools, or an approval was
            promoted to Allow. What is below is out of date; reloading replaces it, and any draft, with the current
            Grant.
          </p>
          <Button size="sm" className="mt-2 min-h-11 sm:min-h-0" onClick={onReload}>
            Discard draft and reload
          </Button>
        </Alert>
      )}
      {mine?.kind === "saved" && (
        <div
          role="status"
          aria-live="polite"
          className="flex items-center justify-between gap-3 rounded-sm border border-allow/35 bg-allow/10 px-3.5 py-2.5 text-sm text-allow-ink"
        >
          <span>Grant saved.</span>
          <button
            type="button"
            onClick={onDismiss}
            aria-label="Dismiss status message"
            className="inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-sm text-allow-ink/80 hover:bg-allow/15 hover:text-allow-ink sm:h-8 sm:w-8"
          >
            <X className="h-4 w-4" aria-hidden />
          </button>
        </div>
      )}
      {outdated && (
        <Alert title="The tool catalog changed since this page loaded">
          <Button size="sm" className="min-h-11 sm:min-h-0" onClick={onReloadTools}>
            Reload tools
          </Button>
        </Alert>
      )}
    </>
  );
}

/** Calm read-only editorial ledger for a Grant (matching Services, Vaults, Bundles, and Agents). */
function GrantDetail({
  grant: g,
  service,
  agentName,
  crossAgent,
  syncedAt,
  notice,
  onDismissNotice,
  onReload,
  onEdit,
  onRestore,
  onRevoke,
  onDelete,
  onBack,
}: {
  grant: GrantDto;
  service: ServiceDto | null;
  agentName: string;
  crossAgent: DirectoryAgentDto | null;
  syncedAt: number | null | undefined;
  notice: Notice | null;
  onDismissNotice: () => void;
  onReload: () => void;
  onEdit: () => void;
  onRestore: () => void;
  onRevoke: () => void;
  onDelete: () => void;
  onBack: () => void;
}) {
  const [ruleFilter, setRuleFilter] = useState("");
  const allowCount = g.rules.filter((r) => r.effect === "allow").length;
  const askCount = g.rules.filter((r) => r.effect === "ask").length;
  const denyCount = g.rules.filter((r) => r.effect === "deny").length;
  const discoveredCount = service?.discovered_tools.filter((t) => t.callable).length ?? 0;

  const filteredRules = useMemo(() => {
    const q = ruleFilter.trim().toLowerCase();
    if (!q) return g.rules;
    return g.rules.filter(
      (r) => r.capability.toLowerCase().includes(q) || r.effect.toLowerCase().includes(q),
    );
  }, [g.rules, ruleFilter]);

  const serviceTitle = service?.display_name ?? `${g.vault_slug}/${g.service_slug}`;
  const endpointPath = grantEndpointPath(g, service);

  return (
    <div
      className="flex flex-col gap-6 p-5 sm:p-6"
      aria-label={`Grant ${g.agent_slug} to ${g.vault_slug}/${g.service_slug}`}
    >
      <button
        type="button"
        onClick={onBack}
        className="-my-2 inline-flex min-h-11 w-fit items-center gap-1 text-xs font-medium text-muted hover:text-fg sm:my-0 sm:min-h-0 lg:hidden"
      >
        <ChevronLeft className="h-3.5 w-3.5" aria-hidden /> All Grants
      </button>

      {/* Editorial header: Agent → Service + endpoint + status on left, actions on right */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <h2 className="break-words [overflow-wrap:anywhere] font-display text-[30px] font-normal leading-tight text-fg">
            {agentName} → {serviceTitle}
          </h2>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-[13px] text-muted">
            {endpointPath && <code className="break-all font-mono text-xs">{endpointPath}</code>}
            {endpointPath && (
              <span aria-hidden className="text-border-strong">
                ·
              </span>
            )}
            {g.status === "active" ? (
              <span className="font-medium text-allow-ink">Active</span>
            ) : (
              <span className="font-medium capitalize text-deny-ink">{g.status}</span>
            )}
            {crossAgent && (
              <Badge tone="ask">
                <UserRoundPlus className="h-3 w-3" aria-hidden /> Cross-User Opt-In Grant
              </Badge>
            )}
          </div>
        </div>

        {g.manageable && (
          <div className="flex shrink-0 flex-wrap items-center gap-1">
            {service && (
              <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-0" onClick={onEdit}>
                <Pencil className="h-3.5 w-3.5 shrink-0" aria-hidden /> Edit
              </Button>
            )}
            {g.revoked_at ? (
              <>
                {service && (
                  <Button size="sm" variant="primary" className="min-h-11 sm:min-h-0" onClick={onRestore}>
                    Restore Grant
                  </Button>
                )}
                <Button
                  size="icon"
                  variant="ghost"
                  className="h-11 w-11 text-muted hover:text-deny-ink sm:h-8 sm:w-8"
                  aria-label="Delete Grant"
                  onClick={onDelete}
                >
                  <Trash2 className="h-4 w-4 shrink-0" aria-hidden />
                </Button>
              </>
            ) : (
              <Button size="sm" variant="ghost" className="min-h-11 text-deny-ink sm:min-h-0" onClick={onRevoke}>
                <XCircle className="h-3.5 w-3.5 shrink-0" aria-hidden /> Revoke Grant
              </Button>
            )}
          </div>
        )}
      </div>

      {g.manageable === false && (
        <Alert title="Read-only">
          A Vault owner or editor made this Grant, so only they can change it.
        </Alert>
      )}

      {g.status !== "active" && (
        <Alert tone="warning" title={`This Grant is ${g.status}`}>
          The Agent has no access. Everything below describes what would apply if the Grant were active.
        </Alert>
      )}

      {notice?.kind === "saved" && (
        <div
          role="status"
          aria-live="polite"
          className="flex items-center justify-between gap-3 rounded-sm border border-allow/35 bg-allow/10 px-3.5 py-2.5 text-sm text-allow-ink"
        >
          <span>Grant saved.</span>
          <button
            type="button"
            onClick={onDismissNotice}
            aria-label="Dismiss status message"
            className="inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-sm text-allow-ink/80 hover:bg-allow/15 hover:text-allow-ink sm:h-8 sm:w-8"
          >
            <X className="h-4 w-4" aria-hidden />
          </button>
        </div>
      )}
      {notice?.kind === "error" && <Alert tone="danger">{notice.message}</Alert>}
      {notice?.kind === "conflict" && (
        <Alert tone="danger" title="This Grant or its Service changed">
          <p>Nothing was saved or restored. Reload to view the latest Grant.</p>
          <Button size="sm" className="mt-2 min-h-11 sm:min-h-0" onClick={onReload}>
            Discard draft and reload
          </Button>
        </Alert>
      )}

      {/* Editorial summary ledger */}
      <dl className="divide-y divide-border/70 border-y border-border/70 text-sm">
        <div className={LEDGER_ROW}>
          <dt className="text-xs font-medium text-muted">Unknown tools</dt>
          <dd className="min-w-0">
            {g.unknown_tool_action === "ask" ? (
              <span className="font-medium text-ask-ink">Ask for approval</span>
            ) : (
              <span className="font-medium text-deny-ink">Deny (fail-closed)</span>
            )}
          </dd>
        </div>
        <div className={LEDGER_ROW}>
          <dt className="text-xs font-medium text-muted">Approval limits</dt>
          <dd className="min-w-0 tabular-nums text-fg">
            Max {g.max_pending_approvals} pending · {g.deny_cooldown_seconds}s deny cooldown
          </dd>
        </div>
        {(discoveredCount > 0 || !!g.unreviewed_tool_count) && (
          <div className={LEDGER_ROW}>
            <dt className="text-xs font-medium text-muted">Tool coverage</dt>
            <dd className="min-w-0 text-fg">
              {g.unreviewed_tool_count ? (
                <span className="font-medium text-ask-ink">
                  {g.unreviewed_tool_count} {g.unreviewed_tool_count === 1 ? "tool" : "tools"} without a rule · last
                  synced {relativeTime(syncedAt)}
                </span>
              ) : (
                <span>All {discoveredCount} discovered tools covered</span>
              )}
            </dd>
          </div>
        )}
      </dl>

      {/* Read-only Policy Rules list */}
      <section aria-label="Policy Rules" className="flex flex-col gap-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-sans text-xs font-semibold uppercase tracking-[0.06em] text-muted">
            Policy Rules ({g.rules.length})
          </h3>
          {g.rules.length > 0 && (
            <div className="flex items-center gap-2 text-xs tabular-nums text-muted">
              <span className="font-medium text-allow-ink">{allowCount} allow</span>
              <span aria-hidden>·</span>
              <span className="font-medium text-ask-ink">{askCount} ask</span>
              <span aria-hidden>·</span>
              <span className="font-medium text-deny-ink">{denyCount} deny</span>
            </div>
          )}
        </div>

        {g.rules.length > 10 && (
          <Input
            type="search"
            aria-label="Filter saved rules"
            placeholder="Filter rules…"
            className="h-8 w-full text-[13px] sm:w-64"
            value={ruleFilter}
            onChange={(e) => setRuleFilter(e.target.value)}
          />
        )}

        {g.rules.length === 0 ? (
          <p className="border-t border-border/70 py-3 text-[13px] text-muted">
            No explicit Policy Rules — all capabilities fall back to{" "}
            <strong className="font-medium text-fg">{g.unknown_tool_action}</strong>.
          </p>
        ) : filteredRules.length === 0 ? (
          <p className="border-t border-border/70 py-3 text-[13px] text-muted">No rules match “{ruleFilter}”.</p>
        ) : (
          <ul aria-label="Saved policy rules" className="divide-y divide-border/70 border-y border-border/70">
            {filteredRules.map((r) => {
              const hasConstraints = minifyJson(r.constraints_json) !== "{}";
              return (
                <li key={r.id} className="flex flex-wrap items-center justify-between gap-3 py-2 text-sm">
                  <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                    <code className="break-all font-mono text-xs text-fg">{printable(r.capability)}</code>
                    {hasConstraints && (
                      <Badge title={r.constraints_json}>constrained</Badge>
                    )}
                  </div>
                  <EffectChip effect={r.effect} />
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}

/** Agent-plane endpoints for an inbound cross-User Grant (`/mcp/u/<owner>/…`, `/proxy/u/<owner>/…`). */
function inboundEndpoints(g: GrantDto): { mcp?: string; proxy?: string } {
  if (g.mcp_endpoint_path === "") return {};
  if (g.mcp_endpoint_path?.startsWith("/proxy/")) {
    return { proxy: g.mcp_endpoint_path.endsWith("/") ? g.mcp_endpoint_path : `${g.mcp_endpoint_path}/` };
  }
  if (g.mcp_endpoint_path?.startsWith("/mcp/")) {
    return { mcp: g.mcp_endpoint_path };
  }
  const owner = encodeURIComponent(g.owner_username ?? "");
  const tail = `${encodeURIComponent(g.vault_slug)}/${encodeURIComponent(g.service_slug)}`;
  return {
    mcp: `/mcp/u/${owner}/${tail}`,
    proxy: `/proxy/u/${owner}/${tail}/`,
  };
}

const absolute = (path: string) => (typeof window === "undefined" ? path : `${window.location.origin}${path}`);

/** Read-only inspector for an inbound cross-User Grant shared with one of the User's Agents. */
function InboundGrantDetail({ grant: g, onBack }: { grant: GrantDto; onBack: () => void }) {
  const ep = inboundEndpoints(g);
  return (
    <div
      className="flex flex-col gap-6 p-5 sm:p-6"
      aria-label={`Inbound grant ${g.agent_slug} from @${g.owner_username ?? "unknown"}`}
    >
      <button
        type="button"
        onClick={onBack}
        className="-my-2 inline-flex min-h-11 w-fit items-center gap-1 text-xs font-medium text-muted hover:text-fg sm:my-0 sm:min-h-0 lg:hidden"
      >
        <ChevronLeft className="h-3.5 w-3.5" aria-hidden /> Shared With My Agents
      </button>

      <div>
        <h2 className="break-words [overflow-wrap:anywhere] font-display text-[30px] font-normal leading-tight text-fg">
          {g.vault_slug}/{g.service_slug}
        </h2>
        <div className="mt-1 flex flex-wrap items-center gap-2 text-[13px] text-muted">
          <span className="inline-flex items-center gap-1">
            <Inbox className="h-3.5 w-3.5 text-accent" aria-hidden /> Shared by @{g.owner_username ?? "unknown"} with{" "}
            <code className="font-mono text-xs text-fg">{g.agent_slug}</code>
          </span>
          <span aria-hidden className="text-border-strong">
            ·
          </span>
          <span className={g.status === "active" ? "font-medium capitalize text-allow-ink" : "font-medium capitalize text-deny-ink"}>
            {g.status}
          </span>
        </div>
      </div>

      <Alert title="Shared With My Agents">
        Cross-User Grant owned by @{g.owner_username ?? "unknown"}. Read-only — the owning User manages the Grant.
      </Alert>

      {(ep.mcp || ep.proxy) && (
        <div className="flex flex-col gap-2">
          {ep.mcp && <EndpointRow label="MCP" path={ep.mcp} />}
          {ep.proxy && <EndpointRow label="HTTP proxy" path={ep.proxy} />}
        </div>
      )}

      <dl className="divide-y divide-border/70 border-y border-border/70 text-sm">
        <div className={LEDGER_ROW}>
          <dt className="text-xs font-medium text-muted">Unknown tools</dt>
          <dd className="min-w-0 font-medium text-fg">{g.unknown_tool_action}</dd>
        </div>
      </dl>

      <section aria-label="Granted rules" className="flex flex-col gap-2">
        <h3 className="font-sans text-xs font-semibold uppercase tracking-[0.06em] text-muted">
          Granted Policy Rules ({g.rules.length})
        </h3>
        {g.rules.length === 0 ? (
          <p className="border-t border-border/70 py-3 text-[13px] text-muted">
            No Policy Rules — unknown capabilities fall back to {g.unknown_tool_action}.
          </p>
        ) : (
          <ul aria-label="Granted rules" className="divide-y divide-border/70 border-y border-border/70">
            {g.rules.map((r) => (
              <li key={r.id} className="flex items-center justify-between gap-3 py-2 text-sm">
                <code className="break-all font-mono text-xs text-fg">{printable(r.capability)}</code>
                <EffectChip effect={r.effect} />
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

function EndpointRow({ label, path }: { label: string; path: string }) {
  return (
    <div className="flex items-center gap-2 rounded-sm border border-border bg-bg px-3 py-1.5">
      <span className="w-20 shrink-0 text-xs text-muted">{label}</span>
      <code aria-label={`${label} endpoint`} className="min-w-0 flex-1 truncate font-mono text-xs" title={path}>
        {path}
      </code>
      <CopyButton value={absolute(path)} label={`Copy ${label} URL`} />
    </div>
  );
}
