import { useEffect, useState, type ReactNode } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { ChevronLeft, ChevronRight, Plus, Search, Vault as VaultIcon } from "lucide-react";
import { LoadError, LoadingSkeleton } from "@/components/Loaded";
import { PageHeader, EmptyState } from "@/components/PageHeader";
import { LockBadge, LockPolicyBadge, UnmatchedHostPolicyBadge } from "@/components/badges";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Alert } from "@/components/ui/alert";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { useApi } from "@/app/ApiContext";
import { cn } from "@/lib/cn";
import { canEditServices } from "@/lib/roles";
import type { ServiceDto, ServiceKind, VaultDto } from "@/lib/types";
import { useVaultServices, type VaultServices } from "@/lib/useVaultServices";
import { useVaults, vaultDisplayLabel, type VaultsState } from "@/lib/vaults";
import { AddServicePane } from "./AddService";
import { ConnectOAuthDialog } from "./ConnectOAuth";
import { ServiceCard, type ServiceAction } from "./ServiceCard";
import { EditServicePane, RotateCredentialDialog } from "./ServiceDialogs";
import { SERVICE_KIND_LABEL, serviceAttention } from "./serviceMeta";

function matchesService(s: ServiceDto, query: string, kind: ServiceKind | ""): boolean {
  if (kind && s.service_kind !== kind) return false;
  if (!query) return true;
  const q = query.toLowerCase();
  return (
    s.display_name.toLowerCase().includes(q) ||
    s.slug.toLowerCase().includes(q) ||
    s.vault_slug.toLowerCase().includes(q) ||
    (s.upstream_url?.toLowerCase().includes(q) ?? false)
  );
}

type VaultFilterResolution =
  | { kind: "all" }
  | { kind: "matched"; vault: VaultDto }
  | { kind: "not_found"; value: string }
  | { kind: "ambiguous"; slug: string; matches: VaultDto[] };

function resolveVaultFilter(
  vaults: VaultDto[],
  vaultIdParam: string | null,
  vaultSlugParam: string | null,
): VaultFilterResolution {
  if (vaultIdParam) {
    const match = vaults.find((v) => v.id === vaultIdParam);
    return match ? { kind: "matched", vault: match } : { kind: "not_found", value: vaultIdParam };
  }
  if (vaultSlugParam) {
    const matches = vaults.filter((v) => v.slug === vaultSlugParam);
    if (matches.length === 1) return { kind: "matched", vault: matches[0]! };
    if (matches.length > 1) return { kind: "ambiguous", slug: vaultSlugParam, matches };
    return { kind: "not_found", value: vaultSlugParam };
  }
  return { kind: "all" };
}

/** Asks for another Vault instead of showing the Services of one that was not meant. */
function UnresolvedVault({
  filter,
  vaults,
  onPick,
  onAll,
}: {
  filter: Extract<VaultFilterResolution, { kind: "not_found" | "ambiguous" }>;
  vaults: VaultDto[];
  onPick: (v: VaultDto) => void;
  onAll: () => void;
}) {
  const ambiguous = filter.kind === "ambiguous";
  return (
    <EmptyState plate="compass" title={ambiguous ? "Select a specific Vault" : "Vault not found"}>
      <p>
        {ambiguous ? "Several Vaults share the slug " : "No Vault matches "}
        <code className="font-mono">{ambiguous ? filter.slug : filter.value}</code>.
      </p>
      <div className="mt-4 flex flex-wrap justify-center gap-2">
        {ambiguous &&
          filter.matches.map((v) => (
            <Button key={v.id} size="sm" onClick={() => onPick(v)}>
              {vaultDisplayLabel(v, vaults)}
            </Button>
          ))}
        <Button size="sm" variant={ambiguous ? "ghost" : undefined} onClick={onAll}>
          Show all Vaults
        </Button>
      </div>
    </EmptyState>
  );
}

function AddServiceButton({ onClick }: { onClick: () => void }) {
  return (
    <Button variant="primary" className="min-h-11 sm:min-h-0" onClick={onClick}>
      <Plus className="h-4 w-4" aria-hidden /> Add Service
    </Button>
  );
}

type VaultPicker = {
  vaults: VaultDto[];
  data: VaultServices;
  selectedId: string;
  onSelect: (id: string | null) => void;
};

/**
 * Editorial master-detail Services workbench, plus every dialog about them. `instead` replaces
 * the workbench body (e.g. an unresolved Vault filter), while modal dialogs stay open across
 * refreshes so a user still sees any refusal error.
 */
function ServiceWorkbench({
  state,
  shown,
  data,
  nameVaults = false,
  vaultPicker,
  adding,
  onAdding,
  instead,
}: {
  state: VaultsState;
  shown: VaultDto[];
  data: VaultServices;
  /** Whether each Service names its Vault in the index and header. */
  nameVaults?: boolean;
  /** Shown inside the left pane header on cross-Vault views with 2+ Vaults. */
  vaultPicker?: VaultPicker;
  adding: boolean;
  onAdding: (open: boolean) => void;
  instead?: ReactNode;
}) {
  const api = useApi();
  const vaults = state.vaults ?? [];
  const allItems = shown.flatMap((v) => data.byVault.get(v.id) ?? []);
  const [query, setQuery] = useState("");
  const [kindFilter, setKindFilter] = useState<ServiceKind | "">("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [mobileDetailOpen, setMobileDetailOpen] = useState(false);

  const trimmedQuery = query.trim();
  const filtered = Boolean(trimmedQuery || kindFilter);
  const items = filtered ? allItems.filter((s) => matchesService(s, trimmedQuery, kindFilter)) : allItems;
  const selected = items.find((s) => s.id === selectedId) ?? items[0] ?? null;
  const failed = shown.filter((v) => data.errors.has(v.id));
  const addable = shown.filter(canEditServices);
  const only = shown.length === 1 && vaults.length > 1 ? vaultDisplayLabel(shown[0]!, vaults) : null;
  const vaultOf = (s: ServiceDto) => vaults.find((v) => v.id === s.vault_id);

  // Keeps the Service it was opened for across same-Vault refreshes: a refresh must not take away
  // a draft, an error or a new CA key. Closes when the User loses edit rights or switches Vaults.
  const [dialog, setDialog] = useState<{ action: ServiceAction; service: ServiceDto } | null>(null);
  const dialogVault = dialog && vaultOf(dialog.service);
  const readOnly = Boolean(dialogVault && !canEditServices(dialogVault));
  const about = (action: ServiceAction) => (dialog?.action === action ? dialog.service : null);
  const editing = about("edit");
  const editingOutsideShown = Boolean(editing && shown.length > 0 && !shown.some((v) => v.id === editing.vault_id));
  useEffect(() => {
    if (readOnly || editingOutsideShown) setDialog(null);
  }, [readOnly, editingOutsideShown]);
  const deleting = about("delete");
  const closeDialog = () => setDialog(null);

  const replace = (s: ServiceDto) =>
    data.setVaultServices(s.vault_id, (list) => list.map((x) => (x.id === s.id ? s : x)));
  const refresh = () => {
    void state.refresh();
    void data.refresh();
  };
  const clearFilters = () => {
    setQuery("");
    setKindFilter("");
  };

  useEffect(() => {
    if (adding) {
      setDialog((cur) => (cur?.action === "edit" ? null : cur));
      setMobileDetailOpen(true);
    }
  }, [adding]);

  const loading = !state.vaults || (data.loading && allItems.length === 0);
  const showVaultSelect = Boolean(vaultPicker && vaultPicker.vaults.length > 1);
  const hasVaultSwitch = showVaultSelect && vaultPicker!.selectedId !== "";
  // Failing to load is not the same as having none — keep the picker usable when other Vaults exist.
  const nothingToShow = !adding && (state.vaults ? allItems.length === 0 && failed.length > 0 && !hasVaultSwitch : !state.loading);
  // Show the split shell whenever Services exist, an inline edit/create is open, or switching Vaults on an empty/failed filtered Vault.
  const showSplit = !loading && (allItems.length > 0 || Boolean(editing) || adding || hasVaultSwitch);

  let body: ReactNode;
  if (instead) {
    body = instead;
  } else if (nothingToShow) {
    body = null;
  } else if (loading) {
    body = <LoadingSkeleton what="Services" rows={4} />;
  } else if (!showSplit) {
    body = (
      <EmptyState plate="mast" title={only ? `No Services in ${only}` : "No Services yet"}>
        {addable.length > 0 ? (
          <>
            <p>
              Add a remote MCP server, API token / HTTP proxy, SSH target, or login item to store its Credential and
              broker it to Agents.
            </p>
            <div className="mt-4">
              <AddServiceButton onClick={() => onAdding(true)} />
            </div>
          </>
        ) : (
          <p>
            You have member access to {only ?? "every Vault here"}. Only Vault owners and editors can add Services here.
          </p>
        )}
      </EmptyState>
    );
  } else {
    const selectedVault = selected ? vaultOf(selected) : undefined;
    const activeId = adding ? null : (editing?.id ?? selected?.id);
    const showMobileDetail = mobileDetailOpen && Boolean(adding || editing || (selected && selectedVault));
    const applyFilter = (nextQuery: string, nextKind: ServiceKind | "") => {
      setQuery(nextQuery);
      setKindFilter(nextKind);
      if (editing && !matchesService(editing, nextQuery.trim(), nextKind)) setDialog(null);
    };
    body = (
      <div className="grid grid-cols-1 overflow-hidden rounded-sm border border-border bg-surface lg:min-h-0 lg:flex-1 lg:grid-cols-[296px_minmax(0,1fr)] lg:grid-rows-[minmax(0,1fr)] xl:grid-cols-[316px_minmax(0,1fr)]">
        {/* Left index pane */}
        <div
          className={cn(
            "flex min-h-0 min-w-0 flex-col border-border bg-bg/35 lg:border-r",
            showMobileDetail ? "hidden lg:flex" : "flex",
          )}
        >
          <div className="flex shrink-0 flex-col gap-2 border-b border-border p-3">
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted"
                aria-hidden
              />
              <Input
                type="search"
                aria-label="Search services"
                placeholder="Search services…"
                value={query}
                onChange={(e) => applyFilter(e.target.value, kindFilter)}
                className="h-11 bg-surface pl-8 text-[13px] sm:h-8"
              />
            </div>
            <div className={cn("grid gap-1.5", showVaultSelect ? "grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)]" : "grid-cols-1")}>
              {showVaultSelect && (
                <Select
                  aria-label="Filter by Vault"
                  value={vaultPicker!.selectedId}
                  onChange={(e) => {
                    if (dialog?.action === "edit") setDialog(null);
                    if (adding) onAdding(false);
                    setMobileDetailOpen(false);
                    vaultPicker!.onSelect(e.target.value || null);
                  }}
                  className="h-11 bg-surface pl-2.5 pr-7 text-xs sm:h-8"
                >
                  <option value="">All Vaults ({vaultPicker!.data.services.length})</option>
                  {vaultPicker!.vaults.map((v) => (
                    <option key={v.id} value={v.id}>
                      {vaultDisplayLabel(v, vaultPicker!.vaults)} ({vaultPicker!.data.byVault.get(v.id)?.length ?? "–"})
                      {v.unlocked ? "" : " · locked"}
                    </option>
                  ))}
                </Select>
              )}
              <Select
                aria-label="Filter by kind"
                value={kindFilter}
                onChange={(e) => applyFilter(query, e.target.value as ServiceKind | "")}
                className="h-11 bg-surface pl-2.5 pr-7 text-xs sm:h-8"
              >
                <option value="">All kinds</option>
                <option value="mcp_remote">Remote MCP</option>
                <option value="http_upstream">HTTP proxy</option>
                <option value="ssh_target">SSH CA</option>
                <option value="generic_secret">Login</option>
              </Select>
            </div>
          </div>

          <div className="min-h-0 flex-1 lg:overflow-y-auto">
            {items.length === 0 ? (
              <div className="flex flex-col items-center gap-2 px-4 py-8 text-center text-xs text-muted">
                <span>{filtered && allItems.length > 0 ? "No matching Services" : only ? `No Services in ${only}` : "No Services yet"}</span>
                {filtered && allItems.length > 0 && (
                  <Button size="sm" variant="ghost" onClick={clearFilters}>
                    Clear filters
                  </Button>
                )}
              </div>
            ) : (
              <ul aria-label="Services" className="divide-y divide-border/55">
                {items.map((s) => {
                  const v = vaultOf(s)!;
                  const active = activeId === s.id;
                  const attn = serviceAttention(s, !v.unlocked);
                  const sub = nameVaults && (!vaultPicker || !vaultPicker.selectedId)
                    ? vaultDisplayLabel(v, vaults)
                    : SERVICE_KIND_LABEL[s.service_kind];
                  return (
                    <li key={s.id}>
                      <button
                        type="button"
                        aria-current={active ? "true" : undefined}
                        onClick={() => {
                          if (adding) onAdding(false);
                          setSelectedId(s.id);
                          setMobileDetailOpen(true);
                          if (dialog?.action === "edit" && dialog.service.id !== s.id) setDialog(null);
                        }}
                        className={cn(
                          "flex min-h-11 w-full items-center gap-2.5 px-3.5 py-2.5 text-left transition-colors sm:min-h-0",
                          active ? "bg-surface-2 text-fg" : "text-fg hover:bg-surface-2/55",
                        )}
                      >
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-[13.5px] font-semibold leading-snug">{s.display_name}</div>
                          <div className="truncate text-xs text-muted">
                            {sub}
                            {attn && (
                              <>
                                {" · "}
                                <span className={attn === "error" ? "font-medium text-deny-ink" : "font-medium text-ask-ink"}>
                                  {attn === "error" ? "No credential" : "Expired"}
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
            )}
          </div>
        </div>

        {/* Right editorial detail / inline edit or create pane */}
        <div
          className={cn(
            "flex min-h-0 min-w-0 flex-col bg-surface lg:overflow-y-auto",
            showMobileDetail ? "flex" : "hidden lg:flex",
          )}
        >
          {adding ? (
            <AddServicePane
              vaults={addable}
              onClose={() => {
                onAdding(false);
                if (allItems.length === 0) setMobileDetailOpen(false);
              }}
              onCreated={(s, opts) => {
                data.setVaultServices(s.vault_id, (services) => [...services, s]);
                setSelectedId(s.id);
                setMobileDetailOpen(true);
                if (opts?.connectOAuth) setDialog({ action: "connect", service: s });
              }}
              onRefresh={refresh}
            />
          ) : editing ? (
            <EditServicePane
              service={editing}
              vault={vaultOf(editing)}
              vaultLabel={nameVaults && vaultOf(editing) ? vaultDisplayLabel(vaultOf(editing)!, vaults) : undefined}
              onClose={closeDialog}
              onSaved={replace}
              onReloaded={(service) => setDialog({ action: "edit", service })}
              onRefresh={refresh}
            />
          ) : selected && selectedVault ? (
            <ServiceCard
              key={selected.id}
              service={selected}
              vault={selectedVault}
              vaultLabel={nameVaults ? vaultDisplayLabel(selectedVault, vaults) : undefined}
              backLabel={nameVaults ? "All Services" : "Vault Services"}
              onChange={replace}
              onAction={canEditServices(selectedVault) ? (action) => setDialog({ action, service: selected }) : undefined}
              onBack={() => setMobileDetailOpen(false)}
            />
          ) : (
            <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center text-sm text-muted">
              {filtered && allItems.length > 0 ? (
                <>
                  <p>No Services match the current search or filter.</p>
                  <Button size="sm" onClick={clearFilters}>
                    Clear filters
                  </Button>
                </>
              ) : (
                <>
                  <p>{only ? `No Services in ${only} yet.` : "Select a Service to inspect."}</p>
                  {addable.length > 0 && <AddServiceButton onClick={() => onAdding(true)} />}
                </>
              )}
            </div>
          )}
        </div>
      </div>
    );
  }

  return (
    <>
      {state.error && (
        <div className="shrink-0">
          <LoadError title="Could not load Vaults" error={state.error} onRetry={state.refresh} />
        </div>
      )}
      {failed.map((v) => (
        <div key={v.id} className="shrink-0">
          <LoadError
            title={`Could not load Services in ${vaultDisplayLabel(v, vaults)}`}
            error={data.errors.get(v.id)!}
            onRetry={() => data.refresh(v.id)}
          />
        </div>
      ))}
      {body}

      <ConnectOAuthDialog
        service={about("connect")}
        vaultLocked={(() => {
          const svc = about("connect");
          const v = svc ? vaultOf(svc) : undefined;
          return v ? !v.unlocked : false;
        })()}
        onClose={closeDialog}
        onConnected={replace}
        onRefresh={refresh}
      />
      <RotateCredentialDialog service={about("rotate")} onClose={closeDialog} onRotated={replace} onRefresh={refresh} />
      <ConfirmDialog
        open={!!deleting}
        title={`Delete ${deleting?.display_name ?? "Service"}?`}
        confirmLabel="Delete Service"
        confirmText={deleting?.slug}
        onClose={closeDialog}
        onConfirm={async (signal) => {
          if (!deleting) return;
          await api.deleteService(deleting.id, signal);
          data.setVaultServices(deleting.vault_id, (services) => services.filter((x) => x.id !== deleting.id));
        }}
        onAborted={refresh}
        onUnavailable={refresh}
      >
        <p className="text-muted">
          The encrypted Credential, Grants, and Bundle memberships for this Service are removed. Agents are refused immediately.
        </p>
      </ConfirmDialog>
    </>
  );
}

/** Cross-Vault view mounted at `/services`. */
export function AllServicesPage() {
  const [params, setParams] = useSearchParams();
  const state = useVaults();
  const vaults = state.vaults ?? [];
  const data = useVaultServices(vaults.map((v) => v.id));
  const [adding, setAdding] = useState(false);

  const filter: VaultFilterResolution = state.vaults
    ? resolveVaultFilter(vaults, params.get("vault_id"), params.get("vault"))
    : { kind: "all" };
  // Never more than was asked for: Add Service offers these Vaults too.
  const shown = filter.kind === "all" ? vaults : filter.kind === "matched" ? [filter.vault] : [];
  const setFilter = (vaultId: string | null) => setParams(vaultId ? { vault_id: vaultId } : {}, { replace: true });

  let instead: ReactNode;
  if (state.vaults?.length === 0) {
    instead = (
      <EmptyState plate="lock" title="Create a Vault first">
        <p>Services and Credentials live inside an encrypted Vault. Create your first Vault to get started.</p>
        <div className="mt-4">
          <Link
            to="/vaults"
            className="inline-flex h-9 items-center justify-center gap-1.5 rounded-sm bg-accent px-4 text-sm font-medium text-accent-fg hover:opacity-90"
          >
            <VaultIcon className="h-4 w-4" aria-hidden /> Go to Vaults
          </Link>
        </div>
      </EmptyState>
    );
  } else if (filter.kind === "ambiguous" || filter.kind === "not_found") {
    instead = <UnresolvedVault filter={filter} vaults={vaults} onPick={(v) => setFilter(v.id)} onAll={() => setFilter(null)} />;
  }

  return (
    // Matches AppShell <main>'s desktop vertical padding (md:py-8 md:pb-12 = 5rem).
    <div className="lg:flex lg:h-[calc(100dvh-5rem)] lg:flex-col">
      <div className="shrink-0">
        <PageHeader
          plate="sextant"
          title="Services"
          description="MCP servers, API tokens, SSH CAs, and logins across your Vaults."
          actions={shown.some(canEditServices) ? <AddServiceButton onClick={() => setAdding(true)} /> : undefined}
        />
      </div>
      <ServiceWorkbench
        state={state}
        shown={shown}
        data={data}
        nameVaults
        vaultPicker={{
          vaults,
          data,
          selectedId: filter.kind === "matched" ? filter.vault.id : "",
          onSelect: setFilter,
        }}
        adding={adding}
        onAdding={setAdding}
        instead={instead}
      />
    </div>
  );
}

/** Per-Vault view mounted at `/vaults/:slug/services`. */
export function ServicesPage() {
  const { slug = "" } = useParams();
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const state = useVaults();
  const vaults = state.vaults ?? [];
  const filter: VaultFilterResolution = state.vaults
    ? resolveVaultFilter(vaults, params.get("vault_id") ?? vaults.find((v) => v.id === slug)?.id ?? null, slug)
    : { kind: "all" };
  const vault = filter.kind === "matched" ? filter.vault : null;
  const shown = vault ? [vault] : [];
  const data = useVaultServices(shown.map((v) => v.id));
  const [adding, setAdding] = useState(false);

  const oauthConnected = params.get("oauth") === "connected" ? params.get("service") : null;
  const oauthError = params.get("oauth") === "error" ? (params.get("reason") ?? "unknown") : null;
  /** Forgets what the OAuth callback said, but not which Vault this is. */
  const dismiss = () =>
    setParams(
      (prev) => {
        for (const key of ["oauth", "service", "reason"]) prev.delete(key);
        return prev;
      },
      { replace: true },
    );
  const pick = (v: VaultDto) =>
    setParams(
      (prev) => {
        prev.set("vault_id", v.id);
        return prev;
      },
      { replace: true },
    );

  return (
    // Matches AppShell <main>'s desktop vertical padding (md:py-8 md:pb-12 = 5rem).
    <div className="lg:flex lg:h-[calc(100dvh-5rem)] lg:flex-col">
      <div className="shrink-0">
        <div className="mb-3 flex items-center gap-3 text-[13px] font-medium text-muted">
          <Link to="/vaults" className="inline-flex min-h-11 items-center gap-1 hover:text-fg sm:min-h-0">
            <ChevronLeft className="h-3.5 w-3.5" aria-hidden /> Vaults
          </Link>
          <span aria-hidden className="text-border-strong">·</span>
          <Link to="/services" className="inline-flex min-h-11 items-center hover:text-fg sm:min-h-0">
            All Services
          </Link>
        </div>
        <PageHeader
          plate="sextant"
          title={
            <span className="flex flex-wrap items-center gap-2">
              {vault ? vaultDisplayLabel(vault, vaults) : slug} <span className="text-muted">/ Services</span>
            </span>
          }
          description={
            vault ? (
              <span className="inline-flex flex-wrap items-center gap-1.5">
                <LockBadge unlocked={vault.unlocked} />
                <LockPolicyBadge policy={vault.lock_policy} />
                <UnmatchedHostPolicyBadge policy={vault.unmatched_host_policy ?? "deny"} />
              </span>
            ) : undefined
          }
          actions={shown.some(canEditServices) ? <AddServiceButton onClick={() => setAdding(true)} /> : undefined}
        />
        {oauthConnected && (
          <Alert tone="success" title="OAuth 2.1 connected" className="mb-4">
            Credential for <code className="font-mono">{oauthConnected}</code> stored encrypted.{" "}
            <button type="button" className="underline" onClick={dismiss}>
              Dismiss
            </button>
          </Alert>
        )}
        {oauthError && (
          <Alert tone="danger" title="OAuth 2.1 enrollment failed" className="mb-4">
            Upstream authorization did not complete (<code className="font-mono">{oauthError}</code>).{" "}
            <button type="button" className="underline" onClick={dismiss}>
              Dismiss
            </button>
          </Alert>
        )}
      </div>
      <ServiceWorkbench
        state={state}
        shown={shown}
        data={data}
        adding={adding}
        onAdding={setAdding}
        instead={
          filter.kind === "ambiguous" || filter.kind === "not_found" ? (
            <UnresolvedVault filter={filter} vaults={vaults} onPick={pick} onAll={() => navigate("/services")} />
          ) : undefined
        }
      />
    </div>
  );
}
