import { useEffect, useId, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowRight, ChevronLeft, ChevronRight, KeyRound, Pencil, Plus, Search, Trash2, XCircle } from "lucide-react";
import { ActionForm } from "@/components/ActionForm";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { LoadError, LoadingSkeleton } from "@/components/Loaded";
import { EmptyState } from "@/components/PageHeader";
import { ShownOnceDialog } from "@/components/ShownOnceDialog";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { AutoTextarea, Field, Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useApi } from "@/app/ApiContext";
import { cn } from "@/lib/cn";
import { relativeTime, slugify } from "@/lib/format";
import { useAction, useResource } from "@/lib/hooks";
import { useDialogWrite } from "@/lib/useDialogWrite";
import type { AgentDto, AgentTokenDto, GrantDto, PatchAgentRequest } from "@/lib/types";
import { LEDGER_ROW_TOP } from "../services/serviceMeta";

function matchesAgent(a: AgentDto, query: string): boolean {
  if (!query) return true;
  const q = query.toLowerCase();
  return (
    a.display_name.toLowerCase().includes(q) ||
    a.slug.toLowerCase().includes(q) ||
    a.description.toLowerCase().includes(q)
  );
}

function tokenState(t: AgentTokenDto, now = Date.now()): { cls: string; label: string } {
  if (t.revoked_at) return { cls: "text-deny-ink", label: "Revoked" };
  if (t.expires_at && t.expires_at < now) return { cls: "text-ask-ink", label: "Expired" };
  return { cls: "text-allow-ink", label: "Active" };
}

function activeTokenCount(a: AgentDto, now = Date.now()): number {
  return a.tokens.filter((t) => !t.revoked_at && (!t.expires_at || t.expires_at >= now)).length;
}

/**
 * 2-pane editorial master-detail Agents workbench (matching Services, Vaults, and Bundles).
 * Shows each Agent's tokens and Grants with inline Edit and deep links into `Grants`.
 */
export function AgentsTab({
  creating,
  onCreating,
}: {
  creating: boolean;
  onCreating: (open: boolean) => void;
}) {
  const api = useApi();
  const data = useResource(async () => {
    const [{ agents }, grants] = await Promise.all([
      api.listAgents(),
      // Best-effort: Agents view remains usable if Grants fail, without claiming zero access.
      api.listGrants().then((r) => r.grants).catch(() => null),
    ]);
    return { agents, grants };
  }, []);

  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [mobileDetailOpen, setMobileDetailOpen] = useState(false);
  const [editing, setEditing] = useState<AgentDto | null>(null);
  const [minting, setMinting] = useState<AgentDto | null>(null);
  const [revoking, setRevoking] = useState<{ agent: AgentDto; token: AgentTokenDto } | null>(null);
  const [deleting, setDeleting] = useState<AgentDto | null>(null);

  const allAgents = data.data?.agents ?? [];
  const allGrants = data.data?.grants ?? null;
  const grantsByAgent = useMemo(() => {
    if (!allGrants) return null;
    const map = new Map<string, GrantDto[]>();
    for (const g of allGrants) {
      const list = map.get(g.agent_id);
      if (list) list.push(g);
      else map.set(g.agent_id, [g]);
    }
    return map;
  }, [allGrants]);

  const trimmedQuery = query.trim();
  const items = trimmedQuery ? allAgents.filter((a) => matchesAgent(a, trimmedQuery)) : allAgents;
  const selected = items.find((a) => a.id === selectedId) ?? items[0] ?? null;
  const activeId = creating ? null : (editing?.id ?? selected?.id);
  const showMobileDetail = mobileDetailOpen && Boolean(creating || editing || selected);

  useEffect(() => {
    if (creating) {
      setEditing(null);
      setMobileDetailOpen(true);
    }
  }, [creating]);

  const upsertAgent = (updated: AgentDto) =>
    data.setData((d) =>
      d
        ? {
            ...d,
            agents: d.agents.some((x) => x.id === updated.id)
              ? d.agents.map((x) => (x.id === updated.id ? updated : x))
              : [...d.agents, updated],
          }
        : d,
    );

  // Keep dialogs/inline editor synced or closed if the Agent disappears after reload.
  useEffect(() => {
    if (!data.data) return;
    const byId = new Map(data.data.agents.map((a) => [a.id, a]));
    setEditing((cur) => (cur ? (byId.get(cur.id) ?? cur) : null));
    setMinting((cur) => (cur ? (byId.get(cur.id) ?? null) : null));
  }, [data.data]);

  const applySearch = (nextQuery: string) => {
    setQuery(nextQuery);
    if (editing && !matchesAgent(editing, nextQuery.trim())) setEditing(null);
  };

  const now = Date.now();

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {data.error && <LoadError error={data.error} onRetry={data.reload} />}

      {data.loading && !data.data ? (
        <LoadingSkeleton what="Agents" rows={4} />
      ) : !data.data ? null : allAgents.length === 0 && !editing && !creating ? (
        <EmptyState plate="compass" title="No Agents yet">
          Register an Agent (e.g. a coding harness) and mint it a token.
        </EmptyState>
      ) : (
        <div className="grid grid-cols-1 overflow-hidden rounded-sm border border-border bg-surface lg:min-h-0 lg:flex-1 lg:grid-cols-[276px_minmax(0,1fr)] lg:grid-rows-[minmax(0,1fr)] xl:grid-cols-[296px_minmax(0,1fr)]">
          {/* Left index pane */}
          <div
            className={cn(
              "flex min-h-0 min-w-0 flex-col border-border bg-bg/35 lg:border-r",
              showMobileDetail ? "hidden lg:flex" : "flex",
            )}
          >
            <div className="shrink-0 border-b border-border p-3">
              <div className="relative">
                <Search
                  className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted"
                  aria-hidden
                />
                <Input
                  type="search"
                  aria-label="Search agents"
                  placeholder="Search agents…"
                  value={query}
                  onChange={(e) => applySearch(e.target.value)}
                  className="h-11 bg-surface pl-8 text-[13px] sm:h-8"
                />
              </div>
            </div>

            <div className="min-h-0 flex-1 lg:overflow-y-auto">
              {items.length === 0 ? (
                <div className="flex flex-col items-start gap-2 px-4 py-6 text-xs text-muted">
                  <p>{trimmedQuery ? `No Agents match “${trimmedQuery}”.` : "No Agents yet."}</p>
                  {trimmedQuery && (
                    <Button size="sm" variant="ghost" onClick={() => applySearch("")}>
                      Clear search
                    </Button>
                  )}
                </div>
              ) : (
                <ul aria-label="Agents" className="divide-y divide-border/55">
                  {items.map((a) => {
                    const active = activeId === a.id;
                    const disabled = a.disabled_at !== null;
                    const tokCount = activeTokenCount(a, now);
                    const grantCount = grantsByAgent ? (grantsByAgent.get(a.id) ?? []).length : null;
                    const tokText = disabled
                      ? "Disabled"
                      : tokCount === 0
                        ? "No active tokens"
                        : `${tokCount} token${tokCount === 1 ? "" : "s"}`;
                    return (
                      <li key={a.id}>
                        <button
                          type="button"
                          aria-current={active ? "true" : undefined}
                          onClick={() => {
                            onCreating(false);
                            setSelectedId(a.id);
                            setMobileDetailOpen(true);
                            if (editing && editing.id !== a.id) setEditing(null);
                          }}
                          className={cn(
                            "flex min-h-11 w-full items-center gap-2.5 px-3.5 py-2.5 text-left transition-colors sm:min-h-0",
                            active ? "bg-surface-2 text-fg" : "text-fg hover:bg-surface-2/55",
                          )}
                        >
                          <div className="min-w-0 flex-1">
                            <div className="truncate text-[13.5px] font-semibold leading-snug">{a.display_name}</div>
                            <div className="truncate text-xs tabular-nums text-muted">
                              <span
                                className={
                                  disabled
                                    ? "font-medium text-deny-ink"
                                    : tokCount === 0
                                      ? "font-medium text-ask-ink"
                                      : undefined
                                }
                              >
                                {tokText}
                              </span>
                              {grantCount !== null && ` · ${grantCount} grant${grantCount === 1 ? "" : "s"}`}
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

          {/* Right editorial inspector / inline edit or create pane */}
          <div
            className={cn(
              "flex min-h-0 min-w-0 flex-col bg-surface lg:overflow-y-auto",
              showMobileDetail ? "flex" : "hidden lg:flex",
            )}
          >
            {creating ? (
              <CreateAgentPane
                onClose={() => {
                  onCreating(false);
                  if (allAgents.length === 0) setMobileDetailOpen(false);
                }}
                onCreated={(created) => {
                  upsertAgent(created);
                  setSelectedId(created.id);
                  if (trimmedQuery && !matchesAgent(created, trimmedQuery)) setQuery("");
                  setMobileDetailOpen(true);
                  setEditing(null);
                }}
              />
            ) : editing ? (
              <EditAgentPane
                key={editing.id}
                agent={editing}
                onClose={() => setEditing(null)}
                onSaved={(saved) => {
                  upsertAgent(saved);
                  setSelectedId(saved.id);
                  if (trimmedQuery && !matchesAgent(saved, trimmedQuery)) setQuery("");
                  void data.reload();
                }}
                onUnavailable={data.reload}
              />
            ) : selected ? (
              <AgentDetail
                key={selected.id}
                agent={selected}
                grants={grantsByAgent ? (grantsByAgent.get(selected.id) ?? []) : null}
                onRetryGrants={data.reload}
                onEdit={() => setEditing(selected)}
                onMint={() => setMinting(selected)}
                onRevoke={(token) => setRevoking({ agent: selected, token })}
                onDelete={() => setDeleting(selected)}
                onBack={() => setMobileDetailOpen(false)}
              />
            ) : null}
          </div>
        </div>
      )}

      <MintTokenDialog agent={minting} onClose={() => setMinting(null)} onMinted={() => void data.reload()} />

      <ConfirmDialog
        open={!!revoking}
        title={`Revoke token “${revoking?.token.label ?? ""}”?`}
        confirmLabel="Revoke token"
        onClose={() => setRevoking(null)}
        onConfirm={async (signal) => {
          if (!revoking) return;
          await api.revokeToken(revoking.agent.id, revoking.token.id, signal);
          await data.reload();
        }}
        onAborted={data.reload}
        onUnavailable={data.reload}
      >
        <p className="text-muted">
          Agents presenting <code className="font-mono text-xs text-fg">{revoking?.token.token_prefix}…</code> will be
          rejected immediately.
        </p>
      </ConfirmDialog>

      <ConfirmDialog
        open={!!deleting}
        title={`Delete ${deleting?.display_name ?? "Agent"}?`}
        confirmLabel="Delete Agent"
        onClose={() => setDeleting(null)}
        onConfirm={async (signal) => {
          if (!deleting) return;
          const id = deleting.id;
          await api.deleteAgent(id, signal);
          data.setData((d) =>
            d
              ? {
                  agents: d.agents.filter((x) => x.id !== id),
                  grants: d.grants ? d.grants.filter((g) => g.agent_id !== id) : null,
                }
              : d,
          );
          if (editing?.id === id) setEditing(null);
          setMobileDetailOpen(false);
        }}
        onAborted={data.reload}
        onUnavailable={data.reload}
      >
        <Alert tone="danger" title="This cannot be undone">
          All tokens and Service Grants for <code className="font-mono">{deleting?.slug}</code> will be revoked
          immediately.
        </Alert>
      </ConfirmDialog>
    </div>
  );
}

/** Editorial ledger detail inspector for the currently selected Agent (matching Vaults & Bundles). */
function AgentDetail({
  agent: a,
  grants,
  onRetryGrants,
  onEdit,
  onMint,
  onRevoke,
  onDelete,
  onBack,
}: {
  agent: AgentDto;
  grants: GrantDto[] | null;
  onRetryGrants: () => void;
  onEdit: () => void;
  onMint: () => void;
  onRevoke: (token: AgentTokenDto) => void;
  onDelete: () => void;
  onBack: () => void;
}) {
  const disabled = a.disabled_at !== null;
  const addGrantHref = `/grants?agent_id=${encodeURIComponent(a.id)}`;

  return (
    <div className="flex flex-col gap-6 p-5 sm:p-6" aria-label={`Agent ${a.display_name}`}>
      <button
        type="button"
        onClick={onBack}
        className="-my-2 inline-flex min-h-11 w-fit items-center gap-1 text-xs font-medium text-muted hover:text-fg sm:my-0 sm:min-h-0 lg:hidden"
      >
        <ChevronLeft className="h-3.5 w-3.5" aria-hidden /> All Agents
      </button>

      {/* Editorial header: display name + slug + status on left, aligned actions on right */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <h2 className="break-words [overflow-wrap:anywhere] font-display text-[30px] font-normal leading-tight text-fg">
            {a.display_name}
          </h2>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-[13px] text-muted">
            <code className="font-mono text-xs">{a.slug}</code>
            <span aria-hidden className="text-border-strong">
              ·
            </span>
            {disabled ? (
              <Badge tone="deny">Disabled</Badge>
            ) : (
              <span className="font-medium text-allow-ink">Active</span>
            )}
          </div>
          {a.description && (
            <p className="mt-2 whitespace-pre-line text-[13.5px] leading-snug text-muted">{a.description}</p>
          )}
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-1">
          <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-0" aria-label={`Edit ${a.display_name}`} onClick={onEdit}>
            <Pencil className="h-3.5 w-3.5 shrink-0" aria-hidden /> Edit
          </Button>
          <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-0" onClick={onMint}>
            <KeyRound className="h-3.5 w-3.5 shrink-0" aria-hidden /> Mint token
          </Button>
          <Button
            size="icon"
            variant="ghost"
            className="h-11 w-11 text-muted hover:text-deny-ink sm:h-8 sm:w-8"
            aria-label={`Delete ${a.display_name}`}
            onClick={onDelete}
          >
            <Trash2 className="h-4 w-4 shrink-0" aria-hidden />
          </Button>
        </div>
      </div>

      {disabled && (
        <Alert tone="warning" title="This Agent is disabled">
          All tokens for this Agent are rejected until you re-enable it via Edit.
        </Alert>
      )}

      {/* Tokens section */}
      <section aria-label="Tokens" className="flex flex-col">
        <div className="flex items-center justify-between gap-2 pb-2">
          <h3 className="font-sans text-xs font-semibold uppercase tracking-[0.06em] text-muted">Tokens</h3>
        </div>
        {a.tokens.length === 0 ? (
          <p className="border-t border-border/70 py-3 text-[13px] text-muted">
            No tokens minted yet. Mint a token to connect this Agent.
          </p>
        ) : (
          <ul aria-label={`${a.display_name} tokens`} className="divide-y divide-border/70 border-t border-border/70">
            {a.tokens.map((t) => {
              const st = tokenState(t);
              return (
                <li key={t.id} className="flex flex-wrap items-center justify-between gap-3 py-2.5 text-sm">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-baseline gap-2">
                      <code className="font-mono text-[13px] text-fg">{t.token_prefix}…</code>
                      <span className="truncate text-[13.5px] text-fg">{t.label}</span>
                      <span className={cn("text-xs font-medium", st.cls)}>{st.label}</span>
                    </div>
                    <p className="mt-0.5 text-xs text-muted">
                      used {relativeTime(t.last_used_at)}
                      {t.expires_at ? ` · expires ${relativeTime(t.expires_at)}` : ""}
                    </p>
                  </div>
                  {!t.revoked_at && (
                    <Button
                      size="sm"
                      variant="ghost"
                      className="min-h-11 shrink-0 text-deny-ink sm:min-h-0"
                      aria-label={`Revoke ${t.label}`}
                      onClick={() => onRevoke(t)}
                    >
                      <XCircle className="h-3.5 w-3.5 shrink-0" aria-hidden /> Revoke
                    </Button>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </section>

      {/* Grants section */}
      <section aria-label="Grants" className="flex flex-col">
        <div className="flex items-center justify-between gap-2 pb-2">
          <h3 className="font-sans text-xs font-semibold uppercase tracking-[0.06em] text-muted">Grants</h3>
          <Link
            to={addGrantHref}
            className="inline-flex min-h-11 shrink-0 items-center gap-1 rounded-sm px-2.5 text-xs font-medium text-muted transition-colors hover:bg-surface-2 hover:text-fg sm:h-8 sm:min-h-0"
          >
            <Plus className="h-3.5 w-3.5 shrink-0" aria-hidden /> Add Grant
          </Link>
        </div>
        {grants === null ? (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/70 py-3 text-[13px] text-muted">
            <span>Could not load Grants for this Agent.</span>
            <Button size="sm" variant="ghost" onClick={onRetryGrants}>
              Retry
            </Button>
          </div>
        ) : grants.length === 0 ? (
          <p className="border-t border-border/70 py-3 text-[13px] text-muted">
            No Grants yet. MAST refuses all calls until this Agent is granted a Service.
          </p>
        ) : (
          <ul aria-label={`${a.display_name} grants`} className="divide-y divide-border/70 border-t border-border/70">
            {grants.map((g) => {
              const inbound = g.direction === "inbound";
              const editHref = inbound
                ? "/grants"
                : `/grants?agent_id=${encodeURIComponent(a.id)}&service_id=${encodeURIComponent(g.service_id)}`;
              return (
                <li key={g.id} className="flex flex-wrap items-center justify-between gap-3 py-2.5 text-sm">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-baseline gap-2">
                      <code className="truncate font-mono text-[13px] font-medium text-fg">
                        {inbound && g.owner_username ? `@${g.owner_username} · ` : ""}
                        {g.vault_slug}/{g.service_slug}
                      </code>
                      {g.status === "active" ? (
                        <span className="text-xs text-muted">
                          {g.rules.length} rule{g.rules.length === 1 ? "" : "s"}
                        </span>
                      ) : (
                        <span className="text-xs font-medium capitalize text-deny-ink">{g.status}</span>
                      )}
                      {!!g.unreviewed_tool_count && (
                        <span className="text-xs font-medium text-ask-ink">
                          · {g.unreviewed_tool_count} unreviewed
                        </span>
                      )}
                    </div>
                    <p className="mt-0.5 text-xs text-muted">
                      {inbound ? "Shared with this Agent · " : ""}
                      unknown → {g.unknown_tool_action}
                    </p>
                  </div>
                  <Link
                    to={editHref}
                    className="inline-flex min-h-11 shrink-0 items-center gap-1 rounded-sm px-2.5 text-[13px] font-medium text-muted transition-colors hover:bg-surface-2 hover:text-fg sm:h-8 sm:min-h-0"
                  >
                    {inbound ? "View" : "Edit Grant"} <ArrowRight className="h-3.5 w-3.5 shrink-0" aria-hidden />
                  </Link>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}

/** Inline Agent editor mirroring `AgentDetail` inside the right pane (matching Vaults & Bundles). */
function EditAgentPane({
  agent,
  onClose,
  onSaved,
  onUnavailable,
}: {
  agent: AgentDto;
  onClose: () => void;
  onSaved: (a: AgentDto) => void;
  onUnavailable: () => void;
}) {
  const api = useApi();
  const nameId = useId();
  const descId = useId();
  const statusId = useId();
  const sectionRef = useRef<HTMLElement>(null);

  const initialDisabled = agent.disabled_at !== null;
  const [displayName, setDisplayName] = useState(agent.display_name);
  const [description, setDescription] = useState(agent.description);
  const [disabled, setDisabled] = useState(initialDisabled);

  const save = useDialogWrite(
    async (signal) => {
      const trimmedName = displayName.trim();
      if (!trimmedName) throw new Error("Display name is required.");
      const trimmedDesc = description.trim();
      const body: PatchAgentRequest = {};
      if (trimmedName !== agent.display_name) body.display_name = trimmedName;
      if (trimmedDesc !== agent.description) body.description = trimmedDesc;
      if (disabled !== initialDisabled) body.disabled = disabled;
      if (Object.keys(body).length === 0) return;
      const r = await api.patchAgent(agent.id, body, signal);
      onSaved(r.agent);
    },
    { onDone: onClose, onAborted: onUnavailable, onRefreshVaults: onUnavailable },
  );

  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || document.querySelector('[role="dialog"]')) return;
      const target = e.target;
      if (
        target instanceof Node &&
        target !== document.body &&
        target !== document.documentElement &&
        !sectionRef.current?.contains(target)
      ) {
        return;
      }
      closeRef.current();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  const disablingNow = !initialDisabled && disabled;

  return (
    <section ref={sectionRef} aria-label={`Edit ${agent.display_name}`} className="flex flex-col p-5 sm:p-6">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void save.run();
        }}
        className="flex flex-col gap-5"
      >
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="min-w-0 flex-1">
            <label htmlFor={nameId} className="sr-only">
              Display name
            </label>
            <input
              id={nameId}
              autoFocus
              required
              aria-label="Display name"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              className="w-full rounded-sm border border-border-strong bg-bg px-2.5 py-0.5 font-display text-[30px] font-normal leading-tight text-fg focus:border-accent focus:outline-none"
            />
            <p className="mt-1.5 text-xs text-muted">
              <code className="font-mono">{agent.slug}</code> · slug cannot be changed after creation.
            </p>
          </div>
          <div className="flex shrink-0 items-center justify-end gap-1.5 sm:mt-1">
            <Button type="button" size="sm" variant="ghost" className="min-h-11 sm:min-h-0" onClick={onClose} disabled={save.pending}>
              Cancel
            </Button>
            <Button size="sm" variant="primary" className="min-h-11 sm:min-h-0" type="submit" loading={save.pending}>
              Save changes
            </Button>
          </div>
        </div>

        {save.error && <Alert tone="danger">{save.error}</Alert>}

        <dl className="divide-y divide-border/70 border-t border-border/70 text-sm">
          <div className={LEDGER_ROW_TOP}>
            <dt className="text-xs font-medium text-muted sm:pt-2">
              <label htmlFor={descId}>Description</label>
            </dt>
            <dd className="min-w-0">
              <AutoTextarea
                id={descId}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="What this Agent is for (optional)"
              />
            </dd>
          </div>

          <div className={LEDGER_ROW_TOP}>
            <dt className="text-xs font-medium text-muted sm:pt-2">
              <label htmlFor={statusId}>Status</label>
            </dt>
            <dd className="flex min-w-0 flex-col gap-2">
              <Select
                id={statusId}
                value={disabled ? "disabled" : "active"}
                onChange={(e) => setDisabled(e.target.value === "disabled")}
              >
                <option value="active">Active</option>
                <option value="disabled">Disabled (paused)</option>
              </Select>
              {disablingNow ? (
                <Alert tone="warning">
                  Disabling immediately rejects this Agent’s tokens, revokes its active Leases, and expires any pending
                  Approval Requests. Its Grants and Policy Rules stay intact.
                </Alert>
              ) : (
                <p className="text-xs text-muted">
                  {disabled
                    ? "Re-enabling restores token authentication and existing Grants (requires step-up)."
                    : "Pause an Agent temporarily without deleting its Grants or Policy Rules."}
                </p>
              )}
            </dd>
          </div>
        </dl>
      </form>
    </section>
  );
}

/** Inline Agent creator inside the right detail pane (matching EditAgentPane and Grants). */
function CreateAgentPane({
  onClose,
  onCreated,
}: {
  onClose: () => void;
  onCreated: (a: AgentDto) => void;
}) {
  const api = useApi();
  const sectionRef = useRef<HTMLElement>(null);
  const [f, setF] = useState({ display_name: "", slug: "", description: "" });
  const create = useAction(async () => {
    const r = await api.createAgent({
      slug: f.slug || slugify(f.display_name),
      display_name: f.display_name.trim(),
      description: f.description.trim() || undefined,
    });
    onCreated(r.agent);
    onClose();
  });

  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || document.querySelector('[role="dialog"]')) return;
      const target = e.target;
      if (
        target instanceof Node &&
        target !== document.body &&
        target !== document.documentElement &&
        !sectionRef.current?.contains(target)
      ) {
        return;
      }
      e.stopPropagation();
      closeRef.current();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  return (
    <section ref={sectionRef} aria-label="New Agent" className="flex flex-col gap-5 p-5 sm:p-6">
      <button
        type="button"
        onClick={onClose}
        className="-my-2 inline-flex min-h-11 w-fit items-center gap-1 text-xs font-medium text-muted hover:text-fg lg:hidden"
      >
        <ChevronLeft className="h-3.5 w-3.5" aria-hidden /> All Agents
      </button>

      <div className="min-w-0">
        <h2 className="font-display text-[30px] font-normal leading-tight text-fg">New Agent</h2>
        <p className="mt-1 text-[13px] text-muted">Register an Agent identity, then mint it a Bearer token.</p>
      </div>

      <div className="border-t border-border/70 pt-5">
        <ActionForm action={create} submit="Create Agent" onCancel={onClose}>
          <Field label="Display name">
            {(id) => (
              <Input
                id={id}
                required
                autoFocus
                value={f.display_name}
                onChange={(e) => setF((s) => ({ ...s, display_name: e.target.value }))}
              />
            )}
          </Field>
          <Field label="Slug">
            {(id) => (
              <Input
                id={id}
                className="font-mono"
                placeholder={slugify(f.display_name) || "coding-harness"}
                value={f.slug}
                onChange={(e) => setF((s) => ({ ...s, slug: e.target.value }))}
              />
            )}
          </Field>
          <Field label="Description (optional)">
            {(id) => (
              <AutoTextarea
                id={id}
                value={f.description}
                onChange={(e) => setF((s) => ({ ...s, description: e.target.value }))}
              />
            )}
          </Field>
        </ActionForm>
      </div>
    </section>
  );
}

const EXPIRY_OPTIONS = [
  { label: "Never", days: 0 },
  { label: "7 days", days: 7 },
  { label: "30 days", days: 30 },
  { label: "90 days", days: 90 },
];

function MintTokenDialog({
  agent,
  onClose,
  onMinted,
}: {
  agent: AgentDto | null;
  onClose: () => void;
  onMinted: () => void;
}) {
  const api = useApi();
  const [label, setLabel] = useState("");
  const [days, setDays] = useState(90);
  const [plaintext, setPlaintext] = useState<string | null>(null);
  const mint = useAction(async () => {
    if (!agent) return;
    const r = await api.mintToken(agent.id, {
      label: label.trim() || "default",
      expires_at: days ? Date.now() + days * 86_400_000 : null,
    });
    setPlaintext(r.plaintext_token);
    onMinted();
  });

  const close = () => {
    setPlaintext(null); // drop the one-time token
    setLabel("");
    mint.setError(null);
    onClose();
  };

  return (
    <ShownOnceDialog
      open={!!agent}
      onClose={close}
      busy={mint.pending}
      title={`Mint token for ${agent?.display_name ?? ""}`}
      secret={
        plaintext === null
          ? null
          : {
              title: "Copy your Agent token now",
              warning: (
                <Alert tone="danger" title="This token will never be shown again">
                  MAST stores only a hash. Configure your Agent with it now, e.g.{" "}
                  <code className="font-mono">Authorization: Bearer …</code>
                </Alert>
              ),
              label: "Plaintext token",
              value: plaintext,
              copyLabel: "Copy token",
              acknowledgement: "I have copied the token somewhere safe.",
            }
      }
    >
      <ActionForm action={mint} submit={<><KeyRound className="h-4 w-4" aria-hidden /> Mint token</>} onCancel={close}>
        <Field label="Label">
          {(id) => (
            <Input id={id} placeholder="e.g. workstation" value={label} onChange={(e) => setLabel(e.target.value)} />
          )}
        </Field>
        <Field label="Expires">
          {(id) => (
            <Select id={id} value={days} onChange={(e) => setDays(Number(e.target.value))}>
              {EXPIRY_OPTIONS.map((o) => (
                <option key={o.days} value={o.days}>
                  {o.label}
                </option>
              ))}
            </Select>
          )}
        </Field>
      </ActionForm>
    </ShownOnceDialog>
  );
}
