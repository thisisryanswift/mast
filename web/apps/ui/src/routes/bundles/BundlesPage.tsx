import { useEffect, useId, useMemo, useRef, useState } from "react";
import { ChevronLeft, ChevronRight, Pencil, Plus, Trash2 } from "lucide-react";
import { ActionForm } from "@/components/ActionForm";
import { LoadError, LoadingSkeleton } from "@/components/Loaded";
import { NameSlugFields } from "@/components/NameSlugFields";
import { PageHeader, EmptyState } from "@/components/PageHeader";
import { CopyButton } from "@/components/CopyButton";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Button } from "@/components/ui/button";
import { AutoTextarea, Field, Input } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { cn } from "@/lib/cn";
import { useResource } from "@/lib/hooks";
import { useDialogWrite } from "@/lib/useDialogWrite";
import { groupByVault, listAllServices } from "@/lib/services";
import type { BundleDto, BundleServiceInput, ServiceDto } from "@/lib/types";
import { LEDGER_ROW_TOP, mcpEndpointUrl } from "@/routes/services/serviceMeta";

const TOOL_PREFIX_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;

/** Default `<tool_prefix>`: the Service slug, trimmed to the prefix grammar. */
export function defaultToolPrefix(slug: string): string {
  return slug.toLowerCase().replace(/[^a-z0-9_-]/g, "-").replace(/^[^a-z0-9]+/, "").slice(0, 32) || "svc";
}

/** Returns an error message, or null when the selection is a valid Bundle. */
export function validateBundleServices(sel: BundleServiceInput[]): string | null {
  if (sel.length === 0) return "Select at least one Service.";
  const seen = new Set<string>();
  for (const s of sel) {
    if (!TOOL_PREFIX_RE.test(s.tool_prefix)) return `Invalid tool prefix “${s.tool_prefix}” (a–z, 0–9, _ or -, max 32).`;
    if (seen.has(s.tool_prefix)) return `Tool prefix “${s.tool_prefix}” is used twice; prefixes must be unique.`;
    seen.add(s.tool_prefix);
  }
  return null;
}

export function BundlesPage() {
  const api = useApi();
  const data = useResource(async () => {
    const [{ bundles }, services] = await Promise.all([api.listBundles(), listAllServices(api)]);
    return { bundles, services };
  }, []);
  const [creating, setCreating] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [mobileDetailOpen, setMobileDetailOpen] = useState(false);
  const [editing, setEditing] = useState<BundleDto | null>(null);
  const [deleting, setDeleting] = useState<BundleDto | null>(null);

  const bundles = data.data?.bundles ?? [];
  const services = data.data?.services ?? [];
  const serviceById = useMemo(() => new Map(services.map((s) => [s.id, s])), [services]);

  const upsert = (b: BundleDto) =>
    data.setData((d) =>
      d
        ? {
            ...d,
            bundles: d.bundles.some((x) => x.id === b.id)
              ? d.bundles.map((x) => (x.id === b.id ? b : x))
              : [...d.bundles, b],
          }
        : d,
    );

  const selected = bundles.find((b) => b.id === selectedId) ?? bundles[0] ?? null;
  const activeId = creating ? null : (editing?.id ?? selected?.id);
  const showMobileDetail = mobileDetailOpen && Boolean(creating || editing || selected);

  return (
    // Matches AppShell <main>'s desktop vertical padding (md:py-8 md:pb-12 = 5rem).
    <div className="lg:flex lg:h-[calc(100dvh-5rem)] lg:flex-col">
      <div className="shrink-0">
        <PageHeader
          plate="lantern"
          title="Bundles"
          description="Single MCP endpoints combining tools from multiple Services."
          actions={
            <Button
              variant="primary"
              className="min-h-11 sm:min-h-0"
              onClick={() => {
                setCreating(true);
                setEditing(null);
                setMobileDetailOpen(true);
              }}
              disabled={!data.data}
            >
              <Plus className="h-4 w-4" aria-hidden /> New Bundle
            </Button>
          }
        />
        {data.error && <LoadError error={data.error} onRetry={data.reload} />}
      </div>

      {data.loading && !data.data ? (
        <LoadingSkeleton what="Bundles" rows={4} />
      ) : !data.data ? null : bundles.length === 0 && !editing && !creating ? (
        <EmptyState plate="lantern" title="No Bundles yet">
          Combine Services into one MCP endpoint for Agents that prefer a single server.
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
            <div className="min-h-0 flex-1 lg:overflow-y-auto">
              {bundles.length === 0 ? (
                <p className="px-4 py-6 text-xs text-muted">No Bundles yet.</p>
              ) : (
                <ul aria-label="Bundles" className="divide-y divide-border/55">
                  {bundles.map((b) => {
                    const active = activeId === b.id;
                    return (
                      <li key={b.id}>
                        <button
                          type="button"
                          aria-current={active ? "true" : undefined}
                          onClick={() => {
                            setCreating(false);
                            setSelectedId(b.id);
                            setMobileDetailOpen(true);
                            if (editing && editing.id !== b.id) setEditing(null);
                          }}
                          className={cn(
                            "flex min-h-11 w-full items-center gap-2.5 px-3.5 py-2.5 text-left transition-colors sm:min-h-0",
                            active ? "bg-surface-2 text-fg" : "text-fg hover:bg-surface-2/55",
                          )}
                        >
                          <div className="min-w-0 flex-1">
                            <div className="truncate text-[13.5px] font-semibold leading-snug">{b.display_name}</div>
                            <div className="truncate text-xs tabular-nums text-muted">
                              {b.services.length} service{b.services.length === 1 ? "" : "s"}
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
              <CreateBundlePane
                services={services}
                onClose={() => {
                  setCreating(false);
                  if (bundles.length === 0) setMobileDetailOpen(false);
                }}
                onCreated={(created) => {
                  upsert(created);
                  setSelectedId(created.id);
                  setMobileDetailOpen(true);
                  setEditing(null);
                }}
                onRefresh={data.reload}
              />
            ) : editing ? (
              <EditBundlePane
                key={editing.id}
                bundle={editing}
                services={services}
                onClose={() => setEditing(null)}
                onSaved={(saved) => {
                  upsert(saved);
                  setSelectedId(saved.id);
                }}
                onRefresh={data.reload}
              />
            ) : selected ? (
              <BundleDetail
                key={selected.id}
                bundle={selected}
                serviceById={serviceById}
                onEdit={() => setEditing(selected)}
                onDelete={() => setDeleting(selected)}
                onBack={() => setMobileDetailOpen(false)}
              />
            ) : null}
          </div>
        </div>
      )}

      <ConfirmDialog
        open={!!deleting}
        title={`Delete ${deleting?.display_name ?? "Bundle"}?`}
        confirmLabel="Delete Bundle"
        onClose={() => setDeleting(null)}
        onConfirm={async (signal) => {
          if (!deleting) return;
          const id = deleting.id;
          await api.deleteBundle(id, signal);
          data.setData((d) => (d ? { ...d, bundles: d.bundles.filter((x) => x.id !== id) } : d));
          if (editing?.id === id) setEditing(null);
          setMobileDetailOpen(false);
        }}
        onAborted={data.reload}
        onUnavailable={data.reload}
      >
        <p className="text-muted">
          <code className="font-mono">{deleting?.mcp_endpoint_path}</code> stops serving immediately. Services and Grants are untouched.
        </p>
      </ConfirmDialog>
    </div>
  );
}

/** Editorial ledger detail inspector for the currently selected Bundle (matching Services & Vaults). */
function BundleDetail({
  bundle: b,
  serviceById,
  onEdit,
  onDelete,
  onBack,
}: {
  bundle: BundleDto;
  serviceById: Map<string, ServiceDto>;
  onEdit: () => void;
  onDelete: () => void;
  onBack: () => void;
}) {
  const url = mcpEndpointUrl(b.mcp_endpoint_path);

  return (
    <div className="flex flex-col gap-5 p-5 sm:p-6" aria-label={`Bundle ${b.display_name}`}>
      <button
        type="button"
        onClick={onBack}
        className="-my-2 inline-flex min-h-11 w-fit items-center gap-1 text-xs font-medium text-muted hover:text-fg sm:my-0 sm:min-h-0 lg:hidden"
      >
        <ChevronLeft className="h-3.5 w-3.5" aria-hidden /> All Bundles
      </button>

      {/* Editorial header: matches Services & Vaults ([Edit] [Trash] only) */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <h2 className="break-words [overflow-wrap:anywhere] font-display text-[30px] font-normal leading-tight text-fg">
            {b.display_name}
          </h2>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-[13px] text-muted">
            <code className="font-mono text-xs">{b.slug}</code>
            <span aria-hidden className="text-border-strong">·</span>
            <span className="tabular-nums">
              {b.services.length} service{b.services.length === 1 ? "" : "s"}
            </span>
          </div>
          {b.description && (
            <p className="mt-2 whitespace-pre-line text-[13.5px] leading-snug text-muted">{b.description}</p>
          )}
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-1">
          <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-0" aria-label={`Edit ${b.display_name}`} onClick={onEdit}>
            <Pencil className="h-3.5 w-3.5" aria-hidden /> Edit
          </Button>
          <Button
            size="icon"
            variant="ghost"
            className="h-11 w-11 text-muted hover:text-deny-ink sm:h-8 sm:w-8"
            aria-label={`Delete ${b.display_name}`}
            onClick={onDelete}
          >
            <Trash2 className="h-4 w-4" aria-hidden />
          </Button>
        </div>
      </div>

      {/* Zero-box hairline ledger table */}
      <dl className="divide-y divide-border/70 border-t border-border/70 text-sm">
        <div className={LEDGER_ROW_TOP}>
          <dt className="text-xs font-medium text-muted sm:pt-1">MAST endpoint</dt>
          <dd className="min-w-0">
            <div className="flex min-w-0 items-center justify-between gap-3">
              <code aria-label="Bundle endpoint" className="min-w-0 flex-1 truncate font-mono text-[13px] text-fg" title={url}>
                {b.mcp_endpoint_path}
              </code>
              <CopyButton value={url} label="Copy URL" variant="secondary" className="min-h-11 shrink-0 sm:min-h-0" />
            </div>
            <p className="mt-0.5 text-xs text-muted">
              Single MCP URL for Agents. Per-Service Grants and Policy Rules still apply.
            </p>
          </dd>
        </div>

        <div className={LEDGER_ROW_TOP}>
          <dt className="text-xs font-medium text-muted sm:pt-1">Services</dt>
          <dd className="min-w-0">
            <ul aria-label={`${b.display_name} Services`} className="divide-y divide-border/50">
              {b.services.map((s) => {
                const svc = serviceById.get(s.service_id);
                const fullSlug = `${s.vault_slug}/${s.service_slug}`;
                return (
                  <li key={s.service_id} className="flex min-w-0 items-baseline justify-between gap-3 py-2 first:pt-0 last:pb-0">
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-[13.5px] font-medium text-fg">
                        {svc?.display_name ?? s.service_slug}
                      </div>
                      <code className="block truncate font-mono text-xs text-muted">{fullSlug}</code>
                    </div>
                    <code className="shrink-0 font-mono text-xs text-muted" title={`Tools exposed as ${s.tool_prefix}__<tool>`}>
                      {s.tool_prefix}__*
                    </code>
                  </li>
                );
              })}
            </ul>
          </dd>
        </div>
      </dl>
    </div>
  );
}

/** Inline Bundle editor mirroring `BundleDetail` row-for-row inside the right pane. */
function EditBundlePane({
  bundle,
  services,
  onClose,
  onSaved,
  onRefresh,
}: {
  bundle: BundleDto;
  services: ServiceDto[];
  onClose: () => void;
  onSaved: (b: BundleDto) => void;
  onRefresh: () => void;
}) {
  const api = useApi();
  const nameId = useId();
  const descId = useId();
  const sectionRef = useRef<HTMLElement>(null);
  const [displayName, setDisplayName] = useState(bundle.display_name);
  const [description, setDescription] = useState(bundle.description);
  /** service_id → tool_prefix for selected Services (insertion order preserved). */
  const [selected, setSelected] = useState<Map<string, string>>(
    () => new Map(bundle.services.map((s) => [s.service_id, s.tool_prefix])),
  );

  const save = useDialogWrite(
    async (signal) => {
      const sel = [...selected.entries()].map(([service_id, tool_prefix]) => ({ service_id, tool_prefix: tool_prefix.trim() }));
      const invalid = validateBundleServices(sel);
      if (invalid) throw new Error(invalid);
      const r = await api.patchBundle(
        bundle.id,
        {
          display_name: displayName.trim(),
          description: description.trim(),
          services: sel,
        },
        signal,
      );
      return r.bundle;
    },
    {
      onDone: (saved) => {
        onSaved(saved);
        onClose();
      },
      onAborted: onRefresh,
      onRefreshVaults: onRefresh,
    },
  );

  const close = () => {
    save.cancel();
    onClose();
  };
  const closeRef = useRef(close);
  closeRef.current = close;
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

  return (
    <section ref={sectionRef} aria-label={`Edit ${bundle.display_name}`} className="flex flex-col p-5 sm:p-6">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void save.run();
        }}
        className="flex flex-col gap-5"
      >
        {/* Mirrors BundleDetail header in place */}
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="min-w-0 flex-1">
            <label htmlFor={nameId} className="sr-only">
              Display name
            </label>
            <input
              id={nameId}
              autoFocus
              required
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              className="w-full rounded-sm border border-border-strong bg-bg px-2.5 py-0.5 font-display text-[30px] font-normal leading-tight text-fg focus:border-accent focus:outline-none"
            />
            <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[13px] text-muted">
              <code className="font-mono text-xs">{bundle.slug}</code>
              <span aria-hidden className="text-border-strong">·</span>
              <span className="tabular-nums">
                {selected.size} service{selected.size === 1 ? "" : "s"} selected
              </span>
            </div>
          </div>
          <div className="flex shrink-0 items-center justify-end gap-1.5 sm:mt-1">
            <Button type="button" size="sm" variant="ghost" className="min-h-11 sm:min-h-0" onClick={close}>
              Cancel
            </Button>
            <Button type="submit" size="sm" variant="primary" className="min-h-11 sm:min-h-0" loading={save.pending}>
              Save changes
            </Button>
          </div>
        </div>

        {save.error && <Alert tone="danger">{save.error}</Alert>}

        {/* Mirrors BundleDetail hairline ledger */}
        <dl className="divide-y divide-border/70 border-t border-border/70 text-sm">
          <div className={LEDGER_ROW_TOP}>
            <dt className="text-xs font-medium text-muted sm:pt-0.5">MAST endpoint</dt>
            <dd className="min-w-0">
              <code className="block truncate font-mono text-[13px] text-muted">{bundle.mcp_endpoint_path}</code>
              <p className="mt-0.5 text-xs text-muted">Set by the Bundle slug when created.</p>
            </dd>
          </div>

          <div className={LEDGER_ROW_TOP}>
            <dt className="sm:pt-1.5">
              <label htmlFor={descId} className="text-xs font-medium text-muted">
                Description
              </label>
            </dt>
            <dd className="min-w-0">
              <AutoTextarea
                id={descId}
                className="min-h-9 py-1.5 text-[13.5px]"
                placeholder="Optional — what this Bundle is for"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </dd>
          </div>

          <div className={LEDGER_ROW_TOP}>
            <dt className="text-xs font-medium text-muted sm:pt-1.5">Services</dt>
            <dd className="min-w-0">
              <BundleServicePicker services={services} selected={selected} onChange={setSelected} />
            </dd>
          </div>
        </dl>
      </form>
    </section>
  );
}

/** Inline Bundle creator inside the right detail pane (matching EditBundlePane and Grants). */
function CreateBundlePane({
  services,
  onClose,
  onCreated,
  onRefresh,
}: {
  services: ServiceDto[];
  onClose: () => void;
  onCreated: (b: BundleDto) => void;
  onRefresh: () => void;
}) {
  const api = useApi();
  const sectionRef = useRef<HTMLElement>(null);
  const [f, setF] = useState({ display_name: "", slug: "", description: "" });
  const [selected, setSelected] = useState<Map<string, string>>(new Map());
  const save = useDialogWrite(
    async (signal) => {
      const sel = [...selected.entries()].map(([service_id, tool_prefix]) => ({ service_id, tool_prefix: tool_prefix.trim() }));
      const invalid = validateBundleServices(sel);
      if (invalid) throw new Error(invalid);
      const description = f.description.trim();
      const r = await api.createBundle(
        {
          slug: f.slug,
          display_name: f.display_name.trim(),
          ...(description ? { description } : {}),
          services: sel,
        },
        signal,
      );
      return r.bundle;
    },
    {
      onDone: (created) => {
        onCreated(created);
        onClose();
      },
      onAborted: onRefresh,
    },
  );

  const close = () => {
    save.cancel();
    onClose();
  };
  const closeRef = useRef(close);
  closeRef.current = close;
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
    <section ref={sectionRef} aria-label="New Bundle" className="flex flex-col gap-5 p-5 sm:p-6">
      <button
        type="button"
        onClick={close}
        className="-my-2 inline-flex min-h-11 w-fit items-center gap-1 text-xs font-medium text-muted hover:text-fg lg:hidden"
      >
        <ChevronLeft className="h-3.5 w-3.5" aria-hidden /> All Bundles
      </button>

      <div className="min-w-0">
        <h2 className="font-display text-[30px] font-normal leading-tight text-fg">New Bundle</h2>
        <p className="mt-1 text-[13px] text-muted">Combine multiple MCP Services under one endpoint with unique tool prefixes.</p>
      </div>

      <div className="border-t border-border/70 pt-5">
        <ActionForm action={save} submit="Create Bundle" onCancel={close} className="grid sm:grid-cols-2">
          <NameSlugFields
            value={f}
            onChange={(change) => setF((s) => ({ ...s, ...change }))}
            slugHint={`/mcp/bundles/${f.slug || "<bundle>"}`}
          />
          <Field label="Description (optional)" className="sm:col-span-2">
            {(id) => (
              <AutoTextarea
                id={id}
                value={f.description}
                onChange={(e) => setF((s) => ({ ...s, description: e.target.value }))}
              />
            )}
          </Field>
          <fieldset className="flex flex-col gap-2 sm:col-span-2">
            <legend className="mb-1 text-xs font-medium text-muted">Services &amp; tool prefixes</legend>
            <BundleServicePicker services={services} selected={selected} onChange={setSelected} />
          </fieldset>
        </ActionForm>
      </div>
    </section>
  );
}

/** Shared Vault-grouped MCP Service checklist + tool prefix editor for Create and inline Edit. */
function BundleServicePicker({
  services,
  selected,
  onChange,
}: {
  services: ServiceDto[];
  selected: Map<string, string>;
  onChange: (updater: (m: Map<string, string>) => Map<string, string>) => void;
}) {
  const groups = useMemo(() => groupByVault(services.filter((s) => s.service_kind === "mcp_remote")), [services]);

  const toggle = (s: ServiceDto, on: boolean) =>
    onChange((m) => {
      const next = new Map(m);
      if (on) next.set(s.id, defaultToolPrefix(s.slug));
      else next.delete(s.id);
      return next;
    });

  if (groups.length === 0) {
    return <p className="text-sm text-muted">No MCP Services yet. Add one in Services first.</p>;
  }

  return (
    <div className="flex flex-col gap-3">
      {groups.map(([vault, list]) => (
        <div key={vault} className="rounded-sm border border-border/80">
          <p className="border-b border-border/70 bg-bg/40 px-3 py-1.5 font-mono text-xs text-muted">{vault}</p>
          <ul className="divide-y divide-border/60">
            {list.map((s) => {
              const prefix = selected.get(s.id);
              const on = prefix !== undefined;
              return (
                <li key={s.id} className="flex flex-col gap-2 px-3 py-2 text-sm sm:flex-row sm:items-center">
                  <label className="flex min-h-11 min-w-0 flex-1 items-center gap-2 sm:min-h-0">
                    <input
                      type="checkbox"
                      checked={on}
                      onChange={(e) => toggle(s, e.target.checked)}
                      aria-label={`Include ${s.display_name}`}
                    />
                    <span className="truncate text-[13.5px] text-fg">{s.display_name}</span>
                    <code className="truncate font-mono text-xs text-muted">{s.slug}</code>
                  </label>
                  {on && (
                    <span className="flex shrink-0 items-center gap-1 pl-6 sm:pl-0">
                      <Input
                        aria-label={`Tool prefix for ${s.display_name}`}
                        className="h-11 w-36 font-mono text-xs sm:h-8"
                        value={prefix}
                        onChange={(e) => onChange((m) => new Map(m).set(s.id, e.target.value))}
                      />
                      <code className="font-mono text-xs text-muted">__tool</code>
                    </span>
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      ))}
    </div>
  );
}
