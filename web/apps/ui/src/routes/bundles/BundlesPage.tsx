import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Boxes, Link2, Pencil, Plus, Trash2 } from "lucide-react";
import { PageHeader, EmptyState } from "@/components/PageHeader";
import { CopyButton } from "@/components/CopyButton";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardFooter } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Field, Input } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useResource } from "@/lib/hooks";
import { errorMessage } from "@/lib/api";
import { slugify } from "@/lib/format";
import { groupByVault, listAllServices } from "@/lib/services";
import type { BundleDto, BundleServiceInput, ServiceDto } from "@/lib/types";
import { mcpEndpointUrl } from "@/routes/services/ServicesPage";

export const TOOL_PREFIX_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;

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
  const [editing, setEditing] = useState<BundleDto | "new" | null>(null);
  const [deleting, setDeleting] = useState<BundleDto | null>(null);
  const bundles = data.data?.bundles ?? [];

  const upsert = (b: BundleDto) =>
    data.setData((d) => (d ? { ...d, bundles: d.bundles.some((x) => x.id === b.id) ? d.bundles.map((x) => (x.id === b.id ? b : x)) : [...d.bundles, b] } : d));

  return (
    <>
      <PageHeader
        title="Bundles"
        description="Curated MCP endpoints aggregating tools from several Services as <prefix>__<tool>. Each call is still checked against the Agent’s Grants."
        actions={
          <Button variant="primary" onClick={() => setEditing("new")} disabled={!data.data}>
            <Plus className="h-4 w-4" /> New Bundle
          </Button>
        }
      />
      {data.error && <Alert tone="danger" className="mb-4">{data.error}</Alert>}
      {data.loading && !data.data ? (
        <p className="text-sm text-muted">Loading Bundles…</p>
      ) : bundles.length === 0 ? (
        <EmptyState icon={<Boxes className="h-8 w-8" />} title="No Bundles yet">
          Combine Services into one MCP endpoint for harnesses that prefer a single server.
        </EmptyState>
      ) : (
        <ul className="grid gap-3 lg:grid-cols-2">
          {bundles.map((b) => (
            <li key={b.id}>
              <Card aria-label={`Bundle ${b.display_name}`} className="flex h-full flex-col">
                <CardContent className="flex flex-1 flex-col gap-3">
                  <div>
                    <h3 className="font-semibold tracking-tight">{b.display_name}</h3>
                    {b.description && <p className="text-sm text-muted">{b.description}</p>}
                  </div>
                  <div className="flex items-center gap-2 rounded-md border border-border bg-bg px-3 py-2">
                    <Link2 className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />
                    <code className="min-w-0 flex-1 truncate font-mono text-xs">{b.mcp_endpoint_path}</code>
                    <CopyButton value={mcpEndpointUrl(b.mcp_endpoint_path)} label="Copy URL" />
                  </div>
                  <ul aria-label={`${b.display_name} Services`} className="flex flex-wrap gap-1.5">
                    {b.services.map((s) => (
                      <li key={s.service_id}>
                        <Badge title={`${s.vault_slug}/${s.service_slug}`}>
                          <span className="font-mono">{s.tool_prefix}__*</span>
                          <span className="text-muted">← {s.vault_slug}/{s.service_slug}</span>
                        </Badge>
                      </li>
                    ))}
                  </ul>
                </CardContent>
                <CardFooter className="justify-end">
                  <Button size="sm" onClick={() => setEditing(b)}>
                    <Pencil className="h-3.5 w-3.5" /> Edit
                  </Button>
                  <Button size="sm" variant="ghost" className="text-rose-300" aria-label={`Delete ${b.display_name}`} onClick={() => setDeleting(b)}>
                    <Trash2 className="h-3.5 w-3.5" /> Delete
                  </Button>
                </CardFooter>
              </Card>
            </li>
          ))}
        </ul>
      )}

      {data.data && (
        <BundleDialog
          bundle={editing}
          services={data.data.services}
          onClose={() => setEditing(null)}
          onSaved={upsert}
        />
      )}
      <ConfirmDialog
        open={!!deleting}
        title={`Delete ${deleting?.display_name ?? "Bundle"}?`}
        confirmLabel="Delete Bundle"
        onClose={() => setDeleting(null)}
        onConfirm={async () => {
          if (!deleting) return;
          await api.deleteBundle(deleting.id);
          const id = deleting.id;
          data.setData((d) => (d ? { ...d, bundles: d.bundles.filter((x) => x.id !== id) } : d));
        }}
      >
        <p className="text-muted">
          <code className="font-mono">{deleting?.mcp_endpoint_path}</code> stops serving immediately. Services and Grants are untouched.
        </p>
      </ConfirmDialog>
    </>
  );
}

function BundleDialog({
  bundle,
  services,
  onClose,
  onSaved,
}: {
  bundle: BundleDto | "new" | null;
  services: ServiceDto[];
  onClose: () => void;
  onSaved: (b: BundleDto) => void;
}) {
  const api = useApi();
  const existing = bundle && bundle !== "new" ? bundle : null;
  const [f, setF] = useState({ display_name: "", slug: "", description: "" });
  const [slugTouched, setSlugTouched] = useState(false);
  /** service_id → tool_prefix for selected Services (insertion order preserved). */
  const [selected, setSelected] = useState<Map<string, string>>(new Map());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const groups = useMemo(() => groupByVault(services.filter((s) => s.service_kind === "mcp_remote")), [services]);

  useEffect(() => {
    if (!bundle) return;
    setF(existing ? { display_name: existing.display_name, slug: existing.slug, description: existing.description } : { display_name: "", slug: "", description: "" });
    setSelected(new Map(existing?.services.map((s) => [s.service_id, s.tool_prefix]) ?? []));
    setSlugTouched(!!existing);
    setError(null);
  }, [bundle, existing]);

  if (!bundle) return null;

  const toggle = (s: ServiceDto, on: boolean) =>
    setSelected((m) => {
      const next = new Map(m);
      if (on) next.set(s.id, defaultToolPrefix(s.slug));
      else next.delete(s.id);
      return next;
    });

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const sel = [...selected.entries()].map(([service_id, tool_prefix]) => ({ service_id, tool_prefix: tool_prefix.trim() }));
    const invalid = validateBundleServices(sel);
    if (invalid) return setError(invalid);
    setBusy(true);
    setError(null);
    try {
      const description = f.description.trim();
      const r = existing
        ? await api.patchBundle(existing.id, { display_name: f.display_name.trim(), description, services: sel })
        : await api.createBundle({
            slug: f.slug,
            display_name: f.display_name.trim(),
            ...(description ? { description } : {}),
            services: sel,
          });
      onSaved(r.bundle);
      onClose();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onClose={onClose} size="lg" title={existing ? `Edit ${existing.display_name}` : "New Bundle"}>
      <form onSubmit={submit} className="grid gap-4 sm:grid-cols-2">
        {error && <Alert tone="danger" className="sm:col-span-2">{error}</Alert>}
        <Field label="Display name">
          {(id) => (
            <Input id={id} required value={f.display_name} onChange={(e) => setF((s) => ({ ...s, display_name: e.target.value, slug: slugTouched ? s.slug : slugify(e.target.value) }))} />
          )}
        </Field>
        <Field label="Slug" hint={`/mcp/bundles/${f.slug || "<bundle>"}`}>
          {(id) => (
            <Input id={id} className="font-mono" required disabled={!!existing} pattern="[a-z0-9][a-z0-9-]{0,62}" value={f.slug} onChange={(e) => { setSlugTouched(true); setF((s) => ({ ...s, slug: e.target.value })); }} />
          )}
        </Field>
        <Field label="Description (optional)" className="sm:col-span-2">
          {(id) => <Input id={id} value={f.description} onChange={(e) => setF((s) => ({ ...s, description: e.target.value }))} />}
        </Field>

        <fieldset className="flex flex-col gap-2 sm:col-span-2">
          <legend className="mb-1 text-xs font-medium text-muted">Services &amp; tool prefixes</legend>
          {groups.length === 0 ? (
            <p className="text-sm text-muted">No MCP Services yet. Add one in a Vault first.</p>
          ) : (
            groups.map(([vault, list]) => (
              <div key={vault} className="rounded-md border border-border">
                <p className="border-b border-border px-3 py-1.5 font-mono text-[11px] text-muted">{vault}</p>
                <ul className="divide-y divide-border">
                  {list.map((s) => {
                    const prefix = selected.get(s.id);
                    const on = prefix !== undefined;
                    return (
                      <li key={s.id} className="flex flex-wrap items-center gap-2 px-3 py-2 text-sm">
                        <label className="flex min-w-0 flex-1 items-center gap-2">
                          <input type="checkbox" checked={on} onChange={(e) => toggle(s, e.target.checked)} aria-label={`Include ${s.display_name}`} />
                          <span className="truncate">{s.display_name}</span>
                          <code className="font-mono text-[11px] text-muted">{s.slug}</code>
                        </label>
                        {on && (
                          <span className="flex items-center gap-1">
                            <Input
                              aria-label={`Tool prefix for ${s.display_name}`}
                              className="h-8 w-36 font-mono text-xs"
                              value={prefix}
                              onChange={(e) => setSelected((m) => new Map(m).set(s.id, e.target.value))}
                            />
                            <code className="font-mono text-[11px] text-muted">__tool</code>
                          </span>
                        )}
                      </li>
                    );
                  })}
                </ul>
              </div>
            ))
          )}
        </fieldset>

        <div className="flex justify-end gap-2 sm:col-span-2">
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" loading={busy}>{existing ? "Save Bundle" : "Create Bundle"}</Button>
        </div>
      </form>
    </Dialog>
  );
}
