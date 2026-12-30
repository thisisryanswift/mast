import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Download, Inbox, KeyRound, Plus, ShieldCheck, Trash2, UserRoundPlus, XCircle } from "lucide-react";
import { ActionForm } from "@/components/ActionForm";
import { LoadedList } from "@/components/Loaded";
import { PageHeader, EmptyState } from "@/components/PageHeader";
import { ShownOnceDialog } from "@/components/ShownOnceDialog";
import { EffectChip } from "@/components/badges";
import { CopyButton } from "@/components/CopyButton";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Input, Field } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Alert } from "@/components/ui/alert";
import { Tabs } from "@/components/ui/tabs";
import { useApi } from "@/app/ApiContext";
import { useAction, useResource } from "@/lib/hooks";
import { ApiError, errorMessage } from "@/lib/api";
import { relativeTime, slugify } from "@/lib/format";
import { groupByVault } from "@/lib/services";
import { loadVaultServicesSettled } from "@/lib/useVaultServices";
import { vaultDisplayLabel } from "@/lib/vaults";
import { asNewRules } from "@/lib/policy";
import type { AgentDto, AgentTokenDto, DirectoryAgentDto, GrantDto, PatchGrantRequest, ServiceDto } from "@/lib/types";
import { PolicyEditor, type EvaluateDraft, type PolicyDraft } from "./PolicyEditor";
import { RestoreDialog } from "./RestoreDialog";

export function AgentsPage({ initialTab = "agents" }: { initialTab?: "agents" | "grants" }) {
  const [params, setParams] = useSearchParams();
  const paramTab = params.get("tab");
  const tab: "agents" | "grants" =
    paramTab === "policies" || paramTab === "grants"
      ? "grants"
      : paramTab === "identities" || paramTab === "agents"
        ? "agents"
        : initialTab;
  const draft = useDraftGuard();
  return (
    <>
      <PageHeader
        plate="compass"
        title="Agents"
        description="Agent identities, revocable tokens, and Service Grants."
      />
      <Tabs
        className="mb-5"
        items={[
          { key: "agents", label: "Identities" },
          { key: "grants", label: "Policies" },
        ]}
        value={tab}
        onChange={(t) => {
          if (t === tab || !draft.mayDiscard()) return;
          setParams(
            t === "grants" ? { tab: "policies" } : initialTab === "grants" ? { tab: "identities" } : {},
            { replace: true },
          );
        }}
      />
      {tab === "agents" ? <AgentsTab /> : <GrantsTab draft={draft} />}
    </>
  );
}

const DISCARD = "Discard your unsaved policy changes?";

/** Asks before an unsaved policy draft is lost to a selection change, link or page unload. */
function useDraftGuard() {
  const [dirty, setDirty] = useState(false);
  /** The draft on screen right now, for requests that complete later. */
  const live = useRef({ dirty: false, signature: "" });
  useEffect(() => {
    if (!dirty) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => e.preventDefault();
    // Runs before the router sees the click.
    const onClick = (e: MouseEvent) => {
      const link = e.target instanceof Element && e.target.closest("a[href]");
      if (!link || link.getAttribute("target") === "_blank" || e.ctrlKey || e.metaKey || e.shiftKey) return;
      if (!confirm(DISCARD)) {
        e.preventDefault();
        e.stopPropagation();
      }
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    document.addEventListener("click", onClick, true);
    return () => {
      window.removeEventListener("beforeunload", onBeforeUnload);
      document.removeEventListener("click", onClick, true);
    };
  }, [dirty]);
  const mayDiscard = useCallback(() => {
    if (live.current.dirty && !confirm(DISCARD)) return false;
    live.current = { dirty: false, signature: "" };
    setDirty(false);
    return true;
  }, []);
  const onDraftChange = useCallback((draft: { dirty: boolean; signature: string }) => {
    live.current = draft;
    setDirty(draft.dirty);
  }, []);
  return { live, dirty, onDraftChange, mayDiscard };
}

/** Shown with the Grant it is about, even if another one is selected by then. */
type Notice = { target: string; label: string } & (
  | { kind: "saved" | "conflict" }
  | { kind: "error"; message: string }
);

function tokenState(t: AgentTokenDto): { tone: "allow" | "deny" | "ask"; label: string } {
  if (t.revoked_at) return { tone: "deny", label: "revoked" };
  if (t.expires_at && t.expires_at < Date.now()) return { tone: "ask", label: "expired" };
  return { tone: "allow", label: "active" };
}

/** Save MAST's MITM proxy root CA (PEM) for agent hosts using the HTTPS CONNECT proxy. */
function CaCertButton() {
  const api = useApi();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const download = async () => {
    setBusy(true);
    setError(null);
    try {
      const pem = await api.downloadCaCert();
      if (typeof URL.createObjectURL === "function") {
        const href = URL.createObjectURL(new Blob([pem], { type: "application/x-pem-file" }));
        const a = Object.assign(document.createElement("a"), { href, download: "mast-proxy-ca.pem" });
        a.click();
        URL.revokeObjectURL(href);
      }
    } catch (e) {
      setError(
        e instanceof ApiError && e.status === 404
          ? "The HTTPS CONNECT MITM proxy is disabled (start the server with --proxy-bind)."
          : errorMessage(e),
      );
    } finally {
      setBusy(false);
    }
  };
  return (
    <span className="flex flex-col items-start gap-1">
      <Button
        size="sm"
        variant="outline"
        title="Root CA PEM for agent hosts routing HTTPS through MAST's CONNECT proxy"
        onClick={download}
        loading={busy}
      >
        <Download className="h-3.5 w-3.5" /> Download MITM CA Cert
      </Button>
      {error && <span role="alert" className="max-w-xs text-[11px] text-ask-ink">{error}</span>}
    </span>
  );
}

function AgentsTab() {
  const api = useApi();
  const agents = useResource(() => api.listAgents().then((r) => r.agents), []);
  const [creating, setCreating] = useState(false);
  const [minting, setMinting] = useState<AgentDto | null>(null);
  const [error, setError] = useState<string | null>(null);

  const revoke = async (a: AgentDto, t: AgentTokenDto) => {
    if (!confirm(`Revoke token “${t.label}” (${t.token_prefix}…)? Agents using it will be rejected immediately.`)) return;
    setError(null);
    try {
      await api.revokeToken(a.id, t.id);
      await agents.reload();
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  const remove = async (a: AgentDto) => {
    if (!confirm(`Delete Agent “${a.display_name}” and revoke all its tokens and Grants?`)) return;
    setError(null);
    try {
      await api.deleteAgent(a.id);
      agents.setData((l) => l?.filter((x) => x.id !== a.id));
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  return (
    <>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <CaCertButton />
        <Button variant="primary" onClick={() => setCreating(true)}>
          <Plus className="h-4 w-4" /> New Agent
        </Button>
      </div>
      {(agents.error || error) && <Alert tone="danger" className="mb-4">{agents.error ?? error}</Alert>}
      <LoadedList
        what="Agents"
        loading={agents.loading && !agents.data}
        items={agents.data}
        empty={
          <EmptyState plate="compass" title="No Agents yet">
            Register an Agent (e.g. a coding harness) and mint it a token.
          </EmptyState>
        }
      >
        {(a) => (
          <li key={a.id} className="px-5 py-4">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-[17px] font-semibold leading-snug text-fg">{a.display_name}</h3>
                  {a.slug !== a.display_name.trim().toLowerCase() && (
                    <span className="font-mono text-xs text-muted">{a.slug}</span>
                  )}
                  {a.disabled_at && <Badge tone="deny">disabled</Badge>}
                </div>
                {a.description && <p className="mt-0.5 text-[13px] text-muted">{a.description}</p>}
              </div>
              <div className="flex items-center gap-1">
                <Button size="sm" onClick={() => setMinting(a)}>
                  <KeyRound className="h-3.5 w-3.5" /> Mint token
                </Button>
                <Button size="icon" variant="ghost" className="h-8 w-8 text-muted hover:text-deny-ink" aria-label={`Delete ${a.display_name}`} onClick={() => remove(a)}>
                  <Trash2 className="h-4 w-4" />
                </Button>
              </div>
            </div>
            {a.tokens.length === 0 ? (
              <p className="mt-2.5 text-[13px] text-muted">No tokens minted yet.</p>
            ) : (
              <ul className="mt-3 divide-y divide-border/60 border-t border-border/60">
                {a.tokens.map((t) => {
                  const st = tokenState(t);
                  return (
                    <li key={t.id} className="flex flex-wrap items-center gap-2.5 py-2 text-sm">
                      <code className="font-mono text-[13px]">{t.token_prefix}…</code>
                      <span className="text-muted">{t.label}</span>
                      <Badge tone={st.tone}>{st.label}</Badge>
                      <span className="ml-auto text-xs text-muted">
                        used {relativeTime(t.last_used_at)}
                        {t.expires_at ? ` · expires ${relativeTime(t.expires_at)}` : ""}
                      </span>
                      {!t.revoked_at && (
                        <Button size="sm" variant="ghost" className="text-deny-ink" onClick={() => revoke(a, t)}>
                          <XCircle className="h-3.5 w-3.5" /> Revoke
                        </Button>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </li>
        )}
      </LoadedList>
      <CreateAgentDialog open={creating} onClose={() => setCreating(false)} onCreated={(a) => agents.setData((l) => [...(l ?? []), a])} />
      <MintTokenDialog agent={minting} onClose={() => setMinting(null)} onMinted={() => void agents.reload()} />
    </>
  );
}

function CreateAgentDialog({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (a: AgentDto) => void }) {
  const api = useApi();
  const [f, setF] = useState({ display_name: "", slug: "", description: "" });
  const create = useAction(async () => {
    const r = await api.createAgent({ slug: f.slug || slugify(f.display_name), display_name: f.display_name.trim(), description: f.description.trim() || undefined });
    onCreated(r.agent);
    close();
  });

  const close = () => {
    setF({ display_name: "", slug: "", description: "" });
    create.setError(null);
    onClose();
  };

  return (
    <Dialog open={open} onClose={close} title="New Agent">
      <ActionForm action={create} submit="Create Agent">
        <Field label="Display name">{(id) => <Input id={id} required value={f.display_name} onChange={(e) => setF((s) => ({ ...s, display_name: e.target.value }))} />}</Field>
        <Field label="Slug">
          {(id) => <Input id={id} className="font-mono" placeholder={slugify(f.display_name) || "claude-code-laptop"} value={f.slug} onChange={(e) => setF((s) => ({ ...s, slug: e.target.value }))} />}
        </Field>
        <Field label="Description (optional)">{(id) => <Input id={id} value={f.description} onChange={(e) => setF((s) => ({ ...s, description: e.target.value }))} />}</Field>
      </ActionForm>
    </Dialog>
  );
}

const EXPIRY_OPTIONS = [
  { label: "Never", days: 0 },
  { label: "7 days", days: 7 },
  { label: "30 days", days: 30 },
  { label: "90 days", days: 90 },
];

function MintTokenDialog({ agent, onClose, onMinted }: { agent: AgentDto | null; onClose: () => void; onMinted: () => void }) {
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
      title={`Mint token for ${agent?.display_name ?? ""}`}
      secret={
        plaintext === null ? null : {
          title: "Copy your Agent token now",
          warning: (
            <Alert tone="danger" title="This token will never be shown again">
              MAST stores only a hash. Configure your Agent with it now, e.g. <code className="font-mono">Authorization: Bearer …</code>
            </Alert>
          ),
          label: "Plaintext token",
          value: plaintext,
          copyLabel: "Copy token",
          acknowledgement: "I have copied the token somewhere safe.",
        }
      }
    >
      <ActionForm action={mint} submit={<><KeyRound className="h-4 w-4" /> Mint token</>}>
        <Field label="Label">{(id) => <Input id={id} placeholder="e.g. laptop" value={label} onChange={(e) => setLabel(e.target.value)} />}</Field>
        <Field label="Expires">
          {(id) => (
            <Select id={id} value={days} onChange={(e) => setDays(Number(e.target.value))}>
              {EXPIRY_OPTIONS.map((o) => <option key={o.days} value={o.days}>{o.label}</option>)}
            </Select>
          )}
        </Field>
      </ActionForm>
    </ShownOnceDialog>
  );
}

function GrantsTab({ draft }: { draft: ReturnType<typeof useDraftGuard> }) {
  const api = useApi();
  const [params] = useSearchParams();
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
    // Inbound Grants target another User's Vault: read-only here, managed by that owner.
    const inbound = grants.filter((g) => g.direction === "inbound");
    return { agents, services, failedVaults, grants: grants.filter((g) => g.direction !== "inbound"), inbound, crossAgents };
  }, []);
  const [agentId, setAgentId] = useState("");
  const [serviceId, setServiceId] = useState(() => params.get("service_id") ?? "");
  const target = `${agentId}/${serviceId}`;
  const targetRef = useRef(target);
  targetRef.current = target;
  /** Target whose save is under way. */
  const [saving, setSaving] = useState<string | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);
  /** The revoked Grant and the Service under review, as shown in the confirmation. */
  const [restoring, setRestoring] = useState<{ grant: GrantDto; service: ServiceDto } | null>(null);
  // Bumped to restart the editor from the latest Grant, discarding its draft.
  const [revision, setRevision] = useState(0);

  const select = (agent: string, svc: string) => {
    if ((agent === agentId && svc === serviceId) || !draft.mayDiscard()) return;
    setAgentId(agent);
    setServiceId(svc);
    setNotice(null);
  };

  const service = useMemo(() => data.data?.services.find((s) => s.id === serviceId) ?? null, [data.data, serviceId]);
  const crossById = useMemo(() => new Map((data.data?.crossAgents ?? []).map((a) => [a.id, a])), [data.data]);
  const crossAgent = crossById.get(agentId) ?? null;
  const grant = useMemo(
    () => data.data?.grants.find((g) => g.agent_id === agentId && g.service_id === serviceId) ?? null,
    [data.data, agentId, serviceId],
  );

  // Tagged with what they were loaded for: a late response must not describe another Service.
  const presetsFor = `${serviceId}/${revision}`;
  const hasPresets = service?.service_kind === "mcp_remote" || service?.service_kind === "http_upstream";
  const presets = useResource(async () => {
    if (!hasPresets) return null;
    try {
      return { key: presetsFor, value: await api.getServicePresets(serviceId), error: null };
    } catch (e) {
      return { key: presetsFor, value: undefined, error: errorMessage(e) };
    }
  }, [presetsFor, hasPresets]);
  const loaded = presets.data?.key === presetsFor ? presets.data : null;
  // Rows come from `service`, so a classification of any other version of it is no use.
  const outdated = !!loaded?.value && loaded.value.service_revision !== service?.service_revision;
  const presetsUnavailable = outdated
    ? "the tool catalog changed since this page loaded."
    : service?.enabled === false
      ? "this Service is disabled."
      : (loaded?.error ?? null);

  const evaluate = useCallback<EvaluateDraft>(
    (grant_id, unknown_tool_action, rules) =>
      api.previewPolicy(
        serviceId,
        grant_id === null
          ? { unknown_tool_action, rules: asNewRules(rules) }
          : { grant_id, unknown_tool_action, rules },
      ),
    [api, serviceId],
  );

  const label = grant ? `${grant.agent_slug} → ${grant.vault_slug}/${grant.service_slug}` : "the new Grant";
  const failed = (e: unknown): Notice =>
    e instanceof ApiError && e.status === 409
      ? { kind: "conflict", target, label }
      : { kind: "error", message: errorMessage(e), target, label };
  /** Starts the editor over from the latest Grant, if it still shows `target`. */
  const restart = () => {
    if (targetRef.current === target) setRevision((n) => n + 1);
  };

  const upsert = (g: GrantDto) =>
    data.setData((d) => (d ? { ...d, grants: [...d.grants.filter((x) => x.id !== g.id), g] } : d));

  // `target`, `grant` and `label` below are those of the render that started the request. By
  // the time it completes, another Grant may be selected or the draft edited again.
  const onSave = async (submitted: PolicyDraft) => {
    // The draft says what it does. A Grant that has since appeared or gone does not change
    // that: it makes the draft stale.
    const updates = submitted.operation === "update" ? submitted.grant_id : null;
    if ((grant?.id ?? null) !== updates) return setNotice({ kind: "conflict", target, label });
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
              agent_id: agentId,
              service_id: serviceId,
              ...settings,
              rules: submitted.rules,
              expected_service_revision,
            });
      upsert(r.grant);
      const { dirty, signature } = draft.live.current;
      if (targetRef.current !== target) return;
      if (!dirty || signature === submitted.signature) {
        restart();
        setNotice({ kind: "saved", target, label });
      } else {
        // Edited since: keep that draft, which is now based on an old version.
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
        api.listGrants({ agent_id: agentId, service_id: serviceId }),
        api.getService(serviceId),
      ]);
      data.setData((d) =>
        d
          ? {
              ...d,
              services: d.services.map((s) => (s.id === serviceId ? fresh.service : s)),
              grants: [...d.grants.filter((g) => g.agent_id !== agentId || g.service_id !== serviceId), ...grants],
            }
          : d,
      );
      // Whatever was typed while loading was not part of what the User agreed to discard.
      if (targetRef.current !== target || draft.live.current.signature !== before) return;
      restart();
      setNotice(null);
    } catch (e) {
      setNotice(failed(e));
    }
  };

  /** The draft is kept if it has edits, and must then be reloaded before saving. */
  const setRevoked = async (id: string, request: PatchGrantRequest) => {
    try {
      upsert((await api.patchGrant(id, request)).grant);
      setNotice(null);
      if (!draft.live.current.dirty) restart();
    } catch (e) {
      setNotice(failed(e));
    }
  };

  // Never conditional: revoking has to work however out of date this page is.
  const revokeGrant = () => {
    if (grant && confirm("Revoke this Grant? The Agent will lose all access to this Service.")) {
      void setRevoked(grant.id, { revoked: true });
    }
  };

  const deleteGrant = async () => {
    if (!grant || !confirm("Permanently delete this Grant and its Policy Rules?")) return;
    try {
      await api.deleteGrant(grant.id);
      data.setData((d) => (d ? { ...d, grants: d.grants.filter((x) => x.id !== grant.id) } : d));
      restart();
    } catch (e) {
      setNotice(failed(e));
    }
  };

  const syncedAt = useMemo(() => new Map(data.data?.services.map((s) => [s.id, s.tools_synced_at])), [data.data]);
  const servicesByVault = useMemo(() => groupByVault(data.data?.services ?? []), [data.data]);

  return (
    <div className="flex flex-col gap-6">
      {data.error && <Alert tone="danger">{data.error}</Alert>}
      {!!data.data?.failedVaults.length && (
        <Alert tone="danger" title={`Could not load the Services of ${data.data.failedVaults.join(", ")}`}>
          They cannot be chosen below. Reload the page to try again.
        </Alert>
      )}
      {notice && notice.target !== target && (
        <Alert tone="danger" title={`The change to ${notice.label} was not saved`}>
          {notice.kind === "error" ? notice.message : "The Grant or its Service changed in the meantime."}
        </Alert>
      )}
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Agent">
          {(id) => (
            <Select id={id} value={agentId} onChange={(e) => select(e.target.value, serviceId)}>
              <option value="">Select an Agent…</option>
              <optgroup label="My Agents">
                {data.data?.agents.map((a) => <option key={a.id} value={a.id}>{a.display_name} ({a.slug})</option>)}
              </optgroup>
              {data.data && data.data.crossAgents.length > 0 && (
                <optgroup label="Other Users’ Agents — Cross-User Opt-In Grant">
                  {data.data.crossAgents.map((a) => (
                    <option key={a.id} value={a.id}>@{a.owner_username} / {a.slug}</option>
                  ))}
                </optgroup>
              )}
            </Select>
          )}
        </Field>
        <Field label="Service">
          {(id) => (
            <Select id={id} value={serviceId} onChange={(e) => select(agentId, e.target.value)}>
              <option value="">Select a Service…</option>
              {servicesByVault.map(([vault, list]) => (
                <optgroup key={vault} label={vault}>
                  {list.map((s) => <option key={s.id} value={s.id}>{s.display_name}</option>)}
                </optgroup>
              ))}
            </Select>
          )}
        </Field>
      </div>

      {agentId && service ? (
        <Card>
          <CardHeader className="flex-row items-center justify-between">
            <div>
              <CardTitle className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-accent" />
                {grant ? "Edit Grant" : "New Grant"}
                {crossAgent && <Badge tone="ask"><UserRoundPlus className="h-3 w-3" /> Cross-User Opt-In Grant</Badge>}
              </CardTitle>
              <CardDescription className="font-mono text-xs">
                {service.mcp_endpoint_path}
              </CardDescription>
            </div>
            {grant?.manageable && (
              <div className="flex items-center gap-2">
                {grant.revoked_at ? (
                  <>
                    <Button size="sm" variant="primary" onClick={() => setRestoring({ grant, service })}>
                      Restore Grant
                    </Button>
                    <Button size="sm" variant="ghost" className="text-deny-ink" onClick={deleteGrant}>
                      Delete
                    </Button>
                  </>
                ) : (
                  <Button size="sm" variant="ghost" className="text-deny-ink" onClick={revokeGrant}>
                    <XCircle className="h-3.5 w-3.5" /> Revoke Grant
                  </Button>
                )}
              </div>
            )}
          </CardHeader>
          <CardContent>
            {crossAgent && (
              <Alert tone="warning" title="Cross-User Opt-In Grant" className="mb-3">
                You are granting <code className="font-mono">@{crossAgent.owner_username} / {crossAgent.slug}</code> — an Agent owned by
                another User — access to your Service <code className="font-mono">{service.vault_slug}/{service.slug}</code>. Prefer{" "}
                <b>ask</b> rules so every call needs your approval. Revoke at any time.
              </Alert>
            )}
            {notice?.target === target && notice.kind === "error" && (
              <Alert tone="danger" className="mb-3">{notice.message}</Alert>
            )}
            {notice?.target === target && notice.kind === "conflict" && (
              <Alert tone="danger" title="This Grant or its Service changed" className="mb-3">
                <p>
                  Nothing was saved or restored. Another User changed the Grant, its Service or its tools, or an approval
                  was promoted to Allow. What is below is out of date; reloading replaces it, and any draft, with the
                  current policy.
                </p>
                <Button size="sm" className="mt-2" onClick={reloadGrant}>
                  Discard draft and reload
                </Button>
              </Alert>
            )}
            {notice?.target === target && notice.kind === "saved" && (
              <Alert tone="success" className="mb-3">Policy saved.</Alert>
            )}
            {outdated && (
              <Alert title="The tool catalog changed since this page loaded" className="mb-3">
                <Button size="sm" onClick={() => draft.mayDiscard() && reloadGrant()}>
                  Reload tools
                </Button>
              </Alert>
            )}
            <PolicyEditor
              key={`${agentId}/${serviceId}/${revision}`}
              service={service}
              grant={grant}
              presets={outdated ? undefined : loaded?.value}
              presetsUnavailable={presetsUnavailable}
              evaluate={evaluate}
              onSave={onSave}
              onStale={() => setNotice({ kind: "conflict", target, label })}
              onDraftChange={draft.onDraftChange}
              saving={saving === target}
            />
            <RestoreDialog
              reviewed={restoring}
              unsavedEdits={draft.dirty}
              onClose={() => setRestoring(null)}
              onRestore={(reviewed) =>
                setRevoked(reviewed.grant.id, {
                  revoked: false,
                  expected_grant_revision: reviewed.grant.grant_revision,
                  expected_service_revision: reviewed.service.service_revision,
                })
              }
            />
          </CardContent>
        </Card>
      ) : (
        <EmptyState plate="seal" title="Select an Agent and a Service">
          Every Agent ↔ Service pair needs an explicit Grant. Without one, MAST refuses all calls.
        </EmptyState>
      )}

      {data.data && data.data.inbound.length > 0 && <InboundGrants grants={data.data.inbound} />}

      {data.data && data.data.grants.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>My Services’ Grants</CardTitle>
            <CardDescription>Grants on Services in Vaults you own or edit.</CardDescription>
          </CardHeader>
          <CardContent>
            <ul className="divide-y divide-border rounded-sm border border-border text-sm">
              {data.data.grants.map((g) => {
                const cross = crossById.get(g.agent_id);
                return (
                <li key={g.id}>
                  <button
                    type="button"
                    className="flex w-full flex-wrap items-center gap-2 px-3 py-2 text-left hover:bg-surface-2"
                    onClick={() => select(g.agent_id, g.service_id)}
                  >
                    <code className="font-mono text-xs">{cross ? `@${cross.owner_username} / ${g.agent_slug}` : g.agent_slug}</code>
                    <span className="text-muted">→</span>
                    <code className="font-mono text-xs">{g.vault_slug}/{g.service_slug}</code>
                    <span className="ml-auto flex flex-wrap gap-1">
                      {!!g.unreviewed_tool_count && (
                        <Badge
                          tone="ask"
                          title={`${g.unknown_tool_action === "ask" ? "They require approval" : "They are denied"}. Tools the upstream added since the last sync are not counted.`}
                        >
                          {g.unreviewed_tool_count} {g.unreviewed_tool_count === 1 ? "tool" : "tools"} without a rule · last
                          synced {relativeTime(syncedAt.get(g.service_id))}
                        </Badge>
                      )}
                      {cross && <Badge tone="ask">cross-user</Badge>}
                      {g.status === "active" ? <Badge>{g.rules.length} rules</Badge> : <Badge tone="deny">{g.status}</Badge>}
                      <Badge tone={g.unknown_tool_action}>unknown → {g.unknown_tool_action}</Badge>
                    </span>
                  </button>
                </li>
                );
              })}
            </ul>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

/** Agent-plane endpoints for an inbound cross-User Grant (`/mcp/u/<owner>/…`, `/proxy/u/<owner>/…`). */
function inboundEndpoints(g: GrantDto): { mcp?: string; proxy?: string } {
  if (g.mcp_endpoint_path === "") {
    return {};
  }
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

/** Read-only list of Grants other Users gave to my Agents. */
function InboundGrants({ grants }: { grants: GrantDto[] }) {
  return (
    <Card aria-label="Shared With My Agents">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Inbox className="h-4 w-4 text-accent" /> Shared With My Agents
        </CardTitle>
        <CardDescription>Cross-User Grants other Users gave your Agents. Read-only — the owning User manages the policy.</CardDescription>
      </CardHeader>
      <CardContent>
        <ul className="flex flex-col gap-3">
          {grants.map((g) => {
            const ep = inboundEndpoints(g);
            return (
              <li
                key={g.id}
                aria-label={`Inbound grant ${g.agent_slug} from @${g.owner_username ?? "unknown"}`}
                className="flex flex-col gap-2 rounded-sm border border-border p-3 text-sm"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone="info">@{g.owner_username ?? "unknown"}</Badge>
                  <span className="text-muted">shared</span>
                  <code className="font-mono text-xs">{g.vault_slug}/{g.service_slug}</code>
                  <span className="text-muted">with</span>
                  <code className="font-mono text-xs">{g.agent_slug}</code>
                  <span className="ml-auto flex gap-1">
                    <Badge tone={g.status === "active" ? "allow" : "deny"}>{g.status}</Badge>
                    <Badge tone={g.unknown_tool_action}>unknown → {g.unknown_tool_action}</Badge>
                  </span>
                </div>
                {ep.mcp && <EndpointRow label="MCP" path={ep.mcp} />}
                {ep.proxy && <EndpointRow label="HTTP proxy" path={ep.proxy} />}
                {g.rules.length === 0 ? (
                  <p className="text-xs text-muted">No Policy Rules — unknown capabilities fall back to {g.unknown_tool_action}.</p>
                ) : (
                  <ul aria-label="Granted rules" className="flex flex-wrap gap-1.5">
                    {g.rules.map((r) => (
                      <li key={r.id} className="flex items-center gap-1 rounded-sm border border-border px-1.5 py-0.5">
                        <code className="font-mono text-xs">{r.capability}</code>
                        <EffectChip effect={r.effect} />
                      </li>
                    ))}
                  </ul>
                )}
              </li>
            );
          })}
        </ul>
      </CardContent>
    </Card>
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
