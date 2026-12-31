import { Fragment, useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Link2, ShieldCheck, ShieldX } from "lucide-react";
import { PageHeader, JsonBlock } from "@/components/PageHeader";
import { Badge, type BadgeTone } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { Field } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useResource } from "@/lib/hooks";
import { errorMessage } from "@/lib/api";
import { formatTime, truncateHash } from "@/lib/format";
import type { AuditDecision, AuditQuery, AuditVerifyResponse } from "@/lib/types";

const decisionTone: Record<AuditDecision, BadgeTone> = { allow: "allow", ask: "ask", deny: "deny", error: "deny", info: "info" };
const PAGE = 100;
const proxy = "http.proxy_call,http.proxy_passthrough";
const discovery = "mcp.tools_list,mcp.resources_list,mcp.prompts_list,mcp.bundle_tools_list";
const eventGroups = {
  "Tool & secret calls": "mcp.tool_call,mcp.bundle_tool_call,mcp.prompts_get,mcp.resources_read,secret.break_glass_checkout,ssh.cert_signed",
  "HTTP proxy calls": proxy,
  "Approvals": [
    "approval.requested", "approval.decided", "approval.cooldown_blocked",
    "approval.rate_limited", "approval.args_too_large", "approval.quick_decide_denied",
  ].join(","),
  "Agents & Bundles": [
    "agent.created", "agent.updated", "agent.deleted", "agent.token_created", "agent.token_revoked",
    "bundle.created", "bundle.updated", "bundle.deleted",
  ].join(","),
  "Grants & Policies": "grant.created,grant.updated,grant.rules_replaced,grant.deleted",
  "Vaults & Services": [
    "vault.created", "vault.updated", "vault.deleted", "vault.locked", "vault.unlocked", "vault.unlock_failed",
    "vault.panic_lock", "vault.key_rotated", "vault.recovery_kit_exported", "vault.recovered",
    "vault.member_added", "vault.member_updated", "vault.member_removed", "service.created", "service.updated",
    "service.deleted", "service.oauth_connected", "service.tools_synced", "credential.rotated",
  ].join(","),
  "Auth, Users & MFA": [
    "auth.pq_key_created", "cli_login_approved", "cli_login_denied",
    "auth.setup", "auth.login", "auth.oidc_login", "auth.denied", "auth.step_up", "auth.step_up_failed",
    "auth.password_changed", "auth.password_change_failed", "auth.passkey_registered", "auth.passkey_deleted",
    "mfa.enrolled", "mfa.verified", "mfa.failed", "mfa.lockout", "mfa.disabled", "mfa.disabled_offline",
    "mfa.policy_updated", "mfa.recovery_code_used", "mfa.recovery_codes_regenerated", "mfa.reset_by_admin",
    "user.invite_created", "user.invite_deleted", "user.registered", "user.updated",
  ].join(","),
  "Inbound OAuth": "oauth.inbound_client_registered,oauth.inbound_authorized,oauth.inbound_token_issued",
  "Notifications": "notification.channel_created,notification.channel_deleted,notification.delivery_failed",
  "Audit archives": "audit.archived",
  "MCP discovery": discovery,
};

export function AuditPage() {
  const api = useApi();
  const [decision, setDecision] = useState<AuditDecision | "">("");
  const [serviceId, setServiceId] = useState("");
  const [agentId, setAgentId] = useState("");
  const [eventType, setEventType] = useState("");
  const [hideNoise, setHideNoise] = useState(false);
  const [verify, setVerify] = useState<AuditVerifyResponse | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const showExplicit = eventType === proxy || eventType === discovery;
  const filters: AuditQuery = {
    event_type: eventType || undefined,
    exclude_event_types: hideNoise && !showExplicit ? `${proxy},${discovery}` : undefined,
    decision: decision || undefined,
    service_id: serviceId || undefined,
    agent_id: agentId || undefined,
  };

  // Directory access is optional. Unresolved actors keep their identifiers.
  const directory = useResource(() => api.directory(), []);
  const ownAgents = useResource(() => api.listAgents(), []);
  const lookups = useResource(async () => {
    const { vaults } = await api.listVaults();
    const results = await Promise.allSettled(vaults.map((v) => api.listServices(v.id)));
    return {
      services: results.flatMap((r) => r.status === "fulfilled" ? r.value.services : []),
      incomplete: results.some((r) => r.status === "rejected"),
    };
  }, []);

  const agents = useMemo(() => {
    const labels = new Map<string, string>();
    ownAgents.data?.agents.forEach((a) => labels.set(a.id, a.slug));
    directory.data?.agents.forEach((a) => {
      if (!labels.has(a.id)) labels.set(a.id, `@${a.owner_username}/${a.slug}`);
    });
    return labels;
  }, [ownAgents.data, directory.data]);

  const names = useMemo(() => {
    const m = new Map<string, string>();
    directory.data?.users.forEach((u) => m.set(`user:${u.id}`, `@${u.username}`));
    agents.forEach((label, id) => m.set(`agent:${id}`, label));
    lookups.data?.services.forEach((s) => m.set(`service:${s.id}`, `${s.vault_slug}/${s.slug}`));
    return m;
  }, [agents, directory.data, lookups.data]);

  const runVerify = async () => {
    setVerifying(true);
    setVerify(null);
    setError(null);
    try {
      setVerify(await api.verifyAudit());
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setVerifying(false);
    }
  };

  return (
    <>
      <PageHeader
        plate="ledger"
        title="Audit Log"
        description="Review decisions and Vault activity. Verify the full live chain regardless of filters."
        actions={
          <Button variant="primary" onClick={runVerify} loading={verifying}>
            <Link2 className="h-4 w-4" /> Verify SHA-512 Chain
          </Button>
        }
      />
      {verify && (
        <Alert
          tone={verify.valid ? "success" : "danger"}
          className="mb-4 tabular-nums"
          title={verify.valid ? "Audit chain valid" : `Audit chain broken at #${verify.first_invalid_seq?.toLocaleString() ?? "?"}`}
        >
          <span className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span className="inline-flex items-center gap-1">
              {verify.valid ? <ShieldCheck className="h-3.5 w-3.5" /> : <ShieldX className="h-3.5 w-3.5" />}
              {verify.checked_count.toLocaleString()} {verify.checked_count === 1 ? "event" : "events"} checked
            </span>
            {verify.checkpoint_seq != null && (
              <span>
                since archive checkpoint #{verify.checkpoint_seq.toLocaleString()}
                {verify.checkpoint_hash_hex && (
                  <code className="ml-2 font-mono text-xs" title={verify.checkpoint_hash_hex}>
                    {truncateHash(verify.checkpoint_hash_hex, 12, 8)}
                  </code>
                )}
              </span>
            )}
            <span className="font-mono text-xs" title={verify.head_hash_hex ?? undefined}>
              head {truncateHash(verify.head_hash_hex, 16, 8)}
            </span>
          </span>
          {verify.archive_sha256_hex && (
            <span className="mt-1 flex flex-wrap items-baseline gap-x-2">
              Archive SHA-256
              <code className="select-all break-all font-mono text-xs">{verify.archive_sha256_hex}</code>
              {verify.archived_at != null && <span>Archived {formatTime(verify.archived_at)}</span>}
            </span>
          )}
        </Alert>
      )}
      {error && <Alert tone="danger" className="mb-4">{error}</Alert>}

      <div className="mb-4 grid gap-3 rounded-sm border border-border bg-surface p-4 sm:grid-cols-2 lg:grid-cols-4">
        <Field label="Event">
          {(id) => (
            <Select id={id} value={eventType} onChange={(e) => setEventType(e.target.value)}>
              <option value="">All events</option>
              {Object.entries(eventGroups).map(([label, types]) => <option key={label} value={types}>{label}</option>)}
            </Select>
          )}
        </Field>
        <Field label="Decision">
          {(id) => (
            <Select id={id} value={decision} onChange={(e) => setDecision(e.target.value as AuditDecision | "")}>
              <option value="">All decisions</option>
              {(["allow", "ask", "deny", "error", "info"] as const).map((d) => <option key={d} value={d}>{d}</option>)}
            </Select>
          )}
        </Field>
        <Field label="Service">
          {(id) => (
            <Select id={id} value={serviceId} onChange={(e) => setServiceId(e.target.value)}>
              <option value="">All services</option>
              {lookups.data?.services.map((s) => <option key={s.id} value={s.id}>{s.vault_slug}/{s.slug}</option>)}
            </Select>
          )}
        </Field>
        <Field label="Agent">
          {(id) => (
            <Select id={id} value={agentId} onChange={(e) => setAgentId(e.target.value)}>
              <option value="">All agents</option>
              {Array.from(agents, ([id, label]) => <option key={id} value={id}>{label}</option>)}
            </Select>
          )}
        </Field>
        <div className="col-span-full flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-border pt-3 text-[13px]">
          <label className="inline-flex cursor-pointer items-center gap-2 font-medium has-disabled:cursor-not-allowed has-disabled:text-muted">
            <input
              type="checkbox"
              className="size-4 accent-accent"
              checked={hideNoise && !showExplicit}
              onChange={(e) => setHideNoise(e.target.checked)}
              disabled={showExplicit}
            />
            Hide polling &amp; discovery
          </label>
          <span className="text-muted">
            {showExplicit ? "Paused for the selected event group." : "Excludes HTTP proxy calls and MCP discovery."}
          </span>
        </div>
      </div>

      {(lookups.error || lookups.data?.incomplete) && (
        <Alert className="mb-4">Some Services could not be loaded. The Service filter is incomplete.</Alert>
      )}
      {ownAgents.error && <Alert className="mb-4">The Agent filter may be incomplete.</Alert>}

      {/* Changing filters discards the old cursor and any pending older page. */}
      <AuditTable key={JSON.stringify(filters)} filters={filters} names={names} />
    </>
  );
}

function AuditTable({ filters, names }: { filters: AuditQuery; names: Map<string, string> }) {
  const api = useApi();
  const page = useResource(() => api.listAudit({ limit: PAGE, ...filters }), []);
  const [expanded, setExpanded] = useState<number | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const events = page.data?.events ?? [];
  const cursor = page.data?.next_before_seq ?? null;

  const loadMore = async () => {
    if (cursor === null) return;
    setLoadingMore(true);
    setError(null);
    try {
      const older = await api.listAudit({ limit: PAGE, before_seq: cursor, ...filters });
      page.setData(() => ({ ...older, events: [...events, ...older.events] }));
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoadingMore(false);
    }
  };

  if (page.loading) return <p role="status" className="py-10 text-center text-sm text-muted">Loading Audit Events…</p>;
  if (page.error) return <Alert tone="danger">{page.error}</Alert>;
  if (!events.length) return (
    <p role="status" className="rounded-sm border border-dashed border-border py-10 text-center text-sm text-muted">
      No Audit Events match these filters.
    </p>
  );

  return (
    <>
      {error && <Alert tone="danger" className="mb-4">{error}</Alert>}
      <div className="overflow-x-auto rounded-sm border border-border bg-surface">
        <table aria-label="Audit Events" className="w-full min-w-[740px] text-sm tabular-nums">
          <thead className="border-b-[3px] border-double border-border-strong text-left font-mono text-xs uppercase tracking-wider text-muted">
            <tr>
              <th className="w-10"><span className="sr-only">Details</span></th>
              <th className="px-3 py-2.5 font-medium">Seq</th>
              <th className="px-3 py-2.5 font-medium">Time</th>
              <th className="px-3 py-2.5 font-medium">Decision</th>
              <th className="px-3 py-2.5 font-medium">Event</th>
              <th className="px-3 py-2.5 font-medium">Actor</th>
              <th className="px-3 py-2.5 font-medium">Capability</th>
              <th className="px-3 py-2.5 font-medium">Hash</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {events.map((e) => {
              const open = expanded === e.seq;
              return (
                <Fragment key={e.seq}>
                  <tr className="cursor-pointer hover:bg-surface-2/60" onClick={() => setExpanded(open ? null : e.seq)}>
                    <td className="px-1.5 py-1">
                      <button
                        type="button"
                        aria-label={`${open ? "Collapse" : "Expand"} Audit Event #${e.seq}`}
                        aria-expanded={open}
                        aria-controls={open ? `audit-details-${e.seq}` : undefined}
                        className="grid size-8 place-items-center rounded-sm text-muted hover:text-fg focus-visible:outline-2 focus-visible:outline-accent"
                      >
                        {open ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                      </button>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[13px] text-muted">{e.seq.toLocaleString()}</td>
                    <td className="whitespace-nowrap px-3 py-2.5 text-[13px]">{formatTime(e.occurred_at)}</td>
                    <td className="px-3 py-2.5"><Badge tone={decisionTone[e.decision]}>{e.decision}</Badge></td>
                    <td className="px-3 py-2.5 font-mono text-[13px]">{e.event_type}</td>
                    <td className="px-3 py-2.5 text-[13px]">
                      <span className="text-muted">{e.actor_kind}</span>{" "}
                      {e.actor_id && <span className="font-mono">{names.get(`${e.actor_kind}:${e.actor_id}`) ?? truncateHash(e.actor_id, 6, 4)}</span>}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[13px]">{e.capability ?? "—"}</td>
                    <td className="px-3 py-2.5 font-mono text-xs text-muted" title={e.event_hash_hex}>{truncateHash(e.event_hash_hex, 8, 4)}</td>
                  </tr>
                  {open && (
                    <tr id={`audit-details-${e.seq}`} className="bg-bg/60">
                      <td />
                      <td colSpan={7} className="px-3 py-4">
                        <div className="grid gap-4 md:grid-cols-2">
                          <div className="flex flex-col gap-2 text-[13px]">
                            <p><span className="text-muted">Reason:</span> {e.reason}</p>
                            {e.service_id && <p><span className="text-muted">Service:</span> <code className="font-mono">{names.get(`service:${e.service_id}`) ?? e.service_id}</code></p>}
                            {e.vault_id && <p><span className="text-muted">Vault:</span> <code className="font-mono">{e.vault_id}</code></p>}
                            <p className="break-all"><span className="text-muted">SHA-512:</span> <code className="font-mono text-xs">{e.event_hash_hex}</code></p>
                          </div>
                          <JsonBlock value={e.sanitized_meta} label="Sanitized metadata" />
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
      {cursor !== null && (
        <div className="mt-4 flex justify-center">
          <Button onClick={loadMore} loading={loadingMore}>Load older events</Button>
        </div>
      )}
    </>
  );
}
