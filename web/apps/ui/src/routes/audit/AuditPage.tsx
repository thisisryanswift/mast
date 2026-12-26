import { Fragment, useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Link2, ShieldCheck, ShieldX } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import { JsonBlock } from "@/components/PageHeader";
import { Badge, type BadgeTone } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Select } from "@/components/ui/select";
import { Field } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useResource } from "@/lib/hooks";
import { errorMessage } from "@/lib/api";
import { formatTime, truncateHash } from "@/lib/format";
import type { AuditDecision, AuditEventDto, AuditVerifyResponse } from "@/lib/types";

const decisionTone: Record<AuditDecision, BadgeTone> = { allow: "allow", ask: "ask", deny: "deny", error: "deny", info: "info" };
const PAGE = 100;

export function AuditPage() {
  const api = useApi();
  const [decision, setDecision] = useState<AuditDecision | "">("");
  const [serviceId, setServiceId] = useState("");
  const [agentId, setAgentId] = useState("");
  const [extra, setExtra] = useState<AuditEventDto[]>([]);
  const [cursor, setCursor] = useState<number | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [expanded, setExpanded] = useState<number | null>(null);
  const [verify, setVerify] = useState<AuditVerifyResponse | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const filters = { decision: decision || undefined, service_id: serviceId || undefined, agent_id: agentId || undefined };

  const lookups = useResource(async () => {
    const [{ agents }, { vaults }] = await Promise.all([api.listAgents(), api.listVaults()]);
    const services = (await Promise.all(vaults.map((v) => api.listServices(v.id).then((r) => r.services)))).flat();
    return { agents, services };
  }, []);

  const page = useResource(async () => {
    const r = await api.listAudit({ limit: PAGE, ...filters });
    setExtra([]);
    setCursor(r.next_before_seq);
    return r.events;
  }, [decision, serviceId, agentId]);

  const events = useMemo(() => [...(page.data ?? []), ...extra], [page.data, extra]);
  const names = useMemo(() => {
    const m = new Map<string, string>();
    lookups.data?.agents.forEach((a) => m.set(a.id, a.slug));
    lookups.data?.services.forEach((s) => m.set(s.id, `${s.vault_slug}/${s.slug}`));
    return m;
  }, [lookups.data]);

  const loadMore = async () => {
    if (cursor === null) return;
    setLoadingMore(true);
    try {
      const r = await api.listAudit({ limit: PAGE, before_seq: cursor, ...filters });
      setExtra((x) => [...x, ...r.events]);
      setCursor(r.next_before_seq);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoadingMore(false);
    }
  };

  const runVerify = async () => {
    setVerifying(true);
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
        title="Audit Log"
        description="Append-only, SHA-512 hash-chained record of every allow, refusal, approval, and vault lifecycle change."
        actions={
          <Button variant="primary" onClick={runVerify} loading={verifying}>
            <Link2 className="h-4 w-4" /> Verify SHA-512 Chain
          </Button>
        }
      />
      {verify && (
        <Alert
          tone={verify.valid ? "success" : "danger"}
          className="mb-4"
          title={verify.valid ? "Audit chain valid" : `Audit chain BROKEN at seq ${verify.first_invalid_seq ?? "?"}`}
        >
          <span className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span className="inline-flex items-center gap-1">
              {verify.valid ? <ShieldCheck className="h-3.5 w-3.5" /> : <ShieldX className="h-3.5 w-3.5" />}
              {verify.checked_count.toLocaleString()} events checked
            </span>
            <span className="font-mono text-xs" title={verify.head_hash_hex ?? undefined}>
              head {truncateHash(verify.head_hash_hex, 16, 8)}
            </span>
          </span>
        </Alert>
      )}
      {(page.error || error) && <Alert tone="danger" className="mb-4">{page.error ?? error}</Alert>}

      <Card className="mb-6">
        <CardContent className="grid gap-3 sm:grid-cols-3">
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
                {lookups.data?.agents.map((a) => <option key={a.id} value={a.id}>{a.slug}</option>)}
              </Select>
            )}
          </Field>
        </CardContent>
      </Card>

      <div className="plate"><div className="overflow-x-auto">
        <table className="w-full min-w-[720px] text-sm">
          <thead className="border-b-[3px] border-double border-border-strong text-left font-mono text-xs text-muted">
            <tr>
              <th className="w-8 px-3 py-2" />
              <th className="px-3 py-2 font-medium">Seq</th>
              <th className="px-3 py-2 font-medium">Time</th>
              <th className="px-3 py-2 font-medium">Decision</th>
              <th className="px-3 py-2 font-medium">Event</th>
              <th className="px-3 py-2 font-medium">Actor</th>
              <th className="px-3 py-2 font-medium">Capability</th>
              <th className="px-3 py-2 font-medium">Hash</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {page.loading && !page.data && (
              <tr><td colSpan={8} className="px-3 py-6 text-center text-muted">Loading…</td></tr>
            )}
            {page.data && events.length === 0 && (
              <tr><td colSpan={8} className="px-3 py-6 text-center text-muted">No Audit Events match.</td></tr>
            )}
            {events.map((e) => {
              const open = expanded === e.seq;
              return (
                <Fragment key={e.seq}>
                  <tr className="cursor-pointer hover:bg-surface-2/60" onClick={() => setExpanded(open ? null : e.seq)}>
                    <td className="px-3 py-2">
                      <button type="button" aria-label={open ? "Collapse" : "Expand"} aria-expanded={open} className="text-muted">
                        {open ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                      </button>
                    </td>
                    <td className="px-3 py-2 font-mono text-xs tabular-nums text-muted">{e.seq}</td>
                    <td className="whitespace-nowrap px-3 py-2 text-xs">{formatTime(e.occurred_at)}</td>
                    <td className="px-3 py-2"><Badge tone={decisionTone[e.decision]}>{e.decision}</Badge></td>
                    <td className="px-3 py-2 font-mono text-xs">{e.event_type}</td>
                    <td className="px-3 py-2 text-xs">
                      <span className="text-muted">{e.actor_kind}</span>{" "}
                      {e.actor_id && <span className="font-mono">{names.get(e.actor_id) ?? truncateHash(e.actor_id, 6, 4)}</span>}
                    </td>
                    <td className="px-3 py-2 font-mono text-xs">{e.capability ?? "—"}</td>
                    <td className="px-3 py-2 font-mono text-[11px] text-muted" title={e.event_hash_hex}>{truncateHash(e.event_hash_hex, 8, 4)}</td>
                  </tr>
                  {open && (
                    <tr className="bg-bg/60">
                      <td />
                      <td colSpan={7} className="px-3 py-3">
                        <div className="grid gap-3 md:grid-cols-2">
                          <div className="flex flex-col gap-1.5 text-xs">
                            <p><span className="text-muted">Reason:</span> {e.reason}</p>
                            {e.service_id && <p><span className="text-muted">Service:</span> <code className="font-mono">{names.get(e.service_id) ?? e.service_id}</code></p>}
                            {e.vault_id && <p><span className="text-muted">Vault:</span> <code className="font-mono">{e.vault_id}</code></p>}
                            <p className="break-all"><span className="text-muted">SHA-512:</span> <code className="font-mono text-[11px]">{e.event_hash_hex}</code></p>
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
      </div></div>
      {cursor !== null && (
        <div className="mt-4 flex justify-center">
          <Button onClick={loadMore} loading={loadingMore}>Load older events</Button>
        </div>
      )}
    </>
  );
}
