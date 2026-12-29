import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ChevronRight } from "lucide-react";
import { PageHeader, EmptyState } from "@/components/PageHeader";
import { Badge } from "@/components/ui/badge";
import { Alert } from "@/components/ui/alert";
import { Tabs } from "@/components/ui/tabs";
import { useApi } from "@/app/ApiContext";
import { useApprovals } from "@/app/ApprovalsContext";
import type { ApprovalRequestDto } from "@/lib/types";
import { useNow, useResource } from "@/lib/hooks";
import { countdown, relativeTime } from "@/lib/format";
import { ApprovalCard } from "./ApprovalCard";
import { ChannelsPanel } from "./ChannelsPanel";

type Tab = "pending" | "history" | "channels";

export function ApprovalsPage() {
  const [params, setParams] = useSearchParams();
  const paramTab = params.get("tab");
  const tab: Tab = paramTab === "history" ? "history" : paramTab === "channels" ? "channels" : "pending";
  const setTab = (t: Tab) => setParams(t === "pending" ? {} : { tab: t }, { replace: true });
  return (
    <>
      <PageHeader plate="seal" title="Approvals" description="Just-in-time decisions bound to the exact call hash." />
      <Tabs
        className="mb-5"
        items={[
          { key: "pending", label: "Inbox" },
          { key: "history", label: "History" },
          { key: "channels", label: "Notification Channels" },
        ]}
        value={tab}
        onChange={setTab}
      />
      {tab === "pending" && <PendingInbox />}
      {tab === "history" && <History />}
      {tab === "channels" && <ChannelsPanel />}
    </>
  );
}

function PendingInbox() {
  const api = useApi();
  const { pending, loading, error, refresh } = useApprovals();
  // Keep just-decided cards visible (with their result) after they leave the pending list.
  const [decided, setDecided] = useState<ApprovalRequestDto[]>([]);
  // Shared Vaults unlock with the member's own account password (ADR-0006).
  const vaults = useResource(() => api.listVaults().then((r) => r.vaults).catch(() => []), []);
  const shared = useMemo(
    () => new Set((vaults.data ?? []).filter((v) => (v.member_count ?? 1) > 1).map((v) => v.id)),
    [vaults.data],
  );

  const items = useMemo(() => {
    const ids = new Set(pending.map((a) => a.id));
    return [...pending, ...decided.filter((d) => !ids.has(d.id))];
  }, [pending, decided]);

  if (error && !items.length) return <Alert tone="danger">{error}</Alert>;
  if (loading && !items.length) return <p className="text-sm text-muted">Loading…</p>;
  if (!items.length)
    return (
      <EmptyState plate="mast" title="Inbox zero">
        No pending Approval Requests. You’ll be notified via your configured channels.
      </EmptyState>
    );
  return (
    <ul aria-label="Pending approvals inbox" className="mx-auto flex max-w-2xl flex-col gap-7">
      {items.map((a) => (
        <li key={a.id}>
          <ApprovalCard
            approval={a}
            sharedVault={shared.has(a.vault_id)}
            onDecided={(r) => {
              setDecided((prev) => [...prev.filter((d) => d.id !== r.approval.id), r.approval]);
              void refresh();
            }}
          />
        </li>
      ))}
    </ul>
  );
}

const tone = { pending: "ask", approved: "allow", consumed: "allow", denied: "deny", expired: "neutral" } as const;

function History() {
  const api = useApi();
  const now = useNow();
  const r = useResource(() => api.listApprovals().then((x) => x.approvals), []);
  if (r.error) return <Alert tone="danger">{r.error}</Alert>;
  if (r.loading && !r.data) return <p className="text-sm text-muted">Loading…</p>;
  return (
    <ul className="divide-y divide-border rounded-sm border border-border bg-surface">
      {r.data?.length === 0 && <li className="p-5 text-sm text-muted">No Approval Requests yet.</li>}
      {r.data?.map((a) => (
        <li key={a.id}>
          <Link to={`/approve/${encodeURIComponent(a.id)}`} className="flex items-center gap-3 px-5 py-3.5 hover:bg-surface-2">
            <Badge tone={tone[a.status]}>{a.status}</Badge>
            <div className="min-w-0 flex-1">
              <code className="block truncate font-mono text-[15px]">{a.capability}</code>
              <span className="text-[13px] text-muted">
                {a.agent_slug} → {a.vault_slug}/{a.service_slug} · {relativeTime(a.created_at, now)}
              </span>
            </div>
            {a.status === "pending" && <span className="font-mono text-[13px] text-ask-ink">{countdown(a.expires_at, now)}</span>}
            {a.decision_scope && <Badge>{a.decision_scope}</Badge>}
            <ChevronRight className="h-4 w-4 text-muted" />
          </Link>
        </li>
      ))}
    </ul>
  );
}
