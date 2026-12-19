import { useState } from "react";
import { Link, useOutletContext } from "react-router-dom";
import { ChevronRight, Inbox } from "lucide-react";
import { PageHeader, EmptyState } from "@/components/PageHeader";
import { Badge } from "@/components/ui/badge";
import { Alert } from "@/components/ui/alert";
import { Tabs } from "@/components/ui/tabs";
import { useApi } from "@/app/ApiContext";
import { useNow, useResource } from "@/lib/hooks";
import { countdown, relativeTime } from "@/lib/format";
import { ApprovalCard } from "./ApprovalCard";
import { ChannelsPanel } from "./ChannelsPanel";

type Tab = "pending" | "history" | "channels";

export function ApprovalsPage() {
  const [tab, setTab] = useState<Tab>("pending");
  return (
    <>
      <PageHeader title="Approvals" description="Just-in-time decisions for ask-rules. Each request is bound to the SHA-512 hash of the exact call." />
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
  const ctx = useOutletContext<{ refreshPending?: () => Promise<void> } | undefined>();
  const r = useResource(() => api.listApprovals("pending").then((x) => x.approvals), [], 5_000);
  if (r.error) return <Alert tone="danger">{r.error}</Alert>;
  if (r.loading && !r.data) return <p className="text-sm text-muted">Loading…</p>;
  if (!r.data?.length)
    return (
      <EmptyState icon={<Inbox className="h-8 w-8" />} title="Inbox zero">
        No pending Approval Requests. You’ll be notified via your configured channels.
      </EmptyState>
    );
  return (
    <ul className="mx-auto flex max-w-lg flex-col gap-4">
      {r.data.map((a) => (
        <li key={a.id}>
          <ApprovalCard approval={a} onDecided={() => void ctx?.refreshPending?.()} />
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
    <ul className="divide-y divide-border overflow-hidden rounded-xl border border-border bg-surface">
      {r.data?.length === 0 && <li className="p-4 text-sm text-muted">No Approval Requests yet.</li>}
      {r.data?.map((a) => (
        <li key={a.id}>
          <Link to={`/approve/${encodeURIComponent(a.id)}`} className="flex items-center gap-3 px-4 py-3 hover:bg-surface-2">
            <Badge tone={tone[a.status]}>{a.status}</Badge>
            <div className="min-w-0 flex-1">
              <code className="block truncate font-mono text-sm">{a.capability}</code>
              <span className="text-xs text-muted">
                {a.agent_slug} → {a.vault_slug}/{a.service_slug} · {relativeTime(a.created_at, now)}
              </span>
            </div>
            {a.status === "pending" && <span className="font-mono text-xs text-amber-300">{countdown(a.expires_at, now)}</span>}
            {a.decision_scope && <Badge>{a.decision_scope}</Badge>}
            <ChevronRight className="h-4 w-4 text-muted" />
          </Link>
        </li>
      ))}
    </ul>
  );
}
