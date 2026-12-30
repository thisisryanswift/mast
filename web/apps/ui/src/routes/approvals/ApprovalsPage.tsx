import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ChevronRight } from "lucide-react";
import { PageHeader, EmptyState } from "@/components/PageHeader";
import { Badge } from "@/components/ui/badge";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Tabs } from "@/components/ui/tabs";
import { useApi } from "@/app/ApiContext";
import { useApprovals } from "@/app/ApprovalsContext";
import type { ApprovalRequestDto, DecisionScope } from "@/lib/types";
import { useAction, useNow, useResource } from "@/lib/hooks";
import { countdown, relativeTime } from "@/lib/format";
import { ApprovalCard } from "./ApprovalCard";
import { ChannelsPanel } from "./ChannelsPanel";
import { InspectedPreview } from "./ApprovalArgsView";
import { withoutArgs } from "./exactArgs";
import { useSharedVaults } from "./useSharedVaults";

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
  const { pending, pendingCount, hasMore, loadMore, loading, error, refresh } = useApprovals();
  const more = useAction(loadMore);
  // Keep just-decided cards visible (with their result) after they leave the pending list.
  const [decided, setDecided] = useState<ApprovalRequestDto[]>([]);
  const shared = useSharedVaults();

  const items = useMemo(() => {
    const ids = new Set(pending.map((a) => a.id));
    return [...pending, ...decided.filter((d) => !ids.has(d.id))];
  }, [pending, decided]);

  if (error && !items.length) return <Alert tone="danger">{error}</Alert>;
  if (loading && !items.length) return <p className="text-sm text-muted">Loading…</p>;
  if (!items.length)
    return (
      <EmptyState plate="mast" title="Inbox zero">
        <p>No pending Approval Requests. You’ll be notified via your configured channels.</p>
        <p className="mt-3 text-[13px]">
          Need to add an MCP server or API token?{" "}
          <Link to="/services" className="font-medium text-accent underline-offset-4 hover:underline">
            Go to Services
          </Link>
          .
        </p>
      </EmptyState>
    );
  return (
    <ul aria-label="Pending approvals inbox" className="flex flex-col gap-7">
      {items.map((a) => (
        <li key={a.id}>
          <ApprovalCard
            approval={a}
            sharedVault={shared.has(a.vault_id)}
            onDecided={(r) => {
              setDecided((prev) => [...prev.filter((d) => d.id !== r.approval.id), r.approval]);
              void refresh();
            }}
            onExpired={(id) => setDecided((prev) => prev.map((d) => (d.id === id ? withoutArgs(d) : d)))}
          />
        </li>
      ))}
      {hasMore && (
        <li className="flex flex-wrap items-center gap-3 text-sm text-muted">
          <span>
            Showing the newest {pending.length} of {pendingCount} pending requests.
          </span>
          <Button size="sm" loading={more.pending} onClick={() => more.run()}>
            Load more
          </Button>
        </li>
      )}
    </ul>
  );
}

const tone = { pending: "ask", approved: "allow", consumed: "allow", denied: "deny", expired: "neutral" } as const;
const scopeLabel: Record<DecisionScope, string> = {
  once: "Approved once",
  lease: "Timed lease",
  promote_allow: "Promoted to Allow",
};

function History() {
  const api = useApi();
  const now = useNow();
  const r = useResource(() => api.listApprovals(undefined, { view: "summary" }), []);
  const more = useAction(async (before: string) => {
    const page = await api.listApprovals(undefined, { view: "summary", before });
    r.setData((prev) => prev && { ...page, approvals: [...prev.approvals, ...page.approvals] });
  });
  const nextBefore = r.data?.next_before;
  if (r.error) return <Alert tone="danger">{r.error}</Alert>;
  if (r.loading && !r.data) return <p className="text-sm text-muted">Loading…</p>;
  return (
    <ul className="divide-y divide-border rounded-sm border border-border bg-surface">
      {r.data?.approvals.length === 0 && <li className="p-5 text-sm text-muted">No Approval Requests yet.</li>}
      {r.data?.approvals.map((a) => (
        <li key={a.id}>
          <Link
            to={`/approve/${encodeURIComponent(a.id)}`}
            state={{ fromTab: "history" }}
            className="flex items-start gap-3 px-4 py-3.5 hover:bg-surface-2 sm:items-center sm:px-5"
          >
            <Badge tone={tone[a.status]} className="mt-0.5 w-22 shrink-0 justify-center sm:mt-0">
              {a.status}
            </Badge>
            <div className="flex min-w-0 flex-1 flex-col gap-1.5 sm:flex-row sm:items-center sm:gap-3">
              <div className="min-w-0 flex-1">
                <div className="text-[15px]">
                  <InspectedPreview text={a.capability} max={200} />
                </div>
                <span className="block break-words text-[13px] text-muted">
                  {a.agent_slug} → {a.vault_slug}/{a.service_slug} · {relativeTime(a.created_at, now)}
                </span>
              </div>
              {a.status === "pending" && (
                <span className="w-fit shrink-0 font-mono text-[13px] text-ask-ink">{countdown(a.expires_at, now)}</span>
              )}
              {a.decision_scope && <Badge className="w-fit shrink-0">{scopeLabel[a.decision_scope]}</Badge>}
            </div>
            <ChevronRight className="mt-1 h-4 w-4 shrink-0 text-muted sm:mt-0" />
          </Link>
        </li>
      ))}
      {nextBefore && (
        <li className="flex items-center gap-3 px-5 py-3.5">
          <Button size="sm" loading={more.pending} onClick={() => more.run(nextBefore)}>
            Show older requests
          </Button>
          {more.error && <span className="text-sm text-deny-ink">{more.error}</span>}
        </li>
      )}
    </ul>
  );
}
