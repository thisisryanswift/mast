import { useMemo, useState } from "react";
import { Pencil, Trash2, XCircle } from "lucide-react";
import { EffectChip } from "@/components/badges";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { relativeTime } from "@/lib/format";
import { minifyJson, printable } from "@/lib/policy";
import type { DirectoryAgentDto, GrantDto, ServiceDto } from "@/lib/types";
import { LEDGER_ROW } from "../../services/serviceMeta";
import { GrantSavedStatus } from "./GrantNotices";
import { grantEndpointPath, type GrantNotice } from "./grantMeta";
import { CrossUserBadge, PaneBackButton } from "./paneParts";

/** Calm read-only editorial ledger for a Grant (matching Services, Vaults, Bundles, and Agents). */
export function GrantDetail({
  grant: g,
  service,
  agentName,
  crossAgent,
  syncedAt,
  notice,
  onDismissNotice,
  onReload,
  onEdit,
  onRestore,
  onRevoke,
  onDelete,
  onBack,
}: {
  grant: GrantDto;
  service: ServiceDto | null;
  agentName: string;
  crossAgent: DirectoryAgentDto | null;
  syncedAt: number | null | undefined;
  notice: GrantNotice | null;
  onDismissNotice: () => void;
  onReload: () => void;
  onEdit: () => void;
  onRestore: () => void;
  onRevoke: () => void;
  onDelete: () => void;
  onBack: () => void;
}) {
  const [ruleFilter, setRuleFilter] = useState("");
  const allowCount = g.rules.filter((r) => r.effect === "allow").length;
  const askCount = g.rules.filter((r) => r.effect === "ask").length;
  const denyCount = g.rules.filter((r) => r.effect === "deny").length;
  const discoveredCount = service?.discovered_tools.filter((t) => t.callable).length ?? 0;

  const filteredRules = useMemo(() => {
    const q = ruleFilter.trim().toLowerCase();
    if (!q) return g.rules;
    return g.rules.filter(
      (r) => r.capability.toLowerCase().includes(q) || r.effect.toLowerCase().includes(q),
    );
  }, [g.rules, ruleFilter]);

  const serviceTitle = service?.display_name ?? `${g.vault_slug}/${g.service_slug}`;
  const endpointPath = grantEndpointPath(g, service);

  return (
    <div
      className="flex flex-col gap-6 p-5 sm:p-6"
      aria-label={`Grant ${g.agent_slug} to ${g.vault_slug}/${g.service_slug}`}
    >
      <PaneBackButton label="All Grants" onClick={onBack} />

      {/* Editorial header: Agent → Service + endpoint + status on left, actions on right */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <h2 className="break-words [overflow-wrap:anywhere] font-display text-[30px] font-normal leading-tight text-fg">
            {agentName} → {serviceTitle}
          </h2>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-[13px] text-muted">
            {endpointPath && <code className="break-all font-mono text-xs">{endpointPath}</code>}
            {endpointPath && (
              <span aria-hidden className="text-border-strong">
                ·
              </span>
            )}
            {g.status === "active" ? (
              <span className="font-medium text-allow-ink">Active</span>
            ) : (
              <span className="font-medium capitalize text-deny-ink">{g.status}</span>
            )}
            {crossAgent && <CrossUserBadge />}
          </div>
        </div>

        {g.manageable && (
          <div className="flex shrink-0 flex-wrap items-center gap-1">
            {service && (
              <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-0" onClick={onEdit}>
                <Pencil className="h-3.5 w-3.5 shrink-0" aria-hidden /> Edit
              </Button>
            )}
            {g.revoked_at ? (
              <>
                {service && (
                  <Button size="sm" variant="primary" className="min-h-11 sm:min-h-0" onClick={onRestore}>
                    Restore Grant
                  </Button>
                )}
                <Button
                  size="icon"
                  variant="ghost"
                  className="h-11 w-11 text-muted hover:text-deny-ink sm:h-8 sm:w-8"
                  aria-label="Delete Grant"
                  onClick={onDelete}
                >
                  <Trash2 className="h-4 w-4 shrink-0" aria-hidden />
                </Button>
              </>
            ) : (
              <Button size="sm" variant="ghost" className="min-h-11 text-deny-ink sm:min-h-0" onClick={onRevoke}>
                <XCircle className="h-3.5 w-3.5 shrink-0" aria-hidden /> Revoke Grant
              </Button>
            )}
          </div>
        )}
      </div>

      {g.manageable === false && (
        <Alert title="Read-only">
          A Vault owner or editor made this Grant, so only they can change it.
        </Alert>
      )}

      {g.status !== "active" && (
        <Alert tone="warning" title={`This Grant is ${g.status}`}>
          The Agent has no access. Everything below describes what would apply if the Grant were active.
        </Alert>
      )}

      {notice?.kind === "saved" && <GrantSavedStatus onDismiss={onDismissNotice} />}
      {notice?.kind === "error" && <Alert tone="danger">{notice.message}</Alert>}
      {notice?.kind === "conflict" && (
        <Alert tone="danger" title="This Grant or its Service changed">
          <p>Nothing was saved or restored. Reload to view the latest Grant.</p>
          <Button size="sm" className="mt-2 min-h-11 sm:min-h-0" onClick={onReload}>
            Discard draft and reload
          </Button>
        </Alert>
      )}

      {/* Editorial summary ledger */}
      <dl className="divide-y divide-border/70 border-y border-border/70 text-sm">
        <div className={LEDGER_ROW}>
          <dt className="text-xs font-medium text-muted">Unknown tools</dt>
          <dd className="min-w-0">
            {g.unknown_tool_action === "ask" ? (
              <span className="font-medium text-ask-ink">Ask for approval</span>
            ) : (
              <span className="font-medium text-deny-ink">Deny (fail-closed)</span>
            )}
          </dd>
        </div>
        <div className={LEDGER_ROW}>
          <dt className="text-xs font-medium text-muted">Approval limits</dt>
          <dd className="min-w-0 tabular-nums text-fg">
            Max {g.max_pending_approvals} pending · {g.deny_cooldown_seconds}s deny cooldown
          </dd>
        </div>
        {(discoveredCount > 0 || !!g.unreviewed_tool_count) && (
          <div className={LEDGER_ROW}>
            <dt className="text-xs font-medium text-muted">Tool coverage</dt>
            <dd className="min-w-0 text-fg">
              {g.unreviewed_tool_count ? (
                <span className="font-medium text-ask-ink">
                  {g.unreviewed_tool_count} {g.unreviewed_tool_count === 1 ? "tool" : "tools"} without a rule · last
                  synced {relativeTime(syncedAt)}
                </span>
              ) : (
                <span>All {discoveredCount} discovered tools covered</span>
              )}
            </dd>
          </div>
        )}
      </dl>

      {/* Read-only Policy Rules list */}
      <section aria-label="Policy Rules" className="flex flex-col gap-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-sans text-xs font-semibold uppercase tracking-[0.06em] text-muted">
            Policy Rules ({g.rules.length})
          </h3>
          {g.rules.length > 0 && (
            <div className="flex items-center gap-2 text-xs tabular-nums text-muted">
              <span className="font-medium text-allow-ink">{allowCount} allow</span>
              <span aria-hidden>·</span>
              <span className="font-medium text-ask-ink">{askCount} ask</span>
              <span aria-hidden>·</span>
              <span className="font-medium text-deny-ink">{denyCount} deny</span>
            </div>
          )}
        </div>

        {g.rules.length > 10 && (
          <Input
            type="search"
            aria-label="Filter saved rules"
            placeholder="Filter rules…"
            className="h-8 w-full text-[13px] sm:w-64"
            value={ruleFilter}
            onChange={(e) => setRuleFilter(e.target.value)}
          />
        )}

        {g.rules.length === 0 ? (
          <p className="border-t border-border/70 py-3 text-[13px] text-muted">
            No explicit Policy Rules — all capabilities fall back to{" "}
            <strong className="font-medium text-fg">{g.unknown_tool_action}</strong>.
          </p>
        ) : filteredRules.length === 0 ? (
          <p className="border-t border-border/70 py-3 text-[13px] text-muted">No rules match “{ruleFilter}”.</p>
        ) : (
          <ul aria-label="Saved policy rules" className="divide-y divide-border/70 border-y border-border/70">
            {filteredRules.map((r) => {
              const hasConstraints = minifyJson(r.constraints_json) !== "{}";
              return (
                <li key={r.id} className="flex flex-wrap items-center justify-between gap-3 py-2 text-sm">
                  <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                    <code className="break-all font-mono text-xs text-fg">{printable(r.capability)}</code>
                    {hasConstraints && (
                      <Badge title={r.constraints_json}>constrained</Badge>
                    )}
                  </div>
                  <EffectChip effect={r.effect} />
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}
