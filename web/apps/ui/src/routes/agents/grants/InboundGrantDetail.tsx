import { Inbox } from "lucide-react";
import { EffectChip } from "@/components/badges";
import { CopyButton } from "@/components/CopyButton";
import { Alert } from "@/components/ui/alert";
import { printable } from "@/lib/policy";
import type { GrantDto } from "@/lib/types";
import { LEDGER_ROW } from "../../services/serviceMeta";
import { inboundEndpoints } from "./grantMeta";
import { PaneBackButton } from "./paneParts";

const absolute = (path: string) => (typeof window === "undefined" ? path : `${window.location.origin}${path}`);

/** Read-only inspector for an inbound cross-User Grant shared with one of the User's Agents. */
export function InboundGrantDetail({ grant: g, onBack }: { grant: GrantDto; onBack: () => void }) {
  const ep = inboundEndpoints(g);
  return (
    <div
      className="flex flex-col gap-6 p-5 sm:p-6"
      aria-label={`Inbound grant ${g.agent_slug} from @${g.owner_username ?? "unknown"}`}
    >
      <PaneBackButton label="Shared With My Agents" onClick={onBack} />

      <div>
        <h2 className="break-words [overflow-wrap:anywhere] font-display text-[30px] font-normal leading-tight text-fg">
          {g.vault_slug}/{g.service_slug}
        </h2>
        <div className="mt-1 flex flex-wrap items-center gap-2 text-[13px] text-muted">
          <span className="inline-flex items-center gap-1">
            <Inbox className="h-3.5 w-3.5 text-accent" aria-hidden /> Shared by @{g.owner_username ?? "unknown"} with{" "}
            <code className="font-mono text-xs text-fg">{g.agent_slug}</code>
          </span>
          <span aria-hidden className="text-border-strong">
            ·
          </span>
          <span className={g.status === "active" ? "font-medium capitalize text-allow-ink" : "font-medium capitalize text-deny-ink"}>
            {g.status}
          </span>
        </div>
      </div>

      <Alert title="Shared With My Agents">
        Cross-User Grant owned by @{g.owner_username ?? "unknown"}. Read-only — the owning User manages the Grant.
      </Alert>

      {(ep.mcp || ep.proxy) && (
        <div className="flex flex-col gap-2">
          {ep.mcp && <EndpointRow label="MCP" path={ep.mcp} />}
          {ep.proxy && <EndpointRow label="HTTP proxy" path={ep.proxy} />}
        </div>
      )}

      <dl className="divide-y divide-border/70 border-y border-border/70 text-sm">
        <div className={LEDGER_ROW}>
          <dt className="text-xs font-medium text-muted">Unknown tools</dt>
          <dd className="min-w-0 font-medium text-fg">{g.unknown_tool_action}</dd>
        </div>
      </dl>

      <section aria-label="Granted rules" className="flex flex-col gap-2">
        <h3 className="font-sans text-xs font-semibold uppercase tracking-[0.06em] text-muted">
          Granted Policy Rules ({g.rules.length})
        </h3>
        {g.rules.length === 0 ? (
          <p className="border-t border-border/70 py-3 text-[13px] text-muted">
            No Policy Rules — unknown capabilities fall back to {g.unknown_tool_action}.
          </p>
        ) : (
          <ul aria-label="Granted rules" className="divide-y divide-border/70 border-y border-border/70">
            {g.rules.map((r) => (
              <li key={r.id} className="flex items-center justify-between gap-3 py-2 text-sm">
                <code className="break-all font-mono text-xs text-fg">{printable(r.capability)}</code>
                <EffectChip effect={r.effect} />
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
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
