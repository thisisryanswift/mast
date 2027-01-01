import { useMemo } from "react";
import { ChevronRight, Search } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/cn";
import { relativeTime } from "@/lib/format";
import type { GrantDto } from "@/lib/types";
import type { GrantLookup } from "./grantMeta";
import type { GrantSelection } from "./useGrantSelection";

export type GrantGrouping = "agent" | "vault";

/** Left index rail: searchable Grants, grouped by Agent or Vault, and those shared with the User's Agents. */
export function GrantRail({
  selection,
  lookup,
  groupBy,
  onGroupByChange,
}: {
  selection: GrantSelection;
  lookup: GrantLookup;
  groupBy: GrantGrouping;
  onGroupByChange: (groupBy: GrantGrouping) => void;
}) {
  const {
    scope,
    mode,
    query,
    setQuery,
    trimmedQuery,
    allGrants,
    allInbound,
    filteredGrants,
    filteredInbound,
    activeGrant,
    activeInbound,
    showMobileDetail,
    changeScope,
    openGrant,
    openInbound,
  } = selection;

  // Grouped rail sections for "My Services" Grants (sticky headers eliminate repeating Agent/Vault names).
  const groupedMine = useMemo(() => {
    const map = new Map<string, { heading: string; items: GrantDto[] }>();
    for (const g of filteredGrants) {
      const cross = lookup.crossById.get(g.agent_id);
      const key = groupBy === "agent" ? g.agent_id : g.vault_slug;
      const heading =
        groupBy === "agent"
          ? cross
            ? `@${cross.owner_username} / ${g.agent_slug}`
            : (lookup.ownById.get(g.agent_id)?.display_name ?? g.agent_slug)
          : g.vault_slug;
      const bucket = map.get(key);
      if (bucket) bucket.items.push(g);
      else map.set(key, { heading, items: [g] });
    }
    return [...map.values()].sort((a, b) => a.heading.localeCompare(b.heading));
  }, [filteredGrants, groupBy, lookup]);

  return (
    <div
      className={cn(
        "flex min-h-0 min-w-0 flex-col border-border bg-bg/35 lg:border-r",
        showMobileDetail ? "hidden lg:flex" : "flex",
      )}
    >
      <div className="flex shrink-0 flex-col gap-2 border-b border-border p-3">
        {allInbound.length > 0 && (
          <div
            role="group"
            aria-label="Grant scope"
            className="grid grid-cols-2 overflow-hidden rounded-sm border border-border bg-surface text-xs"
          >
            <button
              type="button"
              aria-pressed={scope === "mine"}
              onClick={() => changeScope("mine")}
              className={cn(
                "min-h-11 px-2 py-1.5 font-medium transition-colors sm:min-h-0",
                scope === "mine" ? "bg-surface-2 text-fg" : "text-muted hover:text-fg",
              )}
            >
              My Services ({allGrants.length})
            </button>
            <button
              type="button"
              aria-pressed={scope === "shared"}
              onClick={() => changeScope("shared")}
              className={cn(
                "min-h-11 border-l border-border px-2 py-1.5 font-medium transition-colors sm:min-h-0",
                scope === "shared" ? "bg-surface-2 text-fg" : "text-muted hover:text-fg",
              )}
            >
              Shared ({allInbound.length})
            </button>
          </div>
        )}

        <div className="relative">
          <Search
            className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted"
            aria-hidden
          />
          <Input
            type="search"
            aria-label="Search grants"
            placeholder="Search grants…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="h-11 bg-surface pl-8 text-[13px] sm:h-8"
          />
        </div>

        {scope === "mine" && allGrants.length > 0 && (
          <div
            role="group"
            aria-label="Group grants by"
            className="grid grid-cols-2 overflow-hidden rounded-sm border border-border bg-surface text-xs"
          >
            <button
              type="button"
              aria-pressed={groupBy === "agent"}
              onClick={() => onGroupByChange("agent")}
              className={cn(
                "min-h-11 px-2 py-1 font-medium transition-colors sm:min-h-0",
                groupBy === "agent" ? "bg-surface-2 text-fg" : "text-muted hover:text-fg",
              )}
            >
              By Agent
            </button>
            <button
              type="button"
              aria-pressed={groupBy === "vault"}
              onClick={() => onGroupByChange("vault")}
              className={cn(
                "min-h-11 border-l border-border px-2 py-1 font-medium transition-colors sm:min-h-0",
                groupBy === "vault" ? "bg-surface-2 text-fg" : "text-muted hover:text-fg",
              )}
            >
              By Vault
            </button>
          </div>
        )}
      </div>

      <div className="min-h-0 flex-1 lg:overflow-y-auto">
        {scope === "shared" ? (
          filteredInbound.length === 0 ? (
            <div className="flex flex-col items-start gap-2 px-4 py-6 text-xs text-muted">
              <p>{trimmedQuery ? `No shared Grants match “${trimmedQuery}”.` : "No shared Grants."}</p>
              {trimmedQuery && (
                <Button size="sm" variant="ghost" onClick={() => setQuery("")}>
                  Clear search
                </Button>
              )}
            </div>
          ) : (
            <ul aria-label="Shared With My Agents" className="divide-y divide-border/55">
              {filteredInbound.map((g) => (
                <InboundRow key={g.id} grant={g} active={activeInbound?.id === g.id} onOpen={() => openInbound(g)} />
              ))}
            </ul>
          )
        ) : filteredGrants.length === 0 ? (
          <div className="flex flex-col items-start gap-2 px-4 py-6 text-xs text-muted">
            <p>{trimmedQuery ? `No Grants match “${trimmedQuery}”.` : "No Grants on your Services yet."}</p>
            {trimmedQuery && (
              <Button size="sm" variant="ghost" onClick={() => setQuery("")}>
                Clear search
              </Button>
            )}
          </div>
        ) : (
          <div aria-label="My Services’ Grants">
            {groupedMine.map((group, idx) => (
              <div key={group.heading}>
                <div
                  className={cn(
                    "sticky top-0 z-10 flex items-center justify-between border-b border-border/70 bg-bg/95 px-3.5 py-1.5 text-xs font-semibold uppercase tracking-[0.06em] text-muted",
                    idx > 0 && "border-t",
                  )}
                >
                  <span className="truncate">{group.heading}</span>
                  <span className="shrink-0 font-mono tabular-nums">{group.items.length}</span>
                </div>
                <ul className="divide-y divide-border/55">
                  {group.items.map((g) => (
                    <GrantRow
                      key={g.id}
                      grant={g}
                      groupBy={groupBy}
                      lookup={lookup}
                      active={mode !== "new" && activeGrant?.id === g.id}
                      onOpen={() => openGrant(g)}
                    />
                  ))}
                </ul>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

function InboundRow({ grant: g, active, onOpen }: { grant: GrantDto; active: boolean; onOpen: () => void }) {
  return (
    <li>
      <button
        type="button"
        aria-current={active ? "true" : undefined}
        aria-label={`@${g.owner_username ?? "unknown"} · ${g.vault_slug}/${g.service_slug} → ${g.agent_slug}`}
        onClick={onOpen}
        className={cn(
          "flex min-h-11 w-full items-center gap-2.5 px-3.5 py-2.5 text-left transition-colors sm:min-h-0",
          active ? "bg-surface-2 text-fg" : "text-fg hover:bg-surface-2/55",
        )}
      >
        <div className="min-w-0 flex-1">
          <div className="truncate text-[13.5px] font-semibold leading-snug">
            {g.vault_slug}/{g.service_slug}
          </div>
          <div className="truncate text-xs tabular-nums text-muted">
            @{g.owner_username ?? "unknown"} → {g.agent_slug}
            {g.status !== "active" && (
              <>
                {" · "}
                <span className="font-medium capitalize text-deny-ink">{g.status}</span>
              </>
            )}
          </div>
        </div>
        {active && <ChevronRight className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />}
      </button>
    </li>
  );
}

function GrantRow({
  grant: g,
  groupBy,
  lookup: { crossById, serviceById },
  active,
  onOpen,
}: {
  grant: GrantDto;
  groupBy: GrantGrouping;
  lookup: GrantLookup;
  active: boolean;
  onOpen: () => void;
}) {
  const cross = crossById.get(g.agent_id);
  const agentLabel = cross ? `@${cross.owner_username} / ${g.agent_slug}` : g.agent_slug;
  const title = groupBy === "agent" ? `${g.vault_slug}/${g.service_slug}` : `${agentLabel} → ${g.service_slug}`;
  return (
    <li>
      <button
        type="button"
        aria-current={active ? "true" : undefined}
        aria-label={`${agentLabel} → ${g.vault_slug}/${g.service_slug}`}
        onClick={onOpen}
        className={cn(
          "flex min-h-11 w-full items-center gap-2.5 px-3.5 py-2.5 text-left transition-colors sm:min-h-0",
          active ? "bg-surface-2 text-fg" : "text-fg hover:bg-surface-2/55",
        )}
      >
        <div className="min-w-0 flex-1">
          <div className="truncate text-[13.5px] font-semibold leading-snug">{title}</div>
          <div className="truncate text-xs tabular-nums text-muted">
            {g.status === "active" ? (
              <span>
                {g.rules.length} {g.rules.length === 1 ? "rule" : "rules"}
              </span>
            ) : (
              <span className="font-medium capitalize text-deny-ink">{g.status}</span>
            )}
            {" · "}
            <span>unknown → {g.unknown_tool_action}</span>
            {cross && (
              <>
                {" · "}
                <span className="font-medium text-ask-ink">cross-user</span>
              </>
            )}
            {!!g.unreviewed_tool_count && g.status === "active" && (
              <>
                {" · "}
                <span
                  className="font-medium text-ask-ink"
                  title={`${g.unreviewed_tool_count} ${g.unreviewed_tool_count === 1 ? "tool" : "tools"} without a rule · last synced ${relativeTime(serviceById.get(g.service_id)?.tools_synced_at)}`}
                >
                  {g.unreviewed_tool_count} unreviewed
                </span>
              </>
            )}
          </div>
        </div>
        {active && <ChevronRight className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />}
      </button>
    </li>
  );
}
