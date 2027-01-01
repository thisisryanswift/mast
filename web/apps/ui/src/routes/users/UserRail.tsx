import { ChevronRight, Search } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/cn";
import type { UserDto } from "@/lib/types";
import { ROLE_LABEL, type UserFilter } from "./userMeta";

/** Left index rail: searchable Users, filtered by role and status. */
export function UserRail({
  users,
  counts,
  query,
  filter,
  activeId,
  myId,
  hiddenOnMobile,
  onQueryChange,
  onFilterChange,
  onClearFilters,
  onSelect,
}: {
  /** The Users matching `query` and `filter`. */
  users: UserDto[];
  /** How many Users each filter has, whatever the query. */
  counts: Record<UserFilter, number>;
  query: string;
  filter: UserFilter;
  activeId: string | undefined;
  myId: string;
  hiddenOnMobile: boolean;
  onQueryChange: (query: string) => void;
  onFilterChange: (filter: UserFilter) => void;
  onClearFilters: () => void;
  onSelect: (id: string) => void;
}) {
  const trimmedQuery = query.trim();
  return (
    <div
      className={cn(
        "flex min-h-0 min-w-0 flex-col border-border bg-bg/35 lg:border-r",
        hiddenOnMobile ? "hidden lg:flex" : "flex",
      )}
    >
      <div className="flex shrink-0 flex-col gap-2 border-b border-border p-3">
        <div className="relative">
          <Search
            className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted"
            aria-hidden
          />
          <Input
            type="search"
            aria-label="Search users"
            placeholder="Search users…"
            value={query}
            onChange={(e) => onQueryChange(e.target.value)}
            className="h-11 bg-surface pl-8 text-[13px] sm:h-8"
          />
        </div>
        <div
          role="group"
          aria-label="Filter users by status"
          className="grid grid-cols-3 divide-x divide-border overflow-hidden rounded-sm border border-border bg-surface text-xs"
        >
          {(
            [
              { id: "all", label: `All (${counts.all})` },
              { id: "admin", label: `Admins (${counts.admin})` },
              { id: "disabled", label: `Disabled (${counts.disabled})` },
            ] as const
          ).map((opt) => (
            <button
              key={opt.id}
              type="button"
              aria-pressed={filter === opt.id}
              onClick={() => onFilterChange(opt.id)}
              className={cn(
                "min-h-11 px-1.5 py-1 font-medium transition-colors sm:min-h-7",
                filter === opt.id
                  ? "bg-accent text-accent-fg"
                  : "text-muted hover:bg-surface-2 hover:text-fg",
              )}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      <div className="min-h-0 flex-1 lg:max-h-[460px] lg:overflow-y-auto">
        {users.length === 0 ? (
          <div className="flex flex-col items-start gap-2 px-4 py-6 text-xs text-muted">
            <p>
              {trimmedQuery
                ? `No Users match “${trimmedQuery}”.`
                : filter === "disabled"
                  ? "No disabled Users."
                  : "No Users match this filter."}
            </p>
            <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-0" onClick={onClearFilters}>
              Clear filters
            </Button>
          </div>
        ) : (
          <ul aria-label="Users" className="divide-y divide-border/55">
            {users.map((u) => {
              const active = activeId === u.id;
              const isMe = u.id === myId;
              const disabled = !!u.disabled_at;
              return (
                <li key={u.id} aria-label={`User ${u.username}`}>
                  <button
                    type="button"
                    aria-current={active ? "true" : undefined}
                    onClick={() => onSelect(u.id)}
                    className={cn(
                      "flex min-h-11 w-full items-center gap-2.5 px-3.5 py-2.5 text-left transition-colors",
                      active ? "bg-surface-2 text-fg" : "text-fg hover:bg-surface-2/55",
                    )}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-baseline gap-1.5">
                        <span
                          className={cn(
                            "truncate text-[13.5px] font-semibold leading-snug",
                            disabled ? "text-muted" : "text-fg",
                          )}
                        >
                          {u.display_name}
                        </span>
                        {isMe && <span className="shrink-0 text-xs text-muted">(you)</span>}
                      </div>
                      <div className="truncate text-xs text-muted">
                        <code className="font-mono">@{u.username}</code>
                        {" · "}
                        {disabled ? (
                          <span className="font-medium text-deny-ink">Disabled</span>
                        ) : (
                          <span>{ROLE_LABEL[u.role]}</span>
                        )}
                        {!disabled && u.totp_enabled && (
                          <>
                            {" · "}
                            <span className="font-medium text-allow-ink">2FA</span>
                          </>
                        )}
                      </div>
                    </div>
                    {active && <ChevronRight className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />}
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </div>
  );
}
