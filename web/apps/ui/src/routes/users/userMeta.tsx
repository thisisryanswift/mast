import type { ReactNode } from "react";
import { formatTime, relativeTime } from "@/lib/format";
import type { UserDto, UserRole } from "@/lib/types";

export type UserFilter = "all" | "admin" | "disabled";

/** Only the username is unique. */
export const nameOf = (u: UserDto) => `${u.display_name} (@${u.username})`;

export const ROLE_LABEL: Record<UserRole, string> = { admin: "Admin", member: "Member" };

export function matchesUser(u: UserDto, query: string, filter: UserFilter): boolean {
  if (filter === "admin" && u.role !== "admin") return false;
  if (filter === "disabled" && !u.disabled_at) return false;
  if (!query) return true;
  const q = query.toLowerCase();
  return (
    u.display_name.toLowerCase().includes(q) ||
    u.username.toLowerCase().includes(q) ||
    (u.email?.toLowerCase().includes(q) ?? false)
  );
}

export function TimeStamp({ ts, className }: { ts: number | null | undefined; className?: string }) {
  if (!ts) return <span className={className}>—</span>;
  return (
    <time dateTime={new Date(ts).toISOString()} title={formatTime(ts)} className={className}>
      {relativeTime(ts)}
    </time>
  );
}

export function SectionHeading({ id, children, note }: { id: string; children: ReactNode; note?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-baseline justify-between gap-2 pb-2">
      <h2 id={id} className="font-sans text-xs font-semibold uppercase tracking-[0.06em] text-muted">
        {children}
      </h2>
      {note && <span className="text-xs text-muted">{note}</span>}
    </div>
  );
}
