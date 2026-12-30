export function formatTime(ms: number | null | undefined): string {
  if (!ms) return "—";
  return new Date(ms).toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function relativeTime(ms: number | null | undefined, now = Date.now()): string {
  if (!ms) return "never";
  const diff = Math.round((ms - now) / 1000);
  const abs = Math.abs(diff);
  const units: [number, Intl.RelativeTimeFormatUnit][] = [
    [60, "second"],
    [3600, "minute"],
    [86400, "hour"],
    [Infinity, "day"],
  ];
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
  let div = 1;
  for (const [limit, unit] of units) {
    if (abs < limit) return rtf.format(Math.round(diff / div), unit);
    div = limit;
  }
  return rtf.format(Math.round(diff / 86400), "day");
}

export function formatShortTime(ms: number | null | undefined, now = Date.now()): string {
  if (!ms) return "—";
  const d = new Date(ms);
  const ref = new Date(now);
  const sameDay =
    d.getFullYear() === ref.getFullYear() &&
    d.getMonth() === ref.getMonth() &&
    d.getDate() === ref.getDate();
  if (sameDay) {
    return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }
  if (d.getFullYear() === ref.getFullYear()) {
    return d.toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
  }
  return formatTime(ms);
}

/** Human-readable remaining duration (`48s`, `3m 25s`, `1h 05m`), clamped at `0s`. */
export function formatDuration(ms: number, round: "floor" | "ceil" = "floor"): string {
  const s = Math.max(0, round === "ceil" ? Math.ceil(ms / 1000) : Math.floor(ms / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) {
    const m = Math.floor(s / 60);
    return `${m}m ${String(s % 60).padStart(2, "0")}s`;
  }
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  return `${h}h ${String(m).padStart(2, "0")}m`;
}

/** mm:ss countdown, clamped at 00:00. */
export function countdown(expiresAt: number, now: number): string {
  const s = Math.max(0, Math.floor((expiresAt - now) / 1000));
  const m = Math.floor(s / 60);
  return `${String(m).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`;
}

/** Truncate a long hex hash to `head…tail`. */
export function truncateHash(hex: string | null | undefined, head = 12, tail = 8): string {
  if (!hex) return "—";
  if (hex.length <= head + tail + 1) return hex;
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`;
}

export function slugify(s: string): string {
  return s
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 63);
}

/** The items of a list typed with commas, spaces or line breaks between them. */
export function splitList(s: string): string[] {
  return s.split(/[\s,]+/).filter(Boolean);
}
