import type { HTMLAttributes } from "react";
import { cn } from "@/lib/cn";

const tones = {
  neutral: "border-border-strong bg-surface-2 text-muted",
  allow: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  ask: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  deny: "border-rose-500/40 bg-rose-500/10 text-rose-300",
  info: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  pq: "border-violet-500/40 bg-violet-500/10 text-violet-300 font-mono",
  accent: "border-accent/40 bg-accent/10 text-accent",
} as const;

export type BadgeTone = keyof typeof tones;

export function Badge({ className, tone = "neutral", ...props }: HTMLAttributes<HTMLSpanElement> & { tone?: BadgeTone }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11px] font-medium leading-4 whitespace-nowrap",
        tones[tone],
        className,
      )}
      {...props}
    />
  );
}
