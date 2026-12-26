import type { HTMLAttributes } from "react";
import { cn } from "@/lib/cn";

const tones = {
  neutral: "border-border-strong bg-surface-2 text-muted",
  allow: "border-allow/40 bg-allow/10 text-allow-ink",
  ask: "border-ask/40 bg-ask/10 text-ask-ink",
  deny: "border-deny/40 bg-deny/10 text-deny-ink",
  info: "border-border-strong bg-surface text-fg",
  pq: "border-accent/50 bg-transparent text-accent font-mono",
  accent: "border-accent/40 bg-accent/10 text-accent",
} as const;

export type BadgeTone = keyof typeof tones;

export function Badge({ className, tone = "neutral", ...props }: HTMLAttributes<HTMLSpanElement> & { tone?: BadgeTone }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-sm border px-1.5 py-0.5 font-sans text-[11px] font-medium leading-4 whitespace-nowrap",
        tones[tone],
        className,
      )}
      {...props}
    />
  );
}
