import type { HTMLAttributes } from "react";
import { cn } from "@/lib/cn";

const tones = {
  neutral: "bg-surface-2 text-muted",
  allow: "bg-allow/12 text-allow-ink",
  ask: "bg-ask/12 text-ask-ink",
  deny: "bg-deny/12 text-deny-ink",
  info: "bg-surface-2 text-fg",
  pq: "border border-accent/35 bg-transparent text-accent font-mono",
  accent: "bg-accent/12 text-accent",
} as const;

export type BadgeTone = keyof typeof tones;

export function Badge({ className, tone = "neutral", ...props }: HTMLAttributes<HTMLSpanElement> & { tone?: BadgeTone }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-sm px-2 py-0.5 font-sans text-xs font-medium leading-4 whitespace-nowrap",
        tones[tone],
        className,
      )}
      {...props}
    />
  );
}
