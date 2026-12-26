import type { ReactNode } from "react";
import type { DitherVariant } from "@/lib/dither";
import { DitherPlate } from "./DitherPlate";

export function PageHeader({ title, description, actions }: { title: ReactNode; description?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
      <div className="min-w-0">
        <h1 className="text-[32px] leading-none sm:text-4xl">{title}</h1>
        {description && <p className="mt-2 max-w-[70ch] text-sm text-muted">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  );
}

/** `plate` swaps the icon for a dithered plate; keep it to full-page empty states. */
export function EmptyState({
  icon,
  plate,
  title,
  children,
}: {
  icon?: ReactNode;
  plate?: DitherVariant;
  title: string;
  children?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center gap-2 rounded-sm border border-dashed border-border px-6 py-12 text-center">
      {plate ? <DitherPlate variant={plate} className="mb-3" /> : <div className="text-muted">{icon}</div>}
      <p className="font-display text-2xl leading-tight">{title}</p>
      {children && <div className="max-w-sm text-sm text-muted">{children}</div>}
    </div>
  );
}

export function JsonBlock({ value, label }: { value: unknown; label?: string }) {
  return (
    <pre
      aria-label={label}
      className="max-h-72 overflow-auto rounded-sm border border-border bg-bg p-3 font-mono text-[11.5px] leading-relaxed text-fg"
    >
      {JSON.stringify(value, null, 2)}
    </pre>
  );
}
