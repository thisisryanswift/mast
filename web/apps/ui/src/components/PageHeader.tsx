import type { ReactNode } from "react";
import type { DitherVariant } from "@/lib/dither";
import { DitherPlate } from "./DitherPlate";

export function PageHeader({
  title,
  description,
  actions,
  plate,
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  plate?: DitherVariant;
}) {
  return (
    <div className="mb-7 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
      <div className="flex min-w-0 items-center gap-4">
        {plate && (
          <div className="hidden shrink-0 rounded-[2px] border border-border-strong bg-surface p-[3px] shadow-[inset_0_0_0_1px_var(--color-border)] sm:block">
            <DitherPlate variant={plate} width={64} height={64} scale={1} className="rounded-[1px]" />
          </div>
        )}
        <div className="min-w-0">
          <h1 className="text-4xl leading-[1.06] tracking-[-0.01em] sm:text-[42px]">{title}</h1>
          {description && <p className="mt-1.5 text-[15px] leading-snug text-muted">{description}</p>}
        </div>
      </div>
      {actions && <div className="flex shrink-0 flex-wrap gap-2">{actions}</div>}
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
      <p className="font-display text-3xl leading-tight">{title}</p>
      {children && <div className="max-w-md text-[15px] leading-relaxed text-muted">{children}</div>}
    </div>
  );
}

export function JsonBlock({ value, label }: { value: unknown; label?: string }) {
  return (
    <pre
      aria-label={label}
      className="max-h-72 overflow-y-auto whitespace-pre-wrap [overflow-wrap:anywhere] rounded-sm bg-bg p-3.5 font-mono text-[13px] leading-relaxed text-fg"
    >
      {JSON.stringify(value, null, 2)}
    </pre>
  );
}
