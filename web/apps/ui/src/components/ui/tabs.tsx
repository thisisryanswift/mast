import { useId, useRef, type KeyboardEvent, type ReactNode } from "react";
import { cn } from "@/lib/cn";

type TabItem<K extends string> = { key: K; label: ReactNode; count?: number };

/** WAI-ARIA tablist with arrow-key navigation. Render panels with <TabPanel>. */
export function Tabs<K extends string>({
  items,
  value,
  onChange,
  className,
  idBase,
}: {
  items: TabItem<K>[];
  value: K;
  onChange: (k: K) => void;
  className?: string;
  idBase?: string;
}) {
  const gen = useId();
  const base = idBase ?? gen;
  const refs = useRef<(HTMLButtonElement | null)[]>([]);

  const onKey = (e: KeyboardEvent, i: number) => {
    const dir = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    if (!dir) return;
    e.preventDefault();
    const next = (i + dir + items.length) % items.length;
    refs.current[next]?.focus();
    onChange(items[next]!.key);
  };

  return (
    <div
      role="tablist"
      className={cn(
        "flex gap-5 overflow-x-auto overflow-y-hidden shadow-[inset_0_-1px_0_var(--color-border-strong)]",
        className,
      )}
    >
      {items.map((t, i) => {
        const selected = t.key === value;
        return (
          <button
            key={t.key}
            ref={(el) => {
              refs.current[i] = el;
            }}
            type="button"
            role="tab"
            id={`${base}-tab-${t.key}`}
            aria-selected={selected}
            aria-controls={`${base}-panel-${t.key}`}
            tabIndex={selected ? 0 : -1}
            onClick={() => onChange(t.key)}
            onKeyDown={(e) => onKey(e, i)}
            className={cn(
              "inline-flex min-h-11 shrink-0 items-center gap-1.5 whitespace-nowrap border-b-2 px-0.5 py-2.5 text-[15px] transition-colors disabled:pointer-events-none disabled:opacity-50 md:min-h-0",
              selected ? "border-accent text-fg font-medium" : "border-transparent text-muted hover:text-fg",
            )}
          >
            {t.label}
            {t.count !== undefined && (
              <span className="rounded-sm bg-surface-2 px-1.5 font-mono text-xs tabular-nums text-muted">{t.count}</span>
            )}
          </button>
        );
      })}
    </div>
  );
}

export function TabPanel({
  idBase,
  k,
  className,
  children,
}: {
  idBase: string;
  k: string;
  className?: string;
  children: ReactNode;
}) {
  return (
    <div role="tabpanel" id={`${idBase}-panel-${k}`} aria-labelledby={`${idBase}-tab-${k}`} className={className}>
      {children}
    </div>
  );
}
