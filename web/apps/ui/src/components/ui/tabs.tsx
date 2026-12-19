import { useId, useRef, type KeyboardEvent, type ReactNode } from "react";
import { cn } from "@/lib/cn";

export type TabItem<K extends string> = { key: K; label: ReactNode; count?: number };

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
    <div role="tablist" className={cn("inline-flex gap-1 rounded-lg border border-border bg-surface p-1", className)}>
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
              "inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm transition-colors",
              selected ? "bg-surface-2 text-fg shadow-sm" : "text-muted hover:text-fg",
            )}
          >
            {t.label}
            {t.count !== undefined && (
              <span className="rounded bg-bg px-1.5 text-[11px] tabular-nums text-muted">{t.count}</span>
            )}
          </button>
        );
      })}
    </div>
  );
}

export function TabPanel({ idBase, k, children }: { idBase: string; k: string; children: ReactNode }) {
  return (
    <div role="tabpanel" id={`${idBase}-panel-${k}`} aria-labelledby={`${idBase}-tab-${k}`}>
      {children}
    </div>
  );
}
