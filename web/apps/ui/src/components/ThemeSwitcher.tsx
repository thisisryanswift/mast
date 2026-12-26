import { useId } from "react";
import { THEMES, useTheme, type Theme } from "@/app/ThemeContext";
import { cn } from "@/lib/cn";

/** Ground and accent of each palette; swatches show their own palette, not the active one. */
const SWATCH: Record<Theme, [ground: string, ink: string]> = {
  brass: ["#101214", "#c8a25e"],
  pelagic: ["#0c1417", "#6fb3a3"],
  vellum: ["#f3ede0", "#24425c"],
};

export function ThemeSwitcher({ className }: { className?: string }) {
  const { theme, setTheme } = useTheme();
  const name = useId();
  return (
    <fieldset className={cn("flex items-center gap-1", className)}>
      <legend className="sr-only">Ink palette</legend>
      {THEMES.map((t) => {
        const [ground, ink] = SWATCH[t.value];
        return (
          <label
            key={t.value}
            title={t.label}
            className="relative inline-flex h-8 w-8 cursor-pointer items-center justify-center rounded-sm border border-transparent hover:border-border-strong has-checked:border-accent has-focus-visible:outline-2 has-focus-visible:outline-offset-2 has-focus-visible:outline-accent"
          >
            <input
              type="radio"
              name={name}
              value={t.value}
              checked={theme === t.value}
              onChange={() => setTheme(t.value)}
              aria-label={t.label}
              className="absolute inset-0 cursor-pointer opacity-0"
            />
            <svg viewBox="0 0 20 20" className="h-5 w-5" aria-hidden>
              <rect x=".5" y=".5" width="19" height="19" fill={ground} stroke="var(--color-control)" />
              <path d="M1 19 19 1v18z" fill={ink} />
            </svg>
          </label>
        );
      })}
    </fieldset>
  );
}
