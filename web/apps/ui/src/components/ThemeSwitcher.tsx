import { useId } from "react";
import { Monitor, Moon, Sun } from "lucide-react";
import { THEME_PREFERENCES, useTheme, type ThemePreference } from "@/app/ThemeContext";
import { cn } from "@/lib/cn";

const ICONS: Record<ThemePreference, typeof Monitor> = {
  system: Monitor,
  light: Sun,
  dark: Moon,
};

export function ThemeSwitcher({ className }: { className?: string }) {
  const { preference, setPreference } = useTheme();
  const name = useId();
  return (
    <fieldset
      className={cn(
        "inline-grid grid-cols-3 overflow-hidden rounded-sm border border-border bg-bg text-sm",
        className,
      )}
    >
      <legend className="sr-only">Appearance</legend>
      {THEME_PREFERENCES.map(({ value, label }, index) => {
        const Icon = ICONS[value];
        const checked = preference === value;
        return (
          <label
            key={value}
            className={cn(
              "relative inline-flex min-h-11 cursor-pointer items-center justify-center gap-1.5 px-3.5 py-2 text-[13px] font-medium transition-colors sm:min-h-0",
              index > 0 && "border-l border-border",
              checked ? "bg-accent text-accent-fg" : "text-muted hover:bg-surface-2/60 hover:text-fg",
              "has-focus-visible:outline-2 has-focus-visible:-outline-offset-2 has-focus-visible:outline-accent",
            )}
          >
            <input
              type="radio"
              name={name}
              value={value}
              checked={checked}
              onChange={() => setPreference(value)}
              className="sr-only"
            />
            <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden />
            <span>{label}</span>
          </label>
        );
      })}
    </fieldset>
  );
}
