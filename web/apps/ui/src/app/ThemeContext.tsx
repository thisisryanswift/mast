import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";

export const THEMES = [
  { value: "brass", label: "Iron-Gall & Brass" },
  { value: "pelagic", label: "Sea-Chart & Verdigris" },
  { value: "vellum", label: "Admiralty Vellum" },
] as const;
export type Theme = (typeof THEMES)[number]["value"];

export const THEME_KEY = "mast.theme";
const DEFAULT_THEME: Theme = "brass";

function storedTheme(): Theme {
  try {
    const v = localStorage.getItem(THEME_KEY);
    return THEMES.find((t) => t.value === v)?.value ?? DEFAULT_THEME;
  } catch {
    return DEFAULT_THEME; // storage blocked
  }
}

function applyTheme(theme: Theme) {
  const root = document.documentElement;
  root.dataset.theme = theme;
  const ground = getComputedStyle(root).getPropertyValue("--color-bg").trim();
  if (ground) document.querySelector('meta[name="theme-color"]')?.setAttribute("content", ground);
}

type ThemeState = { theme: Theme; setTheme: (t: Theme) => void };
const ThemeContext = createContext<ThemeState>({ theme: DEFAULT_THEME, setTheme: () => {} });

export function ThemeProvider({ children }: { children: ReactNode }) {
  // The palette is applied before React commits, so effects that read it (DitherPlate) see the new one.
  const [theme, set] = useState<Theme>(() => {
    const t = storedTheme();
    applyTheme(t);
    return t;
  });

  const setTheme = useCallback((t: Theme) => {
    applyTheme(t);
    try {
      localStorage.setItem(THEME_KEY, t);
    } catch {
      /* storage blocked: the choice lasts for this page only */
    }
    set(t);
  }, []);

  const value = useMemo(() => ({ theme, setTheme }), [theme, setTheme]);
  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export const useTheme = () => useContext(ThemeContext);
