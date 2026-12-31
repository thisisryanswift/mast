import { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useState, type ReactNode } from "react";

export const THEME_PREFERENCES = [
  { value: "system", label: "System" },
  { value: "light", label: "Light" },
  { value: "dark", label: "Dark" },
] as const;
export type ThemePreference = (typeof THEME_PREFERENCES)[number]["value"];
/** Resolved CSS palette applied to `document.documentElement.dataset.theme`. */
export type Theme = "vellum" | "slate";

export const THEME_KEY = "mast.theme";
const DEFAULT_PREFERENCE: ThemePreference = "system";
const DARK_QUERY = "(prefers-color-scheme: dark)";

function systemPrefersDark(): boolean {
  try {
    return typeof window !== "undefined" && Boolean(window.matchMedia?.(DARK_QUERY).matches);
  } catch {
    return false;
  }
}

function resolveTheme(preference: ThemePreference, prefersDark: boolean): Theme {
  if (preference === "dark") return "slate";
  if (preference === "light") return "vellum";
  return prefersDark ? "slate" : "vellum";
}

function storedPreference(): ThemePreference {
  try {
    const v = localStorage.getItem(THEME_KEY);
    if (v === "system" || v === "light" || v === "dark") return v;
    // Migrate legacy palette names seamlessly.
    if (v === "vellum") return "light";
    if (v === "slate") return "dark";
    return DEFAULT_PREFERENCE;
  } catch {
    return DEFAULT_PREFERENCE; // storage blocked
  }
}

function applyTheme(theme: Theme) {
  const root = document.documentElement;
  root.dataset.theme = theme;
  const ground = getComputedStyle(root).getPropertyValue("--color-bg").trim();
  if (ground) document.querySelector('meta[name="theme-color"]')?.setAttribute("content", ground);
}

type ThemeState = {
  /** Resolved active CSS palette (`vellum` = light, `slate` = dark). */
  theme: Theme;
  /** User's saved choice (`system`, `light`, or `dark`). */
  preference: ThemePreference;
  setPreference: (p: ThemePreference) => void;
};

const ThemeContext = createContext<ThemeState>({
  theme: "vellum",
  preference: DEFAULT_PREFERENCE,
  setPreference: () => {},
});

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [preference, setPrefState] = useState<ThemePreference>(storedPreference);
  const [prefersDark, setPrefersDark] = useState<boolean>(systemPrefersDark);
  const theme = resolveTheme(preference, prefersDark);

  useLayoutEffect(() => {
    applyTheme(theme);
  }, [theme]);

  useEffect(() => {
    const mq = window.matchMedia?.(DARK_QUERY);
    if (!mq) return;
    const onChange = (e: MediaQueryListEvent) => setPrefersDark(e.matches);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);

  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key !== null && e.key !== THEME_KEY) return;
      setPrefState(storedPreference());
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const setPreference = useCallback((next: ThemePreference) => {
    applyTheme(resolveTheme(next, systemPrefersDark()));
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch {
      /* storage blocked: the choice lasts for this page only */
    }
    setPrefState(next);
  }, []);

  const value = useMemo(() => ({ theme, preference, setPreference }), [theme, preference, setPreference]);
  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export const useTheme = () => useContext(ThemeContext);
