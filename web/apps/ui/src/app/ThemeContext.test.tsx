import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeSwitcher } from "@/components/ThemeSwitcher";
import { THEME_KEY, ThemeProvider } from "./ThemeContext";

const mount = () => render(<ThemeProvider><ThemeSwitcher /></ThemeProvider>);
const active = () => document.documentElement.dataset.theme;
const reset = () => {
  localStorage.clear();
  delete document.documentElement.dataset.theme;
  vi.unstubAllGlobals();
};

function stubSystemDark(initial: boolean) {
  let listener: ((e: { matches: boolean }) => void) | null = null;
  let matches = initial;
  vi.stubGlobal("matchMedia", () => ({
    get matches() {
      return matches;
    },
    addEventListener: (_type: string, fn: (e: { matches: boolean }) => void) => {
      listener = fn;
    },
    removeEventListener: () => {
      listener = null;
    },
  }));
  return {
    setDark(next: boolean) {
      matches = next;
      listener?.({ matches: next });
    },
  };
}

describe("appearance preference", () => {
  beforeEach(reset);
  afterEach(reset);

  it("defaults to System and tracks OS dark mode changes live", () => {
    const os = stubSystemDark(false);
    mount();
    expect(screen.getByRole("group", { name: "Appearance" })).toBeInTheDocument();
    expect(screen.getByRole("radio", { name: "System" })).toBeChecked();
    expect(active()).toBe("vellum");

    act(() => os.setDark(true));
    expect(active()).toBe("slate");

    act(() => os.setDark(false));
    expect(active()).toBe("vellum");
  });

  it("switches to Dark and Light and persists across reload", async () => {
    stubSystemDark(false);
    const first = mount();
    await userEvent.click(screen.getByRole("radio", { name: "Dark" }));
    expect(active()).toBe("slate");
    expect(localStorage.getItem(THEME_KEY)).toBe("dark");

    first.unmount();
    delete document.documentElement.dataset.theme;
    mount();
    expect(screen.getByRole("radio", { name: "Dark" })).toBeChecked();
    expect(active()).toBe("slate");

    await userEvent.click(screen.getByRole("radio", { name: "Light" }));
    expect(active()).toBe("vellum");
    expect(localStorage.getItem(THEME_KEY)).toBe("light");
  });

  it("migrates legacy stored palette values and falls back to system on unknown values", () => {
    stubSystemDark(false);
    localStorage.setItem(THEME_KEY, "slate");
    const first = mount();
    expect(screen.getByRole("radio", { name: "Dark" })).toBeChecked();
    expect(active()).toBe("slate");
    first.unmount();

    localStorage.setItem(THEME_KEY, "vellum");
    const second = mount();
    expect(screen.getByRole("radio", { name: "Light" })).toBeChecked();
    expect(active()).toBe("vellum");
    second.unmount();

    localStorage.setItem(THEME_KEY, "neon");
    mount();
    expect(screen.getByRole("radio", { name: "System" })).toBeChecked();
    expect(active()).toBe("vellum");
  });

  it("syncs theme preference across open tabs via window storage events", () => {
    stubSystemDark(false);
    mount();
    expect(active()).toBe("vellum");

    localStorage.setItem(THEME_KEY, "dark");
    act(() => {
      window.dispatchEvent(new StorageEvent("storage", { key: THEME_KEY, newValue: "dark" }));
    });
    expect(screen.getByRole("radio", { name: "Dark" })).toBeChecked();
    expect(active()).toBe("slate");

    localStorage.removeItem(THEME_KEY);
    act(() => {
      window.dispatchEvent(new StorageEvent("storage", { key: null, newValue: null }));
    });
    expect(screen.getByRole("radio", { name: "System" })).toBeChecked();
    expect(active()).toBe("vellum");
  });
});
