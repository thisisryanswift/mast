import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ThemeSwitcher } from "@/components/ThemeSwitcher";
import { THEME_KEY, ThemeProvider } from "./ThemeContext";

const mount = () => render(<ThemeProvider><ThemeSwitcher /></ThemeProvider>);
const active = () => document.documentElement.dataset.theme;
const reset = () => {
  localStorage.clear();
  delete document.documentElement.dataset.theme;
};

describe("ink palettes", () => {
  beforeEach(reset);
  afterEach(reset);

  it("defaults to vellum", () => {
    mount();
    expect(screen.getByRole("group", { name: "Ink palette" })).toBeInTheDocument();
    expect(screen.getByRole("radio", { name: "Admiralty Vellum" })).toBeChecked();
    expect(active()).toBe("vellum");
  });

  it("switches to Slate & Chalk and keeps it after a reload", async () => {
    const first = mount();
    await userEvent.click(screen.getByRole("radio", { name: "Slate & Chalk" }));
    expect(active()).toBe("slate");
    expect(localStorage.getItem(THEME_KEY)).toBe("slate");

    first.unmount();
    delete document.documentElement.dataset.theme;
    mount();
    expect(screen.getByRole("radio", { name: "Slate & Chalk" })).toBeChecked();
    expect(active()).toBe("slate");
  });

  it("falls back to vellum when the stored value is unknown", () => {
    localStorage.setItem(THEME_KEY, "neon");
    mount();
    expect(active()).toBe("vellum");
  });
});
