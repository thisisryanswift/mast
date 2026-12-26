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

  it("defaults to brass", () => {
    mount();
    expect(screen.getByRole("group", { name: "Ink palette" })).toBeInTheDocument();
    expect(screen.getByRole("radio", { name: "Iron-Gall & Brass" })).toBeChecked();
    expect(active()).toBe("brass");
  });

  it.each([
    ["Sea-Chart & Verdigris", "pelagic"],
    ["Admiralty Vellum", "vellum"],
  ])("switches to %s and keeps it after a reload", async (label, value) => {
    const first = mount();
    await userEvent.click(screen.getByRole("radio", { name: label }));
    expect(active()).toBe(value);
    expect(localStorage.getItem(THEME_KEY)).toBe(value);

    first.unmount();
    delete document.documentElement.dataset.theme;
    mount();
    expect(screen.getByRole("radio", { name: label })).toBeChecked();
    expect(active()).toBe(value);
  });

  it("falls back to brass when the stored value is unknown", () => {
    localStorage.setItem(THEME_KEY, "neon");
    mount();
    expect(active()).toBe("brass");
  });
});
