/// <reference types="node" />
import { globSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const css = readFileSync("src/index.css", "utf8");

function tokens(selector: string): Record<string, string> {
  const start = css.indexOf(`${selector} {`);
  if (start < 0) throw new Error(`no ${selector} block`);
  const block = css.slice(start, css.indexOf("}", start));
  return Object.fromEntries([...block.matchAll(/--color-([\w-]+):\s*(#[0-9a-f]{6})/g)].map((m) => [m[1]!, m[2]!]));
}

const brass = tokens("@theme static");
const palettes = {
  brass,
  pelagic: { ...brass, ...tokens(':root[data-theme="pelagic"]') },
  vellum: { ...brass, ...tokens(':root[data-theme="vellum"]') },
};

type Rgb = [number, number, number];
const rgb = (hex: string) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16)) as Rgb;
const over = (top: Rgb, alpha: number, under: Rgb) => top.map((c, i) => c * alpha + under[i]! * (1 - alpha)) as Rgb;
function luminance(c: Rgb) {
  const [r, g, b] = c.map((v) => (v / 255 <= 0.04045 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4)) as Rgb;
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(a: Rgb, b: Rgb) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

describe.each(Object.entries(palettes))("%s palette", (_name, t) => {
  const c = (k: string) => rgb(t[k]!);

  it.each(["bg", "surface", "surface-2"])("keeps text at WCAG AA on %s", (ground) => {
    for (const ink of ["fg", "muted", "accent", "allow-ink", "ask-ink", "deny-ink"]) {
      expect(contrast(c(ink), c(ground)), `${ink} on ${ground}`).toBeGreaterThanOrEqual(4.5);
    }
  });

  it("keeps effect text at WCAG AA on its own tint", () => {
    for (const hue of ["allow", "ask", "deny"]) {
      for (const [ground, alpha] of [["surface", 0.1], ["surface-2", 0.1], ["surface", 0.2]] as const) {
        const tint = over(c(hue), alpha, c(ground));
        expect(contrast(c(`${hue}-ink`), tint), `${hue}-ink on ${alpha} tint over ${ground}`).toBeGreaterThanOrEqual(4.5);
      }
    }
    expect(contrast(c("accent"), over(c("accent"), 0.1, c("surface")))).toBeGreaterThanOrEqual(4.5);
  });

  it("keeps solid button labels at WCAG AA, including hover", () => {
    for (const [ink, fill] of [["accent-fg", "accent"], ["on-allow-fill", "allow-fill"], ["on-ask-fill", "ask-fill"], ["on-deny-fill", "deny-fill"]]) {
      expect(contrast(c(ink!), c(fill!)), `${ink} on ${fill}`).toBeGreaterThanOrEqual(4.5);
      expect(contrast(c(ink!), over(c(fill!), 0.9, c("surface"))), `${ink} on hovered ${fill}`).toBeGreaterThanOrEqual(4.5);
    }
  });

  it("keeps control edges at 3:1", () => {
    for (const ground of ["bg", "surface"]) expect(contrast(c("control"), c(ground))).toBeGreaterThanOrEqual(3);
  });
});

it("uses palette tokens, never raw Tailwind colors, in components", () => {
  const raw = /\b(?:text|bg|border|ring|fill|stroke|divide)-(?:(?:slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose)-\d+|white|black)\b/;
  const offenders = globSync("src/**/*.tsx").filter((f) => raw.test(readFileSync(f, "utf8")));
  expect(offenders).toEqual([]);
});
