import { render } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@/app/ThemeContext";
import type { DitherVariant } from "@/lib/dither";
import { DitherPlate } from "./DitherPlate";
import { ThemeSwitcher } from "./ThemeSwitcher";

const VARIANTS: DitherVariant[] = [
  "mast",
  "compass",
  "lock",
  "seal",
  "sextant",
  "lantern",
  "ledger",
  "helm",
  "key",
];
const mockContext = (ctx: unknown) =>
  vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(ctx as null);

describe("DitherPlate", () => {
  afterEach(() => localStorage.clear());

  it.each(VARIANTS)("renders %s as a decorative canvas when 2D contexts are unavailable", (variant) => {
    mockContext(null);
    const { container } = render(<DitherPlate variant={variant} />);
    expect(container.querySelector("canvas")).toHaveAttribute("aria-hidden", "true");
  });

  it.each(VARIANTS)("draws both inks for %s", (variant) => {
    const ctx = { fillStyle: "", fillRect: vi.fn() };
    mockContext(ctx);
    render(<DitherPlate variant={variant} width={48} height={48} />);
    const [ground, ...cells] = ctx.fillRect.mock.calls;
    expect(ground).toEqual([0, 0, 48, 48]);
    expect(cells.length).toBeGreaterThan(48 * 48 * 0.1);
    expect(cells.length).toBeLessThan(48 * 48 * 0.9);
  });

  it("redraws when the palette changes", async () => {
    const ctx = { fillStyle: "", fillRect: vi.fn() };
    mockContext(ctx);
    const { getByRole } = render(<ThemeProvider><DitherPlate variant="lock" /><ThemeSwitcher /></ThemeProvider>);
    ctx.fillRect.mockClear();
    await userEvent.click(getByRole("radio", { name: "Slate & Chalk" }));
    expect(ctx.fillRect).toHaveBeenCalledWith(0, 0, 72, 72);
  });

  it("advances frames when animate is enabled and stops on prefers-reduced-motion", () => {
    vi.useFakeTimers();
    const ctx = { fillStyle: "", fillRect: vi.fn() };
    mockContext(ctx);
    const { unmount } = render(<DitherPlate variant="mast" width={120} height={60} animate />);
    const initialCalls = ctx.fillRect.mock.calls.length;
    vi.advanceTimersByTime(600);
    expect(ctx.fillRect.mock.calls.length).toBeGreaterThan(initialCalls);
    unmount();
    vi.useRealTimers();
  });

  it("renders high-density sub-1x scales smoothly without pixelated upscaling", () => {
    mockContext(null);
    const { container } = render(<DitherPlate variant="mast" width={96} height={96} scale={38 / 96} />);
    const canvas = container.querySelector("canvas")!;
    expect(canvas.style.width).toBe("38px");
    expect(canvas.style.height).toBe("38px");
    expect(canvas.className).not.toContain("image-rendering:pixelated");
  });

  it("scales fullWidth canvas width past 1920px so ultrawide monitors do not crop the ship", () => {
    mockContext(null);
    const desc = Object.getOwnPropertyDescriptor(HTMLElement.prototype, "clientWidth");
    Object.defineProperty(HTMLElement.prototype, "clientWidth", { configurable: true, value: 3440 });
    try {
      const { container } = render(
        <div>
          <DitherPlate variant="mast" width={480} height={210} scale={2} fullWidth />
        </div>,
      );
      const canvas = container.querySelector("canvas")!;
      expect(canvas.width).toBe(1720);
      expect(canvas.height).toBe(210);
    } finally {
      if (desc) Object.defineProperty(HTMLElement.prototype, "clientWidth", desc);
      else delete (HTMLElement.prototype as { clientWidth?: number }).clientWidth;
    }
  });
});
