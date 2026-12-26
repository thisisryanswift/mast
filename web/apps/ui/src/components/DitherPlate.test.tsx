import { render } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@/app/ThemeContext";
import type { DitherVariant } from "@/lib/dither";
import { DitherPlate } from "./DitherPlate";
import { ThemeSwitcher } from "./ThemeSwitcher";

const VARIANTS: DitherVariant[] = ["mast", "compass", "lock", "seal"];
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
    await userEvent.click(getByRole("radio", { name: "Admiralty Vellum" }));
    expect(ctx.fillRect).toHaveBeenCalledWith(0, 0, 72, 72);
  });
});
