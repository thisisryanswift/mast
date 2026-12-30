import { useEffect, useRef, useState } from "react";
import { useTheme } from "@/app/ThemeContext";
import { cn } from "@/lib/cn";
import { ditherPlate, type DitherVariant } from "@/lib/dither";

/** Parse a CSS `#rrggbb` ink token into `[r, g, b]`, or null if non-hex. */
function parseHex(color: string): [number, number, number] | null {
  const m = /^#([0-9a-f]{6})$/i.exec(color.trim());
  if (!m) return null;
  const n = parseInt(m[1]!, 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

function drawCells(
  ctx: CanvasRenderingContext2D,
  cells: Uint8Array,
  width: number,
  height: number,
  dark: string,
  light: string,
) {
  const dRgb = parseHex(dark);
  const lRgb = parseHex(light);
  if (typeof ctx.createImageData === "function" && typeof ctx.putImageData === "function" && dRgb && lRgb) {
    const img = ctx.createImageData(width, height);
    const buf = img.data;
    for (let i = 0; i < cells.length; i++) {
      const off = i * 4;
      const rgb = cells[i] ? lRgb : dRgb;
      buf[off] = rgb[0];
      buf[off + 1] = rgb[1];
      buf[off + 2] = rgb[2];
      buf[off + 3] = 255;
    }
    ctx.putImageData(img, 0, 0);
    return;
  }
  ctx.fillStyle = dark;
  ctx.fillRect(0, 0, width, height);
  ctx.fillStyle = light;
  cells.forEach((lit, i) => {
    if (lit) ctx.fillRect(i % width, Math.floor(i / width), 1, 1);
  });
}

/**
 * Decorative 1-bit nautical plate in the active palette's `--color-plate-*` inks.
 * `width`/`height` are in dither cells; each cell is drawn `scale` CSS pixels wide.
 * With `fullWidth`, cell width tracks the parent container so pixels stay crisp edge-to-edge.
 * With `animate`, runs a quiet stepped (~3.5 fps) star/sea twinkle that pauses when hidden
 * or when `prefers-reduced-motion: reduce` is active.
 */
export function DitherPlate({
  variant,
  width = 72,
  height = 72,
  scale = 2,
  fullWidth = false,
  animate = false,
  className,
}: {
  variant: DitherVariant;
  width?: number;
  height?: number;
  scale?: number;
  fullWidth?: boolean;
  animate?: boolean;
  className?: string;
}) {
  const ref = useRef<HTMLCanvasElement>(null);
  const { theme } = useTheme();
  const [measuredWidth, setMeasuredWidth] = useState(width);
  const activeWidth = fullWidth ? measuredWidth : width;

  useEffect(() => {
    if (!fullWidth) return;
    const canvas = ref.current;
    const host = canvas?.parentElement;
    if (!host) return;
    const measure = () => {
      const cssW = host.clientWidth;
      if (cssW > 0) setMeasuredWidth(Math.max(160, Math.min(2560, Math.ceil(cssW / scale))));
    };
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(measure);
    ro.observe(host);
    return () => ro.disconnect();
  }, [fullWidth, scale]);

  useEffect(() => {
    const canvas = ref.current;
    const ctx = canvas?.getContext("2d");
    if (!canvas || !ctx) return; // no canvas support: the plate is decorative, so leave it blank
    const css = getComputedStyle(canvas);
    const dark = css.getPropertyValue("--color-plate-dark").trim();
    const light = css.getPropertyValue("--color-plate-light").trim();

    let phase = 0;
    const paint = () => {
      const cells = ditherPlate(variant, activeWidth, height, phase);
      drawCells(ctx, cells, activeWidth, height, dark, light);
    };
    paint();

    if (!animate) return;
    const reduced =
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced) return;

    const timer = window.setInterval(() => {
      if (typeof document !== "undefined" && document.hidden) return;
      phase += 0.35;
      paint();
    }, 280);
    return () => window.clearInterval(timer);
  }, [variant, activeWidth, height, theme, animate]);

  const pixelated = scale >= 1;

  return (
    <canvas
      ref={ref}
      width={activeWidth}
      height={height}
      aria-hidden
      data-variant={variant}
      className={cn(
        "block",
        pixelated && "[image-rendering:pixelated]",
        fullWidth ? "h-full w-full object-cover" : "shrink-0",
        className,
      )}
      style={
        fullWidth
          ? { height: Math.round(height * scale) }
          : { width: Math.round(activeWidth * scale), height: Math.round(height * scale) }
      }
    />
  );
}
