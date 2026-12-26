import { useEffect, useRef } from "react";
import { useTheme } from "@/app/ThemeContext";
import { cn } from "@/lib/cn";
import { ditherPlate, type DitherVariant } from "@/lib/dither";

/**
 * Decorative 1-bit nautical plate in the active palette's `--color-plate-*` inks.
 * `width`/`height` are in dither cells; each cell is drawn `scale` CSS pixels wide.
 */
export function DitherPlate({
  variant,
  width = 72,
  height = 72,
  scale = 2,
  className,
}: {
  variant: DitherVariant;
  width?: number;
  height?: number;
  scale?: number;
  className?: string;
}) {
  const ref = useRef<HTMLCanvasElement>(null);
  const { theme } = useTheme();

  useEffect(() => {
    const canvas = ref.current;
    const ctx = canvas?.getContext("2d");
    if (!canvas || !ctx) return; // no canvas support: the plate is decorative, so leave it blank
    const css = getComputedStyle(canvas);
    ctx.fillStyle = css.getPropertyValue("--color-plate-dark").trim();
    ctx.fillRect(0, 0, width, height);
    ctx.fillStyle = css.getPropertyValue("--color-plate-light").trim();
    const cells = ditherPlate(variant, width, height);
    cells.forEach((lit, i) => {
      if (lit) ctx.fillRect(i % width, Math.floor(i / width), 1, 1);
    });
  }, [variant, width, height, theme]);

  return (
    <canvas
      ref={ref}
      width={width}
      height={height}
      aria-hidden
      data-variant={variant}
      className={cn("block shrink-0 [image-rendering:pixelated]", className)}
      style={{ width: width * scale, height: height * scale }}
    />
  );
}
