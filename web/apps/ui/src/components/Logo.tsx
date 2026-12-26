import { DitherPlate } from "./DitherPlate";

export function Wordmark() {
  return (
    <span className="inline-flex items-center gap-2.5">
      <DitherPlate variant="mast" width={34} height={34} scale={1} className="border border-border-strong" />
      <span className="font-display text-[26px] leading-none tracking-wide">MAST</span>
    </span>
  );
}
