import { DitherPlate } from "./DitherPlate";

export function Wordmark() {
  return (
    <span className="inline-flex items-center gap-2.5">
      <span className="inline-flex shrink-0 rounded-[2px] border border-border-strong bg-surface p-[2px] shadow-[inset_0_0_0_1px_var(--color-border)]">
        <DitherPlate variant="mast" width={96} height={96} scale={38 / 96} className="rounded-[1px]" />
      </span>
      <span className="font-display text-[26px] leading-none tracking-wide">MAST</span>
    </span>
  );
}
