import type { ReactNode } from "react";
import { DitherPlate } from "@/components/DitherPlate";
import { Wordmark } from "@/components/Logo";
import { PqBadge } from "@/components/badges";
import { ThemeSwitcher } from "@/components/ThemeSwitcher";

export function AuthLayout({ title, subtitle, children }: { title: string; subtitle: string; children: ReactNode }) {
  return (
    <div className="flex min-h-dvh flex-col items-center justify-center px-5 py-10">
      <div className="w-full max-w-md">
        <div className="mb-5 flex items-center justify-between">
          <Wordmark />
          <PqBadge />
        </div>
        <div className="plate">
          {/* Fixed-size plate, centre-cropped on narrow screens so cells stay on whole pixels. */}
          <div className="flex justify-center overflow-hidden border-b border-border-strong">
            <DitherPlate variant="mast" width={224} height={96} />
          </div>
          <div className="p-5 sm:p-7">
            <h1 className="text-4xl leading-none">{title}</h1>
            <p className="mb-6 mt-2 text-sm text-muted">{subtitle}</p>
            {children}
          </div>
        </div>
        <div className="mt-6 flex items-center justify-between gap-4">
          <p className="text-xs text-muted">MCP, Access &amp; Secrets Trust · self-hosted capability broker</p>
          <ThemeSwitcher />
        </div>
      </div>
    </div>
  );
}
