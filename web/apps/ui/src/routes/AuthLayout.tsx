import type { ReactNode } from "react";
import { DitherPlate } from "@/components/DitherPlate";
import { Wordmark } from "@/components/Logo";
import { ThemeSwitcher } from "@/components/ThemeSwitcher";

export function AuthLayout({ title, subtitle, children }: { title: string; subtitle: string; children: ReactNode }) {
  return (
    <div className="flex min-h-dvh flex-col">
      {/* Full-width moonlit maritime horizon plate with quiet 1-bit star & sea twinkle. */}
      <div className="w-full overflow-hidden border-b border-border-strong bg-[var(--color-plate-dark)]">
        <DitherPlate variant="mast" width={480} height={210} scale={2} fullWidth animate />
      </div>

      <div className="flex flex-1 flex-col items-center px-5 pb-12">
        <div className="relative z-10 -mt-16 w-full max-w-md">
          <div className="plate p-6 sm:p-8">
            <div className="mb-5">
              <Wordmark />
            </div>
            <h1 className="text-4xl leading-none">{title}</h1>
            <p className="mb-6 mt-2 text-sm text-muted">{subtitle}</p>
            {children}
          </div>
          <div className="mt-6 flex items-center justify-between gap-4">
            <p className="text-xs text-muted">MCP, Access &amp; Secrets Trust · self-hosted capability broker</p>
            <ThemeSwitcher />
          </div>
        </div>
      </div>
    </div>
  );
}
