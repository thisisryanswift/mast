import type { ReactNode } from "react";
import { DitherPlate } from "@/components/DitherPlate";
import { Wordmark } from "@/components/Logo";

export function AuthLayout({ title, subtitle, children }: { title: string; subtitle: string; children: ReactNode }) {
  return (
    <div className="flex min-h-dvh flex-col">
      {/* Full-width moonlit maritime horizon plate sized responsively so forms stay above the fold. */}
      <div className="flex h-36 w-full items-center justify-center overflow-hidden border-b border-border-strong bg-[var(--color-plate-dark)] sm:h-52 lg:h-64">
        <DitherPlate variant="mast" width={480} height={170} scale={2} fullWidth animate />
      </div>

      <main className="flex flex-1 flex-col items-center px-5 pb-12">
        <div className="relative z-10 -mt-10 w-full max-w-md sm:-mt-14">
          <div className="plate p-6 sm:p-8">
            <div className="mb-5">
              <Wordmark />
            </div>
            <h1 className="text-4xl leading-none">{title}</h1>
            <p className="mb-6 mt-2 text-sm text-muted">{subtitle}</p>
            {children}
          </div>
          <footer className="mt-6 text-center text-xs text-muted">
            Managed Access, Secrets, and Trust · self-hosted capability broker
          </footer>
        </div>
      </main>
    </div>
  );
}
