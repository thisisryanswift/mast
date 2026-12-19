import type { ReactNode } from "react";
import { Wordmark } from "@/components/Logo";
import { PqBadge } from "@/components/badges";

export function AuthLayout({ title, subtitle, children }: { title: string; subtitle: string; children: ReactNode }) {
  return (
    <div className="flex min-h-dvh flex-col items-center justify-center px-4 py-10">
      <div className="w-full max-w-sm">
        <div className="mb-8 flex items-center justify-between">
          <Wordmark />
          <PqBadge />
        </div>
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        <p className="mb-6 mt-1 text-sm text-muted">{subtitle}</p>
        {children}
        <p className="mt-8 text-center text-[11px] text-muted">
          MCP, Access &amp; Secrets Trust · self-hosted capability broker
        </p>
      </div>
    </div>
  );
}
