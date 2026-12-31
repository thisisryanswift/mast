import type { HTMLAttributes, ReactNode } from "react";
import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from "lucide-react";
import { cn } from "@/lib/cn";

const tones = {
  info: { cls: "border-border-strong bg-surface-2", ink: "text-accent", Icon: Info },
  success: { cls: "border-allow/60 bg-allow/10", ink: "text-allow-ink", Icon: CheckCircle2 },
  warning: { cls: "border-ask/60 bg-ask/10", ink: "text-ask-ink", Icon: AlertTriangle },
  danger: { cls: "border-deny/60 bg-deny/10", ink: "text-deny-ink", Icon: ShieldAlert },
} as const;

export function Alert({
  tone = "info",
  title,
  children,
  className,
  ...props
}: Omit<HTMLAttributes<HTMLDivElement>, "title"> & { tone?: keyof typeof tones; title?: ReactNode }) {
  const { cls, ink, Icon } = tones[tone];
  return (
    <div
      role={tone === "danger" || tone === "warning" ? "alert" : "status"}
      className={cn("flex gap-3 rounded-sm border p-3 text-sm text-fg", cls, className)}
      {...props}
    >
      <Icon className={cn("mt-0.5 h-4 w-4 shrink-0", ink)} aria-hidden />
      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
        {title && <p className={cn("font-semibold", ink)}>{title}</p>}
        {children && <div className="text-sm leading-relaxed">{children}</div>}
      </div>
    </div>
  );
}
