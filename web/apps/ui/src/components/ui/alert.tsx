import type { HTMLAttributes, ReactNode } from "react";
import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from "lucide-react";
import { cn } from "@/lib/cn";

const tones = {
  info: { cls: "border-sky-500/30 bg-sky-500/5 text-sky-200", Icon: Info },
  success: { cls: "border-emerald-500/30 bg-emerald-500/5 text-emerald-200", Icon: CheckCircle2 },
  warning: { cls: "border-amber-500/40 bg-amber-500/5 text-amber-200", Icon: AlertTriangle },
  danger: { cls: "border-rose-500/40 bg-rose-500/5 text-rose-200", Icon: ShieldAlert },
} as const;

export function Alert({
  tone = "info",
  title,
  children,
  className,
  ...props
}: Omit<HTMLAttributes<HTMLDivElement>, "title"> & { tone?: keyof typeof tones; title?: ReactNode }) {
  const { cls, Icon } = tones[tone];
  return (
    <div
      role={tone === "danger" || tone === "warning" ? "alert" : "status"}
      className={cn("flex gap-3 rounded-lg border p-3 text-sm", cls, className)}
      {...props}
    >
      <Icon className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
      <div className="flex min-w-0 flex-col gap-0.5">
        {title && <p className="font-semibold">{title}</p>}
        {children && <div className="text-[13px] opacity-90">{children}</div>}
      </div>
    </div>
  );
}
