import { forwardRef, type ButtonHTMLAttributes } from "react";
import { Loader2 } from "lucide-react";
import { cn } from "@/lib/cn";

const variants = {
  primary: "border border-transparent bg-accent text-accent-fg hover:bg-accent/90 active:bg-accent/80 font-medium",
  secondary: "bg-surface-2 text-fg border border-border-strong hover:bg-surface-3 hover:border-fg/55 active:bg-surface-2",
  ghost: "text-muted hover:text-fg hover:bg-surface-2 active:bg-surface-3",
  danger: "bg-deny-fill text-on-deny-fill hover:bg-deny-fill/90 active:bg-deny-fill/80 font-medium",
  success: "bg-allow-fill text-on-allow-fill hover:bg-allow-fill/90 active:bg-allow-fill/80 font-medium",
  warning: "bg-ask-fill text-on-ask-fill hover:bg-ask-fill/90 active:bg-ask-fill/80 font-medium",
  outline: "border border-control text-fg hover:bg-surface-2 hover:border-fg/55 active:bg-surface-3",
} as const;

const sizes = {
  sm: "h-8 px-3 text-[13px] font-medium gap-1.5",
  md: "h-10 px-4 text-sm font-medium gap-2",
  lg: "h-11 px-5 text-[15px] font-medium gap-2",
  icon: "h-9 w-9",
} as const;

export type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: keyof typeof variants;
  size?: keyof typeof sizes;
  loading?: boolean;
};

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { className, variant = "secondary", size = "md", loading, disabled, children, type = "button", ...props },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={cn(
        "inline-flex items-center justify-center whitespace-nowrap rounded-sm transition-[color,background-color,border-color]",
        "disabled:pointer-events-none select-none",
        variants[variant],
        !loading && variant === "primary"
          ? "disabled:border-border-strong disabled:bg-surface-3 disabled:text-muted"
          : "disabled:opacity-50",
        sizes[size],
        className,
      )}
      {...props}
    >
      {loading && <Loader2 className="h-4 w-4 animate-spin" aria-hidden />}
      {children}
    </button>
  );
});
