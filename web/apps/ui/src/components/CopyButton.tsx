import { forwardRef, useEffect, useRef, useState } from "react";
import { AlertCircle, Check, Copy } from "lucide-react";
import { cn } from "@/lib/cn";
import { Button, type ButtonProps } from "./ui/button";

export const CopyButton = forwardRef<
  HTMLButtonElement,
  { value: string; label?: string; onCopyError?: () => void } & Omit<ButtonProps, "onClick" | "value">
>(function CopyButton({ value, label = "Copy", onCopyError, className, ...props }, ref) {
  const [status, setStatus] = useState<"idle" | "copied" | "failed">("idle");
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);

  useEffect(() => () => clearTimeout(timer.current), []);

  const announce =
    status === "copied"
      ? "Copied to clipboard"
      : status === "failed"
        ? "Copy failed — select and copy manually"
        : "";

  return (
    <>
      <Button
        ref={ref}
        size="sm"
        variant="secondary"
        aria-label={status === "copied" ? "Copied" : status === "failed" ? "Copy failed" : label}
        className={cn(status === "failed" && "text-deny-ink", className)}
        onClick={async () => {
          clearTimeout(timer.current);
          try {
            if (!navigator.clipboard?.writeText) throw new Error("Clipboard unavailable");
            await navigator.clipboard.writeText(value);
            setStatus("copied");
            timer.current = setTimeout(() => setStatus("idle"), 1500);
          } catch {
            setStatus("failed");
            onCopyError?.();
          }
        }}
        {...props}
      >
        {status === "copied" ? (
          <Check className="h-3.5 w-3.5 text-allow-ink" aria-hidden />
        ) : status === "failed" ? (
          <AlertCircle className="h-3.5 w-3.5 text-deny-ink" aria-hidden />
        ) : (
          <Copy className="h-3.5 w-3.5" aria-hidden />
        )}
        {status === "copied" ? "Copied" : status === "failed" ? "Copy failed" : label}
      </Button>
      <span role="status" aria-live="polite" className="sr-only">
        {announce}
      </span>
    </>
  );
});
