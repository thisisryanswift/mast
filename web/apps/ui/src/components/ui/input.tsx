import {
  forwardRef,
  useId,
  useLayoutEffect,
  useRef,
  type InputHTMLAttributes,
  type ReactNode,
  type TextareaHTMLAttributes,
} from "react";
import { cn } from "@/lib/cn";

const field =
  "w-full rounded-sm border border-control bg-bg px-3 text-[15px] text-fg placeholder:text-muted " +
  "focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent disabled:opacity-50";

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(function Input(
  { className, ...props },
  ref,
) {
  return <input ref={ref} className={cn(field, "h-10", className)} {...props} />;
});

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(
  function Textarea({ className, ...props }, ref) {
    return <textarea ref={ref} className={cn(field, "py-2 font-mono text-[13px] min-h-20", className)} {...props} />;
  },
);

/** Prose textarea that wraps and auto-expands vertically to fit its content. */
export const AutoTextarea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(
  function AutoTextarea({ className, rows = 2, value, ...props }, ref) {
    const innerRef = useRef<HTMLTextAreaElement | null>(null);
    const setRefs = (el: HTMLTextAreaElement | null) => {
      innerRef.current = el;
      if (typeof ref === "function") ref(el);
      else if (ref) ref.current = el;
    };
    useLayoutEffect(() => {
      const el = innerRef.current;
      if (!el) return;
      if (typeof CSS !== "undefined" && typeof CSS.supports === "function" && CSS.supports("field-sizing", "content")) {
        return;
      }
      el.style.height = "auto";
      const border = el.offsetHeight - el.clientHeight;
      if (el.scrollHeight > 0) el.style.height = `${el.scrollHeight + border}px`;
    }, [value]);
    return (
      <textarea
        ref={setRefs}
        rows={rows}
        value={value}
        className={cn(field, "field-sizing-content min-h-10 max-h-72 resize-y py-2 leading-snug", className)}
        {...props}
      />
    );
  },
);

export function Label({ className, ...props }: React.LabelHTMLAttributes<HTMLLabelElement>) {
  // biome-ignore lint/a11y/noLabelWithoutControl: generic wrapper; callers supply htmlFor or nested control
  return <label className={cn("text-[13px] font-medium text-fg/85", className)} {...props} />;
}

/** Label + control + optional hint, wired with a generated id. */
export function Field({
  label,
  hint,
  children,
  className,
}: {
  label: ReactNode;
  hint?: ReactNode;
  children: (id: string) => ReactNode;
  className?: string;
}) {
  const id = useId();
  return (
    <div className={cn("flex flex-col gap-1.5", className)}>
      <Label htmlFor={id}>{label}</Label>
      {children(id)}
      {hint && <p className="text-[13px] leading-snug text-muted">{hint}</p>}
    </div>
  );
}
