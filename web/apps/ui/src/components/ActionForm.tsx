import type { ReactNode } from "react";
import { Alert } from "./ui/alert";
import { Button, type ButtonProps } from "./ui/button";
import { cn } from "@/lib/cn";

/** What `useAction` returns, for an action that takes no arguments. */
export type FormAction = { run: () => Promise<unknown>; pending: boolean; error: string | null };

/**
 * A form that runs `action`: shows its error above the fields, and keeps it from being
 * submitted again while it is pending. `className` replaces the single-column layout; the error
 * and the buttons span two columns of a grid.
 */
export function ActionForm({
  action,
  submit,
  variant = "primary",
  disabled,
  cancelDisabled,
  onCancel,
  className,
  children,
}: {
  action: FormAction;
  /** Content of the submit button. */
  submit: ReactNode;
  variant?: ButtonProps["variant"];
  disabled?: boolean;
  cancelDisabled?: boolean;
  /** Adds a Cancel button. */
  onCancel?: () => void;
  className?: string;
  children: ReactNode;
}) {
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        void action.run();
      }}
      className={cn("gap-4", className ?? "flex flex-col")}
    >
      {action.error && <Alert tone="danger" className="sm:col-span-2">{action.error}</Alert>}
      {children}
      <div className="flex justify-end gap-2 sm:col-span-2">
        {onCancel && (
          <Button variant="ghost" className="min-h-11 sm:min-h-0" disabled={cancelDisabled} onClick={onCancel}>
            Cancel
          </Button>
        )}
        <Button type="submit" variant={variant} className="min-h-11 sm:min-h-0" loading={action.pending} disabled={disabled}>
          {submit}
        </Button>
      </div>
    </form>
  );
}
