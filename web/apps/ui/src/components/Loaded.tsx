import type { ReactNode } from "react";
import { Alert } from "./ui/alert";
import { Button } from "./ui/button";
import { cn } from "@/lib/cn";
import type { Resource } from "@/lib/hooks";

function Loading({ what }: { what: string }) {
  return <p className="text-sm text-muted">{`Loading ${what}…`}</p>;
}

/**
 * The rows a page is about, or why there are none: `loading` for the first time, or `empty`.
 * `items` stays undefined after a failure, which is not the same as empty. The page shows the
 * error itself.
 */
export function LoadedList<T>({
  what,
  loading,
  items,
  empty,
  label,
  className,
  children,
}: {
  /** Plural name of the items. */
  what: string;
  loading: boolean;
  items: T[] | undefined;
  empty?: ReactNode;
  /** Accessible name of the list. */
  label?: string;
  className?: string;
  /** Renders one item as an `li` with a key. */
  children: (item: T) => ReactNode;
}) {
  if (loading) return <Loading what={what} />;
  if (empty && items?.length === 0) return <>{empty}</>;
  return (
    <ul
      aria-label={label}
      className={cn("divide-y divide-border rounded-sm border border-border bg-surface", className)}
    >
      {items?.map(children)}
    </ul>
  );
}

/** Stands in for a section whose `resource` has no data yet, with a retry if loading failed. */
export function NotLoaded({ what, resource }: { what: string; resource: Pick<Resource<unknown>, "loading" | "error" | "reload"> }) {
  if (resource.loading || !resource.error) return <Loading what={what} />;
  return (
    <div className="flex flex-col gap-3">
      <Alert tone="danger" title={`Could not load ${what}`}>
        {resource.error}
      </Alert>
      <div className="flex justify-end">
        <Button variant="secondary" onClick={resource.reload}>
          Retry
        </Button>
      </div>
    </div>
  );
}
