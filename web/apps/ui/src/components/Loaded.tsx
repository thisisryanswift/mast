import type { ReactNode } from "react";
import { Alert } from "./ui/alert";
import { Button } from "./ui/button";
import { cn } from "@/lib/cn";
import type { Resource } from "@/lib/hooks";

export function LoadingSkeleton({ what, rows = 3 }: { what: string; rows?: number }) {
  return (
    <div
      role="status"
      aria-busy="true"
      className="divide-y divide-border/70 rounded-sm border border-border bg-surface"
    >
      <span className="sr-only">{`Loading ${what}…`}</span>
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} aria-hidden="true" className="flex items-center justify-between gap-4 px-4 py-3.5">
          <div className="flex flex-1 flex-col gap-2">
            <div className="h-3.5 w-40 animate-pulse rounded-sm bg-surface-2" />
            <div className="h-3 w-56 animate-pulse rounded-sm bg-surface-2/80" />
          </div>
          <div className="h-7 w-16 animate-pulse rounded-sm bg-surface-2/80" />
        </div>
      ))}
    </div>
  );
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
  if (loading) return <LoadingSkeleton what={what} />;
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

/** Says that loading failed, above whatever there still is to show. */
export function LoadError({
  title,
  error,
  onRetry,
  reloading,
}: {
  title?: string;
  error: string;
  onRetry: () => void;
  reloading?: boolean;
}) {
  return (
    <Alert tone="danger" title={title} className="mb-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span>{error}</span>
        <Button size="sm" loading={reloading} onClick={onRetry}>
          Retry
        </Button>
      </div>
    </Alert>
  );
}

/** Stands in for a section whose `resource` has no data yet, with a retry if loading failed. */
export function NotLoaded({
  what,
  resource,
}: {
  what: string;
  resource: Pick<Resource<unknown>, "loading" | "error" | "reload"> & { reloading?: boolean };
}) {
  if (resource.loading || !resource.error) return <LoadingSkeleton what={what} />;
  return (
    <div className="flex flex-col gap-3">
      <Alert tone="danger" title={`Could not load ${what}`}>
        {resource.error}
      </Alert>
      <div className="flex justify-end">
        <Button variant="secondary" loading={resource.reloading} onClick={resource.reload}>
          Retry
        </Button>
      </div>
    </div>
  );
}
