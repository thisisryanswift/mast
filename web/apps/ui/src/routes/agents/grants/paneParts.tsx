import { ChevronLeft, UserRoundPlus } from "lucide-react";
import { Badge } from "@/components/ui/badge";

/** Returns from the detail pane to the index rail where only one of them fits. */
export function PaneBackButton({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="-my-2 inline-flex min-h-11 w-fit items-center gap-1 text-xs font-medium text-muted hover:text-fg sm:my-0 sm:min-h-0 lg:hidden"
    >
      <ChevronLeft className="h-3.5 w-3.5" aria-hidden /> {label}
    </button>
  );
}

export function CrossUserBadge() {
  return (
    <Badge tone="ask">
      <UserRoundPlus className="h-3 w-3" aria-hidden /> Cross-User Opt-In Grant
    </Badge>
  );
}
