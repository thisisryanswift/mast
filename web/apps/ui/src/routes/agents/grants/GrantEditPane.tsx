import { useEffect, useRef, type ReactNode } from "react";
import { XCircle } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import type { DirectoryAgentDto, GrantDto, ServiceDto } from "@/lib/types";
import { grantEndpointPath } from "./grantMeta";
import { CrossUserBadge, PaneBackButton } from "./paneParts";

/** Inline editor mirroring `GrantDetail` inside the right pane. Escape leaves it. */
export function GrantEditPane({
  grant,
  service,
  agentName,
  crossAgent,
  onRestore,
  onRevoke,
  onCancel,
  onBack,
  children,
}: {
  /** `null` if the Grant vanished while it was being edited. */
  grant: GrantDto | null;
  service: ServiceDto | null;
  agentName: string;
  crossAgent: DirectoryAgentDto | null;
  onRestore: () => void;
  onRevoke: () => void;
  onCancel: () => void;
  onBack: () => void;
  /** The policy section. */
  children: ReactNode;
}) {
  const paneRef = useRef<HTMLDivElement>(null);

  // Escape exits cleanly (ignoring Escape inside left-rail search or open dialogs).
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || document.querySelector('[role="dialog"]')) return;
      const el = e.target;
      if (
        el instanceof Node &&
        el !== document.body &&
        el !== document.documentElement &&
        !paneRef.current?.contains(el)
      ) {
        return;
      }
      onCancel();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onCancel]);

  if (!service) {
    return (
      <div ref={paneRef} className="flex flex-col gap-4 p-5 sm:p-6">
        <Alert tone="warning" title="Service unavailable">
          This Service could not be loaded, so its Policy Rules cannot be edited right now.
        </Alert>
        <div>
          <Button size="sm" variant="ghost" onClick={onCancel}>
            Back
          </Button>
        </div>
      </div>
    );
  }

  const endpointPath = grantEndpointPath(grant, service);
  return (
    <div
      ref={paneRef}
      className="flex min-h-full flex-col gap-5 px-5 pt-5 pb-0 sm:px-6 sm:pt-6"
      aria-label={`Edit Grant ${grant ? `${grant.agent_slug} to ${grant.service_slug}` : ""}`}
    >
      <PaneBackButton label="All Grants" onClick={onBack} />

      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <h2 className="break-words [overflow-wrap:anywhere] font-display text-[28px] font-normal leading-tight text-fg">
            {agentName} → {service.display_name}
          </h2>
          {(endpointPath || crossAgent) && (
            <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted">
              {endpointPath && <code className="break-all font-mono">{endpointPath}</code>}
              {crossAgent && <CrossUserBadge />}
            </div>
          )}
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
          {grant?.manageable && grant.revoked_at && (
            <Button size="sm" variant="secondary" className="min-h-11 sm:min-h-0" onClick={onRestore}>
              Restore Grant
            </Button>
          )}
          {grant?.manageable && !grant.revoked_at && (
            <Button
              size="sm"
              variant="ghost"
              className="min-h-11 text-deny-ink sm:min-h-0"
              onClick={onRevoke}
            >
              <XCircle className="h-3.5 w-3.5 shrink-0" aria-hidden /> Revoke Grant
            </Button>
          )}
        </div>
      </div>

      {children}
    </div>
  );
}
