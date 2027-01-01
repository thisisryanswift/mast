import { useMemo, type ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { cn } from "@/lib/cn";
import { groupByVault } from "@/lib/services";
import type { GrantDto } from "@/lib/types";
import { PaneBackButton } from "./paneParts";
import type { GrantsData } from "./useGrantsData";

/** Inline Agent + Service picker for a new Grant, followed by its policy once both are chosen. */
export function GrantCreatePane({
  data: { agents, crossAgents, services },
  grant,
  agentId,
  serviceId,
  knownAgent,
  onSelectPair,
  onCancel,
  onBack,
  children,
}: {
  data: GrantsData;
  /** The chosen pair's Grant, if it already has one. */
  grant: GrantDto | null;
  agentId: string;
  serviceId: string;
  /** Whether the Agent is among the ones offered. */
  knownAgent: boolean;
  onSelectPair: (agentId: string, serviceId: string) => void;
  /** Absent if there is no Grant to go back to. */
  onCancel: (() => void) | undefined;
  onBack: () => void;
  /** The policy section. Absent until both are chosen. */
  children: ReactNode;
}) {
  const servicesByVault = useMemo(() => groupByVault(services), [services]);
  return (
    <div
      className={cn(
        "flex min-h-full flex-col gap-5 px-5 pt-5 sm:px-6 sm:pt-6",
        children ? "pb-0" : "pb-5 sm:pb-6",
      )}
      aria-label="New Grant"
    >
      <PaneBackButton label="All Grants" onClick={onBack} />

      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <h2 className="break-words [overflow-wrap:anywhere] font-display text-[30px] font-normal leading-tight text-fg">
            {grant ? "Edit Grant" : "New Grant"}
          </h2>
          <p className="mt-1 text-xs text-muted">
            Choose an Agent and a Service to configure its Policy Rules.
          </p>
        </div>
        {onCancel && (
          <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-0" onClick={onCancel}>
            Cancel
          </Button>
        )}
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Agent">
          {(id) => (
            <Select
              id={id}
              value={agentId}
              onChange={(e) => onSelectPair(e.target.value, serviceId)}
            >
              <option value="">Select an Agent…</option>
              <optgroup label="My Agents">
                {agents.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.display_name} ({a.slug})
                  </option>
                ))}
              </optgroup>
              {crossAgents.length > 0 && (
                <optgroup label="Other Users’ Agents — Cross-User Opt-In Grant">
                  {crossAgents.map((a) => (
                    <option key={a.id} value={a.id}>
                      @{a.owner_username} / {a.slug}
                    </option>
                  ))}
                </optgroup>
              )}
              {!knownAgent && grant && (
                <option value={grant.agent_id}>{grant.agent_slug}</option>
              )}
            </Select>
          )}
        </Field>
        <Field label="Service">
          {(id) => (
            <Select
              id={id}
              value={serviceId}
              onChange={(e) => onSelectPair(agentId, e.target.value)}
            >
              <option value="">Select a Service…</option>
              {servicesByVault.map(([vault, list]) => (
                <optgroup key={vault} label={vault}>
                  {list.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.display_name}
                    </option>
                  ))}
                </optgroup>
              ))}
            </Select>
          )}
        </Field>
      </div>

      {children ?? (
        <p className="border-t border-border/70 py-6 text-sm text-muted">
          Select an Agent and a Service above. Without an explicit Grant, MAST refuses all calls.
        </p>
      )}
    </div>
  );
}
