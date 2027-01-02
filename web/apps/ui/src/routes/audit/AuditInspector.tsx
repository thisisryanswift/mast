import { useMemo } from "react";
import { ChevronLeft, ShieldAlert } from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { JsonBlock } from "@/components/PageHeader";
import { formatTime } from "@/lib/format";
import type { AuditEventDto } from "@/lib/types";
import { DecisionBadge, resolveActor, resolveAgentToken, type AuditNameMaps } from "./auditMeta";

const INSPECTOR_ROW =
  "grid grid-cols-1 gap-1 py-2.5 sm:grid-cols-[6.75rem_minmax(0,1fr)] sm:items-start sm:gap-3";

export function AuditInspector({
  event,
  names,
  flaggedInvalid,
  onMobileBack,
}: {
  event: AuditEventDto | null;
  names: AuditNameMaps;
  flaggedInvalid: boolean;
  onMobileBack: () => void;
}) {
  const prettyMeta = useMemo(() => (event ? JSON.stringify(event.sanitized_meta, null, 2) : ""), [event]);

  if (!event) {
    return (
      <div className="flex flex-1 items-center justify-center p-8 text-center text-sm text-muted">
        Select an Audit Event to inspect its SHA-512 record and sanitized metadata.
      </div>
    );
  }

  const actor = resolveActor(event, names);
  const token = resolveAgentToken(event, names);
  const vaultName = event.vault_id ? names.vaults.get(event.vault_id) : undefined;
  const serviceName = event.service_id ? names.services.get(event.service_id) : undefined;
  const occurredIso = new Date(event.occurred_at).toISOString();

  return (
    <div className="flex min-w-0 flex-1 flex-col">
      {/* Mobile & tablet back bar */}
      <div className="flex items-center border-b border-border px-4 py-2 lg:hidden">
        <button
          type="button"
          onClick={onMobileBack}
          className="-my-2 -ml-2 inline-flex min-h-11 items-center gap-1 rounded-sm px-2 text-sm font-medium text-muted hover:text-fg"
        >
          <ChevronLeft className="h-4 w-4 shrink-0" aria-hidden /> All Audit Events
        </button>
      </div>

      <div className="flex min-w-0 flex-col gap-5 p-5">
        {/* Header */}
        <div className="flex flex-col gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <DecisionBadge decision={event.decision} />
            <span className="font-mono text-xs font-medium tabular-nums text-muted">
              #{event.seq.toLocaleString()}
            </span>
            {flaggedInvalid && (
              <span className="inline-flex items-center gap-1 rounded-sm border border-deny/50 bg-deny/12 px-2 py-0.5 text-xs font-semibold text-deny-ink">
                <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden />
                First broken chain entry
              </span>
            )}
          </div>
          <h2 className="break-all font-mono text-base font-semibold leading-snug text-fg">{event.event_type}</h2>
          <p className="text-xs text-muted">
            <time dateTime={occurredIso} title={occurredIso}>
              {formatTime(event.occurred_at)}
            </time>
          </p>
        </div>

        {/* Hairline forensic ledger */}
        <dl className="divide-y divide-border/70 border-y border-border text-[13px]">
          <div className={INSPECTOR_ROW}>
            <dt className="text-muted">Actor</dt>
            <dd className="min-w-0">
              <div className="flex flex-wrap items-baseline gap-x-1.5 gap-y-0.5">
                <span className="text-xs uppercase tracking-wider text-muted">{event.actor_kind}</span>
                {event.actor_id && (
                  <span className="break-all font-mono font-medium text-fg">
                    {actor.resolved ? actor.label : event.actor_id}
                  </span>
                )}
              </div>
              {event.actor_id && actor.resolved && (
                <code className="mt-0.5 block break-all font-mono text-xs text-muted">{event.actor_id}</code>
              )}
            </dd>
          </div>

          {token && (
            <div className={INSPECTOR_ROW}>
              <dt className="text-muted">Agent token</dt>
              <dd className="min-w-0">
                <div className="flex flex-wrap items-baseline gap-x-1.5 gap-y-0.5">
                  <span className="break-all font-mono font-medium text-fg [overflow-wrap:anywhere]">
                    {token.display}
                  </span>
                  {token.label && token.prefix && (
                    <code className="break-all font-mono text-xs text-muted">{token.prefix}…</code>
                  )}
                </div>
                {token.id && (
                  <code className="mt-0.5 block break-all font-mono text-xs text-muted">{token.id}</code>
                )}
              </dd>
            </div>
          )}

          <div className={INSPECTOR_ROW}>
            <dt className="text-muted">Reason</dt>
            <dd className="min-w-0 break-words text-fg">{event.reason || "—"}</dd>
          </div>

          {event.capability && (
            <div className={INSPECTOR_ROW}>
              <dt className="text-muted">Capability</dt>
              <dd className="min-w-0">
                <code className="break-all font-mono text-xs text-fg">{event.capability}</code>
              </dd>
            </div>
          )}

          {event.vault_id && (
            <div className={INSPECTOR_ROW}>
              <dt className="text-muted">Vault</dt>
              <dd className="min-w-0">
                {vaultName ? (
                  <>
                    <span className="block break-words font-medium text-fg">{vaultName}</span>
                    <code className="mt-0.5 block break-all font-mono text-xs text-muted">{event.vault_id}</code>
                  </>
                ) : (
                  <code className="break-all font-mono text-xs text-fg">{event.vault_id}</code>
                )}
              </dd>
            </div>
          )}

          {event.service_id && (
            <div className={INSPECTOR_ROW}>
              <dt className="text-muted">Service</dt>
              <dd className="min-w-0">
                {serviceName ? (
                  <>
                    <code className="block break-all font-mono font-medium text-fg">{serviceName}</code>
                    <code className="mt-0.5 block break-all font-mono text-xs text-muted">{event.service_id}</code>
                  </>
                ) : (
                  <code className="break-all font-mono text-xs text-fg">{event.service_id}</code>
                )}
              </dd>
            </div>
          )}

          {event.credential_id && (
            <div className={INSPECTOR_ROW}>
              <dt className="text-muted">Credential ID</dt>
              <dd className="min-w-0">
                <code className="break-all font-mono text-xs text-fg">{event.credential_id}</code>
              </dd>
            </div>
          )}

          <div className={INSPECTOR_ROW}>
            <dt className="text-muted">Event ID</dt>
            <dd className="min-w-0">
              <code className="break-all font-mono text-xs text-fg">{event.id}</code>
            </dd>
          </div>

          <div className={INSPECTOR_ROW}>
            <dt className="text-muted">SHA-512</dt>
            <dd className="min-w-0 flex flex-col items-start gap-2">
              <code className="select-all break-all font-mono text-xs leading-relaxed text-fg">
                {event.event_hash_hex}
              </code>
              <CopyButton value={event.event_hash_hex} label="Copy hash" className="min-h-11 sm:min-h-0" />
            </dd>
          </div>
        </dl>

        {/* Framed Sanitized Metadata */}
        <section aria-label="Sanitized metadata section" className="overflow-hidden rounded-sm border border-border bg-bg/50">
          <div className="flex items-center justify-between gap-2 border-b border-border/70 px-3 py-2">
            <h3 className="font-sans text-xs font-semibold uppercase tracking-[0.06em] text-muted">
              Sanitized metadata
            </h3>
            <CopyButton value={prettyMeta} label="Copy JSON" className="min-h-11 sm:min-h-0" />
          </div>
          <div className="p-1">
            <JsonBlock value={event.sanitized_meta} label="Sanitized metadata" />
          </div>
        </section>
      </div>
    </div>
  );
}
