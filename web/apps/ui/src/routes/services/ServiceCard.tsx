import { useState } from "react";
import { Link } from "react-router-dom";
import {
  ChevronLeft,
  Lock,
  Pencil,
  Plug,
  RefreshCw,
  RotateCcw,
  Terminal,
  Trash2,
} from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { errorMessage } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import type { ServiceDto, VaultDto } from "@/lib/types";
import {
  AUDIT_REDACTION_LABEL,
  CredentialSummary,
  LEDGER_ROW,
  LEDGER_ROW_TOP,
  MCP_TRANSPORT_LABEL,
  SERVICE_KIND_LABEL,
  mcpEndpointUrl,
  proxyPath,
  rotationKind,
} from "./serviceMeta";
import { SshCaKeyPanel } from "./SshCaKey";

/** What a dialog can do to an existing Service. */
export type ServiceAction = "connect" | "edit" | "rotate" | "delete";

/** Editorial ledger detail inspector for the currently selected Service. */
export function ServiceCard({
  service: s,
  vault,
  vaultLabel,
  backLabel = "All Services",
  onChange,
  onAction,
  onBack,
}: {
  service: ServiceDto;
  vault: VaultDto;
  /** Names the Vault in the header, with a link to it. */
  vaultLabel?: string;
  /** Label for the narrow-screen back button. */
  backLabel?: string;
  onChange: (s: ServiceDto) => void;
  /** Missing for a User who may only view the Service. */
  onAction?: (action: ServiceAction) => void;
  /** Narrow-screen back action returning to the Service index list. */
  onBack?: () => void;
}) {
  const api = useApi();
  const [open, setOpen] = useState(false);
  const [showCa, setShowCa] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const isMcp = s.service_kind === "mcp_remote";
  const agentPath = s.service_kind === "http_upstream" ? proxyPath(s) : isMcp ? s.mcp_endpoint_path : null;
  const url = agentPath ? mcpEndpointUrl(agentPath) : "";
  const rotation = rotationKind(s);
  const needsOAuthConnect = s.auth_mode === "oauth21" && !s.has_credential;

  const sync = async () => {
    setSyncing(true);
    setError(null);
    try {
      const r = await api.syncTools(s.id);
      onChange({ ...r.service, discovered_tools: r.tools });
      setOpen(true);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setSyncing(false);
    }
  };

  return (
    <div className="flex flex-col gap-5 p-5 sm:p-6" aria-label={`Service ${s.display_name}`}>
      {onBack && (
        <button
          type="button"
          onClick={onBack}
          className="-my-2 inline-flex min-h-11 w-fit items-center gap-1 text-xs font-medium text-muted hover:text-fg sm:my-0 sm:min-h-0 lg:hidden"
        >
          <ChevronLeft className="h-3.5 w-3.5" aria-hidden /> {backLabel}
        </button>
      )}

      {/* Editorial header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="break-words [overflow-wrap:anywhere] font-display text-[30px] font-normal leading-tight text-fg">
              {s.display_name}
            </h2>
            {!s.enabled && <Badge tone="deny">Disabled</Badge>}
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-[13px] text-muted">
            {vaultLabel && (
              <>
                <Link
                  to={`/vaults/${encodeURIComponent(vault.slug)}/services?vault_id=${encodeURIComponent(vault.id)}`}
                  className="inline-flex items-center gap-1 text-muted hover:text-fg hover:underline"
                  title={`Open Vault ${vaultLabel}`}
                >
                  {!vault.unlocked && <Lock className="h-3 w-3 shrink-0 text-ask-ink" aria-label="Locked" />}
                  {vaultLabel}
                </Link>
                <span aria-hidden className="text-border-strong">·</span>
              </>
            )}
            <span>{SERVICE_KIND_LABEL[s.service_kind]}</span>
          </div>
        </div>

        {onAction && (
          <div className="flex shrink-0 flex-wrap items-center gap-1">
            {needsOAuthConnect && (
              <Button
                size="sm"
                variant="primary"
                className="min-h-11 sm:min-h-0"
                disabled={!vault.unlocked}
                title={vault.unlocked ? undefined : "Unlock the Vault first to connect OAuth 2.1"}
                onClick={() => onAction("connect")}
              >
                <Plug className="h-3.5 w-3.5" aria-hidden /> Connect OAuth 2.1
              </Button>
            )}
            <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-0" aria-label={`Edit ${s.display_name}`} onClick={() => onAction("edit")}>
              <Pencil className="h-3.5 w-3.5" aria-hidden /> Edit
            </Button>
            <Button
              size="icon"
              variant="ghost"
              className="h-11 w-11 text-muted hover:text-deny-ink sm:h-8 sm:w-8"
              aria-label={`Delete ${s.display_name}`}
              onClick={() => onAction("delete")}
            >
              <Trash2 className="h-4 w-4" aria-hidden />
            </Button>
          </div>
        )}
      </div>

      {/* Zero-box hairline ledger table */}
      <dl className="divide-y divide-border/70 border-t border-border/70 text-sm">
        {agentPath && (
          <div className={LEDGER_ROW_TOP}>
            <dt className="text-xs font-medium text-muted sm:pt-1">MAST endpoint</dt>
            <dd className="min-w-0">
              <div className="flex min-w-0 items-center justify-between gap-2">
                <code aria-label="Agent endpoint" className="min-w-0 truncate font-mono text-[13px] text-fg" title={url}>
                  {agentPath}
                  {!isMcp && <span className="text-muted">&lt;path&gt;</span>}
                </code>
                <CopyButton value={url} label="Copy URL" />
              </div>
              <p className="mt-0.5 text-xs text-muted">URL Agents call on MAST</p>
            </dd>
          </div>
        )}

        {s.service_kind === "ssh_target" && (
          <div className={LEDGER_ROW_TOP}>
            <dt className="text-xs font-medium text-muted sm:pt-1">CA public key</dt>
            <dd className="min-w-0">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[13px] text-muted">Ed25519 OpenSSH Certificate Authority</span>
                <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-0" onClick={() => setShowCa((v) => !v)} aria-expanded={showCa}>
                  <Terminal className="h-3.5 w-3.5" aria-hidden /> {showCa ? "Hide" : "Show"} CA public key
                </Button>
              </div>
              {showCa && (
                <div className="mt-3">
                  <SshCaKeyPanel serviceId={s.id} />
                </div>
              )}
            </dd>
          </div>
        )}

        <div className={LEDGER_ROW_TOP}>
          <dt className="text-xs font-medium text-muted sm:pt-0.5">Credential</dt>
          <dd className="flex flex-wrap items-start justify-between gap-2">
            <CredentialSummary service={s} unlocked={vault.unlocked} />
            {onAction && (
              <div className="flex flex-wrap items-center gap-1">
                {s.auth_mode === "oauth21" && s.has_credential && (
                  <Button
                    size="sm"
                    variant="ghost"
                    className="min-h-11 sm:min-h-0"
                    disabled={!vault.unlocked}
                    title={vault.unlocked ? undefined : "Unlock the Vault first to reconnect OAuth 2.1"}
                    onClick={() => onAction("connect")}
                  >
                    <Plug className="h-3.5 w-3.5" aria-hidden /> Reconnect
                  </Button>
                )}
                {rotation && (
                  <Button
                    size="sm"
                    variant="ghost"
                    className="min-h-11 sm:min-h-0"
                    disabled={!vault.unlocked}
                    title={vault.unlocked ? undefined : "Unlock the Vault first to replace this Credential"}
                    onClick={() => {
                      setShowCa(false); // showing it again loads the key that is current by then
                      onAction("rotate");
                    }}
                  >
                    <RotateCcw className="h-3.5 w-3.5" aria-hidden /> {rotation === "ssh_ca" ? "Regenerate CA" : "Rotate Credential"}
                  </Button>
                )}
              </div>
            )}
          </dd>
        </div>

        {s.upstream_url && (
          <div className={LEDGER_ROW}>
            <dt className="text-xs font-medium text-muted">Upstream URL</dt>
            <dd className="min-w-0 truncate font-mono text-[13px] text-fg" title={s.upstream_url}>
              {s.upstream_url}
            </dd>
          </div>
        )}

        {isMcp && s.mcp_transport && s.mcp_transport !== "auto" && (
          <div className={LEDGER_ROW}>
            <dt className="text-xs font-medium text-muted">Transport</dt>
            <dd className="text-[13px] text-fg">{MCP_TRANSPORT_LABEL[s.mcp_transport]}</dd>
          </div>
        )}

        {s.service_kind === "http_upstream" && (s.allowed_hosts?.length ?? 0) > 0 && (
          <div className={LEDGER_ROW}>
            <dt className="text-xs font-medium text-muted">Allowed hosts</dt>
            <dd className="min-w-0 break-all font-mono text-[13px] text-fg">{s.allowed_hosts!.join(", ")}</dd>
          </div>
        )}

        {((s.allowed_cidrs?.length ?? 0) > 0 || s.allow_loopback) && (
          <div className={LEDGER_ROW}>
            <dt className="text-xs font-medium text-muted">Allowed egress</dt>
            <dd className="min-w-0 break-all font-mono text-[13px] text-fg">
              {[...(s.allowed_cidrs ?? []), ...(s.allow_loopback ? ["loopback"] : [])].join(", ")}
            </dd>
          </div>
        )}

        {s.service_kind === "http_upstream" && s.path_prefix && (
          <div className={LEDGER_ROW}>
            <dt className="text-xs font-medium text-muted">Path prefix</dt>
            <dd className="min-w-0 truncate font-mono text-[13px] text-fg" title={s.path_prefix}>
              {s.path_prefix}
            </dd>
          </div>
        )}

        {s.auth_mode === "oauth21" && (s.has_oauth_client || s.oauth_client) && (
          <div className={LEDGER_ROW}>
            <dt className="text-xs font-medium text-muted">OAuth client</dt>
            <dd className="flex min-w-0 flex-wrap items-center gap-2 text-[13px] text-fg">
              <span>Configured</span>
              {s.oauth_client?.client_id && (
                <code className="truncate font-mono text-xs text-muted">{s.oauth_client.client_id}</code>
              )}
            </dd>
          </div>
        )}

        <div className={LEDGER_ROW}>
          <dt className="text-xs font-medium text-muted">Audit redaction</dt>
          <dd className="text-[13px] text-muted">{AUDIT_REDACTION_LABEL[s.audit_redaction_mode]}</dd>
        </div>

        {isMcp && (
          <div className={LEDGER_ROW}>
            <dt className="text-xs font-medium text-muted">Tools</dt>
            <dd className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[13px] text-fg">
                {s.discovered_tools.length} tools{" "}
                <span className="text-xs text-muted">· synced {relativeTime(s.tools_synced_at)}</span>
              </span>
              <div className="flex items-center gap-1">
                <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-0" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
                  {open ? "Hide" : "Browse"}
                </Button>
                {onAction && (
                  <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-0" onClick={sync} loading={syncing}>
                    <RefreshCw className="h-3.5 w-3.5" aria-hidden /> Sync Tools
                  </Button>
                )}
              </div>
            </dd>
          </div>
        )}

        {s.service_kind === "generic_secret" && (
          <div className={LEDGER_ROW}>
            <dt className="text-xs font-medium text-muted">Checkout</dt>
            <dd className="text-[13px] text-muted">
              Brokered by injection; raw checkout via <code className="font-mono">secret:checkout</code> requires opt-in break-glass + JIT Approval.
            </dd>
          </div>
        )}
      </dl>

      {error && <Alert tone="danger">{error}</Alert>}

      {isMcp && open && (
        <div className="border-t border-border/70 pt-3">
          {s.discovered_tools.length === 0 ? (
            <p className="py-1.5 text-sm text-muted">No tools discovered yet.</p>
          ) : (
            <ul className="divide-y divide-border/60">
              {s.discovered_tools.map((t) => (
                <li key={t.name} className="flex flex-col gap-0.5 py-2">
                  <code className="font-mono text-[13px] font-medium text-fg">{t.name}</code>
                  {t.description && <span className="text-[13px] leading-snug text-muted">{t.description}</span>}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
