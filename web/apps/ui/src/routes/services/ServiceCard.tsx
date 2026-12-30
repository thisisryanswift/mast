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
import type { AuditRedactionMode, AuthMode, McpTransport, ServiceDto, ServiceKind, VaultDto } from "@/lib/types";
import { rotationKind } from "./ServiceDialogs";
import { SshCaKeyPanel } from "./SshCaKey";

export const AUTH_MODE_LABEL: Record<AuthMode, string> = {
  oauth21: "OAuth 2.1",
  static_bearer: "Static Bearer",
  static_header: "Static header",
  http_basic: "HTTP Basic",
  ssh_ca: "Ed25519 CA",
  none: "No auth",
};

export const SERVICE_KIND_LABEL: Record<ServiceKind, string> = {
  mcp_remote: "MCP",
  http_upstream: "HTTP proxy",
  ssh_target: "SSH CA",
  generic_secret: "Login",
};

export const AUDIT_REDACTION_LABEL: Record<AuditRedactionMode, string> = {
  truncated_scrubbed: "Truncated + scrubbed values",
  keys_only: "Argument keys only",
};

export function credentialSubtitle(s: ServiceDto): string | null {
  if (s.auth_mode === "none") return null;
  const parts = [AUTH_MODE_LABEL[s.auth_mode]];
  if (s.credential_updated_at) parts.push(`updated ${relativeTime(s.credential_updated_at)}`);
  return parts.join(" · ");
}

export const MCP_TRANSPORT_LABEL: Record<McpTransport, string> = {
  auto: "Auto-detect",
  streamable_http: "Streamable HTTP",
  legacy_sse: "Legacy SSE",
};

/** Shared 2-column ledger row grid mirrored between read and inline edit views. */
export const LEDGER_ROW = "grid grid-cols-1 gap-1 py-3 sm:grid-cols-[8rem_minmax(0,1fr)] sm:items-center sm:gap-3";
export const LEDGER_ROW_TOP = "grid grid-cols-1 gap-1 py-3 sm:grid-cols-[8rem_minmax(0,1fr)] sm:items-start sm:gap-3";

export function mcpEndpointUrl(path: string): string {
  return typeof window === "undefined" ? path : `${window.location.origin}${path}`;
}

/** Agent-plane URL prefix for an `http_upstream` Service. */
export function proxyPath(s: Pick<ServiceDto, "vault_slug" | "slug">): string {
  return `/proxy/${encodeURIComponent(s.vault_slug)}/${encodeURIComponent(s.slug)}/`;
}

/** Whether the left index should show a quiet attention indicator for this Service. */
export function serviceAttention(s: ServiceDto, locked: boolean): "error" | "warn" | null {
  if (!s.enabled || s.auth_mode === "none") return null;
  if (!s.has_credential) return "error";
  if (s.credential_expires_at && s.credential_expires_at < Date.now()) {
    if (s.auth_mode === "oauth21" && s.has_refresh_token && !locked) return null;
    return "warn";
  }
  return null;
}

export function credentialState(s: ServiceDto, locked: boolean): { text: string; tone: "ok" | "warn" | "err" | "muted"; title?: string } {
  if (s.auth_mode === "none") return { text: "No auth", tone: "muted" };
  if (!s.has_credential) return { text: "No credential", tone: "err" };
  if (s.credential_expires_at && s.credential_expires_at < Date.now()) {
    // Only an unlocked Vault can tell, and refresh.
    if (s.auth_mode === "oauth21" && (locked || s.has_refresh_token === undefined)) {
      return {
        text: "Expired · unlock to check",
        tone: "muted",
        title: "Unlock the Vault to verify whether a refresh token is stored",
      };
    }
    if (s.auth_mode === "oauth21" && s.has_refresh_token) {
      return {
        text: "Refresh token stored",
        tone: "ok",
        title: "Access token expired; MAST refreshes it automatically on the next request",
      };
    }
    return { text: "Credential expired", tone: "warn" };
  }
  return {
    text: "Credential stored",
    tone: "ok",
    title: s.credential_expires_at ? `Expires ${relativeTime(s.credential_expires_at)}` : undefined,
  };
}

export const statusToneClass = {
  ok: "font-medium text-allow-ink",
  warn: "font-medium text-ask-ink",
  err: "font-medium text-deny-ink",
  muted: "text-muted",
} as const;

/** What a dialog can do to an existing Service. */
export type ServiceAction = "connect" | "edit" | "rotate" | "delete";

/** Editorial ledger detail inspector for the currently selected Service. */
export function ServiceCard({
  service: s,
  vault,
  vaultLabel,
  onChange,
  onAction,
  onBack,
}: {
  service: ServiceDto;
  vault: VaultDto;
  /** Names the Vault in the header, with a link to it. */
  vaultLabel?: string;
  onChange: (s: ServiceDto) => void;
  /** Missing for a User who may only view the Service. */
  onAction?: (action: ServiceAction) => void;
  /** Mobile back action returning to the Service index list. */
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
  const cred = credentialState(s, !vault.unlocked);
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
          className="inline-flex w-fit items-center gap-1 text-xs font-medium text-muted hover:text-fg md:hidden"
        >
          <ChevronLeft className="h-3.5 w-3.5" aria-hidden /> All Services
        </button>
      )}

      {/* Editorial header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="font-display text-[30px] font-normal leading-tight text-fg">{s.display_name}</h2>
            {!s.enabled && <Badge>disabled</Badge>}
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-[13px] text-muted">
            {vaultLabel && (
              <>
                <Link
                  to={`/vaults/${encodeURIComponent(vault.slug)}/services?vault_id=${encodeURIComponent(vault.id)}`}
                  className="inline-flex items-center gap-1 text-muted hover:text-fg hover:underline"
                  title={`Open Vault ${vaultLabel}`}
                >
                  {!vault.unlocked && <Lock className="h-3 w-3 shrink-0" aria-label="Locked" />}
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
              <Button size="sm" variant="primary" onClick={() => onAction("connect")}>
                <Plug className="h-3.5 w-3.5" /> Connect OAuth 2.1
              </Button>
            )}
            <Button size="sm" variant="ghost" aria-label={`Edit ${s.display_name}`} onClick={() => onAction("edit")}>
              <Pencil className="h-3.5 w-3.5" /> Edit
            </Button>
            <Button
              size="icon"
              variant="ghost"
              className="h-8 w-8 text-muted hover:text-deny-ink"
              aria-label={`Delete ${s.display_name}`}
              onClick={() => onAction("delete")}
            >
              <Trash2 className="h-4 w-4" />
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
          <div className="py-3">
            <div className="grid grid-cols-1 gap-1 sm:grid-cols-[8rem_minmax(0,1fr)] sm:items-center sm:gap-3">
              <dt className="text-xs font-medium text-muted">CA public key</dt>
              <dd className="flex items-center justify-between gap-2">
                <span className="text-[13px] text-muted">Ed25519 OpenSSH Certificate Authority</span>
                <Button size="sm" variant="ghost" onClick={() => setShowCa((v) => !v)} aria-expanded={showCa}>
                  <Terminal className="h-3.5 w-3.5" /> {showCa ? "Hide" : "Show"} CA public key
                </Button>
              </dd>
            </div>
            {showCa && (
              <div className="mt-3">
                <SshCaKeyPanel serviceId={s.id} />
              </div>
            )}
          </div>
        )}

        <div className={LEDGER_ROW_TOP}>
          <dt className="text-xs font-medium text-muted sm:pt-0.5">Credential</dt>
          <dd className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0" title={cred.title}>
              <div className="flex flex-wrap items-baseline gap-2">
                <span className={statusToneClass[cred.tone]}>{cred.text}</span>
                {s.credential_hint && (
                  <code aria-label="Token hint" className="font-mono text-xs text-muted">
                    {s.credential_hint}
                  </code>
                )}
              </div>
              {credentialSubtitle(s) && <p className="mt-0.5 text-xs text-muted">{credentialSubtitle(s)}</p>}
            </div>
            {onAction && (
              <div className="flex items-center gap-1">
                {s.auth_mode === "oauth21" && s.has_credential && (
                  <Button size="sm" variant="ghost" onClick={() => onAction("connect")}>
                    <Plug className="h-3.5 w-3.5" /> Reconnect
                  </Button>
                )}
                {rotation && (
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={!vault.unlocked}
                    title={vault.unlocked ? undefined : "Unlock the Vault first to replace this Credential"}
                    onClick={() => {
                      setShowCa(false); // showing it again loads the key that is current by then
                      onAction("rotate");
                    }}
                  >
                    <RotateCcw className="h-3.5 w-3.5" /> {rotation === "ssh_ca" ? "Regenerate CA" : "Rotate Credential"}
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
                <Button size="sm" variant="ghost" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
                  {open ? "Hide" : "Browse"}
                </Button>
                {onAction && (
                  <Button size="sm" variant="ghost" onClick={sync} loading={syncing}>
                    <RefreshCw className="h-3.5 w-3.5" /> Sync Tools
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
