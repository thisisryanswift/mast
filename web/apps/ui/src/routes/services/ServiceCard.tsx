import { useState } from "react";
import { Link } from "react-router-dom";
import {
  ChevronDown,
  ChevronRight,
  KeyRound,
  Link2,
  Lock,
  Pencil,
  Plug,
  RefreshCw,
  RotateCcw,
  Terminal,
  Trash2,
  Wrench,
} from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { errorMessage } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import type { AuthMode, ServiceDto, ServiceKind, VaultDto } from "@/lib/types";
import { rotationKind } from "./ServiceDialogs";
import { SshCaKeyPanel } from "./SshCaKey";

const AUTH_MODE_LABEL: Record<AuthMode, string> = {
  oauth21: "OAuth 2.1",
  static_bearer: "Static Bearer",
  static_header: "Static header",
  http_basic: "HTTP Basic",
  ssh_ca: "SSH CA",
  none: "No auth",
};

const SERVICE_KIND_LABEL: Record<ServiceKind, string> = {
  mcp_remote: "MCP",
  http_upstream: "HTTP proxy",
  ssh_target: "SSH CA",
  generic_secret: "Login",
};

export function mcpEndpointUrl(path: string): string {
  return typeof window === "undefined" ? path : `${window.location.origin}${path}`;
}

/** Agent-plane URL prefix for an `http_upstream` Service. */
function proxyPath(s: Pick<ServiceDto, "vault_slug" | "slug">): string {
  return `/proxy/${encodeURIComponent(s.vault_slug)}/${encodeURIComponent(s.slug)}/`;
}

function CredentialStatus({ s, locked }: { s: ServiceDto; locked: boolean }) {
  if (s.auth_mode === "none") return <Badge>No credential needed</Badge>;
  if (!s.has_credential) return <Badge tone="deny">No credential</Badge>;
  if (s.credential_expires_at && s.credential_expires_at < Date.now()) {
    // Only an unlocked Vault can tell, and refresh.
    if (s.auth_mode === "oauth21" && (locked || s.has_refresh_token === undefined)) {
      return (
        <Badge title="Unlock the Vault to verify whether a refresh token is stored">
          Expired · unlock to check
        </Badge>
      );
    }
    if (s.auth_mode === "oauth21" && s.has_refresh_token) {
      return (
        <Badge tone="allow" title="Access token expired; MAST refreshes it automatically on the next request">
          <KeyRound className="h-3 w-3" /> Refresh token stored
        </Badge>
      );
    }
    return <Badge tone="ask">Credential expired</Badge>;
  }
  return (
    <Badge tone="allow" title={s.credential_expires_at ? `Expires ${relativeTime(s.credential_expires_at)}` : undefined}>
      <KeyRound className="h-3 w-3" /> Credential stored
    </Badge>
  );
}

/** What a dialog can do to an existing Service. */
export type ServiceAction = "connect" | "edit" | "rotate" | "delete";

export function ServiceCard({
  service: s,
  vault,
  vaultLabel,
  onChange,
  onAction,
}: {
  service: ServiceDto;
  vault: VaultDto;
  /** Names the Vault on the card, with a link to it. */
  vaultLabel?: string;
  onChange: (s: ServiceDto) => void;
  /** Missing for a User who may only view the Service. */
  onAction?: (action: ServiceAction) => void;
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
    <div className="flex flex-col gap-3 px-5 py-4" aria-label={`Service ${s.display_name}`}>
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h3 className="text-[17px] font-semibold leading-snug text-fg">{s.display_name}</h3>
            {vaultLabel && (
              <Link
                to={`/vaults/${encodeURIComponent(vault.slug)}/services?vault_id=${encodeURIComponent(vault.id)}`}
                className="inline-flex items-center gap-1 rounded-sm border border-border bg-bg px-1.5 py-0.5 text-xs font-medium text-muted transition-colors hover:border-border-strong hover:text-fg"
                title={`Open Vault ${vaultLabel}`}
              >
                {!vault.unlocked && <Lock className="h-3 w-3 shrink-0" aria-label="Locked" />}
                {vaultLabel}
              </Link>
            )}
            {!s.enabled && <Badge>disabled</Badge>}
            <CredentialStatus s={s} locked={!vault.unlocked} />
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[13px] text-muted">
            <span>{SERVICE_KIND_LABEL[s.service_kind]}</span>
            <span aria-hidden>·</span>
            <span>{AUTH_MODE_LABEL[s.auth_mode]}</span>
            {s.mcp_transport === "legacy_sse" && (
              <>
                <span aria-hidden>·</span>
                <span className="font-mono text-xs">{s.mcp_transport}</span>
              </>
            )}
            {s.upstream_url && (
              <>
                <span aria-hidden>·</span>
                <span className="truncate font-mono text-xs">{s.upstream_url}</span>
              </>
            )}
          </div>
        </div>
        {onAction && (
          <div className="flex shrink-0 flex-wrap items-center gap-1.5">
            {s.auth_mode === "oauth21" && (
              <Button size="sm" variant={s.has_credential ? "secondary" : "primary"} onClick={() => onAction("connect")}>
                <Plug className="h-3.5 w-3.5" /> {s.has_credential ? "Reconnect" : "Connect OAuth 2.1"}
              </Button>
            )}
            {rotation && (
              <Button
                size="sm"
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
            {isMcp && (
              <Button size="sm" variant="ghost" onClick={sync} loading={syncing}>
                <RefreshCw className="h-3.5 w-3.5" /> Sync Tools
              </Button>
            )}
            <Button size="icon" variant="ghost" className="h-8 w-8" aria-label={`Edit ${s.display_name}`} onClick={() => onAction("edit")}>
              <Pencil className="h-4 w-4" />
            </Button>
            <Button size="icon" variant="ghost" className="h-8 w-8 text-muted hover:text-deny-ink" aria-label={`Delete ${s.display_name}`} onClick={() => onAction("delete")}>
              <Trash2 className="h-4 w-4" />
            </Button>
          </div>
        )}
      </div>

      {agentPath && (
        <div className="flex items-center gap-2.5 rounded-sm bg-bg/70 px-3 py-2">
          <Link2 className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />
          <code aria-label="Agent endpoint" className="min-w-0 flex-1 truncate font-mono text-[13px]" title={url}>
            {agentPath}
            {!isMcp && <span className="text-muted">&lt;path&gt;</span>}
          </code>
          <CopyButton value={url} label="Copy URL" />
        </div>
      )}

      {s.service_kind === "ssh_target" && (
        <div>
          <Button size="sm" variant="ghost" className="-ml-2" onClick={() => setShowCa((v) => !v)} aria-expanded={showCa}>
            <Terminal className="h-3.5 w-3.5" /> {showCa ? "Hide" : "Show"} CA public key
          </Button>
          {showCa && <div className="mt-2"><SshCaKeyPanel serviceId={s.id} /></div>}
        </div>
      )}

      {s.service_kind === "generic_secret" && (
        <p className="text-[13px] text-muted">
          Brokered by injection; raw checkout via <code className="font-mono">secret:checkout</code> requires opt-in break-glass + JIT Approval.
        </p>
      )}

      {isMcp && (
        <div className="flex items-center gap-2">
          <Button size="sm" variant="ghost" className="-ml-2" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
            {open ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
            <Wrench className="h-3.5 w-3.5" /> {s.discovered_tools.length} tools
          </Button>
          <span className="text-xs text-muted">synced {relativeTime(s.tools_synced_at)}</span>
        </div>
      )}

      {error && <Alert tone="danger">{error}</Alert>}

      {isMcp && open && (
        <div className="border-t border-border/70 pt-2">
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
