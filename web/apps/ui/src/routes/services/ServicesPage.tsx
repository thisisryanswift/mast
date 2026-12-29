import { useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import {
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Download,
  KeyRound,
  Link2,
  Pencil,
  Plug,
  Plus,
  RefreshCw,
  RotateCcw,
  Terminal,
  Trash2,
  Wrench,
} from "lucide-react";
import { LoadedList } from "@/components/Loaded";
import { PageHeader, EmptyState } from "@/components/PageHeader";
import { LockBadge, LockPolicyBadge, UnmatchedHostPolicyBadge } from "@/components/badges";
import { CopyButton } from "@/components/CopyButton";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { useApi } from "@/app/ApiContext";
import { useResource } from "@/lib/hooks";
import { ApiError, errorMessage } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import { canEditServices } from "@/lib/roles";
import type { AuthMode, ServiceDto, ServiceKind } from "@/lib/types";
import { AddServiceDialog } from "./AddService";
import { ConnectOAuthDialog } from "./ConnectOAuth";
import { EditServiceDialog, RotateCredentialDialog, rotationKind } from "./ServiceDialogs";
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

/** Save MAST's MITM proxy root CA (PEM) via a Blob download. */
function CaCertButton() {
  const api = useApi();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const download = async () => {
    setBusy(true);
    setError(null);
    try {
      const pem = await api.downloadCaCert();
      if (typeof URL.createObjectURL === "function") {
        const href = URL.createObjectURL(new Blob([pem], { type: "application/x-pem-file" }));
        const a = Object.assign(document.createElement("a"), { href, download: "mast-proxy-ca.pem" });
        a.click();
        URL.revokeObjectURL(href);
      }
    } catch (e) {
      setError(
        e instanceof ApiError && e.status === 404
          ? "The HTTPS CONNECT MITM proxy is disabled (start the server with --proxy-bind)."
          : errorMessage(e),
      );
    } finally {
      setBusy(false);
    }
  };
  return (
    <span className="flex flex-col items-end gap-1">
      <Button onClick={download} loading={busy}>
        <Download className="h-4 w-4" /> Download MITM CA Cert
      </Button>
      {error && <span role="alert" className="max-w-xs text-right text-[11px] text-ask-ink">{error}</span>}
    </span>
  );
}

export function ServicesPage() {
  const { slug = "" } = useParams();
  const api = useApi();
  const [params, setParams] = useSearchParams();
  const vaultIdParam = params.get("vault_id");
  const data = useResource(async () => {
    const { vaults } = await api.listVaults();
    const vault =
      (vaultIdParam ? vaults.find((v) => v.id === vaultIdParam) : undefined) ??
      vaults.find((v) => v.id === slug) ??
      vaults.find((v) => v.slug === slug);
    if (!vault) return { vault: null, services: [] as ServiceDto[] };
    const { services } = await api.listServices(vault.id);
    return { vault, services };
  }, [slug, vaultIdParam]);
  const [adding, setAdding] = useState(false);
  const [connecting, setConnecting] = useState<ServiceDto | null>(null);
  const [editing, setEditing] = useState<ServiceDto | null>(null);
  const [rotating, setRotating] = useState<ServiceDto | null>(null);
  const [deleting, setDeleting] = useState<ServiceDto | null>(null);

  const oauthConnected = params.get("oauth") === "connected" ? params.get("service") : null;
  const oauthError = params.get("oauth") === "error" ? (params.get("reason") ?? "unknown") : null;
  const vault = data.data?.vault;
  const services = data.data?.services ?? [];
  const loading = data.loading && !data.data;
  // `member`s view Services and grant their own Agents; only owners/editors change Services.
  const editable = vault ? canEditServices(vault) : false;

  const replace = (s: ServiceDto) =>
    data.setData((d) => (d ? { ...d, services: d.services.map((x) => (x.id === s.id ? s : x)) } : d));

  return (
    <>
      <Link to="/vaults" className="mb-3 inline-flex items-center gap-1 text-[13px] font-medium text-muted hover:text-fg">
        <ChevronLeft className="h-3.5 w-3.5" /> Vaults
      </Link>
      <PageHeader
        plate="sextant"
        title={
          <span className="flex flex-wrap items-center gap-2">
            {vault?.display_name ?? slug} <span className="text-muted">/ Services</span>
          </span>
        }
        description={
          vault ? (
            <span className="inline-flex flex-wrap items-center gap-1.5">
              <LockBadge unlocked={vault.unlocked} />
              <LockPolicyBadge policy={vault.lock_policy} />
              <UnmatchedHostPolicyBadge policy={vault.unmatched_host_policy ?? "deny"} />
            </span>
          ) : undefined
        }
        actions={
          vault && (
            <>
              {services.some((s) => s.service_kind === "http_upstream") && <CaCertButton />}
              {editable && (
                <Button variant="primary" onClick={() => setAdding(true)}>
                  <Plus className="h-4 w-4" /> Add Service
                </Button>
              )}
            </>
          )
        }
      />
      {oauthConnected && (
        <Alert tone="success" title="OAuth 2.1 connected" className="mb-4">
          Credential for <code className="font-mono">{oauthConnected}</code> stored encrypted.{" "}
          <button className="underline" onClick={() => setParams({}, { replace: true })}>
            Dismiss
          </button>
        </Alert>
      )}
      {oauthError && (
        <Alert tone="danger" title="OAuth 2.1 enrollment failed" className="mb-4">
          Upstream authorization did not complete (<code className="font-mono">{oauthError}</code>).{" "}
          <button className="underline" onClick={() => setParams({}, { replace: true })}>
            Dismiss
          </button>
        </Alert>
      )}
      {data.error && <Alert tone="danger" className="mb-4">{data.error}</Alert>}
      {!loading && !vault ? (
        <EmptyState plate="compass" title="Vault not found">
          No Vault with slug <code className="font-mono">{slug}</code>.
        </EmptyState>
      ) : (
        <LoadedList
          what="Services"
          loading={loading}
          items={services}
          empty={
            <EmptyState plate="mast" title="No Services yet">
              Add a remote MCP server, HTTP API, SSH target, or login item to broker it to Agents through MAST’s policy-enforced gateway.
            </EmptyState>
          }
        >
          {(s) => (
            <li key={s.id}>
              <ServiceCard
                service={s}
                onChange={replace}
                onConnect={editable ? () => setConnecting(s) : undefined}
                onEdit={editable ? () => setEditing(s) : undefined}
                onRotate={editable ? () => setRotating(s) : undefined}
                onDelete={editable ? () => setDeleting(s) : undefined}
              />
            </li>
          )}
        </LoadedList>
      )}

      {vault && (
        <AddServiceDialog
          open={adding}
          vault={vault}
          onClose={() => setAdding(false)}
          onCreated={(s) => data.setData((d) => (d ? { ...d, services: [...d.services, s] } : d))}
        />
      )}
      <ConnectOAuthDialog service={connecting} onClose={() => setConnecting(null)} onConnected={replace} />
      <EditServiceDialog service={editing} onClose={() => setEditing(null)} onSaved={replace} onReloaded={setEditing} />
      <RotateCredentialDialog service={rotating} onClose={() => setRotating(null)} onRotated={replace} />
      <ConfirmDialog
        open={!!deleting}
        title={`Delete ${deleting?.display_name ?? "Service"}?`}
        confirmLabel="Delete Service"
        confirmText={deleting?.slug}
        onClose={() => setDeleting(null)}
        onConfirm={async () => {
          if (!deleting) return;
          await api.deleteService(deleting.id);
          const id = deleting.id;
          data.setData((d) => (d ? { ...d, services: d.services.filter((x) => x.id !== id) } : d));
        }}
      >
        <p className="text-muted">
          The encrypted Credential, Grants, and Bundle memberships for this Service are removed. Agents are refused immediately.
        </p>
      </ConfirmDialog>
    </>
  );
}

function CredentialStatus({ s }: { s: ServiceDto }) {
  if (s.auth_mode === "none") return <Badge>No credential needed</Badge>;
  if (!s.has_credential) return <Badge tone="deny">No credential</Badge>;
  if (s.credential_expires_at && s.credential_expires_at < Date.now()) {
    if (s.auth_mode === "oauth21" && s.has_refresh_token === true) {
      return (
        <Badge tone="allow" title="Access token expired; MAST refreshes it automatically on the next request">
          <KeyRound className="h-3 w-3" /> Refresh token stored
        </Badge>
      );
    }
    if (s.auth_mode === "oauth21" && s.has_refresh_token === undefined) {
      return (
        <Badge title="Unlock the Vault to verify whether a refresh token is stored">
          Expired · unlock to check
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

function ServiceCard({
  service: s,
  onChange,
  onConnect,
  onEdit,
  onRotate,
  onDelete,
}: {
  service: ServiceDto;
  onChange: (s: ServiceDto) => void;
  onConnect?: () => void;
  onEdit?: () => void;
  onRotate?: () => void;
  onDelete?: () => void;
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
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h3 className="text-[17px] font-semibold leading-snug text-fg">{s.display_name}</h3>
            {!s.enabled && <Badge>disabled</Badge>}
            <CredentialStatus s={s} />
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
        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
          {s.auth_mode === "oauth21" && onConnect && (
            <Button size="sm" variant={s.has_credential ? "secondary" : "primary"} onClick={onConnect}>
              <Plug className="h-3.5 w-3.5" /> {s.has_credential ? "Reconnect" : "Connect OAuth 2.1"}
            </Button>
          )}
          {rotation && onRotate && (
            <Button size="sm" onClick={onRotate}>
              <RotateCcw className="h-3.5 w-3.5" /> {rotation === "ssh_ca" ? "Regenerate CA" : "Rotate Credential"}
            </Button>
          )}
          {isMcp && onEdit && (
            <Button size="sm" variant="ghost" onClick={sync} loading={syncing}>
              <RefreshCw className="h-3.5 w-3.5" /> Sync Tools
            </Button>
          )}
          {onEdit && (
            <Button size="icon" variant="ghost" className="h-8 w-8" aria-label={`Edit ${s.display_name}`} onClick={onEdit}>
              <Pencil className="h-4 w-4" />
            </Button>
          )}
          {onDelete && (
            <Button size="icon" variant="ghost" className="h-8 w-8 text-muted hover:text-deny-ink" aria-label={`Delete ${s.display_name}`} onClick={onDelete}>
              <Trash2 className="h-4 w-4" />
            </Button>
          )}
        </div>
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
