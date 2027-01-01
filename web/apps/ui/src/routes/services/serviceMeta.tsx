import { relativeTime } from "@/lib/format";
import type { AuditRedactionMode, AuthMode, McpTransport, ServiceDto, ServiceKind } from "@/lib/types";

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

export const MCP_TRANSPORT_LABEL: Record<McpTransport, string> = {
  auto: "Auto-detect",
  streamable_http: "Streamable HTTP",
  legacy_sse: "Legacy SSE",
};

/** Shared 2-column ledger row grid mirrored between read and inline edit views. */
export const LEDGER_ROW = "grid grid-cols-1 gap-1 py-3 sm:grid-cols-[8rem_minmax(0,1fr)] sm:items-center sm:gap-3";
export const LEDGER_ROW_TOP = "grid grid-cols-1 gap-1 py-3 sm:grid-cols-[8rem_minmax(0,1fr)] sm:items-start sm:gap-3";

/** Which credential shape `PUT /services/:id/credential` expects for this Service. */
export type RotationKind = "ssh_ca" | "generic_login" | "static_secret" | null;

export function rotationKind(s: ServiceDto): RotationKind {
  if (s.service_kind === "ssh_target" || s.auth_mode === "ssh_ca") return "ssh_ca";
  if (s.service_kind === "generic_secret" || s.auth_mode === "http_basic") return "generic_login";
  if (s.auth_mode === "static_bearer" || s.auth_mode === "static_header") return "static_secret";
  return null; // oauth21 -> Reconnect; none -> nothing to rotate
}

export function mcpEndpointUrl(path: string): string {
  return typeof window === "undefined" ? path : `${window.location.origin}${path}`;
}

/** Agent-plane URL prefix for an `http_upstream` Service. */
export function proxyPath(s: Pick<ServiceDto, "vault_slug" | "slug" | "mcp_endpoint_path">): string {
  if (s.mcp_endpoint_path?.startsWith("/mcp/u/")) {
    return `${s.mcp_endpoint_path.replace(/^\/mcp\//, "/proxy/")}/`;
  }
  return `/proxy/${encodeURIComponent(s.vault_slug)}/${encodeURIComponent(s.slug)}/`;
}

export function credentialState(
  s: ServiceDto,
  locked: boolean,
): { text: string; tone: "ok" | "warn" | "err" | "muted"; title?: string } {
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

/** Whether the left index should show a quiet attention indicator for this Service. */
export function serviceAttention(s: ServiceDto, locked: boolean): "error" | "warn" | null {
  if (!s.enabled || s.auth_mode === "none") return null;
  const { tone } = credentialState(s, locked);
  if (tone === "err") return "error";
  if (tone === "warn") return "warn";
  return null;
}

export function credentialSubtitle(s: ServiceDto): string | null {
  if (s.auth_mode === "none") return null;
  const parts = [AUTH_MODE_LABEL[s.auth_mode]];
  if (s.credential_updated_at) parts.push(`updated ${relativeTime(s.credential_updated_at)}`);
  return parts.join(" · ");
}

const statusToneClass = {
  ok: "font-medium text-allow-ink",
  warn: "font-medium text-ask-ink",
  err: "font-medium text-deny-ink",
  muted: "text-muted",
} as const;

/** Shared Credential status + RAM-only hint (gated on `unlocked`) + auth/updated subtitle. */
export function CredentialSummary({ service: s, unlocked }: { service: ServiceDto; unlocked: boolean }) {
  const cred = credentialState(s, !unlocked);
  const subtitle = credentialSubtitle(s);
  return (
    <div className="min-w-0" title={cred.title}>
      <div className="flex flex-wrap items-baseline gap-2">
        <span className={statusToneClass[cred.tone]}>{cred.text}</span>
        {unlocked && s.credential_hint && (
          <code aria-label="Token hint" className="font-mono text-xs text-muted">
            {s.credential_hint}
          </code>
        )}
      </div>
      {subtitle && <p className="mt-0.5 text-xs text-muted">{subtitle}</p>}
    </div>
  );
}
