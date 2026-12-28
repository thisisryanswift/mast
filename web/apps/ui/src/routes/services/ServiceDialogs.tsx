import { useEffect, useId, useState, type FormEvent } from "react";
import { ChevronDown, ChevronRight, RotateCcw } from "lucide-react";
import { Dialog } from "@/components/ui/dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import { Field, Input, Textarea } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useApi } from "@/app/ApiContext";
import { errorMessage } from "@/lib/api";
import type {
  AuditRedactionMode,
  McpTransport,
  OAuthClientInput,
  PatchServiceRequest,
  ProxyConfigInput,
  RotateCredentialRequest,
  ServiceDto,
} from "@/lib/types";
import { BreakGlassToggle } from "./AddService";
import { SshCaKeyPanel } from "./SshCaKey";

/** Which credential shape `PUT /services/:id/credential` expects for this Service. */
export type RotationKind = "ssh_ca" | "generic_login" | "static_secret" | null;

export function rotationKind(s: ServiceDto): RotationKind {
  if (s.service_kind === "ssh_target" || s.auth_mode === "ssh_ca") return "ssh_ca";
  if (s.service_kind === "generic_secret" || s.auth_mode === "http_basic") return "generic_login";
  if (s.auth_mode === "static_bearer" || s.auth_mode === "static_header") return "static_secret";
  return null; // oauth21 → Reconnect; none → nothing to rotate
}

const splitList = (s: string) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);

function upstreamHostOf(url: string | null | undefined): string[] {
  if (!url) return [];
  try {
    const h = new URL(url).hostname.trim().toLowerCase();
    return h ? [h] : [];
  } catch {
    return [];
  }
}

export function EditServiceDialog({
  service,
  onClose,
  onSaved,
}: {
  service: ServiceDto | null;
  onClose: () => void;
  onSaved: (s: ServiceDto) => void;
}) {
  // Unmount inner panel when closed so typed secrets never persist in React state across closes.
  if (!service) return null;
  return <EditServicePanel key={service.id} service={service} onClose={onClose} onSaved={onSaved} />;
}

function EditServicePanel({
  service,
  onClose,
  onSaved,
}: {
  service: ServiceDto;
  onClose: () => void;
  onSaved: (s: ServiceDto) => void;
}) {
  const api = useApi();
  const oauthPanelId = useId();
  const initialOAuth = service.oauth_client;
  const [f, setF] = useState({
    display_name: service.display_name,
    upstream_url: service.upstream_url ?? "",
    mcp_transport: service.mcp_transport ?? ("auto" as McpTransport),
    audit_redaction_mode: service.audit_redaction_mode,
    enabled: service.enabled,
    // http_upstream proxy_config
    allowed_hosts: (service.allowed_hosts ?? []).join(", "),
    path_prefix: service.path_prefix ?? "",
    // oauth21 optional static OAuth client override
    oauth_open: service.auth_mode === "oauth21" && !service.has_credential,
    client_id: initialOAuth?.client_id ?? "",
    client_secret: "",
    clear_client_secret: false,
    scopes: (initialOAuth?.scopes ?? []).join(" "),
    token_auth_method: (initialOAuth?.token_auth_method ?? "post") as "post" | "basic",
    authorize_url: initialOAuth?.authorize_url ?? "",
    token_url: initialOAuth?.token_url ?? "",
    issuer: initialOAuth?.issuer ?? "",
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const close = () => {
    setF((s) => ({ ...s, client_secret: "" }));
    onClose();
  };

  const urlChanged = (service.upstream_url ?? "") !== f.upstream_url.trim();
  const hasUrl = service.service_kind === "mcp_remote" || service.service_kind === "http_upstream";
  const isHttp = service.service_kind === "http_upstream";
  const isOAuth = service.auth_mode === "oauth21";

  const initialHosts = (service.allowed_hosts ?? []).map((h) => h.trim().toLowerCase()).filter(Boolean);
  const nextHosts = splitList(f.allowed_hosts).map((h) => h.toLowerCase());
  const hostsChanged =
    isHttp &&
    (initialHosts.length !== nextHosts.length || initialHosts.some((h, idx) => h !== nextHosts[idx]));
  // Compare effective allowed host sets (empty falls back to the upstream host).
  const prevEffectiveHosts = initialHosts.length > 0 ? initialHosts : upstreamHostOf(service.upstream_url);
  const nextEffectiveHosts = nextHosts.length > 0 ? nextHosts : upstreamHostOf(f.upstream_url.trim() || service.upstream_url);
  const hostsWidened = hostsChanged && nextEffectiveHosts.some((h) => !prevEffectiveHosts.includes(h));
  const pathPrefixChanged = isHttp && (service.path_prefix ?? "") !== f.path_prefix.trim();

  const nextScopes = splitList(f.scopes);
  const initialScopes = initialOAuth?.scopes ?? [];
  const oauthFieldsChanged =
    !initialOAuth
      ? Boolean(
          f.client_id.trim() ||
            f.client_secret ||
            nextScopes.length > 0 ||
            f.token_auth_method !== "post" ||
            f.authorize_url.trim() ||
            f.token_url.trim() ||
            f.issuer.trim(),
        )
      : f.client_id.trim() !== initialOAuth.client_id ||
        Boolean(f.client_secret) ||
        f.clear_client_secret ||
        nextScopes.length !== initialScopes.length ||
        nextScopes.some((s, i) => s !== initialScopes[i]) ||
        f.token_auth_method !== initialOAuth.token_auth_method ||
        f.authorize_url.trim() !== (initialOAuth.authorize_url ?? "") ||
        f.token_url.trim() !== (initialOAuth.token_url ?? "") ||
        f.issuer.trim() !== (initialOAuth.issuer ?? "");
  const oauthReplacing = isOAuth && oauthFieldsChanged;
  const hasStoredClient = Boolean(service.has_oauth_client || initialOAuth);
  const secretIdentityChanged = Boolean(
    initialOAuth &&
      (f.client_id.trim() !== initialOAuth.client_id ||
        f.token_url.trim() !== (initialOAuth.token_url ?? "")),
  );
  const canPreserveExistingSecret =
    Boolean(initialOAuth?.has_client_secret) && !(hasUrl && urlChanged) && !secretIdentityChanged;
  const willKeepExistingSecret = canPreserveExistingSecret && !f.client_secret && !f.clear_client_secret;
  const invalidatesTokens = service.has_credential && ((hasUrl && urlChanged) || hostsWidened || oauthReplacing);
  const invalidatesStaticClient = isOAuth && hasStoredClient && hasUrl && urlChanged && !oauthReplacing;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    const b: PatchServiceRequest = {};
    if (f.display_name.trim() !== service.display_name) b.display_name = f.display_name.trim();
    if (hasUrl && urlChanged) b.upstream_url = f.upstream_url.trim();
    if (service.service_kind === "mcp_remote" && f.mcp_transport !== service.mcp_transport) b.mcp_transport = f.mcp_transport;
    if (f.audit_redaction_mode !== service.audit_redaction_mode) b.audit_redaction_mode = f.audit_redaction_mode;
    if (f.enabled !== service.enabled) b.enabled = f.enabled;

    if (isHttp && (hostsChanged || pathPrefixChanged)) {
      const proxyCfg: ProxyConfigInput = {};
      if (hostsChanged) proxyCfg.allowed_hosts = nextHosts;
      if (pathPrefixChanged) proxyCfg.path_prefix = f.path_prefix.trim();
      b.proxy_config = proxyCfg;
    }

    if (oauthReplacing) {
      if (!f.client_id.trim()) {
        setError("Client ID is required when configuring or updating static OAuth client credentials.");
        return;
      }
      if (f.token_auth_method === "basic" && !f.client_secret && !willKeepExistingSecret) {
        setError("HTTP Basic token authentication requires a Client secret.");
        return;
      }
      const client: OAuthClientInput = {
        client_id: f.client_id.trim(),
        ...(f.client_secret ? { client_secret: f.client_secret } : {}),
        ...(willKeepExistingSecret ? { preserve_client_secret: true } : {}),
        ...(nextScopes.length ? { scopes: nextScopes } : {}),
        ...(f.authorize_url.trim() ? { authorize_url: f.authorize_url.trim() } : {}),
        ...(f.token_url.trim() ? { token_url: f.token_url.trim() } : {}),
        ...(f.issuer.trim() ? { issuer: f.issuer.trim() } : {}),
        ...(f.token_auth_method === "basic" ? { token_auth_method: "basic" } : {}),
      };
      b.oauth_client = client;
    }

    if (Object.keys(b).length === 0) return close();
    setBusy(true);
    try {
      onSaved((await api.patchService(service.id, b)).service);
      close();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onClose={close} size={isOAuth || isHttp ? "lg" : "md"} title={`Edit ${service.display_name}`} description={<code className="font-mono">{service.vault_slug}/{service.slug}</code>}>
      <form onSubmit={submit} className="flex flex-col gap-4">
        {error && <Alert tone="danger">{error}</Alert>}
        <Field label="Display name">
          {(id) => <Input id={id} required value={f.display_name} onChange={(e) => setF((s) => ({ ...s, display_name: e.target.value }))} />}
        </Field>
        {hasUrl && (
          <Field label="Upstream URL">
            {(id) => <Input id={id} type="url" required value={f.upstream_url} onChange={(e) => setF((s) => ({ ...s, upstream_url: e.target.value }))} />}
          </Field>
        )}
        {service.service_kind === "mcp_remote" && (
          <Field label="Transport">
            {(id) => (
              <Select id={id} value={f.mcp_transport} onChange={(e) => setF((s) => ({ ...s, mcp_transport: e.target.value as McpTransport }))}>
                <option value="auto">Auto-detect</option>
                <option value="streamable_http">Streamable HTTP</option>
                <option value="legacy_sse">Legacy SSE</option>
              </Select>
            )}
          </Field>
        )}
        {isHttp && (
          <div className="grid gap-3 rounded-sm border border-border/80 bg-bg/50 p-3 sm:grid-cols-2">
            <Field label="Allowed hosts (optional)" hint="Comma or space separated (supports *.domain.tld)">
              {(id) => (
                <Input
                  id={id}
                  className="font-mono"
                  placeholder="api.example.com, *.example.com"
                  value={f.allowed_hosts}
                  onChange={(e) => setF((s) => ({ ...s, allowed_hosts: e.target.value }))}
                />
              )}
            </Field>
            <Field label="Path prefix (optional)" hint="e.g. /api/v1 — longest prefix wins on shared hosts">
              {(id) => (
                <Input
                  id={id}
                  className="font-mono"
                  placeholder="/api/v1"
                  value={f.path_prefix}
                  onChange={(e) => setF((s) => ({ ...s, path_prefix: e.target.value }))}
                />
              )}
            </Field>
          </div>
        )}
        {isOAuth && (
          <div className="rounded-sm border border-border/80 bg-bg/50">
            <button
              type="button"
              aria-expanded={f.oauth_open}
              aria-controls={f.oauth_open ? oauthPanelId : undefined}
              onClick={() =>
                setF((s) => ({
                  ...s,
                  oauth_open: !s.oauth_open,
                }))
              }
              className="flex w-full items-center gap-2 px-3 py-2.5 text-left text-sm font-medium text-fg hover:bg-surface/60"
            >
              {f.oauth_open ? (
                <ChevronDown className="h-4 w-4 shrink-0 text-muted" aria-hidden />
              ) : (
                <ChevronRight className="h-4 w-4 shrink-0 text-muted" aria-hidden />
              )}
              <span>Static OAuth client credentials</span>
              <span className="ml-auto flex items-center gap-1.5">
                {!f.oauth_open && oauthFieldsChanged && <Badge tone="ask">Unsaved changes</Badge>}
                {hasStoredClient ? <Badge>Configured</Badge> : <span className="text-xs font-normal text-muted">Optional</span>}
              </span>
            </button>
            {f.oauth_open && (
              <div id={oauthPanelId} className="grid gap-3 border-t border-border/80 p-3 sm:grid-cols-2">
                {hasStoredClient && !initialOAuth && (
                  <p className="text-xs text-muted sm:col-span-2">
                    A static OAuth client is stored in this Vault. Unlock the Vault to prefill non-secret fields, or
                    enter all fields below (blank optional fields reset to defaults).
                  </p>
                )}
                <Field label="Client ID">
                  {(id) => <Input id={id} value={f.client_id} onChange={(e) => setF((s) => ({ ...s, client_id: e.target.value }))} />}
                </Field>
                <Field
                  label="Client secret (optional)"
                  hint={
                    canPreserveExistingSecret
                      ? "Leave blank to keep the existing stored secret"
                      : initialOAuth?.has_client_secret && secretIdentityChanged
                        ? "Re-enter the client secret when changing Client ID or Token URL (leave blank for a public PKCE client)"
                        : undefined
                  }
                >
                  {(id) => (
                    <Input
                      id={id}
                      type="password"
                      autoComplete="off"
                      placeholder={canPreserveExistingSecret ? "•••••••• (unchanged)" : ""}
                      value={f.client_secret}
                      onChange={(e) => setF((s) => ({ ...s, client_secret: e.target.value, clear_client_secret: false }))}
                    />
                  )}
                </Field>
                {canPreserveExistingSecret && !f.client_secret && (
                  <label className="flex items-center gap-2 text-xs text-muted sm:col-span-2">
                    <input
                      type="checkbox"
                      checked={f.clear_client_secret}
                      onChange={(e) => setF((s) => ({ ...s, clear_client_secret: e.target.checked }))}
                    />
                    Clear stored client secret (switch to public PKCE client)
                  </label>
                )}
                <Field label="Scopes" hint="Space or comma separated">
                  {(id) => <Input id={id} value={f.scopes} onChange={(e) => setF((s) => ({ ...s, scopes: e.target.value }))} />}
                </Field>
                <Field label="Token auth method">
                  {(id) => (
                    <Select id={id} value={f.token_auth_method} onChange={(e) => setF((s) => ({ ...s, token_auth_method: e.target.value as "post" | "basic" }))}>
                      <option value="post">POST body (default)</option>
                      <option value="basic">HTTP Basic</option>
                    </Select>
                  )}
                </Field>
                <Field label="Authorize URL (optional)">
                  {(id) => <Input id={id} type="url" value={f.authorize_url} onChange={(e) => setF((s) => ({ ...s, authorize_url: e.target.value }))} />}
                </Field>
                <Field label="Token URL (optional)">
                  {(id) => <Input id={id} type="url" value={f.token_url} onChange={(e) => setF((s) => ({ ...s, token_url: e.target.value }))} />}
                </Field>
                <Field label="Expected issuer (optional)" className="sm:col-span-2">
                  {(id) => <Input id={id} type="url" placeholder="https://accounts.example.com" value={f.issuer} onChange={(e) => setF((s) => ({ ...s, issuer: e.target.value }))} />}
                </Field>
              </div>
            )}
          </div>
        )}
        {(invalidatesTokens || invalidatesStaticClient) && (
          <Alert tone="warning" title="This change invalidates stored Credentials">
            {invalidatesStaticClient ? (
              <>
                Changing the upstream URL deletes the stored static OAuth client
                {service.has_credential ? " and current token" : ""}. Re-enter your OAuth client credentials before
                reconnecting.
              </>
            ) : (
              <>
                Changing the upstream URL, widening allowed hosts, or updating the OAuth client revokes the current
                token. You’ll need to {isOAuth ? "reconnect OAuth 2.1" : "rotate the Credential"} after saving.
              </>
            )}
          </Alert>
        )}
        <Field label="Audit redaction">
          {(id) => (
            <Select id={id} value={f.audit_redaction_mode} onChange={(e) => setF((s) => ({ ...s, audit_redaction_mode: e.target.value as AuditRedactionMode }))}>
              <option value="truncated_scrubbed">Truncated + scrubbed values</option>
              <option value="keys_only">Argument keys only</option>
            </Select>
          )}
        </Field>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={f.enabled} onChange={(e) => setF((s) => ({ ...s, enabled: e.target.checked }))} />
          Enabled (disabled Services refuse all Agent calls)
        </label>
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={close}>Cancel</Button>
          <Button type="submit" variant="primary" loading={busy}>Save changes</Button>
        </div>
      </form>
    </Dialog>
  );
}

const blankRotation = {
  header_name: "",
  value: "",
  username: "",
  password: "",
  url: "",
  notes: "",
  allow_break_glass_checkout: false,
  confirm_ssh: false,
};

export function RotateCredentialDialog({
  service,
  onClose,
  onRotated,
}: {
  service: ServiceDto | null;
  onClose: () => void;
  onRotated: (s: ServiceDto) => void;
}) {
  const api = useApi();
  const [f, setF] = useState(blankRotation);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [newKey, setNewKey] = useState<string | null>(null);
  const kind = service ? rotationKind(service) : null;

  useEffect(() => {
    setF({
      ...blankRotation,
      header_name: service?.static_header_name ?? (service?.auth_mode === "static_header" ? "X-API-Key" : ""),
      url: service?.upstream_url ?? "",
      allow_break_glass_checkout: service?.allow_break_glass_checkout ?? false,
    });
    setError(null);
    setNewKey(null);
  }, [service]);

  if (!service || !kind) return null;

  const close = () => {
    setF(blankRotation); // drop typed secrets
    setNewKey(null);
    onClose();
  };

  const body = (): RotateCredentialRequest => {
    switch (kind) {
      case "ssh_ca":
        return { generate_ssh_ca: true };
      case "static_secret":
        return {
          static_secret: {
            ...(service.auth_mode === "static_header" && f.header_name.trim() ? { header_name: f.header_name.trim() } : {}),
            value: f.value,
          },
        };
      case "generic_login":
        return {
          generic_login: {
            username: f.username,
            password: f.password,
            ...(f.url.trim() ? { url: f.url.trim() } : {}),
            ...(f.notes.trim() ? { notes: f.notes.trim() } : {}),
            ...(service.service_kind === "generic_secret" ? { allow_break_glass_checkout: f.allow_break_glass_checkout } : {}),
          },
        };
    }
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api.rotateCredential(service.id, body());
      onRotated(r.service);
      if (kind === "ssh_ca") {
        setF(blankRotation);
        setNewKey(r.ssh_ca_public_key ?? "");
      } else {
        close();
      }
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  if (newKey !== null) {
    return (
      <Dialog open onClose={close} size="lg" title="New SSH CA generated" footer={<Button variant="primary" onClick={close}>Done</Button>}>
        <Alert tone="warning" className="mb-3">Replace the old CA key on every host — certificates from the previous CA are no longer issued.</Alert>
        <SshCaKeyPanel serviceId={service.id} initialKey={newKey || undefined} />
      </Dialog>
    );
  }

  const set = <K extends keyof typeof blankRotation>(k: K, v: (typeof blankRotation)[K]) => setF((s) => ({ ...s, [k]: v }));

  return (
    <Dialog open onClose={close} title={kind === "ssh_ca" ? "Regenerate SSH CA" : "Rotate Credential"} description={`${service.display_name} · encrypted at rest; the old value is discarded.`}>
      <form onSubmit={submit} className="flex flex-col gap-4">
        {error && <Alert tone="danger">{error}</Alert>}
        {kind === "ssh_ca" && (
          <>
            <Alert tone="warning" title="This replaces the CA key">
              Hosts trusting the current key via <code className="font-mono">TrustedUserCAKeys</code> must be updated.
            </Alert>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={f.confirm_ssh} onChange={(e) => set("confirm_ssh", e.target.checked)} />
              I understand existing host trust must be updated.
            </label>
          </>
        )}
        {kind === "static_secret" && (
          <>
            {service.auth_mode === "static_header" && (
              <Field label="Header name">{(id) => <Input id={id} className="font-mono" value={f.header_name} onChange={(e) => set("header_name", e.target.value)} />}</Field>
            )}
            <Field label={service.auth_mode === "static_bearer" ? "New Bearer token" : "New secret value"}>
              {(id) => <Input id={id} type="password" autoComplete="off" required value={f.value} onChange={(e) => set("value", e.target.value)} />}
            </Field>
          </>
        )}
        {kind === "generic_login" && (
          <>
            <Field label="Username">{(id) => <Input id={id} required autoComplete="off" value={f.username} onChange={(e) => set("username", e.target.value)} />}</Field>
            <Field label="New password">
              {(id) => <Input id={id} type="password" autoComplete="new-password" required value={f.password} onChange={(e) => set("password", e.target.value)} />}
            </Field>
            {service.service_kind === "generic_secret" && (
              <>
                <Field label="Website URL (optional)">{(id) => <Input id={id} type="url" value={f.url} onChange={(e) => set("url", e.target.value)} />}</Field>
                <Field label="Notes (optional)">{(id) => <Textarea id={id} className="font-sans text-sm" value={f.notes} onChange={(e) => set("notes", e.target.value)} />}</Field>
                <BreakGlassToggle checked={f.allow_break_glass_checkout} onChange={(v) => set("allow_break_glass_checkout", v)} />
              </>
            )}
          </>
        )}
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={close}>Cancel</Button>
          <Button type="submit" variant={kind === "ssh_ca" ? "warning" : "primary"} loading={busy} disabled={kind === "ssh_ca" && !f.confirm_ssh}>
            <RotateCcw className="h-4 w-4" /> {kind === "ssh_ca" ? "Regenerate CA" : "Rotate Credential"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
