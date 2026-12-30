import { useEffect, useId, useRef, useState } from "react";
import { ChevronDown, ChevronRight, RotateCcw, X } from "lucide-react";
import { ActionForm } from "@/components/ActionForm";
import { Dialog } from "@/components/ui/dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import { Field, Input, Textarea } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useApi } from "@/app/ApiContext";
import { splitList } from "@/lib/format";
import type {
  AuditRedactionMode,
  McpTransport,
  PatchServiceRequest,
  ProxyConfigInput,
  RotateCredentialRequest,
  ServiceDto,
} from "@/lib/types";
import { useDialogWrite } from "@/lib/useDialogWrite";
import { BreakGlassToggle } from "./AddService";
import { OAuthClientFields, patchOAuthClientInput } from "./OAuthClientFields";
import { SshCaKeyPanel } from "./SshCaKey";
import { EditImpactAlert, StaleServiceAlert, useEditPreview } from "./editPreview";

/** Which credential shape `PUT /services/:id/credential` expects for this Service. */
type RotationKind = "ssh_ca" | "generic_login" | "static_secret" | null;

export function rotationKind(s: ServiceDto): RotationKind {
  if (s.service_kind === "ssh_target" || s.auth_mode === "ssh_ca") return "ssh_ca";
  if (s.service_kind === "generic_secret" || s.auth_mode === "http_basic") return "generic_login";
  if (s.auth_mode === "static_bearer" || s.auth_mode === "static_header") return "static_secret";
  return null; // oauth21 → Reconnect; none → nothing to rotate
}

type EditServiceProps = {
  onClose: () => void;
  /** The list has a newer version of a Service. */
  onSaved: (s: ServiceDto) => void;
  /** Edit this version of the Service instead of the one opened. */
  onReloaded: (s: ServiceDto) => void;
  /** A save was cancelled, or refused because the Service is gone or its Vault locked. */
  onRefresh?: () => void;
};

export function EditServicePane({ service, onReloaded, ...props }: EditServiceProps & { service: ServiceDto }) {
  const [reloads, setReloads] = useState(0);
  return (
    <EditServicePanel
      key={`${service.id}:${reloads}`}
      service={service}
      {...props}
      onReloaded={(s) => {
        setReloads((n) => n + 1);
        onReloaded(s);
      }}
    />
  );
}

function EditServicePanel({
  service,
  onClose,
  onSaved,
  onReloaded,
  onRefresh,
}: EditServiceProps & { service: ServiceDto }) {
  const api = useApi();
  const titleId = useId();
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

  // A save is for the draft it was started with: every input takes it back.
  const saving = useRef<AbortController | null>(null);
  const input = (change: Partial<typeof f>) => {
    saving.current?.abort();
    setF((s) => ({ ...s, ...change }));
  };
  const closed = useRef(false);
  useEffect(() => {
    closed.current = false;
    return () => {
      closed.current = true;
    };
  }, []);

  const close = () => {
    closed.current = true;
    save.cancel();
    onClose();
  };
  const closeRef = useRef(close);
  closeRef.current = close;
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || document.querySelector('[role="dialog"]')) return;
      closeRef.current();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  const urlChanged = (service.upstream_url ?? "") !== f.upstream_url.trim();
  const hasUrl = service.service_kind === "mcp_remote" || service.service_kind === "http_upstream";
  const isHttp = service.service_kind === "http_upstream";
  const isOAuth = service.auth_mode === "oauth21";

  const initialHosts = (service.allowed_hosts ?? []).map((h) => h.trim().toLowerCase()).filter(Boolean);
  const nextHosts = splitList(f.allowed_hosts).map((h) => h.toLowerCase());
  const hostsChanged =
    isHttp &&
    (initialHosts.length !== nextHosts.length || initialHosts.some((h, idx) => h !== nextHosts[idx]));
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

  /** The changed fields only. Throws while the OAuth client is incomplete. */
  const changes = (): PatchServiceRequest => {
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
        throw new Error("Client ID is required when configuring or updating static OAuth client credentials.");
      }
      b.oauth_client = patchOAuthClientInput(f, willKeepExistingSecret);
    }
    return b;
  };
  let edit: PatchServiceRequest | null = null;
  let incomplete: unknown = null;
  try {
    const changed = changes();
    if (Object.keys(changed).length > 0) edit = changed;
  } catch (e) {
    incomplete = e;
  }
  const preview = useEditPreview(service, edit, () => saving.current?.abort());

  const save = useDialogWrite(
    async (cancelled) => {
      if (incomplete) throw incomplete;
      if (!edit) return null;
      const draft = new AbortController();
      saving.current = draft;
      const signal = AbortSignal.any([cancelled, draft.signal]);
      let sent = false;
      try {
        await preview.review();
        signal.throwIfAborted();
        sent = true;
        const body = { ...edit, expected_service_revision: service.service_revision };
        const saved = await api.patchService(service.id, body, signal);
        signal.throwIfAborted();
        return saved.service;
      } catch (e) {
        const reason = preview.refused(e, sent);
        if (reason !== e || !draft.signal.aborted) throw reason;
        throw new Error(
          sent
            ? "This save was stopped, because the form changed. If it had reached the server already, the earlier values may be saved."
            : "Nothing was saved, because the form changed while its impact was checked. Save again.",
        );
      }
    },
    {
      onDone: (saved) => {
        if (saved) onSaved(saved);
        close();
      },
      onAborted: onRefresh,
      onRefreshVaults: onRefresh,
    },
  );

  const reloads = useRef(0);
  const reload = async () => {
    const mine = ++reloads.current;
    const { service: current } = await api.getService(service.id);
    if (closed.current || mine !== reloads.current) return;
    onSaved(current);
    onReloaded(current);
  };

  return (
    <section aria-labelledby={titleId} className="flex flex-col gap-5 p-5 sm:p-6">
      <div className="flex items-start justify-between gap-3 border-b border-border/70 pb-4">
        <div className="min-w-0 flex-1">
          <h2 id={titleId} className="font-display text-[30px] font-normal leading-tight text-fg">
            Edit {service.display_name}
          </h2>
          <p className="mt-1 font-mono text-xs text-muted">
            {service.vault_slug}/{service.slug}
          </p>
        </div>
        <Button
          type="button"
          size="icon"
          variant="ghost"
          aria-label="Close"
          onClick={close}
          className="h-8 w-8 shrink-0 text-muted hover:text-fg"
        >
          <X className="h-4 w-4" />
        </Button>
      </div>
      <ActionForm action={save} submit="Save changes" onCancel={close}>
        <Field label="Display name">
          {(id) => <Input id={id} autoFocus required value={f.display_name} onChange={(e) => input({ display_name: e.target.value })} />}
        </Field>
        {hasUrl && (
          <Field label="Upstream URL">
            {(id) => <Input id={id} type="url" required value={f.upstream_url} onChange={(e) => input({ upstream_url: e.target.value })} />}
          </Field>
        )}
        {service.service_kind === "mcp_remote" && (
          <Field label="Transport">
            {(id) => (
              <Select id={id} value={f.mcp_transport} onChange={(e) => input({ mcp_transport: e.target.value as McpTransport })}>
                <option value="auto">Auto-detect</option>
                <option value="streamable_http">Streamable HTTP</option>
                <option value="legacy_sse">Legacy SSE</option>
              </Select>
            )}
          </Field>
        )}
        {isHttp && (
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Allowed hosts (optional)" hint="Comma or space separated (supports *.domain.tld)">
              {(id) => (
                <Input
                  id={id}
                  className="font-mono"
                  placeholder="api.example.com, *.example.com"
                  value={f.allowed_hosts}
                  onChange={(e) => input({ allowed_hosts: e.target.value })}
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
                  onChange={(e) => input({ path_prefix: e.target.value })}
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
                <OAuthClientFields
                  value={f}
                  onChange={input}
                  secret={
                    <>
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
                            onChange={(e) => input({ client_secret: e.target.value, clear_client_secret: false })}
                          />
                        )}
                      </Field>
                      {canPreserveExistingSecret && !f.client_secret && (
                        <label className="flex items-center gap-2 text-xs text-muted sm:col-span-2">
                          <input
                            type="checkbox"
                            checked={f.clear_client_secret}
                            onChange={(e) => input({ clear_client_secret: e.target.checked })}
                          />
                          Clear stored client secret (switch to public PKCE client)
                        </label>
                      )}
                    </>
                  }
                />
              </div>
            )}
          </div>
        )}
        {preview.stale ? <StaleServiceAlert onReload={reload} /> : <EditImpactAlert answer={preview.answer} checking={preview.checking} />}
        <Field label="Audit redaction">
          {(id) => (
            <Select id={id} value={f.audit_redaction_mode} onChange={(e) => input({ audit_redaction_mode: e.target.value as AuditRedactionMode })}>
              <option value="truncated_scrubbed">Truncated + scrubbed values</option>
              <option value="keys_only">Argument keys only</option>
            </Select>
          )}
        </Field>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={f.enabled} onChange={(e) => input({ enabled: e.target.checked })} />
          Enabled (disabled Services refuse all Agent calls)
        </label>
      </ActionForm>
    </section>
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

function rotationRequest(
  service: ServiceDto,
  kind: NonNullable<RotationKind>,
  f: typeof blankRotation,
): RotateCredentialRequest {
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
}

type RotateCredentialProps = {
  onClose: () => void;
  onRotated: (s: ServiceDto) => void;
  /** A rotation was cancelled, or refused because the Service is gone or its Vault locked. */
  onRefresh?: () => void;
};

export function RotateCredentialDialog({ service, ...props }: RotateCredentialProps & { service: ServiceDto | null }) {
  const kind = service && rotationKind(service);
  // Unmounted when closed, so that neither typed secrets nor a new CA key outlive the dialog.
  return kind && <RotateCredential key={service.id} service={service} kind={kind} {...props} />;
}

function RotateCredential({
  service,
  kind,
  onClose,
  onRotated,
  onRefresh,
}: RotateCredentialProps & { service: ServiceDto; kind: NonNullable<RotationKind> }) {
  const api = useApi();
  const [f, setF] = useState({
    ...blankRotation,
    header_name: service.static_header_name ?? (service.auth_mode === "static_header" ? "X-API-Key" : ""),
    url: service.upstream_url ?? "",
    allow_break_glass_checkout: service.allow_break_glass_checkout ?? false,
  });
  const [newKey, setNewKey] = useState<string | null>(null);

  const rotate = useDialogWrite(
    (signal) => api.rotateCredential(service.id, rotationRequest(service, kind, f), signal),
    {
      onDone: (r) => {
        onRotated(r.service);
        if (kind === "ssh_ca") setNewKey(r.ssh_ca_public_key ?? "");
        else onClose();
      },
      onAborted: onRefresh,
      onRefreshVaults: onRefresh,
    },
  );

  if (newKey !== null) {
    return (
      <Dialog open onClose={onClose} size="lg" title="New SSH CA generated" footer={<Button variant="primary" onClick={onClose}>Done</Button>}>
        <Alert tone="warning" className="mb-3">Replace the old CA key on every host — certificates from the previous CA are no longer issued.</Alert>
        <SshCaKeyPanel serviceId={service.id} initialKey={newKey || undefined} />
      </Dialog>
    );
  }

  const set = <K extends keyof typeof blankRotation>(k: K, v: (typeof blankRotation)[K]) => setF((s) => ({ ...s, [k]: v }));

  return (
    <Dialog open onClose={onClose} title={kind === "ssh_ca" ? "Regenerate SSH CA" : "Rotate Credential"} description={`${service.display_name} · encrypted at rest; the old value is discarded.`}>
      <ActionForm
        action={rotate}
        submit={<><RotateCcw className="h-4 w-4" /> {kind === "ssh_ca" ? "Regenerate CA" : "Rotate Credential"}</>}
        variant={kind === "ssh_ca" ? "warning" : "primary"}
        disabled={kind === "ssh_ca" && !f.confirm_ssh}
        onCancel={onClose}
      >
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
      </ActionForm>
    </Dialog>
  );
}
