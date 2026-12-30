import { useEffect, useId, useRef, useState } from "react";
import { ChevronDown, ChevronRight, RotateCcw } from "lucide-react";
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
  VaultDto,
} from "@/lib/types";
import { useDialogWrite } from "@/lib/useDialogWrite";
import { BreakGlassToggle } from "./AddService";
import { OAuthClientFields, patchOAuthClientInput } from "./OAuthClientFields";
import {
  AUDIT_REDACTION_LABEL,
  LEDGER_ROW,
  LEDGER_ROW_TOP,
  MCP_TRANSPORT_LABEL,
  SERVICE_KIND_LABEL,
  credentialState,
  credentialSubtitle,
  proxyPath,
  statusToneClass,
} from "./ServiceCard";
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
  vault?: VaultDto;
  vaultLabel?: string;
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
  vault,
  vaultLabel,
  onClose,
  onSaved,
  onReloaded,
  onRefresh,
}: EditServiceProps & { service: ServiceDto }) {
  const api = useApi();
  const nameId = useId();
  const urlId = useId();
  const transportId = useId();
  const hostsId = useId();
  const prefixId = useId();
  const redactionId = useId();
  const advancedPanelId = useId();
  const oauthPanelId = useId();
  const initialOAuth = service.oauth_client;
  const [advancedOpen, setAdvancedOpen] = useState(service.auth_mode === "oauth21" && !service.has_credential);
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

  const isMcp = service.service_kind === "mcp_remote";
  const agentPath = isHttp ? proxyPath(service) : isMcp ? service.mcp_endpoint_path : null;
  const cred = credentialState(service, vault ? !vault.unlocked : false);
  const credSub = credentialSubtitle(service);
  const transportChanged = isMcp && f.mcp_transport !== (service.mcp_transport ?? "auto");
  const redactionChanged = f.audit_redaction_mode !== service.audit_redaction_mode;
  const advancedChanged = hostsChanged || pathPrefixChanged || transportChanged || redactionChanged || oauthFieldsChanged;
  const advancedSummary = [
    isHttp && f.path_prefix.trim() ? `Path ${f.path_prefix.trim()}` : null,
    isHttp && nextHosts.length > 0 ? `${nextHosts.length} allowed ${nextHosts.length === 1 ? "host" : "hosts"}` : null,
    isMcp && f.mcp_transport !== "auto" ? MCP_TRANSPORT_LABEL[f.mcp_transport] : null,
    isOAuth && (hasStoredClient || oauthFieldsChanged) ? "Static OAuth client" : null,
    AUDIT_REDACTION_LABEL[f.audit_redaction_mode],
  ]
    .filter((part): part is string => Boolean(part))
    .join(" · ");

  return (
    <section aria-label={`Edit ${service.display_name}`} className="flex flex-col p-5 sm:p-6">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void save.run();
        }}
        className="flex flex-col gap-5"
      >
        {/* Mirrors ServiceCard header in place */}
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="min-w-0 flex-1">
            <label htmlFor={nameId} className="sr-only">
              Display name
            </label>
            <input
              id={nameId}
              autoFocus
              required
              value={f.display_name}
              onChange={(e) => input({ display_name: e.target.value })}
              className="w-full rounded-sm border border-border-strong bg-bg px-2.5 py-0.5 font-display text-[30px] font-normal leading-tight text-fg focus:border-accent focus:outline-none"
            />
            <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[13px] text-muted">
              {vaultLabel && (
                <>
                  <span>{vaultLabel}</span>
                  <span aria-hidden className="text-border-strong">·</span>
                </>
              )}
              <span>{SERVICE_KIND_LABEL[service.service_kind]}</span>
              <span aria-hidden className="text-border-strong">·</span>
              <code className="font-mono text-xs">
                {service.vault_slug}/{service.slug}
              </code>
            </div>
          </div>
          <div className="flex shrink-0 items-center justify-end gap-1.5 sm:mt-1">
            <Button type="button" size="sm" variant="ghost" onClick={close}>
              Cancel
            </Button>
            <Button type="submit" size="sm" variant="primary" loading={save.pending}>
              Save changes
            </Button>
          </div>
        </div>

        {save.error && <Alert tone="danger">{save.error}</Alert>}
        {preview.stale ? <StaleServiceAlert onReload={reload} /> : <EditImpactAlert answer={preview.answer} checking={preview.checking} />}

        {/* Core fields mirror ServiceCard rows in place */}
        <dl className="divide-y divide-border/70 border-t border-border/70 text-sm">
          {agentPath && (
            <div className={LEDGER_ROW_TOP}>
              <dt className="text-xs font-medium text-muted sm:pt-0.5">MAST endpoint</dt>
              <dd className="min-w-0">
                <code className="block truncate font-mono text-[13px] text-muted">
                  {agentPath}
                  {!isMcp && <span>&lt;path&gt;</span>}
                </code>
                <p className="mt-0.5 text-xs text-muted">
                  URL Agents call on MAST — fixed by vault/slug so Agent configs don&apos;t break.
                </p>
              </dd>
            </div>
          )}

          {service.service_kind === "ssh_target" && (
            <div className={LEDGER_ROW}>
              <dt className="text-xs font-medium text-muted">CA public key</dt>
              <dd className="text-[13px] text-muted">Ed25519 OpenSSH Certificate Authority</dd>
            </div>
          )}

          <div className={LEDGER_ROW_TOP}>
            <dt className="text-xs font-medium text-muted sm:pt-0.5">Credential</dt>
            <dd className="min-w-0" title={cred.title}>
              <div className="flex flex-wrap items-baseline gap-2">
                <span className={statusToneClass[cred.tone]}>{cred.text}</span>
                {service.credential_hint && (
                  <code className="font-mono text-xs text-muted">{service.credential_hint}</code>
                )}
              </div>
              {credSub && <p className="mt-0.5 text-xs text-muted">{credSub}</p>}
            </dd>
          </div>

          {hasUrl && (
            <div className={LEDGER_ROW_TOP}>
              <dt className="sm:pt-1.5">
                <label htmlFor={urlId} className="text-xs font-medium text-muted">
                  Upstream URL
                </label>
              </dt>
              <dd>
                <Input
                  id={urlId}
                  type="url"
                  required
                  className="h-8 font-mono text-[13px]"
                  value={f.upstream_url}
                  onChange={(e) => input({ upstream_url: e.target.value })}
                />
                <p className="mt-1 text-xs text-muted">The real API URL MAST forwards requests to.</p>
              </dd>
            </div>
          )}

          <div className={LEDGER_ROW_TOP}>
            <dt className="text-xs font-medium text-muted sm:pt-0.5">Status</dt>
            <dd>
              <label className="flex items-center gap-2 text-[13px] font-medium text-fg">
                <input type="checkbox" checked={f.enabled} onChange={(e) => input({ enabled: e.target.checked })} />
                Enabled
              </label>
              <p className="mt-0.5 text-xs text-muted">
                Turn off to pause Agent access without deleting this Service or its Credential.
              </p>
            </dd>
          </div>

          {/* Progressive disclosure for routing, OAuth client override, and audit logging */}
          <div className="py-3">
            <button
              type="button"
              aria-expanded={advancedOpen}
              aria-controls={advancedOpen ? advancedPanelId : undefined}
              onClick={() => setAdvancedOpen((open) => !open)}
              className="flex w-full items-center gap-2 rounded-sm py-1 text-left text-xs font-medium text-muted transition-colors hover:text-fg"
            >
              {advancedOpen ? (
                <ChevronDown className="h-3.5 w-3.5 shrink-0" aria-hidden />
              ) : (
                <ChevronRight className="h-3.5 w-3.5 shrink-0" aria-hidden />
              )}
              <span className="text-fg">Advanced</span>
              {!advancedOpen && (
                <span className="ml-auto flex min-w-0 items-center gap-2">
                  {advancedChanged && <Badge tone="ask">Unsaved changes</Badge>}
                  <span className="truncate font-normal text-muted">{advancedSummary}</span>
                </span>
              )}
            </button>

            {advancedOpen && (
              <dl id={advancedPanelId} className="mt-2 divide-y divide-border/60 border-t border-border/60">
                {isMcp && (
                  <div className={LEDGER_ROW_TOP}>
                    <dt className="sm:pt-1.5">
                      <label htmlFor={transportId} className="text-xs font-medium text-muted">
                        Transport
                      </label>
                    </dt>
                    <dd>
                      <Select
                        id={transportId}
                        className="h-8 text-[13px]"
                        value={f.mcp_transport}
                        onChange={(e) => input({ mcp_transport: e.target.value as McpTransport })}
                      >
                        <option value="auto">{MCP_TRANSPORT_LABEL.auto}</option>
                        <option value="streamable_http">{MCP_TRANSPORT_LABEL.streamable_http}</option>
                        <option value="legacy_sse">{MCP_TRANSPORT_LABEL.legacy_sse}</option>
                      </Select>
                      <p className="mt-1 text-xs text-muted">
                        How MAST connects to this MCP server. Leave on Auto-detect unless the server requires Legacy SSE.
                      </p>
                    </dd>
                  </div>
                )}

                {isHttp && (
                  <>
                    <div className={LEDGER_ROW_TOP}>
                      <dt className="sm:pt-1.5">
                        <label htmlFor={hostsId} className="text-xs font-medium text-muted">
                          Allowed hosts
                        </label>
                      </dt>
                      <dd>
                        <Input
                          id={hostsId}
                          className="h-8 font-mono text-[13px]"
                          placeholder="api.example.com, *.example.com"
                          value={f.allowed_hosts}
                          onChange={(e) => input({ allowed_hosts: e.target.value })}
                        />
                        <p className="mt-1 text-xs text-muted">
                          Optional. By default MAST only forwards to the host in Upstream URL. Add extra domains only if
                          this API spans multiple hosts (supports *.domain.tld).
                        </p>
                      </dd>
                    </div>
                    <div className={LEDGER_ROW_TOP}>
                      <dt className="sm:pt-1.5">
                        <label htmlFor={prefixId} className="text-xs font-medium text-muted">
                          Path prefix
                        </label>
                      </dt>
                      <dd>
                        <Input
                          id={prefixId}
                          className="h-8 font-mono text-[13px]"
                          placeholder="/api/v1"
                          value={f.path_prefix}
                          onChange={(e) => input({ path_prefix: e.target.value })}
                        />
                        <p className="mt-1 text-xs text-muted">
                          Optional. Only needed when multiple Services share the same domain and use different tokens
                          per path (e.g. /v1 vs /v2).
                        </p>
                      </dd>
                    </div>
                  </>
                )}

                {isOAuth && (
                  <div className={LEDGER_ROW_TOP}>
                    <dt className="text-xs font-medium text-muted sm:pt-2">OAuth client</dt>
                    <dd>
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
                          className="flex w-full items-center gap-2 px-3 py-2 text-left text-[13px] font-medium text-fg hover:bg-surface/60"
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
                    </dd>
                  </div>
                )}

                <div className={LEDGER_ROW_TOP}>
                  <dt className="sm:pt-1.5">
                    <label htmlFor={redactionId} className="text-xs font-medium text-muted">
                      Audit redaction
                    </label>
                  </dt>
                  <dd>
                    <Select
                      id={redactionId}
                      className="h-8 text-[13px]"
                      value={f.audit_redaction_mode}
                      onChange={(e) => input({ audit_redaction_mode: e.target.value as AuditRedactionMode })}
                    >
                      <option value="keys_only">{AUDIT_REDACTION_LABEL.keys_only} (safest)</option>
                      <option value="truncated_scrubbed">{AUDIT_REDACTION_LABEL.truncated_scrubbed}</option>
                    </Select>
                    <p className="mt-1 text-xs text-muted">
                      Controls how much of each Agent request is saved in the Audit log.
                    </p>
                  </dd>
                </div>
              </dl>
            )}
          </div>
        </dl>
      </form>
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
