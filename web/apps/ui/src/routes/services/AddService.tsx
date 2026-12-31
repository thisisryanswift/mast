import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { ChevronDown, ChevronLeft, ChevronRight, Globe, KeyRound, Plug, Terminal } from "lucide-react";
import { ActionForm } from "@/components/ActionForm";
import { NameSlugFields } from "@/components/NameSlugFields";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import { Input, Field, Textarea } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useApi } from "@/app/ApiContext";
import { splitList } from "@/lib/format";
import { cn } from "@/lib/cn";
import { useDialogWrite } from "@/lib/useDialogWrite";
import { vaultDisplayLabel } from "@/lib/vaults";
import type {
  AuditRedactionMode,
  CreateServiceRequest,
  McpTransport,
  ProxyConfigInput,
  ServiceDto,
  ServiceKind,
  VaultDto,
} from "@/lib/types";
import { OAuthClientFields, createOAuthClientInput } from "./OAuthClientFields";
import { SshCaKeyPanel } from "./SshCaKey";

type McpAuthChoice = "oauth_dcr" | "oauth_static" | "static_bearer" | "static_header";
type HttpAuthChoice = "static_bearer" | "static_header" | "http_basic" | "oauth21";

const MCP_AUTH_CHOICES: { value: McpAuthChoice; label: string }[] = [
  { value: "oauth_dcr", label: "OAuth 2.1 — Dynamic Client Registration (recommended)" },
  { value: "oauth_static", label: "OAuth 2.1 — pre-registered static client" },
  { value: "static_bearer", label: "Static Bearer token" },
  { value: "static_header", label: "Static header API key" },
];

const SERVICE_KINDS: { value: ServiceKind; label: string; hint: string; icon: typeof Plug }[] = [
  { value: "mcp_remote", label: "Remote MCP server", hint: "OAuth 2.1 or API token for an MCP server", icon: Plug },
  { value: "http_upstream", label: "API token / HTTP proxy", hint: "Bearer token, API key header, Basic auth, or OAuth", icon: Globe },
  { value: "ssh_target", label: "SSH target (CA)", hint: "Short-lived OpenSSH certificates for hosts", icon: Terminal },
  { value: "generic_secret", label: "Login / password", hint: "Username & password item", icon: KeyRound },
];

export const blankServiceForm = {
  service_kind: "mcp_remote" as ServiceKind,
  display_name: "",
  slug: "",
  upstream_url: "",
  mcp_transport: "auto" as McpTransport,
  audit_redaction_mode: "truncated_scrubbed" as AuditRedactionMode,
  // mcp_remote
  auth: "oauth_dcr" as McpAuthChoice,
  client_id: "",
  client_secret: "",
  scopes: "",
  authorize_url: "",
  token_url: "",
  issuer: "",
  token_auth_method: "post" as "post" | "basic",
  // static secrets (mcp_remote + http_upstream)
  header_name: "X-API-Key",
  secret: "",
  // http_upstream
  http_auth: "static_bearer" as HttpAuthChoice,
  header_prefix: "",
  cookie_name: "",
  placeholder: "",
  allowed_hosts: "",
  allowed_cidrs: "",
  path_prefix: "",
  cookie_value: "",
  basic_username: "",
  // generic_secret
  login_username: "",
  login_password: "",
  login_url: "",
  notes: "",
  allow_break_glass_checkout: false,
};
type ServiceForm = typeof blankServiceForm;

const CLEARED_SECRETS: Partial<ServiceForm> = {
  secret: "",
  client_secret: "",
  cookie_value: "",
  login_password: "",
  notes: "",
  allow_break_glass_checkout: false,
};

const opt = <K extends string>(k: K, v: string) => (v.trim() ? ({ [k]: v.trim() } as Record<K, string>) : {});

function proxyConfig(f: ServiceForm): ProxyConfigInput | undefined {
  const hosts = splitList(f.allowed_hosts);
  const cidrs = splitList(f.allowed_cidrs);
  const supportsCookieAndPlaceholder = f.http_auth === "static_header" || f.http_auth === "oauth21";
  const cfg: ProxyConfigInput = {
    ...(f.http_auth !== "http_basic" ? opt("header_prefix", f.header_prefix) : {}),
    ...(supportsCookieAndPlaceholder ? opt("cookie_name", f.cookie_name) : {}),
    ...(supportsCookieAndPlaceholder ? opt("placeholder", f.placeholder) : {}),
    ...opt("path_prefix", f.path_prefix),
    ...(hosts.length ? { allowed_hosts: hosts } : {}),
    ...(cidrs.length ? { allowed_cidrs: cidrs } : {}),
  };
  return Object.keys(cfg).length ? cfg : undefined;
}

/** Map the Add Service form to the contract body for each `service_kind`. */
export function buildCreateServiceRequest(f: ServiceForm): CreateServiceRequest {
  const common = {
    slug: f.slug,
    display_name: f.display_name.trim(),
    audit_redaction_mode: f.audit_redaction_mode,
  };
  switch (f.service_kind) {
    case "mcp_remote": {
      const base = { ...common, service_kind: "mcp_remote" as const, upstream_url: f.upstream_url.trim(), mcp_transport: f.mcp_transport };
      switch (f.auth) {
        case "oauth_dcr":
          return { ...base, auth_mode: "oauth21" };
        case "oauth_static":
          return { ...base, auth_mode: "oauth21", oauth_client: createOAuthClientInput(f) };
        case "static_bearer":
          return { ...base, auth_mode: "static_bearer", static_secret: { value: f.secret } };
        case "static_header":
          return { ...base, auth_mode: "static_header", static_secret: { header_name: f.header_name.trim(), value: f.secret } };
      }
      break;
    }
    case "http_upstream": {
      const cfg = proxyConfig(f);
      const base = {
        ...common,
        service_kind: "http_upstream" as const,
        upstream_url: f.upstream_url.trim(),
        ...(cfg ? { proxy_config: cfg } : {}),
      };
      // A separate cookie travels with the encrypted static secret only for `static_header`.
      const cookie = f.http_auth === "static_header" && f.cookie_name.trim() && f.cookie_value ? { cookie_value: f.cookie_value } : {};
      switch (f.http_auth) {
        case "static_bearer":
          return { ...base, auth_mode: "static_bearer", static_secret: { value: f.secret } };
        case "static_header":
          return { ...base, auth_mode: "static_header", static_secret: { header_name: f.header_name.trim(), value: f.secret, ...cookie } };
        case "oauth21":
          // Empty client ID → Dynamic Client Registration on Connect.
          return { ...base, auth_mode: "oauth21", ...(f.client_id.trim() ? { oauth_client: createOAuthClientInput(f) } : {}) };
        case "http_basic":
          return { ...base, auth_mode: "http_basic", generic_login: { username: f.basic_username.trim(), password: f.secret } };
      }
      break;
    }
    case "ssh_target":
      return {
        ...common,
        service_kind: "ssh_target",
        auth_mode: "ssh_ca",
        ...opt("upstream_url", f.upstream_url),
        generate_ssh_ca: true,
      };
    case "generic_secret":
      return {
        ...common,
        service_kind: "generic_secret",
        auth_mode: "http_basic",
        ...opt("upstream_url", f.login_url),
        generic_login: {
          username: f.login_username,
          password: f.login_password,
          ...opt("url", f.login_url),
          ...opt("notes", f.notes),
          allow_break_glass_checkout: f.allow_break_glass_checkout,
        },
      };
  }
  throw new Error(`unsupported service kind ${f.service_kind as string}`);
}

const isOAuth = (f: ServiceForm) =>
  (f.service_kind === "mcp_remote" && (f.auth === "oauth_dcr" || f.auth === "oauth_static")) ||
  (f.service_kind === "http_upstream" && f.http_auth === "oauth21");

/** Whether creating it encrypts anything. Only OAuth 2.1 that registers its own client does not. */
const storesCredential = (f: ServiceForm) =>
  !isOAuth(f) || (f.service_kind === "mcp_remote" ? f.auth === "oauth_static" : Boolean(f.client_id.trim()));

function hasAdvancedChanges(f: ServiceForm): boolean {
  switch (f.service_kind) {
    case "mcp_remote":
      return f.mcp_transport !== "auto" || f.audit_redaction_mode !== "truncated_scrubbed";
    case "http_upstream":
      return (
        f.audit_redaction_mode !== "truncated_scrubbed" ||
        Boolean(
          (f.http_auth !== "http_basic" && f.header_prefix.trim()) ||
            ((f.http_auth === "static_header" || f.http_auth === "oauth21") &&
              (f.cookie_name.trim() || f.placeholder.trim())) ||
            (f.http_auth === "static_header" && f.cookie_value) ||
            f.path_prefix.trim() ||
            f.allowed_hosts.trim() ||
            f.allowed_cidrs.trim(),
        )
      );
    case "ssh_target":
      return f.audit_redaction_mode !== "truncated_scrubbed";
    case "generic_secret":
      return Boolean(f.notes.trim() || f.allow_break_glass_checkout);
  }
}

type AddServiceProps = {
  /** Editable Vaults to choose from. A single one is the fixed target. */
  vaults: VaultDto[];
  onClose: () => void;
  onCreated: (s: ServiceDto, opts?: { connectOAuth: boolean }) => void;
  /** A create was cancelled, or refused because the Vault is gone or locked. */
  onRefresh?: () => void;
};

/** Inline Service creator rendered inside the right detail pane (matching EditServicePane and Grants). */
export function AddServicePane({ vaults, onClose, onCreated, onRefresh }: AddServiceProps) {
  const api = useApi();
  const sectionRef = useRef<HTMLElement>(null);
  // A draft is for one Vault, and never moves to another one by itself.
  const [bound, setBound] = useState(() => vaults.find((v) => v.unlocked) ?? vaults[0]);
  const targetVault = vaults.find((v) => v.id === bound?.id);
  const vaultLost = !targetVault;
  const boundLabel = bound && vaultDisplayLabel(targetVault ?? bound, vaults);
  const [f, setF] = useState(blankServiceForm);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [createdSsh, setCreatedSsh] = useState<{ service: ServiceDto; key?: string } | null>(null);

  const create = useDialogWrite(
    async (signal) => {
      if (!targetVault) throw new Error("The selected Vault is no longer available.");
      return api.createService(targetVault.id, buildCreateServiceRequest(f), signal);
    },
    {
      onDone: (r) => {
        onCreated(r.service, { connectOAuth: r.service.auth_mode === "oauth21" });
        if (r.service.service_kind !== "ssh_target") return onClose();
        setF(blankServiceForm);
        setCreatedSsh({ service: r.service, key: r.ssh_ca_public_key });
      },
      onAborted: onRefresh,
      onRefreshVaults: onRefresh,
    },
  );

  // Nothing secret waits for a Vault that cannot take it, unless that is what a refused create
  // just found out: then the form stays as it was submitted.
  const unavailable = vaultLost || !targetVault.unlocked;
  const refused = create.error !== null;
  useEffect(() => {
    if (unavailable && !refused) setF((s) => ({ ...s, ...CLEARED_SECRETS }));
  }, [unavailable, refused]);

  const set = <K extends keyof ServiceForm>(k: K, v: ServiceForm[K]) => setF((s) => ({ ...s, [k]: v }));
  const change = (fields: Partial<ServiceForm>) => setF((s) => ({ ...s, ...fields }));

  const selectVault = (id: string) => {
    create.cancel();
    setBound(vaults.find((v) => v.id === id));
    // Switching Vault boundary drops any sensitive fields typed for the previous Vault.
    change(CLEARED_SECRETS);
  };

  const selectKind = (nextKind: ServiceKind) => {
    if (nextKind === f.service_kind) return;
    change({
      service_kind: nextKind,
      ...CLEARED_SECRETS,
      // A Login has no such option to show.
      ...(nextKind === "generic_secret" ? { audit_redaction_mode: blankServiceForm.audit_redaction_mode } : {}),
    });
  };

  /** Arrow keys choose among the kinds, as in any radio group. */
  const onKindKey = (e: KeyboardEvent<HTMLElement>) => {
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    const index = SERVICE_KINDS.findIndex((k) => k.value === f.service_kind);
    const next = (index + step + SERVICE_KINDS.length) % SERVICE_KINDS.length;
    selectKind(SERVICE_KINDS[next]!.value);
    e.currentTarget.querySelectorAll<HTMLElement>('[role="radio"]')[next]?.focus();
  };

  const selectMcpAuth = (nextAuth: McpAuthChoice) => change({ auth: nextAuth, ...CLEARED_SECRETS });

  const selectHttpAuth = (nextAuth: HttpAuthChoice) =>
    change({
      http_auth: nextAuth,
      ...CLEARED_SECRETS,
      ...(nextAuth !== "static_header" && nextAuth !== "oauth21" ? { cookie_name: "", placeholder: "" } : {}),
    });

  const close = () => {
    create.cancel();
    onClose();
  };
  const closeRef = useRef(close);
  closeRef.current = close;
  useEffect(() => {
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key !== "Escape" || document.querySelector('[role="dialog"]')) return;
      const target = e.target;
      if (
        target instanceof Node &&
        target !== document.body &&
        target !== document.documentElement &&
        !sectionRef.current?.contains(target)
      ) {
        return;
      }
      e.stopPropagation();
      closeRef.current();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  const kind = f.service_kind;
  const isHttp = kind === "http_upstream";
  const httpAuth = f.http_auth;
  const lockedOut = Boolean(targetVault && !targetVault.unlocked && storesCredential(f));

  if (createdSsh) {
    return (
      <section
        ref={sectionRef}
        aria-label={`SSH CA ready for ${createdSsh.service.display_name}`}
        className="flex flex-col gap-5 p-5 sm:p-6"
      >
        <div className="min-w-0">
          <h2 className="font-display text-[30px] font-normal leading-tight text-fg">
            SSH CA ready for {createdSsh.service.display_name}
          </h2>
          <p className="mt-1 text-[13px] text-muted">
            MAST generated an Ed25519 OpenSSH Certificate Authority. Trust it on your hosts.
          </p>
        </div>
        <div className="border-t border-border/70 pt-5">
          <SshCaKeyPanel serviceId={createdSsh.service.id} initialKey={createdSsh.key} />
        </div>
        <div className="flex justify-end border-t border-border/70 pt-4">
          <Button variant="primary" className="min-h-11 sm:min-h-0" onClick={onClose}>
            Done
          </Button>
        </div>
      </section>
    );
  }

  const advancedModified = hasAdvancedChanges(f);
  const advancedSummary =
    kind === "mcp_remote"
      ? "Transport, audit redaction"
      : isHttp
        ? "Audit redaction, headers, cookies, placeholder, path prefix, allowed hosts, SSRF allowlist"
        : kind === "ssh_target"
          ? "Audit redaction"
          : "Notes, break-glass checkout";

  const showVaultPicker = vaults.length > 1 && !vaultLost;

  return (
    <section ref={sectionRef} aria-label="Add Service" className="flex flex-col gap-5 p-5 sm:p-6">
      <button
        type="button"
        onClick={close}
        className="-my-2 inline-flex min-h-11 w-fit items-center gap-1 text-xs font-medium text-muted hover:text-fg lg:hidden"
      >
        <ChevronLeft className="h-3.5 w-3.5" aria-hidden /> All Services
      </button>

      <div className="min-w-0">
        <h2 className="font-display text-[30px] font-normal leading-tight text-fg">Add Service</h2>
        <p className="mt-1 text-[13px] text-muted">
          {vaultLost
            ? `Draft target Vault${boundLabel ? ` “${boundLabel}”` : ""} is no longer editable.`
            : showVaultPicker
              ? "Choose a Service kind and target Vault to store and broker its Credential."
              : `Register a Service and Credential inside ${boundLabel}.`}
        </p>
      </div>

      <div className="border-t border-border/70 pt-5">
        <ActionForm
          action={create}
          submit={isOAuth(f) ? "Save & Connect OAuth 2.1" : "Add Service"}
          disabled={vaultLost || lockedOut}
          onCancel={close}
          className="grid sm:grid-cols-2"
        >
          {vaultLost && (
            <Alert tone="danger" title="Target Vault unavailable" className="sm:col-span-2">
              You can no longer add Services to {boundLabel ? `“${boundLabel}”` : "the selected Vault"}, and nothing is
              saved to a different Vault instead. Cancel to start over.
            </Alert>
          )}

        <fieldset disabled={vaultLost} className="contents">
        <fieldset className="sm:col-span-2">
          <legend className="mb-1.5 text-xs font-medium text-muted">What are you adding?</legend>
          <div role="radiogroup" aria-label="Service kind" onKeyDown={onKindKey} className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {SERVICE_KINDS.map(({ value, label, hint, icon: Icon }) => (
              <button
                key={value}
                type="button"
                role="radio"
                aria-checked={kind === value}
                tabIndex={kind === value ? 0 : -1}
                onClick={() => selectKind(value)}
                className={cn(
                  "flex min-w-0 flex-col items-start gap-1 rounded-sm border px-3 py-2 text-left text-sm transition-colors",
                  kind === value ? "border-accent bg-accent/10 text-fg" : "border-border text-muted hover:border-border-strong",
                )}
              >
                <span className="flex items-center gap-1.5 font-medium text-fg">
                  <Icon className="h-4 w-4 shrink-0" aria-hidden />
                  <span>{label}</span>
                </span>
                <span className="text-xs leading-snug text-muted">{hint}</span>
              </button>
            ))}
          </div>
        </fieldset>

        {showVaultPicker && targetVault && (
          <Field label="Vault" className="sm:col-span-2">
            {(id) => (
              <Select id={id} value={targetVault.id} onChange={(e) => selectVault(e.target.value)}>
                {vaults.map((v) => (
                  <option key={v.id} value={v.id}>
                    {vaultDisplayLabel(v, vaults)}
                    {v.unlocked ? "" : " (locked)"}
                  </option>
                ))}
              </Select>
            )}
          </Field>
        )}

        {targetVault && !targetVault.unlocked && (
          <Alert tone="warning" className="sm:col-span-2">
            <p>
              Vault “{boundLabel}” is locked.{" "}
              {lockedOut
                ? "Unlock it on the Vaults page in another tab, then recheck it here to store encrypted Credentials."
                : "You can save this Service now, but have to unlock the Vault before connecting OAuth 2.1."}
            </p>
            {onRefresh && (
              <Button size="sm" className="mt-2" onClick={onRefresh}>
                Recheck Vault
              </Button>
            )}
          </Alert>
        )}

        <NameSlugFields
          value={f}
          onChange={change}
          slugHint={
            targetVault
              ? kind === "mcp_remote"
                ? `/mcp/${targetVault.slug}/${f.slug || "<service>"}`
                : isHttp
                  ? `/proxy/${targetVault.slug}/${f.slug || "<service>"}/…`
                  : undefined
              : undefined
          }
        />

        {kind === "mcp_remote" && (
          <>
            <Field label="Upstream MCP URL" className="sm:col-span-2">
              {(id) => <Input id={id} type="url" required placeholder="https://mcp.example.com/mcp" value={f.upstream_url} onChange={(e) => set("upstream_url", e.target.value)} />}
            </Field>
            <Field label="Authentication" className="sm:col-span-2">
              {(id) => (
                <Select id={id} value={f.auth} onChange={(e) => selectMcpAuth(e.target.value as McpAuthChoice)}>
                  {MCP_AUTH_CHOICES.map((c) => (
                    <option key={c.value} value={c.value}>{c.label}</option>
                  ))}
                </Select>
              )}
            </Field>
            {f.auth === "oauth_dcr" && (
              <Alert tone="info" className="sm:col-span-2">
                MAST discovers the authorization server (RFC 9728 / 8414) and registers itself via DCR. You’ll connect OAuth 2.1 right after saving.
              </Alert>
            )}
            {f.auth === "oauth_static" && <OAuthClientFields value={f} onChange={change} clientIdRequired />}
            {f.auth === "static_header" && (
              <Field label="Header name">{(id) => <Input id={id} required className="font-mono" value={f.header_name} onChange={(e) => set("header_name", e.target.value)} />}</Field>
            )}
            {(f.auth === "static_bearer" || f.auth === "static_header") && (
              <Field
                label={f.auth === "static_bearer" ? "Bearer token" : "Header value"}
                hint="Encrypted at rest; never shown again."
                className={f.auth === "static_bearer" ? "sm:col-span-2" : undefined}
              >
                {(id) => <Input id={id} type="password" autoComplete="off" required value={f.secret} onChange={(e) => set("secret", e.target.value)} />}
              </Field>
            )}
          </>
        )}

        {isHttp && (
          <>
            <Field label="Upstream base URL" className="sm:col-span-2">
              {(id) => <Input id={id} type="url" required placeholder="https://api.example.com" value={f.upstream_url} onChange={(e) => set("upstream_url", e.target.value)} />}
            </Field>
            <Field label="Credential injection" className="sm:col-span-2">
              {(id) => (
                <Select id={id} value={httpAuth} onChange={(e) => selectHttpAuth(e.target.value as HttpAuthChoice)}>
                  <option value="static_bearer">Authorization: Bearer &lt;secret&gt;</option>
                  <option value="static_header">Custom header / cookie / placeholder</option>
                  <option value="http_basic">HTTP Basic (username + password)</option>
                  <option value="oauth21">OAuth 2.1 (auto-refreshing access token)</option>
                </Select>
              )}
            </Field>
            {httpAuth === "static_header" && (
              <Field label="Header name">{(id) => <Input id={id} required className="font-mono" value={f.header_name} onChange={(e) => set("header_name", e.target.value)} />}</Field>
            )}
            {httpAuth === "http_basic" && (
              <Field label="Basic username">{(id) => <Input id={id} required autoComplete="off" value={f.basic_username} onChange={(e) => set("basic_username", e.target.value)} />}</Field>
            )}
            {httpAuth === "oauth21" ? (
              <>
                <Alert tone="info" className="sm:col-span-2">
                  Leave Client ID empty to use Dynamic Client Registration. You’ll connect OAuth 2.1 right after saving; MAST refreshes
                  the access token before injecting it.
                </Alert>
                <OAuthClientFields value={f} onChange={change} clientIdLabel="Client ID (optional)" />
              </>
            ) : (
              <Field
                label={httpAuth === "http_basic" ? "Basic password" : httpAuth === "static_bearer" ? "Bearer token" : "Secret value"}
                hint="Encrypted at rest; never shown again."
                className={httpAuth === "static_bearer" ? "sm:col-span-2" : undefined}
              >
                {(id) => <Input id={id} type="password" autoComplete="off" required value={f.secret} onChange={(e) => set("secret", e.target.value)} />}
              </Field>
            )}
          </>
        )}

        {kind === "ssh_target" && (
          <>
            <Field label="Target host (optional)" hint="Informational, e.g. ssh://deploy.example.com:22" className="sm:col-span-2">
              {(id) => <Input id={id} placeholder="ssh://host.example.com:22" value={f.upstream_url} onChange={(e) => set("upstream_url", e.target.value)} />}
            </Field>
            <Alert tone="info" className="sm:col-span-2" title="Built-in OpenSSH Certificate Authority">
              MAST generates an Ed25519 CA key (encrypted in this Vault) and mints 5–15 minute user certificates for
              granted Agents. You’ll get the <code className="font-mono">TrustedUserCAKeys</code> public key next.
            </Alert>
          </>
        )}

        {kind === "generic_secret" && (
          <>
            <Field label="Username">{(id) => <Input id={id} required autoComplete="off" value={f.login_username} onChange={(e) => set("login_username", e.target.value)} />}</Field>
            <Field label="Password" hint="Encrypted at rest; never shown again.">
              {(id) => <Input id={id} type="password" autoComplete="new-password" required value={f.login_password} onChange={(e) => set("login_password", e.target.value)} />}
            </Field>
            <Field label="Website URL (optional)" className="sm:col-span-2">
              {(id) => <Input id={id} type="url" placeholder="https://app.example.com/login" value={f.login_url} onChange={(e) => set("login_url", e.target.value)} />}
            </Field>
          </>
        )}

        {/* Progressive disclosure for power-user options */}
        <div className="rounded-sm border border-border bg-bg/50 sm:col-span-2">
          <button
            type="button"
            aria-expanded={advancedOpen}
            onClick={() => setAdvancedOpen((v) => !v)}
            className="flex w-full items-center gap-2 px-3 py-2.5 text-left text-sm transition-colors hover:bg-surface-2/60"
          >
            {advancedOpen ? (
              <ChevronDown className="h-4 w-4 shrink-0 text-muted" aria-hidden />
            ) : (
              <ChevronRight className="h-4 w-4 shrink-0 text-muted" aria-hidden />
            )}
            <span className="font-medium text-fg">Advanced options</span>
            {!advancedOpen && (
              <span className="min-w-0 flex-1 truncate text-xs text-muted">{advancedSummary}</span>
            )}
            {advancedModified && <Badge tone="ask">Customized</Badge>}
          </button>
          {advancedOpen && (
            <div className="grid gap-4 border-t border-border p-3 sm:grid-cols-2">
              {kind === "mcp_remote" && (
                <Field label="Transport">
                  {(id) => (
                    <Select id={id} value={f.mcp_transport} onChange={(e) => set("mcp_transport", e.target.value as McpTransport)}>
                      <option value="auto">Auto-detect</option>
                      <option value="streamable_http">Streamable HTTP</option>
                      <option value="legacy_sse">Legacy SSE</option>
                    </Select>
                  )}
                </Field>
              )}

              {kind !== "generic_secret" && (
                <Field label="Audit redaction" className={kind === "mcp_remote" ? undefined : "sm:col-span-2"}>
                  {(id) => (
                    <Select id={id} value={f.audit_redaction_mode} onChange={(e) => set("audit_redaction_mode", e.target.value as AuditRedactionMode)}>
                      <option value="truncated_scrubbed">Truncated + scrubbed values</option>
                      <option value="keys_only">Argument keys only</option>
                    </Select>
                  )}
                </Field>
              )}

              {isHttp && (
                <>
                  {httpAuth !== "http_basic" && (
                    <Field label="Value prefix (optional)" hint='e.g. "Token " → "Token <secret>"'>
                      {(id) => <Input id={id} className="font-mono" value={f.header_prefix} onChange={(e) => set("header_prefix", e.target.value)} />}
                    </Field>
                  )}
                  {(httpAuth === "static_header" || httpAuth === "oauth21") && (
                    <>
                      <Field label="Cookie name (optional)" hint="Inject as a cookie instead of a header">
                        {(id) => <Input id={id} className="font-mono" value={f.cookie_name} onChange={(e) => set("cookie_name", e.target.value)} />}
                      </Field>
                      <Field label="Placeholder (optional)" hint="Agent sends this literal; MAST substitutes the secret">
                        {(id) => <Input id={id} className="font-mono" placeholder="{{MAST_SECRET}}" value={f.placeholder} onChange={(e) => set("placeholder", e.target.value)} />}
                      </Field>
                    </>
                  )}
                  {httpAuth === "static_header" && (
                    <Field label="Separate cookie value (optional)" hint="Injected as the cookie above while the secret fills the placeholder. Encrypted at rest.">
                      {(id) => (
                        <Input id={id} type="password" autoComplete="off" disabled={!f.cookie_name.trim()} value={f.cookie_value} onChange={(e) => set("cookie_value", e.target.value)} />
                      )}
                    </Field>
                  )}
                  <Field label="Path prefix (optional)" hint="e.g. /v1/read — longest prefix wins when Services share a host">
                    {(id) => <Input id={id} className="font-mono" placeholder="/v1/read" value={f.path_prefix} onChange={(e) => set("path_prefix", e.target.value)} />}
                  </Field>
                  <Field label="Allowed hosts (optional)" hint="Comma-separated hosts or *.domain.tld wildcards">
                    {(id) => <Input id={id} className="font-mono" placeholder="slack.com, *.slack.com" value={f.allowed_hosts} onChange={(e) => set("allowed_hosts", e.target.value)} />}
                  </Field>
                  <Field
                    label="SSRF egress allowlist (optional)"
                    hint="Private/loopback/metadata IPs are blocked by default. List CIDRs to explicitly allow, e.g. 192.0.2.0/24."
                    className="sm:col-span-2"
                  >
                    {(id) => <Input id={id} className="font-mono" placeholder="192.0.2.0/24, 2001:db8::/32" value={f.allowed_cidrs} onChange={(e) => set("allowed_cidrs", e.target.value)} />}
                  </Field>
                </>
              )}

              {kind === "generic_secret" && (
                <>
                  <Field label="Notes (optional)" className="sm:col-span-2">
                    {(id) => <Textarea id={id} className="font-sans text-sm" value={f.notes} onChange={(e) => set("notes", e.target.value)} />}
                  </Field>
                  <BreakGlassToggle checked={f.allow_break_glass_checkout} onChange={(v) => set("allow_break_glass_checkout", v)} />
                </>
              )}
            </div>
          )}
        </div>
        </fieldset>
      </ActionForm>
      </div>
    </section>
  );
}

/** Explicit opt-in for raw secret checkout; OFF by default. */
export function BreakGlassToggle({ checked, onChange }: { checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="flex flex-col gap-2 rounded-sm border border-border p-3 sm:col-span-2">
      <label className="flex items-start gap-2 text-sm">
        <input type="checkbox" className="mt-0.5" checked={checked} onChange={(e) => onChange(e.target.checked)} />
        <span>
          <span className="font-medium">Allow break-glass checkout</span>
          <span className="block text-xs text-muted">
            Lets a granted Agent retrieve the raw password via <code className="font-mono">secret:checkout</code>, still subject
            to policy and a JIT Approval Request. Leave off unless injection can’t work.
          </span>
        </span>
      </label>
      {checked && <Alert tone="warning">Raw secrets leave MAST when checked out. Prefer header/Basic injection.</Alert>}
    </div>
  );
}
