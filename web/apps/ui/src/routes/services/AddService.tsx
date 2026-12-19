import { useState, type FormEvent } from "react";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import { Input, Field } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useApi } from "@/app/ApiContext";
import { errorMessage } from "@/lib/api";
import { slugify } from "@/lib/format";
import type { AuditRedactionMode, CreateServiceRequest, McpTransport, ServiceDto, VaultDto } from "@/lib/types";

type AuthChoice = "oauth_dcr" | "oauth_static" | "static_bearer" | "static_header";

const AUTH_CHOICES: { value: AuthChoice; label: string }[] = [
  { value: "oauth_dcr", label: "OAuth 2.1 — Dynamic Client Registration (recommended)" },
  { value: "oauth_static", label: "OAuth 2.1 — pre-registered static client" },
  { value: "static_bearer", label: "Static Bearer token" },
  { value: "static_header", label: "Static header API key" },
];

const blank = {
  display_name: "",
  slug: "",
  upstream_url: "",
  mcp_transport: "auto" as McpTransport,
  audit_redaction_mode: "truncated_scrubbed" as AuditRedactionMode,
  auth: "oauth_dcr" as AuthChoice,
  client_id: "",
  client_secret: "",
  scopes: "",
  authorize_url: "",
  token_url: "",
  header_name: "X-API-Key",
  secret: "",
};

export function buildCreateServiceRequest(f: typeof blank): CreateServiceRequest {
  const base = {
    slug: f.slug,
    display_name: f.display_name.trim(),
    service_kind: "mcp_remote" as const,
    upstream_url: f.upstream_url.trim(),
    mcp_transport: f.mcp_transport,
    audit_redaction_mode: f.audit_redaction_mode,
  };
  switch (f.auth) {
    case "oauth_dcr":
      return { ...base, auth_mode: "oauth21" };
    case "oauth_static": {
      const scopes = f.scopes.split(/[\s,]+/).filter(Boolean);
      return {
        ...base,
        auth_mode: "oauth21",
        oauth_client: {
          client_id: f.client_id.trim(),
          ...(f.client_secret ? { client_secret: f.client_secret } : {}),
          ...(scopes.length ? { scopes } : {}),
          ...(f.authorize_url.trim() ? { authorize_url: f.authorize_url.trim() } : {}),
          ...(f.token_url.trim() ? { token_url: f.token_url.trim() } : {}),
        },
      };
    }
    case "static_bearer":
      return { ...base, auth_mode: "static_bearer", static_secret: { value: f.secret } };
    case "static_header":
      return { ...base, auth_mode: "static_header", static_secret: { header_name: f.header_name.trim(), value: f.secret } };
  }
}

export function AddServiceDialog({
  open,
  vault,
  onClose,
  onCreated,
}: {
  open: boolean;
  vault: VaultDto;
  onClose: () => void;
  onCreated: (s: ServiceDto) => void;
}) {
  const api = useApi();
  const [f, setF] = useState(blank);
  const [slugTouched, setSlugTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const set = <K extends keyof typeof blank>(k: K, v: (typeof blank)[K]) => setF((s) => ({ ...s, [k]: v }));

  const close = () => {
    setF(blank); // drops any typed secret
    setSlugTouched(false);
    setError(null);
    onClose();
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api.createService(vault.id, buildCreateServiceRequest(f));
      onCreated(r.service);
      close();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onClose={close} size="lg" title="Add Service" description={`Register a remote MCP server inside ${vault.display_name}.`}>
      <form onSubmit={submit} className="grid gap-4 sm:grid-cols-2">
        {error && <Alert tone="danger" className="sm:col-span-2">{error}</Alert>}
        <Field label="Display name">
          {(id) => (
            <Input id={id} required value={f.display_name} onChange={(e) => setF((s) => ({ ...s, display_name: e.target.value, slug: slugTouched ? s.slug : slugify(e.target.value) }))} />
          )}
        </Field>
        <Field label="Slug" hint={`/mcp/${vault.slug}/${f.slug || "<service>"}`}>
          {(id) => (
            <Input id={id} className="font-mono" required pattern="[a-z0-9][a-z0-9-]{0,62}" value={f.slug} onChange={(e) => { setSlugTouched(true); set("slug", e.target.value); }} />
          )}
        </Field>
        <Field label="Upstream MCP URL" className="sm:col-span-2">
          {(id) => <Input id={id} type="url" required placeholder="https://mcp.example.com/mcp" value={f.upstream_url} onChange={(e) => set("upstream_url", e.target.value)} />}
        </Field>
        <Field label="Transport">
          {(id) => (
            <Select id={id} value={f.mcp_transport} onChange={(e) => set("mcp_transport", e.target.value as McpTransport)}>
              <option value="auto">Auto-detect</option>
              <option value="streamable_http">Streamable HTTP</option>
              <option value="legacy_sse">Legacy SSE</option>
            </Select>
          )}
        </Field>
        <Field label="Audit redaction">
          {(id) => (
            <Select id={id} value={f.audit_redaction_mode} onChange={(e) => set("audit_redaction_mode", e.target.value as AuditRedactionMode)}>
              <option value="truncated_scrubbed">Truncated + scrubbed values</option>
              <option value="keys_only">Argument keys only</option>
            </Select>
          )}
        </Field>
        <Field label="Authentication" className="sm:col-span-2">
          {(id) => (
            <Select id={id} value={f.auth} onChange={(e) => set("auth", e.target.value as AuthChoice)}>
              {AUTH_CHOICES.map((c) => (
                <option key={c.value} value={c.value}>{c.label}</option>
              ))}
            </Select>
          )}
        </Field>

        {f.auth === "oauth_dcr" && (
          <Alert tone="info" className="sm:col-span-2">
            MAST discovers the authorization server (RFC 9728 / 8414) and registers itself via DCR. Click <b>Connect OAuth 2.1</b> after saving.
          </Alert>
        )}
        {f.auth === "oauth_static" && (
          <>
            <Field label="Client ID">{(id) => <Input id={id} required value={f.client_id} onChange={(e) => set("client_id", e.target.value)} />}</Field>
            <Field label="Client secret (optional)">
              {(id) => <Input id={id} type="password" autoComplete="off" value={f.client_secret} onChange={(e) => set("client_secret", e.target.value)} />}
            </Field>
            <Field label="Scopes" hint="Space or comma separated">{(id) => <Input id={id} value={f.scopes} onChange={(e) => set("scopes", e.target.value)} />}</Field>
            <div />
            <Field label="Authorize URL (optional)">{(id) => <Input id={id} type="url" value={f.authorize_url} onChange={(e) => set("authorize_url", e.target.value)} />}</Field>
            <Field label="Token URL (optional)">{(id) => <Input id={id} type="url" value={f.token_url} onChange={(e) => set("token_url", e.target.value)} />}</Field>
          </>
        )}
        {f.auth === "static_header" && (
          <Field label="Header name">{(id) => <Input id={id} required className="font-mono" value={f.header_name} onChange={(e) => set("header_name", e.target.value)} />}</Field>
        )}
        {(f.auth === "static_bearer" || f.auth === "static_header") && (
          <Field label={f.auth === "static_bearer" ? "Bearer token" : "Header value"} hint="Encrypted at rest; never shown again.">
            {(id) => <Input id={id} type="password" autoComplete="off" required value={f.secret} onChange={(e) => set("secret", e.target.value)} />}
          </Field>
        )}

        <div className="flex justify-end gap-2 sm:col-span-2">
          <Button variant="ghost" onClick={close}>Cancel</Button>
          <Button type="submit" variant="primary" loading={busy}>Add Service</Button>
        </div>
      </form>
    </Dialog>
  );
}
