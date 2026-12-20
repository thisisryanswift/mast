import { useEffect, useState, type FormEvent } from "react";
import { RotateCcw } from "lucide-react";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import { Field, Input, Textarea } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useApi } from "@/app/ApiContext";
import { errorMessage } from "@/lib/api";
import type {
  AuditRedactionMode,
  McpTransport,
  PatchServiceRequest,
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

export function EditServiceDialog({
  service,
  onClose,
  onSaved,
}: {
  service: ServiceDto | null;
  onClose: () => void;
  onSaved: (s: ServiceDto) => void;
}) {
  const api = useApi();
  const [f, setF] = useState({
    display_name: "",
    upstream_url: "",
    mcp_transport: "auto" as McpTransport,
    audit_redaction_mode: "truncated_scrubbed" as AuditRedactionMode,
    enabled: true,
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!service) return;
    setF({
      display_name: service.display_name,
      upstream_url: service.upstream_url ?? "",
      mcp_transport: service.mcp_transport ?? "auto",
      audit_redaction_mode: service.audit_redaction_mode,
      enabled: service.enabled,
    });
    setError(null);
  }, [service]);

  if (!service) return null;
  const urlChanged = (service.upstream_url ?? "") !== f.upstream_url.trim();
  const hasUrl = service.service_kind === "mcp_remote" || service.service_kind === "http_upstream";

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const b: PatchServiceRequest = {};
    if (f.display_name.trim() !== service.display_name) b.display_name = f.display_name.trim();
    if (hasUrl && urlChanged) b.upstream_url = f.upstream_url.trim();
    if (service.service_kind === "mcp_remote" && f.mcp_transport !== service.mcp_transport) b.mcp_transport = f.mcp_transport;
    if (f.audit_redaction_mode !== service.audit_redaction_mode) b.audit_redaction_mode = f.audit_redaction_mode;
    if (f.enabled !== service.enabled) b.enabled = f.enabled;
    if (Object.keys(b).length === 0) return onClose();
    setBusy(true);
    setError(null);
    try {
      onSaved((await api.patchService(service.id, b)).service);
      onClose();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onClose={onClose} title={`Edit ${service.display_name}`} description={<code className="font-mono">{service.vault_slug}/{service.slug}</code>}>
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
        {hasUrl && urlChanged && service.has_credential && (
          <Alert tone="warning" title="Changing the upstream URL invalidates the stored Credential">
            Credentials are bound to their origin. You’ll need to {service.auth_mode === "oauth21" ? "reconnect OAuth 2.1" : "rotate the Credential"} after saving.
          </Alert>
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
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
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
