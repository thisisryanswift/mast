import { useEffect, useId, useState, type FormEvent } from "react";
import { BellRing, Pencil, Plus, Send, Trash2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Input, Field } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Alert } from "@/components/ui/alert";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { LoadError, LoadingSkeleton } from "@/components/Loaded";
import { EmptyState } from "@/components/PageHeader";
import { useApi } from "@/app/ApiContext";
import { useOptionalAuth } from "@/app/AuthContext";
import { useResource } from "@/lib/hooks";
import { useDialogWrite } from "@/lib/useDialogWrite";
import { errorMessage } from "@/lib/api";
import type { ChannelKind, NotificationChannelDto, PatchChannelRequest } from "@/lib/types";

type ConfigField = {
  key: string;
  label: string;
  type?: "password" | "url" | "text";
  placeholder?: string;
  optional?: boolean;
  secret?: boolean;
};

const KIND_LABEL: Record<ChannelKind, string> = {
  ntfy: "ntfy",
  matrix: "Matrix",
  slack: "Slack",
  webhook: "Webhook",
};

export const CHANNEL_FIELDS: Record<ChannelKind, ConfigField[]> = {
  ntfy: [
    { key: "server_url", label: "Server URL", type: "url", placeholder: "https://ntfy.sh" },
    { key: "topic", label: "Topic", placeholder: "mast-approvals-<random>" },
    { key: "access_token", label: "Access token", type: "password", optional: true, secret: true },
  ],
  matrix: [
    { key: "homeserver_url", label: "Homeserver URL", type: "url", placeholder: "https://matrix.example.org" },
    { key: "room_id", label: "Room ID", placeholder: "!abc123:example.org" },
    { key: "access_token", label: "Access token", type: "password", secret: true },
  ],
  slack: [
    {
      key: "webhook_url",
      label: "Incoming webhook URL",
      type: "password",
      placeholder: "https://hooks.slack.com/services/…",
      secret: true,
    },
  ],
  webhook: [
    { key: "url", label: "URL", type: "url", placeholder: "https://example.com/mast-hook" },
    { key: "hmac_secret", label: "HMAC signing secret", type: "password", optional: true, secret: true },
  ],
};

function parseCidrInput(raw: string): string[] {
  return raw
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function sameStringList(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

function initialConfigStrings(c: NotificationChannelDto): Record<string, string> {
  const src = c.config ?? {};
  const out: Record<string, string> = {};
  for (const field of CHANNEL_FIELDS[c.kind]) {
    if (field.secret) continue;
    const raw = src[field.key];
    out[field.key] = typeof raw === "string" ? raw : "";
  }
  if (c.kind === "matrix" && typeof src.webhook_url === "string" && !out.homeserver_url && !out.room_id) {
    out.webhook_url = src.webhook_url;
  }
  return out;
}

export function ChannelsPanel() {
  const api = useApi();
  const auth = useOptionalAuth();
  const isAdmin = auth?.status?.user?.role === "admin";
  const r = useResource(() => api.listChannels().then((x) => x.channels), []);
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState<NotificationChannelDto | null>(null);
  const [deleting, setDeleting] = useState<NotificationChannelDto | null>(null);
  const [tests, setTests] = useState<Record<string, { delivered: boolean; detail: string } | "pending">>({});

  const test = async (c: NotificationChannelDto) => {
    setTests((t) => ({ ...t, [c.id]: "pending" }));
    try {
      const res = await api.testChannel(c.id);
      setTests((t) => ({ ...t, [c.id]: res }));
    } catch (e) {
      setTests((t) => ({ ...t, [c.id]: { delivered: false, detail: errorMessage(e) } }));
    }
  };

  const enabledCount = (r.data ?? []).filter((c) => c.enabled).length;
  const deletingLastEnabled = Boolean(deleting?.enabled && enabledCount === 1);

  return (
    <div>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <p className="text-[14px] text-muted">
          Where MAST notifies you for <code className="font-mono text-xs">ask</code> Policy Rules. Payloads never include secrets or raw arguments.
        </p>
        <Button variant="primary" size="sm" className="min-h-11 sm:min-h-8" onClick={() => setAdding(true)}>
          <Plus className="h-3.5 w-3.5 shrink-0" aria-hidden /> Add channel
        </Button>
      </div>
      {r.error && (
        <div className="mb-3">
          <LoadError title="Could not load Notification Channels" error={r.error} reloading={r.reloading} onRetry={r.reload} />
        </div>
      )}
      {!r.data && !r.error ? (
        <LoadingSkeleton what="Notification Channels" rows={2} />
      ) : !r.data ? null : r.data.length === 0 ? (
        <EmptyState icon={<BellRing className="h-8 w-8" />} title="No channels configured">
          Add ntfy for instant mobile push to the PWA approval card.
        </EmptyState>
      ) : (
        <ul className="divide-y divide-border rounded-sm border border-border bg-surface">
          {r.data.map((c) => {
            const t = tests[c.id];
            return (
              <li key={c.id} className="flex flex-wrap items-center gap-2.5 px-4 py-3.5 text-sm sm:px-5">
                <Badge tone="accent">{KIND_LABEL[c.kind] ?? c.kind}</Badge>
                <span className="min-w-0 break-words font-medium text-fg">{c.display_name}</span>
                <code className="min-w-0 max-w-full truncate font-mono text-[13px] text-muted">{c.target_preview}</code>
                {c.allow_quick_actions && <Badge tone="info">Quick actions</Badge>}
                {!c.enabled && <Badge>Disabled</Badge>}
                <span className="ml-auto flex min-w-0 items-center gap-2">
                  {t && t !== "pending" && (
                    <span role="status" className="flex min-w-0 flex-wrap items-center gap-2">
                      <Badge tone={t.delivered ? "allow" : "deny"}>{t.delivered ? "Delivered" : "Failed"}</Badge>
                      {!t.delivered && <span className="min-w-0 text-[13px] text-deny-ink wrap-anywhere">{t.detail}</span>}
                    </span>
                  )}
                  <Button size="sm" className="min-h-11 sm:min-h-8" onClick={() => test(c)} loading={t === "pending"}>
                    <Send className="h-3.5 w-3.5 shrink-0" aria-hidden /> Test
                  </Button>
                  <Button
                    size="icon"
                    variant="ghost"
                    className="h-11 w-11 text-muted hover:text-fg sm:h-8 sm:w-8"
                    aria-label={`Edit ${c.display_name}`}
                    onClick={() => setEditing(c)}
                  >
                    <Pencil className="h-4 w-4 shrink-0" aria-hidden />
                  </Button>
                  <Button
                    size="icon"
                    variant="ghost"
                    className="h-11 w-11 text-muted hover:text-deny-ink sm:h-8 sm:w-8"
                    aria-label={`Delete ${c.display_name}`}
                    onClick={() => setDeleting(c)}
                  >
                    <Trash2 className="h-4 w-4 shrink-0" aria-hidden />
                  </Button>
                </span>
              </li>
            );
          })}
        </ul>
      )}
      <AddChannelDialog
        open={adding}
        isAdmin={isAdmin}
        onClose={() => setAdding(false)}
        onCreated={(c) => r.setData((l) => [...(l ?? []), c])}
      />
      <EditChannelDialog
        channel={editing}
        isAdmin={isAdmin}
        onClose={() => setEditing(null)}
        onUpdated={(updated) => {
          r.setData((l) => l?.map((x) => (x.id === updated.id ? updated : x)));
          setTests((prev) => {
            if (!(updated.id in prev)) return prev;
            const next = { ...prev };
            delete next[updated.id];
            return next;
          });
        }}
      />
      <ConfirmDialog
        open={!!deleting}
        title={`Delete channel “${deleting?.display_name ?? ""}”?`}
        confirmLabel="Delete channel"
        onClose={() => setDeleting(null)}
        onConfirm={async () => {
          if (!deleting) return;
          await api.deleteChannel(deleting.id);
          r.setData((l) => l?.filter((x) => x.id !== deleting.id));
        }}
      >
        <p className="text-muted">
          MAST will stop sending approval notifications to <strong className="text-fg">{deleting?.display_name}</strong>.
        </p>
        {deletingLastEnabled && (
          <Alert tone="warning">
            This is your last enabled Notification Channel. Without one, MAST cannot alert you out-of-band when an Agent
            waits for approval.
          </Alert>
        )}
      </ConfirmDialog>
    </div>
  );
}

function AddChannelDialog({
  open,
  isAdmin,
  onClose,
  onCreated,
}: {
  open: boolean;
  isAdmin: boolean;
  onClose: () => void;
  onCreated: (c: NotificationChannelDto) => void;
}) {
  const api = useApi();
  const quickId = useId();
  const loopbackId = useId();
  const [kind, setKind] = useState<ChannelKind>("ntfy");
  const [name, setName] = useState("");
  const [config, setConfig] = useState<Record<string, string>>({});
  const [quickActions, setQuickActions] = useState(false);
  const [allowedCidrs, setAllowedCidrs] = useState("");
  const [allowLoopback, setAllowLoopback] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const close = () => {
    setKind("ntfy");
    setName("");
    setConfig({});
    setQuickActions(false);
    setAllowedCidrs("");
    setAllowLoopback(false);
    setError(null);
    onClose();
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const cfg: Record<string, unknown> = Object.fromEntries(
        Object.entries(config).filter(([k, v]) => v.trim() && CHANNEL_FIELDS[kind].some((f) => f.key === k)),
      );
      if (kind === "ntfy") cfg.allow_quick_actions = quickActions;
      if (isAdmin) {
        const cidrs = parseCidrInput(allowedCidrs);
        if (cidrs.length > 0) cfg.allowed_cidrs = cidrs;
        if (allowLoopback) cfg.allow_loopback = true;
      }
      const r = await api.createChannel({ kind, display_name: name.trim() || kind, config: cfg, enabled: true });
      onCreated(r.channel);
      close();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onClose={close} dismissible={!busy} title="Add Notification Channel">
      <form onSubmit={submit} className="flex flex-col gap-4">
        {error && <Alert tone="danger">{error}</Alert>}
        <Field label="Kind">
          {(id) => (
            <Select
              id={id}
              value={kind}
              disabled={busy}
              onChange={(e) => {
                setKind(e.target.value as ChannelKind);
                // Clear per-kind credentials so secrets (e.g. access_token) never leak across channel kinds.
                setConfig({});
                setQuickActions(false);
                setError(null);
              }}
            >
              <option value="ntfy">ntfy (mobile push)</option>
              <option value="matrix">Matrix</option>
              <option value="slack">Slack</option>
              <option value="webhook">Generic webhook (HMAC-signed)</option>
            </Select>
          )}
        </Field>
        <Field label="Display name">{(id) => <Input id={id} value={name} disabled={busy} onChange={(e) => setName(e.target.value)} placeholder="Phone" />}</Field>
        {CHANNEL_FIELDS[kind].map((f) => (
          <Field key={`${kind}-${f.key}`} label={`${f.label}${f.optional ? " (optional)" : ""}`}>
            {(id) => (
              <Input
                id={id}
                type={f.type ?? "text"}
                autoComplete="off"
                required={!f.optional}
                disabled={busy}
                placeholder={f.placeholder}
                value={config[f.key] ?? ""}
                onChange={(e) => setConfig((c) => ({ ...c, [f.key]: e.target.value }))}
              />
            )}
          </Field>
        ))}
        {kind === "ntfy" && (
          <div className="flex items-start gap-2.5">
            <input
              id={quickId}
              type="checkbox"
              className="mt-0.5 h-4 w-4 shrink-0"
              checked={quickActions}
              disabled={busy}
              onChange={(e) => setQuickActions(e.target.checked)}
              aria-describedby={`${quickId}-hint`}
            />
            <div className="flex flex-col gap-1">
              <label htmlFor={quickId} className="text-sm">Enable one-tap notification actions (Approve Once / Deny)</label>
              <p id={`${quickId}-hint`} className="text-xs text-muted">
                Requires HTTPS and a private, access-controlled ntfy topic. Any topic reader can Approve Once or Deny without Passkey step-up; locked RAM-Locked Vaults still require opening MAST.
              </p>
            </div>
          </div>
        )}
        {isAdmin && (
          <fieldset className="flex flex-col gap-3 rounded-sm border border-border bg-surface-2/40 p-3">
            <legend className="px-1 text-xs font-medium text-muted">Private network egress (Admin)</legend>
            <Field label="Allowed CIDRs (optional)" hint="Comma-separated CIDR blocks for LAN or tailnet receivers (e.g. 10.0.0.0/8, 100.64.0.0/10).">
              {(id) => (
                <Input
                  id={id}
                  disabled={busy}
                  placeholder="10.0.0.0/8, 192.168.1.0/24"
                  value={allowedCidrs}
                  onChange={(e) => setAllowedCidrs(e.target.value)}
                />
              )}
            </Field>
            <div className="flex items-center gap-2.5">
              <input
                id={loopbackId}
                type="checkbox"
                className="h-4 w-4 shrink-0"
                checked={allowLoopback}
                disabled={busy}
                onChange={(e) => setAllowLoopback(e.target.checked)}
              />
              <label htmlFor={loopbackId} className="text-sm">Allow loopback addresses (localhost / 127.0.0.1)</label>
            </div>
          </fieldset>
        )}
        <div className="flex justify-end gap-2">
          <Button variant="ghost" className="min-h-11 sm:min-h-0" disabled={busy} onClick={close}>
            Cancel
          </Button>
          <Button type="submit" variant="primary" className="min-h-11 sm:min-h-0" loading={busy}>
            Add channel
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function EditChannelDialog({
  channel,
  isAdmin,
  onClose,
  onUpdated,
}: {
  channel: NotificationChannelDto | null;
  isAdmin: boolean;
  onClose: () => void;
  onUpdated: (c: NotificationChannelDto) => void;
}) {
  const api = useApi();
  const enabledId = useId();
  const quickId = useId();
  const clearSecretId = useId();
  const loopbackId = useId();
  const [name, setName] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [config, setConfig] = useState<Record<string, string>>({});
  const [clearSecret, setClearSecret] = useState(false);
  const [quickActions, setQuickActions] = useState(false);
  const [allowedCidrs, setAllowedCidrs] = useState("");
  const [allowLoopback, setAllowLoopback] = useState(false);

  const buildPatch = (): PatchChannelRequest | null => {
    if (!channel) return null;
    const patch: PatchChannelRequest = {};
    const trimmedName = name.trim();
    if (trimmedName && trimmedName !== channel.display_name) {
      patch.display_name = trimmedName;
    }
    if (enabled !== channel.enabled) {
      patch.enabled = enabled;
    }

    const cfg: Record<string, unknown> = {};
    const initial = initialConfigStrings(channel);
    const customMatrix =
      channel.kind === "matrix" &&
      typeof channel.config?.webhook_url === "string" &&
      !channel.config?.homeserver_url;

    if (customMatrix) {
      const nextUrl = (config.webhook_url ?? "").trim();
      if (nextUrl !== (initial.webhook_url ?? "")) {
        cfg.webhook_url = nextUrl;
      }
      const nextToken = (config.access_token ?? "").trim();
      if (nextToken) cfg.access_token = nextToken;
    } else {
      for (const field of CHANNEL_FIELDS[channel.kind]) {
        const nextVal = (config[field.key] ?? "").trim();
        if (field.secret) {
          if (nextVal) cfg[field.key] = nextVal;
        } else if (nextVal !== (initial[field.key] ?? "")) {
          cfg[field.key] = nextVal;
        }
      }
    }

    if (clearSecret && (channel.kind === "ntfy" || channel.kind === "webhook")) {
      cfg.clear_secret = true;
    }
    if (channel.kind === "ntfy" && quickActions !== Boolean(channel.allow_quick_actions)) {
      cfg.allow_quick_actions = quickActions;
    }
    if (isAdmin) {
      const nextCidrs = parseCidrInput(allowedCidrs);
      const prevCidrs = channel.allowed_cidrs ?? [];
      if (!sameStringList(nextCidrs, prevCidrs)) {
        cfg.allowed_cidrs = nextCidrs;
      }
      if (allowLoopback !== Boolean(channel.allow_loopback)) {
        cfg.allow_loopback = allowLoopback;
      }
    }

    if (Object.keys(cfg).length > 0) {
      patch.config = cfg;
    }
    return Object.keys(patch).length > 0 ? patch : null;
  };

  const write = useDialogWrite(
    async (signal) => {
      if (!channel) return null;
      const patch = buildPatch();
      if (!patch) return null;
      const res = await api.patchChannel(channel.id, patch, signal);
      return res.channel;
    },
    {
      onDone: (updated) => {
        if (updated) onUpdated(updated);
        onClose();
      },
    },
  );

  useEffect(() => {
    if (!channel) return;
    write.cancel();
    setName(channel.display_name);
    setEnabled(channel.enabled);
    setConfig(initialConfigStrings(channel));
    setClearSecret(false);
    setQuickActions(Boolean(channel.allow_quick_actions));
    setAllowedCidrs((channel.allowed_cidrs ?? []).join(", "));
    setAllowLoopback(Boolean(channel.allow_loopback));
    // eslint-disable-next-line react-hooks/exhaustive-deps -- reset only when opening another channel
  }, [channel?.id]);

  const close = () => {
    write.cancel();
    onClose();
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!buildPatch()) {
      close();
      return;
    }
    void write.run();
  };

  const customMatrix =
    channel?.kind === "matrix" &&
    typeof channel.config?.webhook_url === "string" &&
    !channel.config?.homeserver_url;

  const fields: ConfigField[] = !channel
    ? []
    : customMatrix
      ? [
          { key: "webhook_url", label: "Webhook URL", type: "url", placeholder: "https://matrix.example.org/…" },
          { key: "access_token", label: "Access token", type: "password", secret: true },
        ]
      : CHANNEL_FIELDS[channel.kind];

  const canClearSecret = Boolean(channel && channel.has_secret && (channel.kind === "ntfy" || channel.kind === "webhook"));

  return (
    <Dialog
      open={!!channel}
      onClose={close}
      dismissible={!write.pending}
      title={channel ? `Edit ${KIND_LABEL[channel.kind]} channel` : "Edit Notification Channel"}
    >
      {channel && (
        <form onSubmit={submit} className="flex flex-col gap-4">
          {write.error && <Alert tone="danger">{write.error}</Alert>}
          <Field label="Display name">
            {(id) => (
              <Input
                id={id}
                required
                disabled={write.pending}
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            )}
          </Field>
          <div className="flex items-center gap-2.5">
            <input
              id={enabledId}
              type="checkbox"
              className="h-4 w-4 shrink-0"
              checked={enabled}
              disabled={write.pending}
              onChange={(e) => setEnabled(e.target.checked)}
            />
            <label htmlFor={enabledId} className="text-sm">Channel enabled</label>
          </div>
          {fields.map((f) => {
            const isSecret = Boolean(f.secret);
            const hasStored = Boolean(channel.has_secret);
            const placeholder = isSecret
              ? hasStored
                ? "•••••••• (leave blank to keep current)"
                : f.placeholder ?? "Optional"
              : f.placeholder;
            return (
              <Field
                key={`${channel.kind}-${f.key}`}
                label={isSecret ? `${f.label} (leave blank to keep)` : f.label}
                hint={
                  isSecret && channel.kind === "slack"
                    ? `Current target: ${channel.target_preview}. Paste a new webhook URL only to rotate it.`
                    : undefined
                }
              >
                {(id) => (
                  <Input
                    id={id}
                    type={f.type ?? "text"}
                    autoComplete="off"
                    required={!isSecret && !f.optional}
                    disabled={write.pending || (isSecret && clearSecret)}
                    placeholder={placeholder}
                    value={config[f.key] ?? ""}
                    onChange={(e) => {
                      const val = e.target.value;
                      setConfig((c) => ({ ...c, [f.key]: val }));
                      if (isSecret && val.trim()) setClearSecret(false);
                    }}
                  />
                )}
              </Field>
            );
          })}
          {canClearSecret && (
            <div className="flex items-center gap-2.5">
              <input
                id={clearSecretId}
                type="checkbox"
                className="h-4 w-4 shrink-0"
                checked={clearSecret}
                disabled={write.pending}
                onChange={(e) => {
                  const next = e.target.checked;
                  setClearSecret(next);
                  if (next) {
                    const secretKey = channel.kind === "ntfy" ? "access_token" : "hmac_secret";
                    setConfig((c) => ({ ...c, [secretKey]: "" }));
                  }
                }}
              />
              <label htmlFor={clearSecretId} className="text-sm">
                Remove saved {channel.kind === "ntfy" ? "access token" : "HMAC signing secret"}
              </label>
            </div>
          )}
          {channel.kind === "ntfy" && (
            <div className="flex items-start gap-2.5">
              <input
                id={quickId}
                type="checkbox"
                className="mt-0.5 h-4 w-4 shrink-0"
                checked={quickActions}
                disabled={write.pending}
                onChange={(e) => setQuickActions(e.target.checked)}
                aria-describedby={`${quickId}-hint`}
              />
              <div className="flex flex-col gap-1">
                <label htmlFor={quickId} className="text-sm">Enable one-tap notification actions (Approve Once / Deny)</label>
                <p id={`${quickId}-hint`} className="text-xs text-muted">
                  Requires HTTPS and a private, access-controlled ntfy topic. Any topic reader can Approve Once or Deny without Passkey step-up; locked RAM-Locked Vaults still require opening MAST.
                </p>
              </div>
            </div>
          )}
          {isAdmin && (
            <fieldset className="flex flex-col gap-3 rounded-sm border border-border bg-surface-2/40 p-3">
              <legend className="px-1 text-xs font-medium text-muted">Private network egress (Admin)</legend>
              <Field label="Allowed CIDRs" hint="Comma-separated CIDR blocks. Leave empty for public addresses only.">
                {(id) => (
                  <Input
                    id={id}
                    disabled={write.pending}
                    placeholder="10.0.0.0/8, 192.168.1.0/24"
                    value={allowedCidrs}
                    onChange={(e) => setAllowedCidrs(e.target.value)}
                  />
                )}
              </Field>
              <div className="flex items-center gap-2.5">
                <input
                  id={loopbackId}
                  type="checkbox"
                  className="h-4 w-4 shrink-0"
                  checked={allowLoopback}
                  disabled={write.pending}
                  onChange={(e) => setAllowLoopback(e.target.checked)}
                />
                <label htmlFor={loopbackId} className="text-sm">Allow loopback addresses (localhost / 127.0.0.1)</label>
              </div>
            </fieldset>
          )}
          <div className="flex justify-end gap-2">
            <Button variant="ghost" className="min-h-11 sm:min-h-0" disabled={write.pending} onClick={close}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" className="min-h-11 sm:min-h-0" loading={write.pending}>
              Save changes
            </Button>
          </div>
        </form>
      )}
    </Dialog>
  );
}
