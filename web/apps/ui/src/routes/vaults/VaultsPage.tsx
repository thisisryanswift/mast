import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ChevronRight, FileKey2, Lock, LockOpen, Pencil, Plus, Trash2, Users } from "lucide-react";
import { ActionForm } from "@/components/ActionForm";
import { LoadedList, LoadError } from "@/components/Loaded";
import { NameSlugFields } from "@/components/NameSlugFields";
import { PageHeader, EmptyState } from "@/components/PageHeader";
import { LockBadge, LockPolicyBadge } from "@/components/badges";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Input, Field } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { useApi } from "@/app/ApiContext";
import { useAction } from "@/lib/hooks";
import { canEditServices, canManageVault, vaultRole } from "@/lib/roles";
import type { LockPolicy, PatchVaultRequest, ServiceDto, UnmatchedHostPolicy, VaultDto } from "@/lib/types";
import { useDialogWrite } from "@/lib/useDialogWrite";
import { useVaults } from "@/lib/vaults";
import { AddServiceDialog } from "../services/AddService";
import { ConnectOAuthDialog } from "../services/ConnectOAuth";
import { RecoveryKitDialog } from "./RecoveryKit";
import { VaultMembersDialog } from "./VaultMembersDialog";

/** The one dialog about an existing Vault that is open. */
type VaultDialog = { kind: "unlock" | "recovery" | "members" | "edit" | "delete"; vault: VaultDto };

/**
 * The open dialog after a refresh, with the Vault as it is now. Edit, Delete and Unlock stay open
 * for a Vault that is gone: they show what the server said about it.
 */
function afterRefresh(open: VaultDialog, vaults: VaultDto[]): VaultDialog | null {
  const vault = vaults.find((v) => v.id === open.vault.id);
  switch (open.kind) {
    case "members":
      return vault ? { ...open, vault } : null;
    case "recovery":
      return vault && canManageVault(vault) ? { ...open, vault } : null;
    case "unlock":
      return vault?.unlocked ? null : open;
    default:
      if (!vault) return open;
      return canManageVault(vault) ? { ...open, vault } : null;
  }
}

export function VaultsPage() {
  const api = useApi();
  const [params, setParams] = useSearchParams();
  const oauthError = params.get("oauth") === "error" ? (params.get("reason") ?? "unknown") : null;
  const { vaults, loading, error, refresh, setVaults } = useVaults();
  const [creating, setCreating] = useState(false);
  const [addingService, setAddingService] = useState(false);
  const [connecting, setConnecting] = useState<ServiceDto | null>(null);
  const [dialog, setDialog] = useState<VaultDialog | null>(null);
  const about = (kind: VaultDialog["kind"]) => (dialog?.kind === kind ? dialog.vault : null);
  const closeDialog = () => setDialog(null);
  const deleting = about("delete");

  const replace = (v: VaultDto) => setVaults((list) => list.map((x) => (x.id === v.id ? v : x)));
  const editableVaults = (vaults ?? []).filter(canEditServices);

  useEffect(() => {
    if (vaults) setDialog((open) => open && afterRefresh(open, vaults));
  }, [vaults]);

  return (
    <>
      <PageHeader
        plate="lock"
        title="Vaults"
        description="Encrypted lock boundaries for Services and Credentials."
        actions={
          <>
            <Button variant={editableVaults.length > 0 ? "secondary" : "primary"} onClick={() => setCreating(true)}>
              <Plus className="h-4 w-4" /> Create Vault
            </Button>
            {editableVaults.length > 0 && (
              <Button variant="primary" onClick={() => setAddingService(true)}>
                <Plus className="h-4 w-4" /> Add Service
              </Button>
            )}
          </>
        }
      />
      {oauthError && (
        <Alert tone="danger" title="OAuth 2.1 enrollment failed" className="mb-4">
          Upstream authorization did not complete (<code className="font-mono">{oauthError}</code>).{" "}
          <button className="underline" onClick={() => setParams({}, { replace: true })}>
            Dismiss
          </button>
        </Alert>
      )}
      {error && <LoadError error={error} onRetry={refresh} />}
      <LoadedList
        what="Vaults"
        loading={loading && !vaults}
        items={vaults}
        empty={
          <EmptyState plate="lock" title="No Vaults yet">
            Create a Vault to start adding MCP Services and Credentials.
          </EmptyState>
        }
      >
        {(v) => (
          <li key={v.id}>
            <VaultCard
              vault={v}
              onChange={replace}
              onOpen={(kind) => setDialog({ kind, vault: v })}
            />
          </li>
        )}
      </LoadedList>

      <CreateVaultDialog
        open={creating}
        onClose={() => setCreating(false)}
        onCreated={(v) => setVaults((l) => [...l, v])}
        onRefresh={refresh}
      />
      <AddServiceDialog
        open={addingService}
        vaults={editableVaults}
        onClose={() => setAddingService(false)}
        onCreated={(s, opts) => {
          setVaults((list) =>
            list.map((v) => (v.id === s.vault_id ? { ...v, service_count: v.service_count + 1 } : v)),
          );
          if (opts?.connectOAuth) setConnecting(s);
        }}
        onRefresh={refresh}
      />
      <ConnectOAuthDialog
        service={connecting}
        onClose={() => setConnecting(null)}
        onConnected={() => void refresh()}
        onRefresh={refresh}
      />
      <UnlockVaultDialog vault={about("unlock")} onClose={closeDialog} onUnlocked={replace} onRefresh={refresh} />
      <RecoveryKitDialog vault={about("recovery")} onClose={closeDialog} />
      <VaultMembersDialog
        vault={about("members")}
        onClose={closeDialog}
        onChanged={(v) => {
          if (v) replace(v);
          void refresh();
        }}
      />
      <EditVaultDialog vault={about("edit")} onClose={closeDialog} onSaved={replace} onRefresh={refresh} />
      <ConfirmDialog
        open={!!deleting}
        title={`Delete ${deleting?.display_name ?? "Vault"}?`}
        confirmLabel="Delete Vault"
        confirmText={deleting?.slug}
        onClose={closeDialog}
        onConfirm={async (signal) => {
          if (!deleting) return;
          await api.deleteVault(deleting.id, signal);
          setVaults((l) => l.filter((x) => x.id !== deleting.id));
        }}
        onAborted={refresh}
        onUnavailable={refresh}
      >
        <Alert tone="danger" title="This cannot be undone">
          The Vault Key and all {deleting?.service_count ?? 0} Service(s) with their encrypted Credentials and Grants are destroyed.
          Export a Recovery Kit first if you might need them.
        </Alert>
      </ConfirmDialog>
    </>
  );
}

function VaultCard({
  vault: v,
  onChange,
  onOpen,
}: {
  vault: VaultDto;
  onChange: (v: VaultDto) => void;
  onOpen: (kind: VaultDialog["kind"]) => void;
}) {
  const api = useApi();
  const toggle = useAction(async () => {
    const r = v.unlocked ? await api.lockVault(v.id) : await api.unlockVault(v.id);
    onChange(r.vault);
  });

  const showSlug = v.slug !== v.display_name.trim().toLowerCase();
  const servicesUrl = `/vaults/${encodeURIComponent(v.slug)}/services?vault_id=${encodeURIComponent(v.id)}`;
  const role = vaultRole(v);
  const showRole = (v.member_count ?? 1) > 1 || role !== "owner";

  return (
    <div
      className="group flex flex-col gap-3 px-5 py-4 transition-colors hover:bg-surface-2/40 sm:flex-row sm:items-center sm:gap-4"
      aria-label={`Vault ${v.display_name}`}
    >
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2.5">
          <Link
            to={servicesUrl}
            className="truncate text-[17px] font-semibold leading-snug text-fg hover:text-accent hover:underline"
          >
            {v.display_name}
          </Link>
          {showSlug && <span className="font-mono text-xs text-muted">{v.slug}</span>}
          <LockBadge unlocked={v.unlocked} />
          {v.unmatched_host_policy === "passthrough" && <Badge tone="ask">Passthrough</Badge>}
        </div>
        <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px] text-muted">
          <span>
            {v.service_count} service{v.service_count === 1 ? "" : "s"}
          </span>
          <span aria-hidden>·</span>
          <span>{v.lock_policy === "ram_locked" ? "RAM-Locked" : "Auto-Unlock"}</span>
          <span aria-hidden>·</span>
          <span>
            Unmatched:{" "}
            {v.unmatched_host_policy === "passthrough" ? "Passthrough" : "Deny"}
          </span>
          <span
            aria-label={`Role ${role}`}
            className={showRole ? "inline-flex items-center gap-2 capitalize" : "sr-only"}
          >
            {showRole && <span aria-hidden>·</span>}
            {role}
          </span>
          {v.auto_lock_seconds ? (
            <>
              <span aria-hidden>·</span>
              <span>auto-lock {v.auto_lock_seconds % 60 ? `${v.auto_lock_seconds}s` : `${v.auto_lock_seconds / 60}m`}</span>
            </>
          ) : null}
        </div>
        {toggle.error && <Alert tone="danger" className="mt-2">{toggle.error}</Alert>}
      </div>

      <div className="flex shrink-0 flex-wrap items-center gap-1">
        {(!v.unlocked || canEditServices(v)) && (
          <Button
            size="sm"
            variant={v.unlocked ? "secondary" : "success"}
            className="mr-1"
            onClick={!v.unlocked && v.lock_policy === "ram_locked" ? () => onOpen("unlock") : toggle.run}
            loading={toggle.pending}
          >
            {v.unlocked ? <Lock className="h-3.5 w-3.5" /> : <LockOpen className="h-3.5 w-3.5" />}
            {v.unlocked ? "Lock" : "Unlock"}
          </Button>
        )}
        <Button
          size="sm"
          variant="ghost"
          className="px-2"
          onClick={() => onOpen("members")}
          aria-label={`Members of ${v.display_name}`}
          title="Vault members"
        >
          <Users className="h-4 w-4" />
          {v.member_count !== undefined && <span className="font-mono text-xs tabular-nums">{v.member_count}</span>}
        </Button>
        {canManageVault(v) && (
          <Button
            size="icon"
            variant="ghost"
            className="h-8 w-8"
            onClick={() => onOpen("recovery")}
            disabled={!v.unlocked}
            aria-label="Recovery Kit"
            title={v.unlocked ? "Export Recovery Kit" : "Unlock the Vault first to export a Recovery Kit"}
          >
            <FileKey2 className="h-4 w-4" />
          </Button>
        )}
        {canManageVault(v) && (
          <Button
            size="icon"
            variant="ghost"
            className="h-8 w-8"
            aria-label={`Edit ${v.display_name}`}
            title={`Edit ${v.display_name}`}
            onClick={() => onOpen("edit")}
          >
            <Pencil className="h-4 w-4" />
          </Button>
        )}
        {canManageVault(v) && (
          <Button
            size="icon"
            variant="ghost"
            className="h-8 w-8 text-muted hover:text-deny-ink"
            aria-label={`Delete ${v.display_name}`}
            title={`Delete ${v.display_name}`}
            onClick={() => onOpen("delete")}
          >
            <Trash2 className="h-4 w-4" />
          </Button>
        )}
        <Link
          to={servicesUrl}
          aria-label={`Open ${v.display_name} services`}
          className="inline-flex h-8 items-center gap-1 rounded-sm border border-border px-2.5 text-xs font-medium text-fg transition-colors hover:border-border-strong hover:bg-surface-2 sm:ml-1"
        >
          <span>Services</span>
          <span className="font-mono text-[11px] tabular-nums text-muted">({v.service_count})</span>
          <ChevronRight className="h-3.5 w-3.5 text-muted" aria-hidden />
        </Link>
      </div>
    </div>
  );
}

type VaultWriteProps = {
  onClose: () => void;
  /** A write was cancelled, or refused because the Vault is gone or locked. */
  onRefresh: () => void;
};

function UnlockVaultDialog({
  vault,
  ...props
}: VaultWriteProps & { vault: VaultDto | null; onUnlocked: (v: VaultDto) => void }) {
  // Unmounted when closed, so that a typed password never outlives the dialog.
  return vault && <UnlockVault key={vault.id} vault={vault} {...props} />;
}

function UnlockVault({
  vault,
  onClose,
  onUnlocked,
  onRefresh,
}: VaultWriteProps & { vault: VaultDto; onUnlocked: (v: VaultDto) => void }) {
  const api = useApi();
  const [password, setPassword] = useState("");
  const unlock = useDialogWrite((signal) => api.unlockVault(vault.id, password, signal), {
    onDone: (r) => {
      onUnlocked(r.vault);
      onClose();
    },
    onAborted: onRefresh,
    onRefreshVaults: onRefresh,
  });

  return (
    <Dialog
      open
      onClose={onClose}
      size="sm"
      title={`Unlock ${vault.display_name}`}
      description="This Vault is RAM-Locked. Enter your account password (PQ-wrapped Vault Key) or the vault's master password to unseal it into memory."
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void unlock.run();
        }}
        className="flex flex-col gap-4"
      >
        {unlock.error && <Alert tone="danger">{unlock.error}</Alert>}
        <Field label="Account password (or master password)">
          {(id) => (
            <Input id={id} type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          )}
        </Field>
        <Button type="submit" variant="success" loading={unlock.pending} disabled={!password}>
          <LockOpen className="h-4 w-4" /> Unlock Vault
        </Button>
      </form>
    </Dialog>
  );
}

function CreateVaultDialog({
  open,
  ...props
}: VaultWriteProps & { open: boolean; onCreated: (v: VaultDto) => void }) {
  return open && <CreateVault {...props} />;
}

function CreateVault({ onClose, onCreated, onRefresh }: VaultWriteProps & { onCreated: (v: VaultDto) => void }) {
  const api = useApi();
  const [f, setF] = useState({
    display_name: "",
    slug: "",
    lock_policy: "auto_unlock" as LockPolicy,
    auto_lock_minutes: "",
    master_password: "",
    unmatched_host_policy: "deny" as UnmatchedHostPolicy,
  });
  const create = useDialogWrite(
    (signal) => {
      const trimmedMaster = f.master_password.trim();
      return api.createVault(
        {
          slug: f.slug,
          display_name: f.display_name.trim(),
          lock_policy: f.lock_policy,
          auto_lock_seconds: toSeconds(f.auto_lock_minutes),
          master_password: f.lock_policy === "ram_locked" && trimmedMaster ? trimmedMaster : undefined,
          unmatched_host_policy: f.unmatched_host_policy,
        },
        signal,
      );
    },
    {
      onDone: (r) => {
        onCreated(r.vault);
        onClose();
      },
      onAborted: onRefresh,
    },
  );

  return (
    <Dialog open onClose={onClose} title="Create Vault" description="A new lock boundary with its own Vault Key.">
      <ActionForm action={create} submit="Create Vault">
        <NameSlugFields
          value={f}
          onChange={(change) => setF((s) => ({ ...s, ...change }))}
          slugHint="Used in MCP endpoint URLs: /mcp/<vault>/<service>"
        />
        <Field label="Vault Lock Policy">
          {(id) => (
            <Select id={id} value={f.lock_policy} onChange={(e) => setF((s) => ({ ...s, lock_policy: e.target.value as LockPolicy }))}>
              <option value="auto_unlock">Auto-Unlock — unseals on boot via host sealed key</option>
              <option value="ram_locked">RAM-Locked — requires master password after every restart</option>
            </Select>
          )}
        </Field>
        {f.lock_policy === "ram_locked" && (
          <Field
            label="Vault master password (optional)"
            hint="Leave blank to unlock with your account password via ML-KEM-768 + X25519 key wrapping, or set a 12+ character fallback master password."
          >
            {(id) => (
              <Input id={id} type="password" autoComplete="new-password" minLength={12} value={f.master_password} onChange={(e) => setF((s) => ({ ...s, master_password: e.target.value }))} />
            )}
          </Field>
        )}
        <UnmatchedHostPolicyField value={f.unmatched_host_policy} onChange={(p) => setF((s) => ({ ...s, unmatched_host_policy: p }))} />
        <Field label="Auto-lock after (minutes, optional)">
          {(id) => (
            <Input id={id} type="number" min={1} inputMode="numeric" value={f.auto_lock_minutes} onChange={(e) => setF((s) => ({ ...s, auto_lock_minutes: e.target.value }))} />
          )}
        </Field>
      </ActionForm>
    </Dialog>
  );
}

/** Minutes as typed. None, or none that make sense, are no timer. */
const toSeconds = (minutes: string) => (Number(minutes) > 0 ? Math.round(Number(minutes) * 60) : null);

function EditVaultDialog({
  vault,
  ...props
}: VaultWriteProps & { vault: VaultDto | null; onSaved: (v: VaultDto) => void }) {
  return vault && <EditVault key={vault.id} vault={vault} {...props} />;
}

function EditVault({
  vault,
  onClose,
  onSaved,
  onRefresh,
}: VaultWriteProps & { vault: VaultDto; onSaved: (v: VaultDto) => void }) {
  const api = useApi();
  // Only what the User edited. The rest is neither sent nor rounded to what an input can show.
  const [touched, setTouched] = useState<{ display_name?: string; minutes?: string; policy?: UnmatchedHostPolicy }>({});
  const seconds = vault.auto_lock_seconds;
  const save = useDialogWrite(
    async (signal) => {
      const patch: PatchVaultRequest = {
        ...(touched.display_name !== undefined ? { display_name: touched.display_name.trim() } : {}),
        ...(touched.minutes !== undefined ? { auto_lock_seconds: toSeconds(touched.minutes) } : {}),
        ...(touched.policy !== undefined ? { unmatched_host_policy: touched.policy } : {}),
      };
      return Object.keys(patch).length > 0 ? (await api.patchVault(vault.id, patch, signal)).vault : null;
    },
    {
      onDone: (saved) => {
        if (saved) onSaved(saved);
        onClose();
      },
      onAborted: onRefresh,
      onRefreshVaults: onRefresh,
    },
  );

  return (
    <Dialog open onClose={onClose} size="sm" title={`Edit ${vault.display_name}`} description={<code className="font-mono">{vault.slug}</code>}>
      <ActionForm action={save} submit="Save" onCancel={onClose}>
        <Field label="Display name">
          {(id) => <Input id={id} required value={touched.display_name ?? vault.display_name} onChange={(e) => setTouched((t) => ({ ...t, display_name: e.target.value }))} />}
        </Field>
        <div className="flex flex-col gap-1 rounded-sm border border-border bg-bg/60 px-3 py-2.5 text-sm">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-muted">Vault Lock Policy</span>
            <LockPolicyBadge policy={vault.lock_policy} />
          </div>
          <p className="text-xs text-muted">
            {vault.lock_policy === "auto_unlock"
              ? "Set at Vault creation — unseals on boot via the host sealed key."
              : "Set at Vault creation — requires unlock after every restart."}
          </p>
        </div>
        <Field
          label="Idle auto-lock (minutes)"
          hint={`${seconds && seconds % 60 ? `Currently ${seconds} seconds. ` : ""}Leave empty to disable idle auto-lock.`}
        >
          {(id) => (
            <Input
              id={id}
              type="number"
              // A shorter timer set elsewhere is fine as long as it is not edited here.
              min={touched.minutes === undefined ? undefined : 1}
              step="any"
              inputMode="decimal"
              value={touched.minutes ?? (seconds ? String(Math.round((seconds / 60) * 100) / 100) : "")}
              onChange={(e) => setTouched((t) => ({ ...t, minutes: e.target.value }))}
            />
          )}
        </Field>
        <UnmatchedHostPolicyField
          value={touched.policy ?? vault.unmatched_host_policy ?? "deny"}
          onChange={(policy) => setTouched((t) => ({ ...t, policy }))}
        />
      </ActionForm>
    </Dialog>
  );
}

function UnmatchedHostPolicyField({ value, onChange }: { value: UnmatchedHostPolicy; onChange: (p: UnmatchedHostPolicy) => void }) {
  return (
    <Field label="Unmatched host policy" hint="Explicit HTTP/CONNECT proxy traffic to hosts with no matching Service.">
      {(id) => (
        <Select id={id} value={value} onChange={(e) => onChange(e.target.value as UnmatchedHostPolicy)}>
          <option value="deny">Deny (fail-closed)</option>
          <option value="passthrough">Passthrough (no creds)</option>
        </Select>
      )}
    </Field>
  );
}
