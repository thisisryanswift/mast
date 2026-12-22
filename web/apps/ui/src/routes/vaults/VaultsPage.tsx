import { useEffect, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ArrowRight, FileKey2, Lock, LockOpen, Pencil, Plus, ShieldAlert, Trash2, Users, Vault as VaultIcon } from "lucide-react";
import { PageHeader, EmptyState } from "@/components/PageHeader";
import { LockBadge, LockPolicyBadge, PqBadge } from "@/components/badges";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardFooter } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Input, Field } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { useApi } from "@/app/ApiContext";
import { useResource } from "@/lib/hooks";
import { errorMessage } from "@/lib/api";
import { VAULTS_CHANGED } from "@/lib/events";
import { slugify } from "@/lib/format";
import { canManageVault, vaultRole } from "@/lib/roles";
import type { LockPolicy, UnmatchedHostPolicy, VaultDto } from "@/lib/types";
import { PanicLockDialog } from "./PanicLock";
import { RecoveryKitDialog } from "./RecoveryKit";
import { RoleBadge, VaultMembersDialog } from "./VaultMembersDialog";

export function VaultsPage() {
  const api = useApi();
  const [params, setParams] = useSearchParams();
  const oauthError = params.get("oauth") === "error" ? (params.get("reason") ?? "unknown") : null;
  const vaults = useResource(() => api.listVaults().then((r) => r.vaults), []);
  const [creating, setCreating] = useState(false);
  const [panic, setPanic] = useState(false);
  const [unlocking, setUnlocking] = useState<VaultDto | null>(null);
  const [recovery, setRecovery] = useState<VaultDto | null>(null);
  const [editing, setEditing] = useState<VaultDto | null>(null);
  const [deleting, setDeleting] = useState<VaultDto | null>(null);
  const [membersVaultId, setMembersVaultId] = useState<string | null>(null);
  const membersOf = vaults.data?.find((v) => v.id === membersVaultId) ?? null;

  useEffect(() => {
    const h = () => void vaults.reload();
    window.addEventListener(VAULTS_CHANGED, h);
    return () => window.removeEventListener(VAULTS_CHANGED, h);
  }, [vaults.reload]);

  const replace = (v: VaultDto) => vaults.setData((list) => list?.map((x) => (x.id === v.id ? v : x)));

  return (
    <>
      <PageHeader
        title="Vaults"
        description="Lock boundaries for Services and Credentials. Each Vault Key is wrapped with a versioned PQ-agile suite."
        actions={
          <>
            <Button variant="danger" onClick={() => setPanic(true)}>
              <ShieldAlert className="h-4 w-4" /> Panic Lock
            </Button>
            <Button variant="primary" onClick={() => setCreating(true)}>
              <Plus className="h-4 w-4" /> Create Vault
            </Button>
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
      {vaults.error && <Alert tone="danger" className="mb-4">{vaults.error}</Alert>}
      {vaults.loading && !vaults.data ? (
        <p className="text-sm text-muted">Loading Vaults…</p>
      ) : vaults.data?.length === 0 ? (
        <EmptyState icon={<VaultIcon className="h-8 w-8" />} title="No Vaults yet">
          Create a Vault to start adding MCP Services and Credentials.
        </EmptyState>
      ) : (
        <ul className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {vaults.data?.map((v) => (
            <li key={v.id}>
              <VaultCard
                vault={v}
                onChange={replace}
                onUnlockRequest={() => setUnlocking(v)}
                onRecovery={() => setRecovery(v)}
                onEdit={canManageVault(v) ? () => setEditing(v) : undefined}
                onDelete={canManageVault(v) ? () => setDeleting(v) : undefined}
                onMembers={() => setMembersVaultId(v.id)}
              />
            </li>
          ))}
        </ul>
      )}

      <CreateVaultDialog
        open={creating}
        onClose={() => setCreating(false)}
        onCreated={(v) => vaults.setData((l) => [...(l ?? []), v])}
      />
      <PanicLockDialog open={panic} onClose={() => setPanic(false)} />
      <UnlockVaultDialog vault={unlocking} onClose={() => setUnlocking(null)} onUnlocked={replace} />
      <RecoveryKitDialog vault={recovery} onClose={() => setRecovery(null)} />
      <VaultMembersDialog
        vault={membersOf}
        onClose={() => setMembersVaultId(null)}
        onChanged={(v) => {
          if (v) replace(v);
          void vaults.reload();
        }}
      />
      <EditVaultDialog vault={editing} onClose={() => setEditing(null)} onSaved={replace} />
      <ConfirmDialog
        open={!!deleting}
        title={`Delete ${deleting?.display_name ?? "Vault"}?`}
        confirmLabel="Delete Vault"
        confirmText={deleting?.slug}
        onClose={() => setDeleting(null)}
        onConfirm={async () => {
          if (!deleting) return;
          await api.deleteVault(deleting.id);
          const id = deleting.id;
          vaults.setData((l) => l?.filter((x) => x.id !== id));
        }}
      >
        <Alert tone="danger" title="This cannot be undone">
          The Vault Key and all {deleting?.service_count ?? 0} Service(s) with their encrypted Credentials and Grants are destroyed.
          Export a Recovery Kit first if you might need them.
        </Alert>
      </ConfirmDialog>
    </>
  );
}

export function VaultCard({
  vault: v,
  onChange,
  onUnlockRequest,
  onRecovery,
  onEdit,
  onDelete,
  onMembers,
}: {
  vault: VaultDto;
  onChange: (v: VaultDto) => void;
  onUnlockRequest: () => void;
  onRecovery: () => void;
  onEdit?: () => void;
  onDelete?: () => void;
  onMembers?: () => void;
}) {
  const api = useApi();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const toggle = async () => {
    if (!v.unlocked && v.lock_policy === "ram_locked") return onUnlockRequest();
    setBusy(true);
    setError(null);
    try {
      const r = v.unlocked ? await api.lockVault(v.id) : await api.unlockVault(v.id);
      onChange(r.vault);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card className="flex h-full flex-col" aria-label={`Vault ${v.display_name}`}>
      <CardContent className="flex flex-1 flex-col gap-3">
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0">
            <h3 className="truncate font-semibold tracking-tight">{v.display_name}</h3>
            <p className="font-mono text-xs text-muted">{v.slug}</p>
          </div>
          <div className="flex items-center gap-1">
            <LockBadge unlocked={v.unlocked} />
            {onEdit && (
              <Button size="icon" variant="ghost" className="h-7 w-7" aria-label={`Edit ${v.display_name}`} onClick={onEdit}>
                <Pencil className="h-3.5 w-3.5" />
              </Button>
            )}
            {onDelete && (
              <Button size="icon" variant="ghost" className="h-7 w-7 text-rose-300" aria-label={`Delete ${v.display_name}`} onClick={onDelete}>
                <Trash2 className="h-3.5 w-3.5" />
              </Button>
            )}
          </div>
        </div>
        <div className="flex flex-wrap gap-1.5">
          <LockPolicyBadge policy={v.lock_policy} />
          {v.my_role && <RoleBadge role={vaultRole(v)} />}
          {v.unmatched_host_policy === "passthrough" && <Badge tone="ask">Passthrough</Badge>}
          <span className="text-xs text-muted">
            {v.service_count} service{v.service_count === 1 ? "" : "s"} · KEK v{v.kek_version}
            {v.auto_lock_seconds ? ` · auto-lock ${Math.round(v.auto_lock_seconds / 60)}m` : ""}
          </span>
        </div>
        {error && <Alert tone="danger">{error}</Alert>}
      </CardContent>
      <CardFooter>
        <Button size="sm" variant={v.unlocked ? "secondary" : "success"} onClick={toggle} loading={busy}>
          {v.unlocked ? <Lock className="h-3.5 w-3.5" /> : <LockOpen className="h-3.5 w-3.5" />}
          {v.unlocked ? "Lock" : "Unlock"}
        </Button>
        {canManageVault(v) && (
          <Button size="sm" variant="ghost" onClick={onRecovery} disabled={!v.unlocked} title={v.unlocked ? undefined : "Unlock the Vault first"}>
            <FileKey2 className="h-3.5 w-3.5" /> Recovery Kit
          </Button>
        )}
        {onMembers && (
          <Button size="sm" variant="ghost" onClick={onMembers} aria-label={`Members of ${v.display_name}`}>
            <Users className="h-3.5 w-3.5" /> Members
            {v.member_count !== undefined && (
              <span className="rounded-full bg-surface-2 px-1.5 text-[10px] tabular-nums text-fg">{v.member_count}</span>
            )}
          </Button>
        )}
        <Link
          to={`/vaults/${encodeURIComponent(v.slug)}/services?vault_id=${encodeURIComponent(v.id)}`}
          className="ml-auto inline-flex items-center gap-1 text-xs text-accent hover:underline"
        >
          Services <ArrowRight className="h-3 w-3" />
        </Link>
      </CardFooter>
    </Card>
  );
}

export function UnlockVaultDialog({
  vault,
  onClose,
  onUnlocked,
}: {
  vault: VaultDto | null;
  onClose: () => void;
  onUnlocked: (v: VaultDto) => void;
}) {
  const api = useApi();
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const close = () => {
    setPassword("");
    setError(null);
    onClose();
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!vault) return;
    setBusy(true);
    setError(null);
    try {
      const r = await api.unlockVault(vault.id, password);
      setPassword("");
      onUnlocked(r.vault);
      close();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={!!vault}
      onClose={close}
      size="sm"
      title={`Unlock ${vault?.display_name ?? "Vault"}`}
      description="This Vault is RAM-Locked. Enter your account password (PQ-wrapped Vault Key) or the vault's master password to unseal it into memory."
    >
      <form onSubmit={submit} className="flex flex-col gap-4">
        {error && <Alert tone="danger">{error}</Alert>}
        <Field label="Account password (or master password)">
          {(id) => (
            <Input id={id} type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          )}
        </Field>
        <Button type="submit" variant="success" loading={busy} disabled={!password}>
          <LockOpen className="h-4 w-4" /> Unlock Vault
        </Button>
      </form>
    </Dialog>
  );
}

function CreateVaultDialog({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (v: VaultDto) => void }) {
  const api = useApi();
  const blank = {
    display_name: "",
    slug: "",
    lock_policy: "auto_unlock" as LockPolicy,
    auto_lock_minutes: "",
    master_password: "",
    unmatched_host_policy: "deny" as UnmatchedHostPolicy,
  };
  const [f, setF] = useState(blank);
  const [slugTouched, setSlugTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const close = () => {
    setF(blank);
    setSlugTouched(false);
    setError(null);
    onClose();
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const mins = Number(f.auto_lock_minutes);
      const trimmedMaster = f.master_password.trim();
      const r = await api.createVault({
        slug: f.slug,
        display_name: f.display_name.trim(),
        lock_policy: f.lock_policy,
        auto_lock_seconds: f.auto_lock_minutes && mins > 0 ? Math.round(mins * 60) : null,
        master_password: f.lock_policy === "ram_locked" && trimmedMaster ? trimmedMaster : undefined,
        unmatched_host_policy: f.unmatched_host_policy,
      });
      onCreated(r.vault);
      close();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onClose={close} title="Create Vault" description="A new lock boundary with its own Vault Key.">
      <form onSubmit={submit} className="flex flex-col gap-4">
        {error && <Alert tone="danger">{error}</Alert>}
        <Field label="Display name">
          {(id) => (
            <Input
              id={id}
              value={f.display_name}
              required
              onChange={(e) => setF((s) => ({ ...s, display_name: e.target.value, slug: slugTouched ? s.slug : slugify(e.target.value) }))}
            />
          )}
        </Field>
        <Field label="Slug" hint="Used in MCP endpoint URLs: /mcp/<vault>/<service>">
          {(id) => (
            <Input
              id={id}
              className="font-mono"
              value={f.slug}
              required
              pattern="[a-z0-9][a-z0-9-]{0,62}"
              onChange={(e) => {
                setSlugTouched(true);
                setF((s) => ({ ...s, slug: e.target.value }));
              }}
            />
          )}
        </Field>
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
        <div className="flex items-center justify-between">
          <PqBadge>XChaCha20-Poly1305</PqBadge>
          <Button type="submit" variant="primary" loading={busy}>
            Create Vault
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

export function EditVaultDialog({
  vault,
  onClose,
  onSaved,
}: {
  vault: VaultDto | null;
  onClose: () => void;
  onSaved: (v: VaultDto) => void;
}) {
  const api = useApi();
  const [f, setF] = useState({ display_name: "", auto_lock_minutes: "", unmatched_host_policy: "deny" as UnmatchedHostPolicy });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!vault) return;
    setF({
      display_name: vault.display_name,
      auto_lock_minutes: vault.auto_lock_seconds ? String(Math.round(vault.auto_lock_seconds / 60)) : "",
      unmatched_host_policy: vault.unmatched_host_policy ?? "deny",
    });
    setError(null);
  }, [vault]);

  if (!vault) return null;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const mins = Number(f.auto_lock_minutes);
    const auto_lock_seconds = f.auto_lock_minutes.trim() && mins > 0 ? Math.round(mins * 60) : null;
    setBusy(true);
    setError(null);
    try {
      const r = await api.patchVault(vault.id, {
        display_name: f.display_name.trim(),
        auto_lock_seconds,
        ...(f.unmatched_host_policy !== (vault.unmatched_host_policy ?? "deny")
          ? { unmatched_host_policy: f.unmatched_host_policy }
          : {}),
      });
      onSaved(r.vault);
      onClose();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onClose={onClose} size="sm" title={`Edit ${vault.display_name}`} description={<code className="font-mono">{vault.slug}</code>}>
      <form onSubmit={submit} className="flex flex-col gap-4">
        {error && <Alert tone="danger">{error}</Alert>}
        <Field label="Display name">
          {(id) => <Input id={id} required value={f.display_name} onChange={(e) => setF((s) => ({ ...s, display_name: e.target.value }))} />}
        </Field>
        <Field label="Idle auto-lock (minutes)" hint="Leave empty to disable idle auto-lock.">
          {(id) => (
            <Input id={id} type="number" min={1} inputMode="numeric" value={f.auto_lock_minutes} onChange={(e) => setF((s) => ({ ...s, auto_lock_minutes: e.target.value }))} />
          )}
        </Field>
        <UnmatchedHostPolicyField value={f.unmatched_host_policy} onChange={(p) => setF((s) => ({ ...s, unmatched_host_policy: p }))} />
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" loading={busy}>Save</Button>
        </div>
      </form>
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
