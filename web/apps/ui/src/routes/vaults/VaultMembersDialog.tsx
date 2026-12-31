import { useEffect, useMemo, useState, type FormEvent } from "react";
import { KeyRound, Trash2, UserPlus } from "lucide-react";
import { Dialog } from "@/components/ui/dialog";
import { Badge, type BadgeTone } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { Field } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { LoadError, LoadingSkeleton } from "@/components/Loaded";
import { PqBadge } from "@/components/badges";
import { useApi } from "@/app/ApiContext";
import { useResource } from "@/lib/hooks";
import { errorMessage } from "@/lib/api";
import { ROLE_OPTIONS, canManageVault } from "@/lib/roles";
import type { RotateVaultKeyResponse, VaultDto, VaultMemberDto, VaultMemberRole } from "@/lib/types";

const roleTone: Record<VaultMemberRole, BadgeTone> = { owner: "accent", editor: "info", member: "neutral" };
const roleLabel: Record<VaultMemberRole, string> = { owner: "Owner", editor: "Editor", member: "Member" };

function RoleBadge({ role }: { role: VaultMemberRole }) {
  return (
    <Badge tone={roleTone[role]} aria-label={`Role ${role}`}>
      {roleLabel[role]}
    </Badge>
  );
}

/**
 * Shared Vault membership (ADR-0006). Any member can view; only `owner`s can add, change,
 * remove members and rotate the Vault Key. The server refuses removing/demoting the last
 * owner (`409`); the UI disables those actions up front.
 */
export function VaultMembersDialog({
  vault,
  onClose,
  onChanged,
}: {
  vault: VaultDto | null;
  onClose: () => void;
  /** Membership or Vault Key changed; the caller should refresh Vaults. */
  onChanged?: (v?: VaultDto) => void;
}) {
  return (
    <Dialog
      open={!!vault}
      onClose={onClose}
      size="lg"
      title={`Members · ${vault?.display_name ?? "Vault"}`}
      description="Each member's copy of the Vault Key is wrapped to their own ML-KEM-768 + X25519 key."
    >
      {vault && <MembersBody vault={vault} onChanged={onChanged} />}
    </Dialog>
  );
}

function MembersBody({ vault, onChanged }: { vault: VaultDto; onChanged?: (v?: VaultDto) => void }) {
  const api = useApi();
  const isOwner = canManageVault(vault);
  const members = useResource(() => api.listVaultMembers(vault.id).then((r) => r.members), [vault.id]);
  const directory = useResource(
    () => (isOwner ? api.directory().then((r) => r.users) : Promise.resolve([])),
    [isOwner],
  );
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [newUser, setNewUser] = useState("");
  const [newRole, setNewRole] = useState<VaultMemberRole>("member");
  const [removing, setRemoving] = useState<VaultMemberDto | null>(null);
  const [confirmRotate, setConfirmRotate] = useState(false);
  const [rotated, setRotated] = useState<RotateVaultKeyResponse | null>(null);

  const list = members.data ?? [];
  const ownerCount = list.filter((m) => m.role === "owner").length;
  const candidates = useMemo(() => {
    const ids = new Set(list.map((m) => m.user_id));
    return (directory.data ?? []).filter((u) => !ids.has(u.id));
  }, [directory.data, list]);

  useEffect(() => {
    if (newUser && !candidates.some((u) => u.id === newUser)) setNewUser("");
  }, [candidates, newUser]);

  const run = async (key: string, fn: () => Promise<void>) => {
    setBusy(key);
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(null);
    }
  };

  const replace = (m: VaultMemberDto) =>
    members.setData((l) => l?.map((x) => (x.user_id === m.user_id ? m : x)));

  const add = (e: FormEvent) => {
    e.preventDefault();
    if (!newUser) return;
    void run("add", async () => {
      const r = await api.addVaultMember(vault.id, { user_id: newUser, role: newRole });
      members.setData((l) => [...(l ?? []), r.member]);
      setNewUser("");
      setNewRole("member");
      onChanged?.();
    });
  };

  const changeRole = (m: VaultMemberDto, role: VaultMemberRole) =>
    run(`role:${m.user_id}`, async () => {
      const r = await api.updateVaultMember(vault.id, m.user_id, { role });
      replace(r.member);
      onChanged?.();
    });

  const remove = async (m: VaultMemberDto) => {
    setError(null);
    await api.removeVaultMember(vault.id, m.user_id);
    members.setData((l) => l?.filter((x) => x.user_id !== m.user_id));
    onChanged?.();
  };

  const rotate = () =>
    run("rotate", async () => {
      const r = await api.rotateVaultKey(vault.id);
      setRotated(r);
      setConfirmRotate(false);
      onChanged?.(r.vault);
    });

  const ramLocked = vault.lock_policy === "ram_locked";

  return (
    <div className="flex flex-col gap-5">
      {error && <Alert tone="danger">{error}</Alert>}
      {members.error && (
        <LoadError
          title="Could not load members"
          error={members.error}
          onRetry={members.reload}
          reloading={members.reloading}
        />
      )}

      {members.loading && !members.data ? (
        <LoadingSkeleton what="members" rows={3} />
      ) : members.error && !members.data ? null : (
        <ul aria-label="Vault members" className="divide-y divide-border overflow-hidden rounded-sm border border-border">
          {list.map((m) => {
            const soleOwner = m.role === "owner" && ownerCount <= 1;
            return (
              <li key={m.user_id} aria-label={`Member ${m.username}`} className="flex flex-wrap items-center gap-2 px-3 py-2.5">
                <div className="min-w-0 flex-1">
                  <p className="truncate text-sm font-medium">{m.display_name}</p>
                  <p className="font-mono text-xs text-muted">@{m.username}</p>
                </div>
                {ramLocked &&
                  (m.has_pq_wrapper ? (
                    <PqBadge>PQ wrapped</PqBadge>
                  ) : (
                    <Badge tone="ask" title="This member cannot unlock with their User password yet">
                      No PQ wrapper
                    </Badge>
                  ))}
                {isOwner ? (
                  <div className="w-28">
                    <Select
                      aria-label={`Role for ${m.username}`}
                      className="h-11 sm:h-9"
                      value={m.role}
                      disabled={soleOwner || !!busy}
                      title={soleOwner ? "A Vault needs at least one owner" : undefined}
                      onChange={(e) => void changeRole(m, e.target.value as VaultMemberRole)}
                    >
                      {ROLE_OPTIONS.map((o) => (
                        <option key={o.value} value={o.value}>
                          {o.label}
                        </option>
                      ))}
                    </Select>
                  </div>
                ) : (
                  <RoleBadge role={m.role} />
                )}
                {isOwner && (
                  <Button
                    size="icon"
                    variant="ghost"
                    className="h-11 w-11 text-deny-ink sm:h-8 sm:w-8"
                    aria-label={`Remove ${m.username}`}
                    title={soleOwner ? "Cannot remove the sole owner" : undefined}
                    disabled={soleOwner || !!busy}
                    onClick={() => setRemoving(m)}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden />
                  </Button>
                )}
              </li>
            );
          })}
          {list.length === 0 && <li className="px-3 py-2.5 text-sm text-muted">No members.</li>}
        </ul>
      )}

      {isOwner && directory.error && (
        <LoadError
          title="Could not load Users"
          error={directory.error}
          onRetry={directory.reload}
          reloading={directory.reloading}
        />
      )}

      {isOwner && (
        <form onSubmit={add} aria-label="Add member" className="flex flex-col gap-3 rounded-sm border border-border p-3 sm:flex-row sm:items-end">
          <div className="flex-1">
            <Field label="User to add">
              {(id) => (
                <Select id={id} className="h-11 sm:h-9" value={newUser} onChange={(e) => setNewUser(e.target.value)}>
                  <option value="">Select a User…</option>
                  {candidates.map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.display_name} (@{u.username})
                    </option>
                  ))}
                </Select>
              )}
            </Field>
          </div>
          <div className="sm:w-32">
            <Field label="Role">
              {(id) => (
                <Select id={id} className="h-11 sm:h-9" value={newRole} onChange={(e) => setNewRole(e.target.value as VaultMemberRole)}>
                  {ROLE_OPTIONS.map((o) => (
                    <option key={o.value} value={o.value}>
                      {o.label}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
          </div>
          <Button
            type="submit"
            variant="primary"
            className="min-h-11 sm:min-h-0"
            disabled={!newUser || (ramLocked && !vault.unlocked) || (!!busy && busy !== "add")}
            title={ramLocked && !vault.unlocked ? "Unlock the Vault first" : undefined}
            loading={busy === "add"}
          >
            <UserPlus className="h-4 w-4" aria-hidden /> Add
          </Button>
        </form>
      )}
      {isOwner && ramLocked && !vault.unlocked && (
        <p className="text-xs text-muted">Unlock this RAM-Locked Vault before adding members so the Vault Key can be wrapped to them.</p>
      )}

      {isOwner && (
        <div className="flex flex-col gap-2 rounded-sm border border-border p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0 flex-1">
              <p className="text-sm font-medium">Rotate Vault Key</p>
              <p className="text-xs text-muted">
                Fresh 256-bit key (KEK v{rotated?.kek_version ?? vault.kek_version} → next), re-wrapped for remaining members, all Credentials re-encrypted.
              </p>
            </div>
            {!confirmRotate && (
              <Button
                variant="warning"
                size="sm"
                className="min-h-11 shrink-0 sm:min-h-0"
                disabled={!vault.unlocked || !!busy}
                title={vault.unlocked ? undefined : "Unlock the Vault first"}
                onClick={() => setConfirmRotate(true)}
              >
                <KeyRound className="h-3.5 w-3.5" aria-hidden /> Rotate Vault Key
              </Button>
            )}
          </div>
          {confirmRotate && (
            <Alert tone="warning" title="Rotate the Vault Key now?">
              <span className="block">
                Removed members lose any cached copy of the old key. Existing Recovery Kits and legacy master-password wrappers stop working — export a fresh Recovery Kit after rotating. This cannot be undone.
              </span>
              <span className="mt-2 flex flex-wrap gap-2">
                <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-0" onClick={() => setConfirmRotate(false)}>
                  Cancel
                </Button>
                <Button size="sm" variant="danger" className="min-h-11 sm:min-h-0" loading={busy === "rotate"} onClick={() => void rotate()}>
                  Confirm rotate
                </Button>
              </span>
            </Alert>
          )}
          {rotated && (
            <Alert tone="success">
              Vault Key rotated to KEK v{rotated.kek_version}; {rotated.reencrypted_credentials} Credential(s) re-encrypted.
            </Alert>
          )}
        </div>
      )}

      <ConfirmDialog
        open={!!removing}
        title={`Remove @${removing?.username ?? "member"} from ${vault.display_name}?`}
        confirmLabel="Remove member"
        onClose={() => setRemoving(null)}
        onConfirm={async () => {
          if (!removing) return;
          await remove(removing);
        }}
      >
        <p className="text-muted">
          {removing?.display_name} (@{removing?.username}) will lose access to this Vault and its Services immediately.
          {ramLocked
            ? " Consider rotating the Vault Key afterward if they may have cached key material."
            : ""}
        </p>
      </ConfirmDialog>
    </div>
  );
}
