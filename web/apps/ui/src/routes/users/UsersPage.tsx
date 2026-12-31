import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { MailPlus, Pencil, Trash2 } from "lucide-react";
import { ActionForm } from "@/components/ActionForm";
import { LoadedList, LoadError } from "@/components/Loaded";
import { PageHeader } from "@/components/PageHeader";
import { ShownOnceDialog } from "@/components/ShownOnceDialog";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { ApiError } from "@/lib/api";
import { cn } from "@/lib/cn";
import { useAction, useResource } from "@/lib/hooks";
import { relativeTime } from "@/lib/format";
import type { PatchUserRequest, UserDto, UserInviteDto, UserRole } from "@/lib/types";

function inviteLink(token: string): string {
  const origin = typeof window === "undefined" ? "" : window.location.origin;
  return `${origin}/register?token=${encodeURIComponent(token)}`;
}

function inviteState(i: UserInviteDto, now = Date.now()): { cls: string; label: string } {
  if (i.accepted_at) return { cls: "text-allow-ink", label: "accepted" };
  if (i.expires_at < now) return { cls: "text-muted", label: "expired" };
  return { cls: "text-ask-ink", label: "pending" };
}

/** Only the username is unique. */
const nameOf = (u: UserDto) => `${u.display_name} (@${u.username})`;

const ROLE_LABEL: Record<UserRole, string> = { admin: "Admin", member: "Member" };

/** A list ruled by hairlines alone, without the box of `LoadedList`. */
const LEDGER = "divide-border/70 rounded-none border-x-0 border-border/70 bg-transparent text-sm";
const LEDGER_ROW = "flex flex-wrap items-center justify-between gap-x-4 gap-y-2 py-3";

function SectionHeading({ children, note }: { children: ReactNode; note?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-baseline justify-between gap-2 pb-2">
      <h2 className="font-sans text-xs font-semibold uppercase tracking-[0.06em] text-muted">{children}</h2>
      {note && <span className="text-xs text-muted">{note}</span>}
    </div>
  );
}

/** Admin-only: Users list and single-use Invite management. */
export function UsersPage() {
  const auth = useAuth();
  const me = auth.status?.user;
  if (!me) return <p className="text-sm text-muted">Loading…</p>;
  if (me.role !== "admin") {
    return (
      <>
        <PageHeader plate="helm" title="Users" />
        <Alert tone="warning" title="Admins only">Only admin Users can manage Users and Invites.</Alert>
      </>
    );
  }
  return <UsersAdmin myId={me.id} />;
}

/** A change to another User that is confirmed first. */
type UserDialog = { kind: "demote" | "reset-mfa" | "disable"; user: UserDto };

function UsersAdmin({ myId }: { myId: string }) {
  const api = useApi();
  const auth = useAuth();
  const users = useResource(() => api.listUsers().then((r) => r.users), []);
  const invites = useResource(() => api.listInvites().then((r) => r.invites), []);
  const [creating, setCreating] = useState(false);
  const [revoking, setRevoking] = useState<UserInviteDto | null>(null);
  const [dialog, setDialog] = useState<UserDialog | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [changing, setChanging] = useState<string | null>(null);

  const replace = (saved: UserDto) => {
    users.setData((l) => l?.map((u) => (u.id === saved.id ? saved : u)));
    if (saved.id === myId) void auth.refresh();
  };
  /** For what needs no confirmation: it takes nothing away from the User. */
  const change = useAction(async (user: UserDto, patch: PatchUserRequest) => {
    setChanging(user.id);
    try {
      replace((await api.patchUser(user.id, patch)).user);
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) void users.reload();
      throw e;
    } finally {
      setChanging(null);
    }
  });
  const confirmFirst = (kind: UserDialog["kind"], user: UserDto) => {
    change.setError(null);
    setDialog({ kind, user });
  };

  return (
    <>
      <PageHeader
        plate="helm"
        title="Users"
        description="Accounts and single-use registration invites."
        actions={
          <Button variant="primary" onClick={() => setCreating(true)}>
            <MailPlus className="h-4 w-4" /> Create Invite
          </Button>
        }
      />
      <div className="flex flex-col gap-9">
        <section>
          <SectionHeading>Accounts{users.data && ` (${users.data.length})`}</SectionHeading>
          {users.error && <LoadError error={users.error} onRetry={users.reload} />}
          {change.error && <Alert tone="danger" className="mb-3">{change.error}</Alert>}
          {(users.data || !users.error) && (
            <LoadedList what="Users" loading={!users.data} items={users.data} label="Users" className={LEDGER}>
              {(u) => (
                <UserRow
                  key={u.id}
                  user={u}
                  isMe={u.id === myId}
                  editing={editingId === u.id}
                  busy={change.pending}
                  changing={changing === u.id}
                  onStartEdit={() => {
                    change.setError(null);
                    setEditingId(u.id);
                  }}
                  onCancelEdit={() => setEditingId(null)}
                  onSaved={(saved) => {
                    replace(saved);
                    setEditingId(null);
                  }}
                  onReload={users.reload}
                  onChange={(patch) => void change.run(u, patch)}
                  onConfirm={(kind) => confirmFirst(kind, u)}
                />
              )}
            </LoadedList>
          )}
        </section>

        <section>
          <SectionHeading note="Single-use links; token is shown once.">Invites</SectionHeading>
          {invites.error && <LoadError error={invites.error} onRetry={invites.reload} />}
          {(invites.data || !invites.error) && (
            <LoadedList
              what="Invites"
              loading={!invites.data}
              items={invites.data}
              label="Invites"
              className={LEDGER}
              empty={
                <p className="border-t border-border/70 py-3 text-[13px] text-muted">
                  No pending invites. Create an Invite to let someone register their own account.
                </p>
              }
            >
              {(i) => <InviteRow key={i.id} invite={i} onRevoke={() => setRevoking(i)} />}
            </LoadedList>
          )}
        </section>
      </div>

      <UserConfirmDialog dialog={dialog} onClose={() => setDialog(null)} onSaved={replace} onReload={users.reload} />
      <CreateInviteDialog open={creating} onClose={() => setCreating(false)} onCreated={(i) => invites.setData((l) => [i, ...(l ?? [])])} />
      <ConfirmDialog
        open={!!revoking}
        title="Revoke Invite?"
        confirmLabel="Revoke Invite"
        onClose={() => setRevoking(null)}
        onConfirm={async () => {
          if (!revoking) return;
          await api.deleteInvite(revoking.id);
          const id = revoking.id;
          invites.setData((l) => l?.filter((x) => x.id !== id));
        }}
        onAborted={invites.reload}
        onUnavailable={invites.reload}
      >
        <p className="text-muted">The registration link stops working immediately.</p>
      </ConfirmDialog>
    </>
  );
}

function UserRow({
  user: u,
  isMe,
  editing,
  busy,
  changing,
  onStartEdit,
  onCancelEdit,
  onSaved,
  onReload,
  onChange,
  onConfirm,
}: {
  user: UserDto;
  isMe: boolean;
  editing: boolean;
  /** Some User is being changed, `changing` if it is this one. */
  busy: boolean;
  changing: boolean;
  onStartEdit: () => void;
  onCancelEdit: () => void;
  onSaved: (user: UserDto) => void;
  onReload: () => void;
  onChange: (patch: PatchUserRequest) => void;
  onConfirm: (kind: UserDialog["kind"]) => void;
}) {
  const disabled = !!u.disabled_at;
  return (
    <li aria-label={`User ${u.username}`} className="py-3">
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
        <div className="min-w-0 flex-1 basis-64">
          <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
            <span className={cn("font-medium", disabled ? "text-muted" : "text-fg")}>{u.display_name}</span>
            <code className="font-mono text-[13px] text-muted">@{u.username}</code>
            {isMe && <span className="text-xs text-muted">(you)</span>}
            <span className={cn("text-xs font-medium", u.role === "admin" ? "text-fg" : "text-muted")}>{ROLE_LABEL[u.role]}</span>
            {u.totp_enabled && <span className="text-xs font-medium text-allow-ink">2FA</span>}
            {u.require_strong_auth && <span className="text-xs font-medium text-allow-ink">Strong auth</span>}
            {disabled && <span className="text-xs font-medium text-deny-ink">Disabled</span>}
          </div>
          <p className="mt-0.5 text-xs text-muted">
            {u.email && `${u.email} · `}joined {relativeTime(u.created_at)}
            {disabled && ` · disabled ${relativeTime(u.disabled_at)}`}
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-1">
          {!editing && (
            <Button size="sm" variant="ghost" aria-label={`Edit ${nameOf(u)}`} disabled={busy} onClick={onStartEdit}>
              <Pencil className="h-3.5 w-3.5 shrink-0" aria-hidden /> Edit
            </Button>
          )}
          {/* The server refuses role/disable/reset-mfa on one's own account. */}
          {!isMe && (
            <>
              {u.role === "admin" ? (
                <Button size="sm" variant="ghost" aria-label={`Make member: ${nameOf(u)}`} disabled={busy} onClick={() => onConfirm("demote")}>
                  Make member
                </Button>
              ) : (
                <Button size="sm" variant="ghost" aria-label={`Make admin: ${nameOf(u)}`} disabled={busy} onClick={() => onChange({ role: "admin" })}>
                  Make admin
                </Button>
              )}
              {(u.totp_enabled || u.require_strong_auth) && (
                <Button size="sm" variant="ghost" aria-label={`Reset MFA for ${nameOf(u)}`} disabled={busy} onClick={() => onConfirm("reset-mfa")}>
                  Reset MFA
                </Button>
              )}
              {disabled ? (
                <Button size="sm" variant="ghost" aria-label={`Re-enable ${nameOf(u)}`} disabled={busy} loading={changing} onClick={() => onChange({ disabled: false })}>
                  Re-enable
                </Button>
              ) : (
                <Button size="sm" variant="ghost" className="text-deny-ink hover:text-deny-ink" aria-label={`Disable ${nameOf(u)}`} disabled={busy} onClick={() => onConfirm("disable")}>
                  Disable
                </Button>
              )}
            </>
          )}
        </div>
      </div>
      {editing && (
        <UserEditForm
          key={`${u.id}:${u.display_name}:${u.email ?? ""}`}
          user={u}
          isMe={isMe}
          onCancel={onCancelEdit}
          onSaved={onSaved}
          onReload={onReload}
        />
      )}
    </li>
  );
}

function UserEditForm({
  user: u,
  isMe,
  onCancel,
  onSaved,
  onReload,
}: {
  user: UserDto;
  isMe: boolean;
  onCancel: () => void;
  onSaved: (user: UserDto) => void;
  onReload: () => void;
}) {
  const api = useApi();
  const [displayName, setDisplayName] = useState(u.display_name);
  const [email, setEmail] = useState(u.email ?? "");
  const trimmedName = displayName.trim();
  const trimmedEmail = email.trim();
  const nameChanged = trimmedName !== u.display_name;
  const emailChanged = trimmedEmail !== (u.email ?? "");
  const dirty = nameChanged || emailChanged;

  const save = useAction(async () => {
    const patch: Record<string, unknown> = {};
    if (nameChanged) patch.display_name = trimmedName;
    if (emailChanged) patch.email = trimmedEmail || null;
    try {
      const res = await api.patchUser(u.id, patch as PatchUserRequest);
      onSaved(res.user);
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) onReload();
      throw e;
    }
  });

  return (
    <form
      aria-label={`Edit profile for ${nameOf(u)}`}
      className="mt-3 flex flex-col gap-3 rounded-sm border border-border/75 bg-surface p-4"
      onKeyDown={(e) => {
        if (e.key === "Escape") {
          e.stopPropagation();
          onCancel();
        }
      }}
      onSubmit={(e) => {
        e.preventDefault();
        if (dirty && trimmedName) void save.run();
      }}
    >
      {save.error && <Alert tone="danger">{save.error}</Alert>}
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Display name">
          {(id) => (
            <Input
              id={id}
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              maxLength={128}
              required
              autoFocus
            />
          )}
        </Field>
        <Field label="Email (optional)" hint="Leave blank to remove.">
          {(id) => (
            <Input
              id={id}
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="name@example.com"
            />
          )}
        </Field>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
        {isMe ? (
          <p className="text-xs text-muted">
            Manage 2FA, Passkeys, password, and appearance in{" "}
            <Link to="/account" className="font-medium text-fg underline underline-offset-2 hover:text-accent">
              Account &amp; Security
            </Link>
            .
          </p>
        ) : (
          <span className="text-xs text-muted">Username (@{u.username}) cannot be changed.</span>
        )}
        <div className="flex items-center gap-2">
          <Button size="sm" variant="ghost" onClick={onCancel} disabled={save.pending}>
            Cancel
          </Button>
          <Button size="sm" variant="primary" type="submit" disabled={!dirty || !trimmedName} loading={save.pending}>
            Save changes
          </Button>
        </div>
      </div>
    </form>
  );
}

const CONFIRM: Record<UserDialog["kind"], { title: (name: string) => string; label: string; body: string }> = {
  demote: {
    title: (name) => `Make ${name} a member?`,
    label: "Make member",
    body: "They can no longer manage Users and Invites. Their Vaults, Agents and Grants stay as they are.",
  },
  "reset-mfa": {
    title: (name) => `Reset MFA for ${name}?`,
    label: "Reset MFA",
    body: "This disables their authenticator app (TOTP), deletes their recovery codes, clears the strong-auth login requirement and signs out their active sessions. Their Passkeys and any existing password stay unchanged. It does not re-enable a disabled account.",
  },
  disable: {
    title: (name) => `Disable ${name}?`,
    label: "Disable User",
    body: "This immediately ends their sessions, blocks their Agents, and suspends Grants they created. They cannot sign in, and those Agents and Grants stay refused until you re-enable them.",
  },
};

function UserConfirmDialog({
  dialog,
  onClose,
  onSaved,
  onReload,
}: {
  dialog: UserDialog | null;
  onClose: () => void;
  onSaved: (user: UserDto) => void;
  onReload: () => void;
}) {
  const api = useApi();
  if (!dialog) return null;
  const { kind, user } = dialog;
  const { title, label, body } = CONFIRM[kind];
  const write = (signal: AbortSignal) => {
    if (kind === "reset-mfa") return api.resetUserMfa(user.id, signal);
    return api.patchUser(user.id, kind === "demote" ? { role: "member" } : { disabled: true }, signal);
  };
  return (
    <ConfirmDialog
      open
      title={title(nameOf(user))}
      confirmLabel={label}
      onClose={onClose}
      onConfirm={async (signal) => onSaved((await write(signal)).user)}
      onAborted={onReload}
      onUnavailable={onReload}
    >
      <p className="text-muted">{body}</p>
    </ConfirmDialog>
  );
}

function InviteRow({ invite: i, onRevoke }: { invite: UserInviteDto; onRevoke: () => void }) {
  const st = inviteState(i);
  return (
    <li aria-label={`Invite ${i.email ?? i.id}`} className={LEDGER_ROW}>
      <div className="min-w-0 flex-1 basis-64">
        <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
          <span className={i.email ? "font-medium text-fg" : "text-muted"}>{i.email ?? "any email"}</span>
          <span className="text-xs font-medium text-muted">{ROLE_LABEL[i.role]}</span>
          <span className={cn("text-xs font-medium", st.cls)}>{st.label}</span>
        </div>
        <p className="mt-0.5 text-xs text-muted">
          {i.accepted_at ? `accepted ${relativeTime(i.accepted_at)}` : `expires ${relativeTime(i.expires_at)}`}
        </p>
      </div>
      {!i.accepted_at && (
        <Button size="icon" variant="ghost" className="h-8 w-8 text-muted hover:text-deny-ink" aria-label={`Revoke invite ${i.email ?? i.id}`} onClick={onRevoke}>
          <Trash2 className="h-4 w-4" />
        </Button>
      )}
    </li>
  );
}

const EXPIRY_HOURS = [24, 72, 168];

function CreateInviteDialog({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (i: UserInviteDto) => void }) {
  const api = useApi();
  const [f, setF] = useState({ email: "", role: "member" as UserRole, expires_in_hours: 72 });
  const [link, setLink] = useState<string | null>(null);
  const create = useAction(async () => {
    const r = await api.createInvite({
      ...(f.email.trim() ? { email: f.email.trim() } : {}),
      role: f.role,
      expires_in_hours: f.expires_in_hours,
    });
    setLink(inviteLink(r.invite_token));
    onCreated(r.invite);
  });

  const close = () => {
    setLink(null); // drop the one-time token
    create.setError(null);
    setF({ email: "", role: "member", expires_in_hours: 72 });
    onClose();
  };

  return (
    <ShownOnceDialog
      open={open}
      onClose={close}
      title="Create Invite"
      secret={
        link === null ? null : {
          title: "Copy the invite link now",
          warning: (
            <Alert tone="warning" title="This link is shown once">
              Anyone with it can register a single account. Send it over a trusted channel.
            </Alert>
          ),
          label: "Invite link",
          value: link,
          copyLabel: "Copy link",
          acknowledgement: "I have copied the invite link.",
        }
      }
    >
      <ActionForm action={create} submit={<><MailPlus className="h-4 w-4" /> Create Invite</>}>
        <Field label="Email (optional)" hint="Informational; the link itself is the credential.">
          {(id) => <Input id={id} type="email" value={f.email} onChange={(e) => setF((s) => ({ ...s, email: e.target.value }))} />}
        </Field>
        <Field label="Role">
          {(id) => (
            <Select id={id} value={f.role} onChange={(e) => setF((s) => ({ ...s, role: e.target.value as UserRole }))}>
              <option value="member">Member</option>
              <option value="admin">Admin</option>
            </Select>
          )}
        </Field>
        <Field label="Expires after">
          {(id) => (
            <Select id={id} value={f.expires_in_hours} onChange={(e) => setF((s) => ({ ...s, expires_in_hours: Number(e.target.value) }))}>
              {EXPIRY_HOURS.map((h) => <option key={h} value={h}>{h < 48 ? `${h} hours` : `${h / 24} days`}</option>)}
            </Select>
          )}
        </Field>
      </ActionForm>
    </ShownOnceDialog>
  );
}
