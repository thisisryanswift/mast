import { useState, type FormEvent } from "react";
import { MailPlus, ShieldCheck, Trash2, Users } from "lucide-react";
import { PageHeader, EmptyState } from "@/components/PageHeader";
import { CopyButton } from "@/components/CopyButton";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Dialog } from "@/components/ui/dialog";
import { Field, Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { useResource } from "@/lib/hooks";
import { errorMessage } from "@/lib/api";
import { relativeTime } from "@/lib/format";
import type { UserInviteDto, UserRole } from "@/lib/types";

export function inviteLink(token: string): string {
  const origin = typeof window === "undefined" ? "" : window.location.origin;
  return `${origin}/register?token=${encodeURIComponent(token)}`;
}

function inviteState(i: UserInviteDto, now = Date.now()): { tone: "allow" | "ask" | "neutral"; label: string } {
  if (i.accepted_at) return { tone: "allow", label: "accepted" };
  if (i.expires_at < now) return { tone: "neutral", label: "expired" };
  return { tone: "ask", label: "pending" };
}

/** Admin-only: Users list and single-use Invite management. */
export function UsersPage() {
  const auth = useAuth();
  const role = auth.status?.user?.role;
  if (!role) return <p className="text-sm text-muted">Loading…</p>;
  if (role !== "admin") {
    return (
      <>
        <PageHeader title="Users" />
        <Alert tone="warning" title="Admins only">Only admin Users can manage Users and Invites.</Alert>
      </>
    );
  }
  return <UsersAdmin />;
}

function UsersAdmin() {
  const api = useApi();
  const users = useResource(() => api.listUsers().then((r) => r.users), []);
  const invites = useResource(() => api.listInvites().then((r) => r.invites), []);
  const [creating, setCreating] = useState(false);
  const [revoking, setRevoking] = useState<UserInviteDto | null>(null);

  return (
    <>
      <PageHeader
        title="Users"
        description="Each User owns their own Vaults and Agents. Sharing happens only through explicit cross-User Grants."
        actions={
          <Button variant="primary" onClick={() => setCreating(true)}>
            <MailPlus className="h-4 w-4" /> Create Invite
          </Button>
        }
      />
      <div className="flex flex-col gap-4">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2"><Users className="h-4 w-4 text-accent" /> Users</CardTitle>
          </CardHeader>
          <CardContent>
            {users.error && <Alert tone="danger">{users.error}</Alert>}
            {users.loading && !users.data ? (
              <p className="text-sm text-muted">Loading Users…</p>
            ) : (
              <ul aria-label="Users" className="divide-y divide-border rounded-md border border-border text-sm">
                {users.data?.map((u) => (
                  <li key={u.id} className="flex flex-wrap items-center gap-2 px-3 py-2">
                    <span className="font-medium">{u.display_name}</span>
                    <code className="font-mono text-xs text-muted">@{u.username}</code>
                    {u.email && <span className="text-xs text-muted">{u.email}</span>}
                    <Badge tone={u.role === "admin" ? "accent" : "neutral"} className="ml-auto">
                      {u.role === "admin" && <ShieldCheck className="h-3 w-3" />} {u.role}
                    </Badge>
                    <span className="text-[11px] text-muted">joined {relativeTime(u.created_at)}</span>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Invites</CardTitle>
            <CardDescription>Single-use registration links. The token is shown once at creation.</CardDescription>
          </CardHeader>
          <CardContent>
            {invites.error && <Alert tone="danger">{invites.error}</Alert>}
            {invites.loading && !invites.data ? (
              <p className="text-sm text-muted">Loading Invites…</p>
            ) : invites.data?.length === 0 ? (
              <EmptyState icon={<MailPlus className="h-8 w-8" />} title="No Invites">
                Create an Invite to let someone register their own MAST account.
              </EmptyState>
            ) : (
              <ul aria-label="Invites" className="divide-y divide-border rounded-md border border-border text-sm">
                {invites.data?.map((i) => {
                  const st = inviteState(i);
                  return (
                    <li key={i.id} aria-label={`Invite ${i.email ?? i.id}`} className="flex flex-wrap items-center gap-2 px-3 py-2">
                      <span>{i.email ?? <span className="text-muted">any email</span>}</span>
                      <Badge>{i.role}</Badge>
                      <Badge tone={st.tone}>{st.label}</Badge>
                      <span className="ml-auto text-[11px] text-muted">
                        {i.accepted_at ? `accepted ${relativeTime(i.accepted_at)}` : `expires ${relativeTime(i.expires_at)}`}
                      </span>
                      {!i.accepted_at && (
                        <Button size="icon" variant="ghost" className="text-rose-300" aria-label={`Revoke invite ${i.email ?? i.id}`} onClick={() => setRevoking(i)}>
                          <Trash2 className="h-4 w-4" />
                        </Button>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>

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
      >
        <p className="text-muted">The registration link stops working immediately.</p>
      </ConfirmDialog>
    </>
  );
}

const EXPIRY_HOURS = [24, 72, 168];

function CreateInviteDialog({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (i: UserInviteDto) => void }) {
  const api = useApi();
  const [f, setF] = useState({ email: "", role: "member" as UserRole, expires_in_hours: 72 });
  const [link, setLink] = useState<string | null>(null);
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const close = () => {
    setLink(null); // drop the one-time token
    setAck(false);
    setError(null);
    setF({ email: "", role: "member", expires_in_hours: 72 });
    onClose();
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api.createInvite({
        ...(f.email.trim() ? { email: f.email.trim() } : {}),
        role: f.role,
        expires_in_hours: f.expires_in_hours,
      });
      setLink(inviteLink(r.invite_token));
      onCreated(r.invite);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onClose={close}
      dismissible={!link || ack}
      title={link ? "Copy the invite link now" : "Create Invite"}
      footer={link ? <Button variant="primary" disabled={!ack} onClick={close}>Done</Button> : undefined}
    >
      {link ? (
        <div className="flex flex-col gap-4">
          <Alert tone="warning" title="This link is shown once">
            Anyone with it can register a single account. Send it over a trusted channel.
          </Alert>
          <div className="flex items-center gap-2 rounded-md border border-amber-500/40 bg-amber-500/5 p-3">
            <code aria-label="Invite link" className="min-w-0 flex-1 break-all font-mono text-xs">{link}</code>
            <CopyButton value={link} label="Copy link" />
          </div>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
            I have copied the invite link.
          </label>
        </div>
      ) : (
        <form onSubmit={submit} className="flex flex-col gap-4">
          {error && <Alert tone="danger">{error}</Alert>}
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
          <div className="flex justify-end">
            <Button type="submit" variant="primary" loading={busy}><MailPlus className="h-4 w-4" /> Create Invite</Button>
          </div>
        </form>
      )}
    </Dialog>
  );
}
