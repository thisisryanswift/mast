import { useState } from "react";
import { MailPlus, ShieldCheck, Trash2 } from "lucide-react";
import { ActionForm } from "@/components/ActionForm";
import { LoadedList } from "@/components/Loaded";
import { PageHeader, EmptyState } from "@/components/PageHeader";
import { ShownOnceDialog } from "@/components/ShownOnceDialog";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { useAction, useResource } from "@/lib/hooks";
import { relativeTime } from "@/lib/format";
import type { UserInviteDto, UserRole } from "@/lib/types";

function inviteLink(token: string): string {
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
        <PageHeader plate="helm" title="Users" />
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
        plate="helm"
        title="Users"
        description="Accounts and single-use registration invites."
        actions={
          <Button variant="primary" onClick={() => setCreating(true)}>
            <MailPlus className="h-4 w-4" /> Create Invite
          </Button>
        }
      />
      <div className="flex flex-col gap-8">
        <section>
          <h2 className="mb-3 text-base font-semibold text-fg">Accounts</h2>
          {users.error && <Alert tone="danger" className="mb-3">{users.error}</Alert>}
          <LoadedList
            what="Users"
            loading={users.loading && !users.data}
            items={users.data}
            label="Users"
            className="text-sm"
          >
            {(u) => (
              <li key={u.id} className="flex flex-wrap items-center gap-2.5 px-5 py-3.5">
                <span className="font-medium text-fg">{u.display_name}</span>
                <code className="font-mono text-[13px] text-muted">@{u.username}</code>
                {u.email && <span className="text-[13px] text-muted">{u.email}</span>}
                {u.mfa_enabled && <Badge tone="allow">2FA</Badge>}
                <Badge tone={u.role === "admin" ? "accent" : "neutral"} className="ml-auto">
                  {u.role === "admin" && <ShieldCheck className="h-3 w-3" />} {u.role}
                </Badge>
                <span className="text-xs text-muted">joined {relativeTime(u.created_at)}</span>
              </li>
            )}
          </LoadedList>
        </section>

        <section>
          <div className="mb-3 flex items-baseline justify-between gap-2">
            <h2 className="text-base font-semibold text-fg">Invites</h2>
            <span className="text-[13px] text-muted">Single-use links; token is shown once.</span>
          </div>
          {invites.error && <Alert tone="danger" className="mb-3">{invites.error}</Alert>}
          <LoadedList
            what="Invites"
            loading={invites.loading && !invites.data}
            items={invites.data}
            label="Invites"
            className="text-sm"
            empty={
              <EmptyState icon={<MailPlus className="h-8 w-8" />} title="No Invites">
                Create an Invite to let someone register their own MAST account.
              </EmptyState>
            }
          >
            {(i) => {
              const st = inviteState(i);
              return (
                <li key={i.id} aria-label={`Invite ${i.email ?? i.id}`} className="flex flex-wrap items-center gap-2.5 px-5 py-3.5">
                  <span>{i.email ?? <span className="text-muted">any email</span>}</span>
                  <Badge>{i.role}</Badge>
                  <Badge tone={st.tone}>{st.label}</Badge>
                  <span className="ml-auto text-xs text-muted">
                    {i.accepted_at ? `accepted ${relativeTime(i.accepted_at)}` : `expires ${relativeTime(i.expires_at)}`}
                  </span>
                  {!i.accepted_at && (
                    <Button size="icon" variant="ghost" className="h-8 w-8 text-muted hover:text-deny-ink" aria-label={`Revoke invite ${i.email ?? i.id}`} onClick={() => setRevoking(i)}>
                      <Trash2 className="h-4 w-4" />
                    </Button>
                  )}
                </li>
              );
            }}
          </LoadedList>
        </section>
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
