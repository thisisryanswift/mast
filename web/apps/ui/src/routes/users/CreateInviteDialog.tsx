import { useState } from "react";
import { MailPlus } from "lucide-react";
import { ActionForm } from "@/components/ActionForm";
import { ShownOnceDialog } from "@/components/ShownOnceDialog";
import { Alert } from "@/components/ui/alert";
import { Field, Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useApi } from "@/app/ApiContext";
import type { UserInviteDto, UserRole } from "@/lib/types";
import { useDialogWrite } from "@/lib/useDialogWrite";
import { ROLE_LABEL } from "./userMeta";

function inviteLink(token: string): string {
  const origin = typeof window === "undefined" ? "" : window.location.origin;
  return `${origin}/register?token=${encodeURIComponent(token)}`;
}

const EXPIRY_HOURS = [24, 72, 168];

export function CreateInviteDialog({
  open,
  onClose,
  onCreated,
}: {
  open: boolean;
  onClose: () => void;
  onCreated: (i: UserInviteDto) => void;
}) {
  return open ? <OpenCreateInviteDialog onClose={onClose} onCreated={onCreated} /> : null;
}

function OpenCreateInviteDialog({
  onClose,
  onCreated,
}: {
  onClose: () => void;
  onCreated: (i: UserInviteDto) => void;
}) {
  const api = useApi();
  const [f, setF] = useState({ email: "", role: "member" as UserRole, expires_in_hours: 72 });
  const [created, setCreated] = useState<{ link: string; role: UserRole } | null>(null);

  const create = useDialogWrite(
    async (signal) => {
      const r = await api.createInvite(
        {
          ...(f.email.trim() ? { email: f.email.trim() } : {}),
          role: f.role,
          expires_in_hours: f.expires_in_hours,
        },
        signal,
      );
      return r;
    },
    {
      onDone: (r) => {
        setCreated({ link: inviteLink(r.invite_token), role: r.invite.role });
        onCreated(r.invite);
      },
    },
  );

  const close = () => {
    create.cancel();
    setCreated(null);
    onClose();
  };

  return (
    <ShownOnceDialog
      open
      busy={create.pending}
      onClose={close}
      title="Create Invite"
      secret={
        created === null
          ? null
          : {
              title: "Copy the invite link now",
              warning: (
                <Alert tone="warning" title="This link is shown once">
                  Anyone with it can register a single <strong>{ROLE_LABEL[created.role]}</strong> User. Send it over a
                  trusted channel.
                </Alert>
              ),
              label: "Invite link",
              value: created.link,
              copyLabel: "Copy link",
              acknowledgement: "I have copied the invite link.",
            }
      }
    >
      <ActionForm
        action={create}
        onCancel={close}
        cancelDisabled={create.pending}
        submit={
          <>
            <MailPlus className="h-4 w-4" aria-hidden /> Create Invite
          </>
        }
      >
        <Field
          label="Email (optional)"
          hint="Label only — MAST does not send emails and anyone with the link can register with any email."
        >
          {(id) => (
            <Input
              id={id}
              type="email"
              placeholder="name@example.com"
              value={f.email}
              onChange={(e) => setF((s) => ({ ...s, email: e.target.value }))}
            />
          )}
        </Field>
        <Field label="Role">
          {(id) => (
            <Select id={id} value={f.role} onChange={(e) => setF((s) => ({ ...s, role: e.target.value as UserRole }))}>
              <option value="member">Member</option>
              <option value="admin">Admin</option>
            </Select>
          )}
        </Field>
        {f.role === "admin" && (
          <Alert tone="warning" title="Admin invite">
            Anyone who registers with this link gets full Admin privileges to manage Users, Invites, and instance
            settings.
          </Alert>
        )}
        <Field label="Expires after">
          {(id) => (
            <Select
              id={id}
              value={f.expires_in_hours}
              onChange={(e) => setF((s) => ({ ...s, expires_in_hours: Number(e.target.value) }))}
            >
              {EXPIRY_HOURS.map((h) => (
                <option key={h} value={h}>
                  {h < 48 ? `${h} hours` : `${h / 24} days`}
                </option>
              ))}
            </Select>
          )}
        </Field>
      </ActionForm>
    </ShownOnceDialog>
  );
}
