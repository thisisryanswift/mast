import type { ReactNode, RefObject } from "react";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import type { ButtonProps } from "@/components/ui/button";
import { useApi } from "@/app/ApiContext";
import type { PatchUserRequest, UserDto } from "@/lib/types";
import { nameOf } from "./userMeta";

/** Every privilege, status, or security action on another User is confirmed first. */
export type UserActionKind = "promote" | "demote" | "reset-mfa" | "disable" | "reenable";
export type UserDialog = { kind: UserActionKind; user: UserDto };

const CONFIRM: Record<
  UserActionKind,
  {
    title: (name: string) => string;
    label: string;
    variant: ButtonProps["variant"];
    body: (user: UserDto) => ReactNode;
    receipt: (user: UserDto, changed?: boolean) => string;
  }
> = {
  promote: {
    title: (name) => `Make ${name} an Admin?`,
    label: "Make admin",
    variant: "warning",
    body: () => (
      <p className="text-muted">
        Admins have full instance-wide authority: they can manage all Users, create Admin Invites, reset MFA, disable
        other Admins, and authorize private-IP egress.
      </p>
    ),
    receipt: (u) => `${nameOf(u)} is now an Admin.`,
  },
  demote: {
    title: (name) => `Make ${name} a member?`,
    label: "Make member",
    variant: "danger",
    body: () => (
      <p className="text-muted">
        They can no longer manage Users and Invites. Their Vaults, Agents and Grants stay as they are.
      </p>
    ),
    receipt: (u) => `${nameOf(u)} is now a Member.`,
  },
  "reset-mfa": {
    title: (name) => `Reset MFA for ${name}?`,
    label: "Reset MFA",
    variant: "danger",
    body: (u) => (
      <div className="flex flex-col gap-2.5 text-muted">
        <ul className="list-disc space-y-1 pl-4">
          <li>Disables their authenticator app (TOTP)</li>
          <li>Deletes their recovery codes</li>
          <li>Clears the strong-auth login requirement</li>
          <li>Signs out their active sessions</li>
        </ul>
        <p className="text-xs">Their Passkeys and any existing password stay unchanged.</p>
        {u.disabled_at !== null && (
          <p className="text-xs font-medium text-fg">This does not re-enable their disabled User.</p>
        )}
      </div>
    ),
    receipt: (u, changed) =>
      changed === false
        ? `${nameOf(u)} had no active TOTP or strong-auth requirement to reset.`
        : `Reset MFA for ${nameOf(u)} and signed out active sessions.`,
  },
  disable: {
    title: (name) => `Disable ${name}?`,
    label: "Disable User",
    variant: "danger",
    body: () => (
      <p className="text-muted">
        This immediately ends their sessions, blocks their Agents, and suspends Grants they created. They cannot sign
        in, and those Agents and Grants stay refused until you re-enable them.
      </p>
    ),
    receipt: (u) => `Disabled ${nameOf(u)}.`,
  },
  reenable: {
    title: (name) => `Re-enable ${name}?`,
    label: "Re-enable User",
    variant: "primary",
    body: () => (
      <p className="text-muted">
        This restores sign-in access and immediately reactivates any unrevoked, unexpired Agent tokens and Grants they
        created.
      </p>
    ),
    receipt: (u) => `Re-enabled ${nameOf(u)}.`,
  },
};

export function UserConfirmDialog({
  dialog,
  restoreFocusRef,
  onClose,
  onSaved,
  onReload,
}: {
  dialog: UserDialog | null;
  restoreFocusRef: RefObject<HTMLElement | null>;
  onClose: () => void;
  onSaved: (user: UserDto, receipt: string) => void;
  onReload: () => void;
}) {
  const api = useApi();
  if (!dialog) return null;
  const { kind, user } = dialog;
  const spec = CONFIRM[kind];
  const execute = async (signal: AbortSignal) => {
    if (kind === "reset-mfa") {
      const res = await api.resetUserMfa(user.id, signal);
      onSaved(res.user, spec.receipt(res.user, res.changed));
      return;
    }
    const patch: PatchUserRequest =
      kind === "promote"
        ? { role: "admin" }
        : kind === "demote"
          ? { role: "member" }
          : kind === "disable"
            ? { disabled: true }
            : { disabled: false };
    const res = await api.patchUser(user.id, patch, signal);
    onSaved(res.user, spec.receipt(res.user));
  };
  return (
    <ConfirmDialog
      open
      title={spec.title(nameOf(user))}
      confirmLabel={spec.label}
      confirmVariant={spec.variant}
      restoreFocusRef={restoreFocusRef}
      onClose={onClose}
      onConfirm={execute}
      onAborted={onReload}
      onUnavailable={onReload}
    >
      {spec.body(user)}
    </ConfirmDialog>
  );
}
