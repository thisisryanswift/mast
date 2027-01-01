import type { RefObject } from "react";
import { Link } from "react-router-dom";
import { ArrowRight, ChevronLeft, Pencil } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/cn";
import type { UserDto } from "@/lib/types";
import { LEDGER_ROW_TOP } from "../services/serviceMeta";
import type { UserActionKind } from "./UserConfirmDialog";
import { nameOf, ROLE_LABEL, TimeStamp } from "./userMeta";

/** Editorial ledger detail inspector for the currently selected User (matching Vaults, Bundles & Agents). */
export function UserDetail({
  user: u,
  isMe,
  editBtnRef,
  onStartEdit,
  onConfirm,
  onBack,
}: {
  user: UserDto;
  isMe: boolean;
  editBtnRef: RefObject<HTMLButtonElement | null>;
  onStartEdit: () => void;
  onConfirm: (kind: UserActionKind) => void;
  onBack: () => void;
}) {
  const disabled = !!u.disabled_at;
  return (
    <div className="flex flex-col gap-5 p-5 sm:p-6" aria-label={`Details for ${nameOf(u)}`}>
      <button
        type="button"
        onClick={onBack}
        className="-my-2 inline-flex min-h-11 w-fit items-center gap-1 text-xs font-medium text-muted hover:text-fg lg:hidden"
      >
        <ChevronLeft className="h-3.5 w-3.5" aria-hidden /> All Users
      </button>

      {/* Editorial header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <h3 className={cn("break-words font-display text-[30px] font-normal leading-tight", disabled ? "text-muted" : "text-fg")}>
            {u.display_name}
          </h3>
          <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[13px] text-muted">
            <code className="break-all font-mono text-xs">@{u.username}</code>
            {isMe && <span className="text-xs text-muted">(you)</span>}
            {disabled && <Badge tone="deny">Disabled</Badge>}
            <Badge tone={!disabled && u.role === "admin" ? "info" : "neutral"}>{ROLE_LABEL[u.role]}</Badge>
            {u.totp_enabled && <Badge tone="allow">2FA</Badge>}
            {u.require_strong_auth && (
              <Badge tone="ask" title="Requires 2FA or Passkey for sign-in and step-up">
                Strong auth
              </Badge>
            )}
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          <Button
            ref={editBtnRef}
            size="sm"
            variant="secondary"
            className="min-h-11 sm:min-h-8"
            aria-label={`Edit ${nameOf(u)}`}
            onClick={onStartEdit}
          >
            <Pencil className="h-3.5 w-3.5 shrink-0" aria-hidden /> Edit
          </Button>
        </div>
      </div>

      {/* Hairline ledger rows: each property paired with its action */}
      <dl className="divide-y divide-border/70 border-t border-border/70 text-sm">
        <div className={LEDGER_ROW_TOP}>
          <dt className="text-xs font-medium text-muted sm:pt-0.5">Status</dt>
          <dd className="flex min-w-0 flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 flex-1">
              <div className={cn("font-medium", disabled ? "text-deny-ink" : "text-allow-ink")}>
                {disabled ? "Disabled" : "Active"}
              </div>
              <p className="mt-0.5 text-xs text-muted">
                {disabled ? (
                  <>
                    Disabled <TimeStamp ts={u.disabled_at} />. Sign-in, owned Agents, and created Grants are blocked.
                  </>
                ) : (
                  "Can sign in and use assigned Vaults and Agents."
                )}
              </p>
            </div>
            {!isMe &&
              (disabled ? (
                <Button
                  size="sm"
                  variant="ghost"
                  className="-ml-3 min-h-11 shrink-0 sm:ml-0 sm:-mr-3 sm:min-h-8"
                  aria-label={`Re-enable ${nameOf(u)}`}
                  onClick={() => onConfirm("reenable")}
                >
                  Re-enable
                </Button>
              ) : (
                <Button
                  size="sm"
                  variant="ghost"
                  className="-ml-3 min-h-11 shrink-0 text-deny-ink hover:text-deny-ink sm:ml-0 sm:-mr-3 sm:min-h-8"
                  aria-label={`Disable ${nameOf(u)}`}
                  onClick={() => onConfirm("disable")}
                >
                  Disable
                </Button>
              ))}
          </dd>
        </div>

        <div className={LEDGER_ROW_TOP}>
          <dt className="text-xs font-medium text-muted sm:pt-0.5">Role</dt>
          <dd className="flex min-w-0 flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 flex-1">
              <div className={cn("text-[13.5px] font-medium", disabled ? "text-muted" : "text-fg")}>
                {ROLE_LABEL[u.role]}
              </div>
              <p className="mt-0.5 text-xs text-muted">
                {u.role === "admin"
                  ? "Can manage Users, Invites, and instance-level security settings."
                  : "Standard access to granted Vaults, Services, and Agents."}
              </p>
            </div>
            {!isMe &&
              (u.role === "admin" ? (
                <Button
                  size="sm"
                  variant="ghost"
                  className="-ml-3 min-h-11 shrink-0 sm:ml-0 sm:-mr-3 sm:min-h-8"
                  aria-label={`Make member: ${nameOf(u)}`}
                  onClick={() => onConfirm("demote")}
                >
                  Make member
                </Button>
              ) : (
                <Button
                  size="sm"
                  variant="ghost"
                  className="-ml-3 min-h-11 shrink-0 sm:ml-0 sm:-mr-3 sm:min-h-8"
                  aria-label={`Make admin: ${nameOf(u)}`}
                  onClick={() => onConfirm("promote")}
                >
                  Make admin
                </Button>
              ))}
          </dd>
        </div>

        <div className={LEDGER_ROW_TOP}>
          <dt className="text-xs font-medium text-muted sm:pt-0.5">Email</dt>
          <dd className="min-w-0">
            {u.email ? (
              <span className="break-all text-[13.5px] text-fg">{u.email}</span>
            ) : (
              <span className="text-[13.5px] text-muted">Not set</span>
            )}
          </dd>
        </div>

        <div className={LEDGER_ROW_TOP}>
          <dt className="text-xs font-medium text-muted sm:pt-0.5">Security</dt>
          <dd className="flex min-w-0 flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 flex-1">
              <div className="text-[13.5px] text-fg">
                {u.totp_enabled ? "Authenticator app (2FA) enabled" : "No authenticator app enrolled"}
              </div>
              <p className="mt-0.5 text-xs text-muted">
                {u.require_strong_auth
                  ? "Strong auth is required (2FA or Passkey for sign-in and step-up)."
                  : "Strong auth is not required."}
              </p>
            </div>
            {isMe ? (
              <Link
                to="/account"
                className="-ml-3 inline-flex min-h-11 shrink-0 items-center gap-1.5 rounded-sm px-3 text-[13px] font-medium text-muted transition-colors hover:bg-surface-2 hover:text-fg sm:ml-0 sm:-mr-3 sm:min-h-8"
              >
                Account &amp; Security <ArrowRight className="h-3.5 w-3.5 shrink-0" aria-hidden />
              </Link>
            ) : (
              (u.totp_enabled || u.require_strong_auth) && (
                <Button
                  size="sm"
                  variant="ghost"
                  className="-ml-3 min-h-11 shrink-0 sm:ml-0 sm:-mr-3 sm:min-h-8"
                  aria-label={`Reset MFA for ${nameOf(u)}`}
                  onClick={() => onConfirm("reset-mfa")}
                >
                  Reset MFA
                </Button>
              )
            )}
          </dd>
        </div>

        <div className={LEDGER_ROW_TOP}>
          <dt className="text-xs font-medium text-muted sm:pt-0.5">Joined</dt>
          <dd className="min-w-0 text-[13.5px] text-fg">
            <TimeStamp ts={u.created_at} />
          </dd>
        </div>
      </dl>
    </div>
  );
}
