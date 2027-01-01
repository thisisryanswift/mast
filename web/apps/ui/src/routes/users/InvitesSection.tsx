import { useId, useMemo, useState, type RefObject } from "react";
import { ChevronDown, XCircle } from "lucide-react";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { LoadError, LoadingSkeleton } from "@/components/Loaded";
import { Badge, type BadgeTone } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useApi } from "@/app/ApiContext";
import { cn } from "@/lib/cn";
import { useExpired, useResource } from "@/lib/hooks";
import type { UserDto, UserInviteDto } from "@/lib/types";
import { CreateInviteDialog } from "./CreateInviteDialog";
import { ROLE_LABEL, SectionHeading, TimeStamp } from "./userMeta";

function inviteStatus(i: UserInviteDto, expired: boolean): { tone: BadgeTone; label: string } {
  if (i.accepted_at) return { tone: "allow", label: "Accepted" };
  if (expired) return { tone: "neutral", label: "Expired" };
  return { tone: "ask", label: "Pending" };
}

const inviteLabel = (i: UserInviteDto) => i.email ?? "open link (any email)";

/** Framed ledger of single-use Invites, with creating and revoking them. */
export function InvitesSection({
  userById,
  creating,
  onCloseCreate,
  createBtnRef,
  onStatus,
}: {
  userById: ReadonlyMap<string, UserDto>;
  /** Whether the page's Create Invite action is open. */
  creating: boolean;
  onCloseCreate: () => void;
  /** Gets the focus back when the revoked Invite's row is gone. */
  createBtnRef: RefObject<HTMLButtonElement | null>;
  onStatus: (message: string) => void;
}) {
  const api = useApi();
  const invitesHeadingId = useId();
  const invites = useResource(() => api.listInvites().then((r) => r.invites), []);
  const [revoking, setRevoking] = useState<UserInviteDto | null>(null);
  const allInvites = invites.data ?? [];

  // Re-evaluate pending vs. expired invites at the exact millisecond the next pending invite expires.
  const nextPendingExpiry = useMemo(() => {
    const now = Date.now();
    let earliest = Infinity;
    for (const i of allInvites) {
      if (!i.accepted_at && i.expires_at > now && i.expires_at < earliest) earliest = i.expires_at;
    }
    return earliest;
  }, [allInvites]);
  const nextExpiredTick = useExpired(nextPendingExpiry);

  const { pendingInvites, historyInvites, acceptedCount, expiredCount } = useMemo(() => {
    void nextExpiredTick;
    const now = Date.now();
    const pending: UserInviteDto[] = [];
    const history: UserInviteDto[] = [];
    let accepted = 0;
    let expired = 0;
    for (const i of allInvites) {
      if (i.accepted_at) {
        accepted++;
        history.push(i);
      } else if (i.expires_at <= now) {
        expired++;
        history.push(i);
      } else {
        pending.push(i);
      }
    }
    return { pendingInvites: pending, historyInvites: history, acceptedCount: accepted, expiredCount: expired };
  }, [allInvites, nextExpiredTick]);

  const revokingExpired = revoking ? revoking.expires_at <= Date.now() : false;

  return (
    <>
      <section aria-labelledby={invitesHeadingId}>
        <SectionHeading id={invitesHeadingId} note="Single-use links; shown once on creation.">
          Invites{invites.data && ` (${pendingInvites.length} pending)`}
        </SectionHeading>
        {invites.error && <LoadError error={invites.error} reloading={invites.reloading} onRetry={invites.reload} />}
        {!invites.data && !invites.error ? (
          <LoadingSkeleton what="Invites" rows={2} />
        ) : !invites.data ? null : allInvites.length === 0 ? (
          <div className="rounded-sm border border-border bg-surface px-4 py-4 text-[13px] text-muted">
            No invites yet. Create an Invite to generate a single-use registration link.
          </div>
        ) : (
          <div className="overflow-hidden rounded-sm border border-border bg-surface">
            {pendingInvites.length === 0 ? (
              <p className="px-4 py-3 text-[13px] text-muted">No pending invites.</p>
            ) : (
              <ul aria-label="Pending Invites" className="divide-y divide-border/70">
                {pendingInvites.map((i) => (
                  <InviteRow key={i.id} invite={i} userById={userById} onRevoke={() => setRevoking(i)} />
                ))}
              </ul>
            )}
            {historyInvites.length > 0 && (
              <details className="group border-t border-border bg-bg/40">
                <summary className="flex min-h-11 cursor-pointer list-none items-center justify-between gap-2 px-4 py-2.5 text-xs font-medium text-muted transition-colors hover:text-fg sm:min-h-0">
                  <span>
                    History ({acceptedCount} accepted · {expiredCount} expired)
                  </span>
                  <ChevronDown
                    className="h-3.5 w-3.5 transition-transform group-open:rotate-180"
                    aria-hidden
                  />
                </summary>
                <ul aria-label="Invite history" className="divide-y divide-border/70 border-t border-border bg-surface">
                  {historyInvites.map((i) => (
                    <InviteRow key={i.id} invite={i} userById={userById} onRevoke={() => setRevoking(i)} />
                  ))}
                </ul>
              </details>
            )}
          </div>
        )}
      </section>

      <CreateInviteDialog
        open={creating}
        onClose={onCloseCreate}
        onCreated={(i) => {
          invites.setData((l) => [i, ...(l ?? [])]);
          onStatus(`Created ${ROLE_LABEL[i.role]} invite for ${inviteLabel(i)}.`);
        }}
      />

      <ConfirmDialog
        open={!!revoking}
        title={
          revoking
            ? revokingExpired
              ? `Remove expired ${ROLE_LABEL[revoking.role]} invite for ${inviteLabel(revoking)}?`
              : `Revoke ${ROLE_LABEL[revoking.role]} invite for ${inviteLabel(revoking)}?`
            : "Revoke Invite?"
        }
        confirmLabel={revokingExpired ? "Remove Invite" : "Revoke Invite"}
        restoreFocusRef={createBtnRef}
        onClose={() => setRevoking(null)}
        onConfirm={async (signal) => {
          if (!revoking) return;
          const target = revoking;
          const expired = target.expires_at <= Date.now();
          await api.deleteInvite(target.id, signal);
          invites.setData((l) => l?.filter((x) => x.id !== target.id));
          onStatus(
            expired
              ? `Removed expired invite for ${inviteLabel(target)}.`
              : `Revoked ${ROLE_LABEL[target.role]} invite for ${inviteLabel(target)}.`,
          );
        }}
        onAborted={invites.reload}
        onUnavailable={invites.reload}
      >
        <p className="text-muted">
          {revokingExpired
            ? "Removes this expired invite record from the list."
            : `The single-use ${revoking ? ROLE_LABEL[revoking.role] : ""} registration link stops working immediately.`}
        </p>
      </ConfirmDialog>
    </>
  );
}

function InviteRow({
  invite: i,
  userById,
  onRevoke,
}: {
  invite: UserInviteDto;
  userById: ReadonlyMap<string, UserDto>;
  onRevoke: () => void;
}) {
  const expired = useExpired(i.expires_at);
  const st = inviteStatus(i, expired);
  const creator = userById.get(i.created_by_user_id);
  const acceptor = i.accepted_by_user_id ? userById.get(i.accepted_by_user_id) : undefined;
  const isExpiredRecord = !i.accepted_at && expired;

  return (
    <li
      aria-label={`Invite ${i.email ?? i.id}`}
      className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 px-4 py-3 text-sm"
    >
      <div className="min-w-0 flex-1 basis-64">
        <div className="flex flex-wrap items-center gap-2">
          <span className={cn("break-all font-medium", isExpiredRecord ? "text-muted" : "text-fg")}>
            {i.email ?? "Any email (open link)"}
          </span>
          <Badge tone="neutral">{ROLE_LABEL[i.role]}</Badge>
          <Badge tone={st.tone}>{st.label}</Badge>
        </div>
        <p className="mt-1 text-xs text-muted">
          {i.accepted_at ? (
            <>
              Accepted{" "}
              {acceptor && (
                <>
                  by <code className="font-mono">@{acceptor.username}</code>{" "}
                </>
              )}
              <TimeStamp ts={i.accepted_at} />
            </>
          ) : expired ? (
            <>
              Expired <TimeStamp ts={i.expires_at} />
            </>
          ) : (
            <>
              Expires <TimeStamp ts={i.expires_at} />
            </>
          )}
          {creator && (
            <>
              {" · created by "}
              <code className="font-mono">@{creator.username}</code>
            </>
          )}
        </p>
      </div>
      {!i.accepted_at &&
        (expired ? (
          <Button
            size="sm"
            variant="ghost"
            className="-ml-3 min-h-11 shrink-0 sm:ml-0 sm:-mr-3 sm:min-h-8"
            aria-label={`Remove expired invite ${i.email ?? i.id}`}
            onClick={onRevoke}
          >
            Remove
          </Button>
        ) : (
          <Button
            size="sm"
            variant="ghost"
            className="-ml-3 min-h-11 shrink-0 text-deny-ink hover:text-deny-ink sm:ml-0 sm:-mr-3 sm:min-h-8"
            aria-label={`Revoke invite ${i.email ?? i.id}`}
            onClick={onRevoke}
          >
            <XCircle className="h-3.5 w-3.5 shrink-0" aria-hidden /> Revoke
          </Button>
        ))}
    </li>
  );
}
