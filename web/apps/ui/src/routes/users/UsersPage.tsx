import { useEffect, useId, useMemo, useRef, useState, type ReactNode, type RefObject } from "react";
import { Link } from "react-router-dom";
import {
  ArrowRight,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  MailPlus,
  Pencil,
  Search,
  X,
  XCircle,
} from "lucide-react";
import { ActionForm } from "@/components/ActionForm";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { LoadError, LoadingSkeleton } from "@/components/Loaded";
import { PageHeader } from "@/components/PageHeader";
import { ShownOnceDialog } from "@/components/ShownOnceDialog";
import { Alert } from "@/components/ui/alert";
import { Badge, type BadgeTone } from "@/components/ui/badge";
import { Button, type ButtonProps } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { ApiError, errorMessage } from "@/lib/api";
import { cn } from "@/lib/cn";
import { formatTime, relativeTime } from "@/lib/format";
import { useExpired, useResource } from "@/lib/hooks";
import { useDialogWrite } from "@/lib/useDialogWrite";
import type { PatchUserRequest, UserDto, UserInviteDto, UserRole } from "@/lib/types";
import { LEDGER_ROW_TOP } from "../services/serviceMeta";

type UserFilter = "all" | "admin" | "disabled";

function inviteLink(token: string): string {
  const origin = typeof window === "undefined" ? "" : window.location.origin;
  return `${origin}/register?token=${encodeURIComponent(token)}`;
}

function inviteStatus(i: UserInviteDto, expired: boolean): { tone: BadgeTone; label: string } {
  if (i.accepted_at) return { tone: "allow", label: "Accepted" };
  if (expired) return { tone: "neutral", label: "Expired" };
  return { tone: "ask", label: "Pending" };
}

/** Only the username is unique. */
const nameOf = (u: UserDto) => `${u.display_name} (@${u.username})`;

const inviteLabel = (i: UserInviteDto) => i.email ?? "open link (any email)";

const ROLE_LABEL: Record<UserRole, string> = { admin: "Admin", member: "Member" };

function matchesUser(u: UserDto, query: string, filter: UserFilter): boolean {
  if (filter === "admin" && u.role !== "admin") return false;
  if (filter === "disabled" && !u.disabled_at) return false;
  if (!query) return true;
  const q = query.toLowerCase();
  return (
    u.display_name.toLowerCase().includes(q) ||
    u.username.toLowerCase().includes(q) ||
    (u.email?.toLowerCase().includes(q) ?? false)
  );
}

function TimeStamp({ ts, className }: { ts: number | null | undefined; className?: string }) {
  if (!ts) return <span className={className}>—</span>;
  return (
    <time dateTime={new Date(ts).toISOString()} title={formatTime(ts)} className={className}>
      {relativeTime(ts)}
    </time>
  );
}

function SectionHeading({ id, children, note }: { id: string; children: ReactNode; note?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-baseline justify-between gap-2 pb-2">
      <h2 id={id} className="font-sans text-xs font-semibold uppercase tracking-[0.06em] text-muted">
        {children}
      </h2>
      {note && <span className="text-xs text-muted">{note}</span>}
    </div>
  );
}

/** Admin-only: 2-pane Users workbench and single-use Invite management. */
export function UsersPage() {
  const auth = useAuth();
  const me = auth.status?.user;
  if (!me) {
    return (
      <>
        <PageHeader plate="helm" title="Users" description="Users and single-use registration invites." />
        <LoadingSkeleton what="Users" />
      </>
    );
  }
  if (me.role !== "admin") {
    return (
      <>
        <PageHeader plate="helm" title="Users" />
        <Alert tone="warning" title="Admins only">
          Only admin Users can manage Users and Invites. Manage your own profile and credentials in{" "}
          <Link to="/account" className="font-medium text-fg underline underline-offset-2 hover:text-accent">
            Account &amp; Security
          </Link>
          .
        </Alert>
      </>
    );
  }
  return <UsersAdmin myId={me.id} />;
}

/** Every privilege, status, or security action on another User is confirmed first. */
type UserDialog = { kind: "promote" | "demote" | "reset-mfa" | "disable" | "reenable"; user: UserDto };

function UsersAdmin({ myId }: { myId: string }) {
  const api = useApi();
  const auth = useAuth();
  const usersHeadingId = useId();
  const invitesHeadingId = useId();
  const users = useResource(() => api.listUsers().then((r) => r.users), []);
  const invites = useResource(() => api.listInvites().then((r) => r.invites), []);

  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<UserFilter>("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [mobileDetailOpen, setMobileDetailOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editDirty, setEditDirty] = useState(false);
  const [pendingNav, setPendingNav] = useState<(() => void) | null>(null);

  const [creating, setCreating] = useState(false);
  const [revoking, setRevoking] = useState<UserInviteDto | null>(null);
  const [dialog, setDialog] = useState<UserDialog | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [pageError, setPageError] = useState<string | null>(null);

  const editBtnRef = useRef<HTMLButtonElement | null>(null);
  const createInviteBtnRef = useRef<HTMLButtonElement | null>(null);
  const shouldRestoreEditFocus = useRef(false);

  const allUsers = users.data ?? [];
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

  const userById = useMemo(() => new Map(allUsers.map((u) => [u.id, u])), [allUsers]);
  const adminCount = useMemo(() => allUsers.filter((u) => u.role === "admin").length, [allUsers]);
  const disabledCount = useMemo(() => allUsers.filter((u) => !!u.disabled_at).length, [allUsers]);

  const trimmedQuery = query.trim();
  const filteredUsers = useMemo(
    () => allUsers.filter((u) => matchesUser(u, trimmedQuery, filter)),
    [allUsers, trimmedQuery, filter],
  );

  const editingUser = editingId ? (allUsers.find((u) => u.id === editingId) ?? null) : null;
  const selected = filteredUsers.find((u) => u.id === selectedId) ?? filteredUsers[0] ?? null;
  const activeId = editingUser?.id ?? selected?.id;
  const showMobileDetail = mobileDetailOpen && Boolean(editingUser || selected);

  // Restore focus to the detail Edit button right after closing EditUserPane.
  useEffect(() => {
    if (!editingId && shouldRestoreEditFocus.current) {
      shouldRestoreEditFocus.current = false;
      editBtnRef.current?.focus();
    }
  }, [editingId]);

  // If the User being edited disappears on reload (deleted concurrently), close edit mode cleanly.
  useEffect(() => {
    if (editingId && users.data && !users.data.some((u) => u.id === editingId)) {
      setEditingId(null);
      setEditDirty(false);
    }
  }, [editingId, users.data]);

  const replace = (saved: UserDto) => {
    users.setData((l) => l?.map((u) => (u.id === saved.id ? saved : u)));
    if (saved.id === myId) void auth.refresh();
  };

  const guardEditNav = (action: () => void) => {
    if (editingId && editDirty) {
      setPendingNav(() => action);
      return;
    }
    setEditingId(null);
    setEditDirty(false);
    action();
  };

  const selectUser = (id: string) => {
    if (editingId === id) {
      setMobileDetailOpen(true);
      return;
    }
    guardEditNav(() => {
      setSelectedId(id);
      setMobileDetailOpen(true);
    });
  };

  const updateQuery = (next: string) => {
    guardEditNav(() => setQuery(next));
  };

  const updateFilter = (next: UserFilter) => {
    if (next === filter) return;
    guardEditNav(() => setFilter(next));
  };

  const clearFilters = () => {
    guardEditNav(() => {
      setQuery("");
      setFilter("all");
    });
  };

  const closeEdit = (restoreFocus = true) => {
    shouldRestoreEditFocus.current = restoreFocus;
    setEditingId(null);
    setEditDirty(false);
  };

  const revokingExpired = revoking ? revoking.expires_at <= Date.now() : false;

  return (
    <>
      <PageHeader
        plate="helm"
        title="Users"
        description="Users and single-use registration invites."
        actions={
          <Button
            ref={createInviteBtnRef}
            variant="primary"
            className="min-h-11 sm:min-h-0"
            onClick={() => setCreating(true)}
          >
            <MailPlus className="h-4 w-4" aria-hidden /> Create Invite
          </Button>
        }
      />

      {statusMsg && (
        <div
          role="status"
          aria-live="polite"
          className="mb-4 flex items-center justify-between gap-3 rounded-sm border border-allow/35 bg-allow/10 px-3.5 py-2.5 text-sm text-allow-ink"
        >
          <span>{statusMsg}</span>
          <button
            type="button"
            onClick={() => setStatusMsg(null)}
            aria-label="Dismiss status message"
            className="inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-sm text-allow-ink/80 hover:bg-allow/15 hover:text-allow-ink sm:h-8 sm:w-8"
          >
            <X className="h-4 w-4" aria-hidden />
          </button>
        </div>
      )}

      {pageError && (
        <Alert tone="danger" className="mb-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>{pageError}</span>
            <Button size="sm" variant="ghost" onClick={() => setPageError(null)}>
              Dismiss
            </Button>
          </div>
        </Alert>
      )}

      <div className="flex flex-col gap-9">
        {/* Users 2-pane Admiralty Ledger workbench */}
        <section aria-labelledby={usersHeadingId}>
          <SectionHeading id={usersHeadingId}>Users{users.data && ` (${users.data.length})`}</SectionHeading>
          {users.error && <LoadError error={users.error} reloading={users.reloading} onRetry={users.reload} />}
          {!users.data && !users.error ? (
            <LoadingSkeleton what="Users" />
          ) : !users.data ? null : allUsers.length === 0 ? (
            <div className="rounded-sm border border-border bg-surface px-4 py-6 text-sm text-muted">
              No Users found.
            </div>
          ) : (
            <div className="grid grid-cols-1 overflow-hidden rounded-sm border border-border bg-surface lg:grid-cols-[276px_minmax(0,1fr)] xl:grid-cols-[296px_minmax(0,1fr)]">
              {/* Left index pane */}
              <div
                className={cn(
                  "flex min-h-0 min-w-0 flex-col border-border bg-bg/35 lg:border-r",
                  showMobileDetail ? "hidden lg:flex" : "flex",
                )}
              >
                <div className="flex shrink-0 flex-col gap-2 border-b border-border p-3">
                  <div className="relative">
                    <Search
                      className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted"
                      aria-hidden
                    />
                    <Input
                      type="search"
                      aria-label="Search users"
                      placeholder="Search users…"
                      value={query}
                      onChange={(e) => updateQuery(e.target.value)}
                      className="h-11 bg-surface pl-8 text-[13px] sm:h-8"
                    />
                  </div>
                  <div
                    role="group"
                    aria-label="Filter users by status"
                    className="grid grid-cols-3 divide-x divide-border overflow-hidden rounded-sm border border-border bg-surface text-xs"
                  >
                    {(
                      [
                        { id: "all", label: `All (${allUsers.length})` },
                        { id: "admin", label: `Admins (${adminCount})` },
                        { id: "disabled", label: `Disabled (${disabledCount})` },
                      ] as const
                    ).map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        aria-pressed={filter === opt.id}
                        onClick={() => updateFilter(opt.id)}
                        className={cn(
                          "min-h-11 px-1.5 py-1 font-medium transition-colors sm:min-h-7",
                          filter === opt.id
                            ? "bg-accent text-accent-fg"
                            : "text-muted hover:bg-surface-2 hover:text-fg",
                        )}
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="min-h-0 flex-1 lg:max-h-[460px] lg:overflow-y-auto">
                  {filteredUsers.length === 0 ? (
                    <div className="flex flex-col items-start gap-2 px-4 py-6 text-xs text-muted">
                      <p>
                        {trimmedQuery
                          ? `No Users match “${trimmedQuery}”.`
                          : filter === "disabled"
                            ? "No disabled Users."
                            : "No Users match this filter."}
                      </p>
                      <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-0" onClick={clearFilters}>
                        Clear filters
                      </Button>
                    </div>
                  ) : (
                    <ul aria-label="Users" className="divide-y divide-border/55">
                      {filteredUsers.map((u) => {
                        const active = activeId === u.id;
                        const isMe = u.id === myId;
                        const disabled = !!u.disabled_at;
                        return (
                          <li key={u.id} aria-label={`User ${u.username}`}>
                            <button
                              type="button"
                              aria-current={active ? "true" : undefined}
                              onClick={() => selectUser(u.id)}
                              className={cn(
                                "flex min-h-11 w-full items-center gap-2.5 px-3.5 py-2.5 text-left transition-colors",
                                active ? "bg-surface-2 text-fg" : "text-fg hover:bg-surface-2/55",
                              )}
                            >
                              <div className="min-w-0 flex-1">
                                <div className="flex items-baseline gap-1.5">
                                  <span
                                    className={cn(
                                      "truncate text-[13.5px] font-semibold leading-snug",
                                      disabled ? "text-muted" : "text-fg",
                                    )}
                                  >
                                    {u.display_name}
                                  </span>
                                  {isMe && <span className="shrink-0 text-xs text-muted">(you)</span>}
                                </div>
                                <div className="truncate text-xs text-muted">
                                  <code className="font-mono">@{u.username}</code>
                                  {" · "}
                                  {disabled ? (
                                    <span className="font-medium text-deny-ink">Disabled</span>
                                  ) : (
                                    <span>{ROLE_LABEL[u.role]}</span>
                                  )}
                                  {!disabled && u.totp_enabled && (
                                    <>
                                      {" · "}
                                      <span className="font-medium text-allow-ink">2FA</span>
                                    </>
                                  )}
                                </div>
                              </div>
                              {active && <ChevronRight className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />}
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </div>
              </div>

              {/* Right editorial inspector / inline edit pane */}
              <div
                className={cn(
                  "flex min-h-0 min-w-0 flex-col bg-surface",
                  showMobileDetail ? "flex" : "hidden lg:flex",
                )}
              >
                {editingUser ? (
                  <EditUserPane
                    key={editingUser.id}
                    user={editingUser}
                    isMe={editingUser.id === myId}
                    onDirtyChange={setEditDirty}
                    onCancel={() => {
                      if (editDirty) {
                        setPendingNav(() => () => closeEdit(true));
                      } else {
                        closeEdit(true);
                      }
                    }}
                    onSaved={(saved) => {
                      replace(saved);
                      setPendingNav(null);
                      setPageError(null);
                      setStatusMsg(`Updated ${nameOf(saved)}.`);
                      setSelectedId(saved.id);
                      closeEdit(true);
                    }}
                    onMissing={(label, msg) => {
                      setPendingNav(null);
                      setPageError(`Could not update ${label}: ${msg}`);
                      setStatusMsg(null);
                      closeEdit(false);
                      void users.reload();
                    }}
                  />
                ) : selected ? (
                  <UserDetail
                    key={selected.id}
                    user={selected}
                    isMe={selected.id === myId}
                    editBtnRef={editBtnRef}
                    onStartEdit={() => {
                      setPageError(null);
                      setSelectedId(selected.id);
                      setEditingId(selected.id);
                      setEditDirty(false);
                    }}
                    onConfirm={(kind) => {
                      setPageError(null);
                      setDialog({ kind, user: selected });
                    }}
                    onBack={() => setMobileDetailOpen(false)}
                  />
                ) : (
                  <div className="flex flex-1 items-center justify-center p-8 text-sm text-muted">
                    Select a User to inspect details or adjust access.
                  </div>
                )}
              </div>
            </div>
          )}
        </section>

        {/* Invites framed ledger */}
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
      </div>

      {/* Discard unsaved inline edits confirmation */}
      <ConfirmDialog
        open={!!pendingNav}
        title="Discard unsaved changes?"
        confirmLabel="Discard changes"
        confirmVariant="warning"
        onClose={() => setPendingNav(null)}
        onConfirm={async () => {
          const go = pendingNav;
          setPendingNav(null);
          setEditingId(null);
          setEditDirty(false);
          go?.();
        }}
      >
        <p className="text-muted">Your edits to {editingUser ? nameOf(editingUser) : "this User"} have not been saved.</p>
      </ConfirmDialog>

      <UserConfirmDialog
        dialog={dialog}
        restoreFocusRef={editBtnRef}
        onClose={() => setDialog(null)}
        onSaved={(saved, message) => {
          replace(saved);
          setStatusMsg(message);
        }}
        onReload={users.reload}
      />

      <CreateInviteDialog
        open={creating}
        onClose={() => setCreating(false)}
        onCreated={(i) => {
          invites.setData((l) => [i, ...(l ?? [])]);
          setStatusMsg(`Created ${ROLE_LABEL[i.role]} invite for ${inviteLabel(i)}.`);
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
        restoreFocusRef={createInviteBtnRef}
        onClose={() => setRevoking(null)}
        onConfirm={async (signal) => {
          if (!revoking) return;
          const target = revoking;
          const expired = target.expires_at <= Date.now();
          await api.deleteInvite(target.id, signal);
          invites.setData((l) => l?.filter((x) => x.id !== target.id));
          setStatusMsg(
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

/** Editorial ledger detail inspector for the currently selected User (matching Vaults, Bundles & Agents). */
function UserDetail({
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
  onConfirm: (kind: UserDialog["kind"]) => void;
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

/** Inline profile editor mirroring `UserDetail` inside the right pane (matching Vaults, Bundles & Agents). */
function EditUserPane({
  user: u,
  isMe,
  onDirtyChange,
  onCancel,
  onSaved,
  onMissing,
}: {
  user: UserDto;
  isMe: boolean;
  onDirtyChange: (dirty: boolean) => void;
  onCancel: () => void;
  onSaved: (user: UserDto) => void;
  onMissing: (label: string, message: string) => void;
}) {
  const api = useApi();
  const sectionRef = useRef<HTMLElement>(null);
  const nameErrId = useId();
  const initialServer = useRef({ display_name: u.display_name, email: u.email ?? "" });

  const [displayName, setDisplayName] = useState(u.display_name);
  const [email, setEmail] = useState(u.email ?? "");
  const [nameTouched, setNameTouched] = useState(false);

  const trimmedName = displayName.trim();
  const trimmedEmail = email.trim();
  const nameChanged = trimmedName !== u.display_name;
  const emailChanged = trimmedEmail !== (u.email ?? "");
  const dirty = nameChanged || emailChanged;
  const nameBlankError = nameTouched && !trimmedName;
  const serverChangedConcurrently =
    dirty && (u.display_name !== initialServer.current.display_name || (u.email ?? "") !== initialServer.current.email);

  useEffect(() => {
    onDirtyChange(dirty);
  }, [dirty, onDirtyChange]);

  const save = useDialogWrite(
    async (signal) => {
      const patch: Record<string, unknown> = {};
      if (nameChanged) patch.display_name = trimmedName;
      if (emailChanged) patch.email = trimmedEmail || null;
      try {
        const res = await api.patchUser(u.id, patch as PatchUserRequest, signal);
        return res.user;
      } catch (e) {
        if (!signal.aborted && e instanceof ApiError && e.status === 404) {
          onMissing(nameOf(u), errorMessage(e));
        }
        throw e;
      }
    },
    {
      onDone: (saved) => onSaved(saved),
    },
  );

  const cancel = () => {
    save.cancel();
    onCancel();
  };

  const cancelRef = useRef(cancel);
  cancelRef.current = cancel;
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || document.querySelector('[role="dialog"]')) return;
      const target = e.target;
      if (
        target instanceof Node &&
        target !== document.body &&
        target !== document.documentElement &&
        !sectionRef.current?.contains(target)
      ) {
        return;
      }
      e.stopPropagation();
      cancelRef.current();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  return (
    <section ref={sectionRef} aria-label={`Edit ${u.display_name}`} className="flex flex-col gap-5 p-5 sm:p-6">
      <div className="min-w-0">
        <h3 className="break-words font-display text-[30px] font-normal leading-tight text-fg">
          Edit {u.display_name}
        </h3>
        <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted">
          <code className="break-all font-mono">@{u.username}</code>
          <span aria-hidden className="text-border-strong">·</span>
          <span>Username cannot be changed.</span>
        </div>
      </div>

      <form
        aria-label={`Edit profile for ${nameOf(u)}`}
        className="flex flex-col gap-4 border-t border-border/70 pt-4"
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          setNameTouched(true);
          if (!trimmedName || !dirty) return;
          void save.run();
        }}
      >
        {save.error && <Alert tone="danger">{save.error}</Alert>}
        {serverChangedConcurrently && (
          <Alert tone="warning">
            This User was updated elsewhere while you were editing. Saving will overwrite those changes.
          </Alert>
        )}

        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Display name">
            {(id) => (
              <>
                <Input
                  id={id}
                  value={displayName}
                  onChange={(e) => {
                    setNameTouched(true);
                    setDisplayName(e.target.value);
                  }}
                  maxLength={128}
                  required
                  autoFocus
                  aria-invalid={nameBlankError || undefined}
                  aria-describedby={nameBlankError ? nameErrId : undefined}
                />
                {nameBlankError && (
                  <p id={nameErrId} role="alert" className="text-xs font-medium text-deny-ink">
                    Display name is required.
                  </p>
                )}
              </>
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

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border/70 pt-4">
          {isMe ? (
            <p className="text-xs text-muted">
              Manage 2FA, Passkeys, password, and appearance in{" "}
              <Link to="/account" className="font-medium text-fg underline underline-offset-2 hover:text-accent">
                Account &amp; Security
              </Link>
              .
            </p>
          ) : (
            <span className="text-xs text-muted">Changes take effect immediately.</span>
          )}
          <div className="flex items-center gap-2">
            <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-8" onClick={cancel}>
              Cancel
            </Button>
            <Button
              size="sm"
              variant="primary"
              type="submit"
              className="min-h-11 sm:min-h-8"
              disabled={!dirty || !trimmedName}
              loading={save.pending}
            >
              Save changes
            </Button>
          </div>
        </div>
      </form>
    </section>
  );
}

const CONFIRM: Record<
  UserDialog["kind"],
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

function UserConfirmDialog({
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

function InviteRow({
  invite: i,
  userById,
  onRevoke,
}: {
  invite: UserInviteDto;
  userById: Map<string, UserDto>;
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

const EXPIRY_HOURS = [24, 72, 168];

function CreateInviteDialog({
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
