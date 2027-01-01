import { useEffect, useId, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { MailPlus, X } from "lucide-react";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { LoadError, LoadingSkeleton } from "@/components/Loaded";
import { PageHeader } from "@/components/PageHeader";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { cn } from "@/lib/cn";
import { useResource } from "@/lib/hooks";
import type { UserDto } from "@/lib/types";
import { EditUserPane } from "./EditUserPane";
import { InvitesSection } from "./InvitesSection";
import { UserConfirmDialog, type UserDialog } from "./UserConfirmDialog";
import { UserDetail } from "./UserDetail";
import { matchesUser, nameOf, SectionHeading, type UserFilter } from "./userMeta";
import { UserRail } from "./UserRail";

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

function UsersAdmin({ myId }: { myId: string }) {
  const api = useApi();
  const auth = useAuth();
  const usersHeadingId = useId();
  const users = useResource(() => api.listUsers().then((r) => r.users), []);

  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<UserFilter>("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [mobileDetailOpen, setMobileDetailOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editDirty, setEditDirty] = useState(false);
  const [pendingNav, setPendingNav] = useState<(() => void) | null>(null);

  const [creating, setCreating] = useState(false);
  const [dialog, setDialog] = useState<UserDialog | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [pageError, setPageError] = useState<string | null>(null);

  const editBtnRef = useRef<HTMLButtonElement | null>(null);
  const createInviteBtnRef = useRef<HTMLButtonElement | null>(null);
  const shouldRestoreEditFocus = useRef(false);

  const allUsers = users.data ?? [];

  const userById = useMemo(() => new Map(allUsers.map((u) => [u.id, u])), [allUsers]);
  const counts = useMemo(
    () => ({
      all: allUsers.length,
      admin: allUsers.filter((u) => u.role === "admin").length,
      disabled: allUsers.filter((u) => !!u.disabled_at).length,
    }),
    [allUsers],
  );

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
              <UserRail
                users={filteredUsers}
                counts={counts}
                query={query}
                filter={filter}
                activeId={activeId}
                myId={myId}
                hiddenOnMobile={showMobileDetail}
                onQueryChange={updateQuery}
                onFilterChange={updateFilter}
                onClearFilters={clearFilters}
                onSelect={selectUser}
              />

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

        <InvitesSection
          userById={userById}
          creating={creating}
          onCloseCreate={() => setCreating(false)}
          createBtnRef={createInviteBtnRef}
          onStatus={setStatusMsg}
        />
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
    </>
  );
}
