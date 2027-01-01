import { useEffect, useMemo, useRef, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useSearchParams } from "react-router-dom";
import {
  Bell,
  Bot,
  Boxes,
  ChevronRight,
  Ellipsis,
  History as HistoryIcon,
  Inbox,
  KeyRound,
  Lock,
  LogOut,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  UserRound,
  Users,
  Vault as VaultIcon,
  X,
} from "lucide-react";
import { Wordmark } from "@/components/Logo";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { useAuth } from "@/app/AuthContext";
import { useLogout } from "@/app/useLogout";
import { ApprovalsProvider, useApprovals } from "@/app/ApprovalsContext";
import { RecoveryCodesProvider } from "@/app/RecoveryCodesContext";
import { cn } from "@/lib/cn";
import { useVaults, vaultDisplayLabel, VaultsProvider } from "@/lib/vaults";
import { PanicLockDialog } from "./vaults/PanicLock";

type NavItem = { to: string; label: string; icon: typeof VaultIcon; adminOnly?: boolean };
type NavGroup = { id: string; label?: string; items: NavItem[] };
type MobileMoreItem = NavItem & { match: (pathname: string, tab: string | null) => boolean };
type MobileMoreGroup = { id: string; label: string; items: MobileMoreItem[] };

const NAV_GROUPS: NavGroup[] = [
  {
    id: "primary",
    items: [{ to: "/approvals", label: "Approvals", icon: Inbox }],
  },
  {
    id: "credentials",
    label: "Credentials",
    items: [
      { to: "/services", label: "Services", icon: KeyRound },
      { to: "/vaults", label: "Vaults", icon: VaultIcon },
      { to: "/bundles", label: "Bundles", icon: Boxes },
    ],
  },
  {
    id: "access",
    label: "Access",
    items: [
      { to: "/agents", label: "Agents", icon: Bot },
      { to: "/grants", label: "Grants", icon: ShieldCheck },
      { to: "/users", label: "Users", icon: Users, adminOnly: true },
    ],
  },
  {
    id: "log",
    label: "Log",
    items: [{ to: "/audit", label: "Audit", icon: ScrollText }],
  },
];

const MOBILE_PRIMARY: NavItem[] = [
  { to: "/approvals", label: "Approvals", icon: Inbox },
  { to: "/services", label: "Services", icon: KeyRound },
  { to: "/vaults", label: "Vaults", icon: VaultIcon },
  { to: "/agents", label: "Agents", icon: Bot },
];

const MOBILE_MORE_GROUPS: MobileMoreGroup[] = [
  {
    id: "approvals",
    label: "Approvals",
    items: [
      {
        to: "/approvals?tab=history",
        label: "History",
        icon: HistoryIcon,
        match: (p, tab) => p === "/approvals" && tab === "history",
      },
      {
        to: "/approvals?tab=channels",
        label: "Notification Channels",
        icon: Bell,
        match: (p, tab) => p === "/approvals" && tab === "channels",
      },
    ],
  },
  {
    id: "access",
    label: "Access",
    items: [
      { to: "/grants", label: "Grants", icon: ShieldCheck, match: (p) => p === "/grants" || p.startsWith("/grants/") },
      { to: "/users", label: "Users", icon: Users, adminOnly: true, match: (p) => p === "/users" || p.startsWith("/users/") },
    ],
  },
  {
    id: "credentials-log",
    label: "Credentials & Log",
    items: [
      { to: "/bundles", label: "Bundles", icon: Boxes, match: (p) => p === "/bundles" || p.startsWith("/bundles/") },
      { to: "/audit", label: "Audit", icon: ScrollText, match: (p) => p === "/audit" || p.startsWith("/audit/") },
    ],
  },
];

export function AppShell() {
  return (
    <ApprovalsProvider>
      <VaultsProvider>
        <RecoveryCodesProvider>
          <ShellLayout />
        </RecoveryCodesProvider>
      </VaultsProvider>
    </ApprovalsProvider>
  );
}

function ShellLayout() {
  const auth = useAuth();
  const loc = useLocation();
  const [searchParams] = useSearchParams();
  const { pendingCount: count } = useApprovals();
  const { logout, pending: loggingOut, error: logoutError, clearError: clearLogoutError } = useLogout();
  const [panicOpen, setPanicOpen] = useState(false);
  const [moreOpen, setMoreOpen] = useState(false);
  const moreBtnRef = useRef<HTMLButtonElement | null>(null);
  const moreSheetRef = useRef<HTMLElement | null>(null);
  const logoutRetryRef = useRef<HTMLButtonElement | null>(null);
  const { vaults = [], markLocked } = useVaults();
  const isAdmin = auth.status?.user?.role === "admin";
  const navGroups = useMemo(
    () =>
      NAV_GROUPS.map((g) => ({ ...g, items: g.items.filter((n) => !n.adminOnly || isAdmin) })).filter(
        (g) => g.items.length > 0,
      ),
    [isAdmin],
  );
  const mobileMoreGroups = useMemo(
    () =>
      MOBILE_MORE_GROUPS.map((g) => ({ ...g, items: g.items.filter((n) => !n.adminOnly || isAdmin) })).filter(
        (g) => g.items.length > 0,
      ),
    [isAdmin],
  );
  const tabParam = searchParams.get("tab");
  const inAccount = loc.pathname === "/account" || loc.pathname.startsWith("/account/");
  const activeMoreItem = mobileMoreGroups
    .flatMap((g) => g.items)
    .find((item) => item.match(loc.pathname, tabParam));
  const activeMoreLabel = activeMoreItem?.label ?? (inAccount ? "Account & Security" : null);
  const inMore = Boolean(activeMoreLabel);

  const inVaults = loc.pathname === "/vaults" || loc.pathname.startsWith("/vaults/");
  const isApproveDetail = loc.pathname.startsWith("/approve/");
  const inApprovals = loc.pathname === "/approvals" || isApproveDetail;
  const inApprovalsInbox = loc.pathname === "/approvals" && tabParam !== "history" && tabParam !== "channels";

  const closeMore = (restoreFocus = false) => {
    setMoreOpen(false);
    if (restoreFocus) moreBtnRef.current?.focus();
  };

  useEffect(() => {
    setMoreOpen(false);
    clearLogoutError();
  }, [loc.pathname, loc.search, clearLogoutError]);

  useEffect(() => {
    if (!logoutError) return;
    logoutRetryRef.current?.scrollIntoView?.({ block: "center" });
    logoutRetryRef.current?.focus();
  }, [logoutError]);

  useEffect(() => {
    if (!moreOpen) return;
    const sheet = moreSheetRef.current;
    const focusables = sheet
      ? Array.from(sheet.querySelectorAll<HTMLElement>('a[href], button:not([disabled])'))
      : [];
    // Move focus into the mobile sheet on open.
    (focusables[1] ?? focusables[0])?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        closeMore(true);
        return;
      }
      if (e.key === "Tab" && focusables.length > 0) {
        const first = focusables[0]!;
        const last = focusables[focusables.length - 1]!;
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    // The sheet is only for screens without the sidebar.
    const desktop = window.matchMedia?.("(min-width: 48rem)");
    const onDesktop = (e: MediaQueryListEvent) => e.matches && closeMore();
    window.addEventListener("keydown", onKey);
    desktop?.addEventListener("change", onDesktop);
    return () => {
      window.removeEventListener("keydown", onKey);
      desktop?.removeEventListener("change", onDesktop);
    };
  }, [moreOpen]);

  const activeVaultId = searchParams.get("vault_id");
  const activeVaultSlug = useMemo(() => {
    const m = /^\/vaults\/([^/]+)\/services$/.exec(loc.pathname);
    return m ? decodeURIComponent(m[1]!) : null;
  }, [loc.pathname]);
  const fromApprovalsTab = (loc.state as { fromTab?: string } | null)?.fromTab;
  const activeApprovalsTab =
    loc.pathname === "/approvals"
      ? tabParam === "history"
        ? "history"
        : tabParam === "channels"
          ? "channels"
          : "pending"
      : fromApprovalsTab === "history"
        ? "history"
        : "pending";

  return (
    <div
      data-mast-shell
      data-focused-detail={isApproveDetail ? "true" : undefined}
      className="flex min-h-dvh"
    >
      {/* Desktop sidebar */}
      <aside className="sticky top-0 hidden h-dvh w-56 shrink-0 flex-col border-r border-border/70 bg-surface px-3 py-5 md:flex">
        <div className="pb-5">
          <Link
            to="/approvals"
            aria-label="MAST home"
            className="inline-flex rounded-sm px-2 py-1 text-fg transition-colors hover:bg-surface-2/60"
          >
            <Wordmark />
          </Link>
        </div>
        <nav aria-label="Primary" className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto pr-0.5">
          {navGroups.map((group) => (
            <div key={group.id} className="flex flex-col gap-0.5">
              {group.label && (
                <div className="px-2.5 pb-1 pt-0.5 text-[11px] font-medium uppercase tracking-[0.08em] text-muted/85">
                  {group.label}
                </div>
              )}
              {group.items.map(({ to, label, icon: Icon }) => {
                const subItems =
                  to === "/vaults" && inVaults && vaults.length > 0
                    ? vaults.map((v) => ({
                        key: v.id,
                        to: `/vaults/${encodeURIComponent(v.slug)}/services?vault_id=${encodeURIComponent(v.id)}`,
                        label: vaultDisplayLabel(v, vaults),
                        active: activeVaultId ? v.id === activeVaultId : activeVaultSlug === v.slug,
                        locked: !v.unlocked,
                        badge: 0,
                      }))
                    : to === "/approvals" && inApprovals
                        ? [
                            { key: "pending", to: "/approvals", label: "Inbox", active: activeApprovalsTab === "pending", locked: false, badge: count },
                            { key: "history", to: "/approvals?tab=history", label: "History", active: activeApprovalsTab === "history", locked: false, badge: 0 },
                            { key: "channels", to: "/approvals?tab=channels", label: "Notification Channels", active: activeApprovalsTab === "channels", locked: false, badge: 0 },
                          ]
                        : null;

                return (
                  <div key={to} className="flex flex-col">
                    <NavLink
                      to={to}
                      className={({ isActive }) => {
                        const active = isActive || (to === "/approvals" && inApprovals);
                        return cn(
                          "flex items-center gap-2.5 rounded-sm px-2.5 py-2 text-[15px] font-medium transition-colors",
                          active ? "bg-surface-2 text-fg [&>svg]:text-accent" : "text-muted hover:bg-surface-2/60 hover:text-fg",
                        );
                      }}
                    >
                      <Icon className="h-4 w-4 shrink-0" aria-hidden />
                      <span className="flex-1 truncate">{label}</span>
                      {to === "/approvals" && !inApprovals && count > 0 && (
                        <span aria-label={`${count} pending approvals`} className="rounded-sm bg-ask-fill px-1.5 font-mono text-xs font-medium text-on-ask-fill">{count}</span>
                      )}
                    </NavLink>
                    {subItems && (
                      <div
                        aria-label={`${label} sections`}
                        className="mb-1.5 ml-4 mt-0.5 flex flex-col gap-0.5 border-l border-border pl-2.5"
                      >
                        {subItems.map((sub) => (
                          <Link
                            key={sub.key}
                            to={sub.to}
                            aria-current={sub.active ? "page" : undefined}
                            className={cn(
                              "flex items-center gap-1.5 rounded-sm px-2 py-1 text-[13px] transition-colors",
                              sub.active
                                ? "bg-surface-2/80 font-medium text-fg"
                                : "text-muted hover:bg-surface-2/50 hover:text-fg",
                            )}
                          >
                            <span className="flex-1 truncate">{sub.label}</span>
                            {sub.locked && (
                              <Lock className="h-3 w-3 shrink-0 text-muted" aria-label="Locked" />
                            )}
                            {sub.badge > 0 && (
                              <span
                                aria-label={sub.key === "pending" ? `${sub.badge} pending approvals` : undefined}
                                className="rounded-sm bg-ask-fill px-1.5 font-mono text-[11px] font-medium text-on-ask-fill"
                              >
                                {sub.badge}
                              </span>
                            )}
                          </Link>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          ))}
        </nav>
        <div className="pt-4 pb-3">
          <Button
            variant="danger"
            size="sm"
            className="h-9 w-full justify-center gap-2 text-[13.5px]"
            onClick={() => setPanicOpen(true)}
          >
            <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden /> Panic Lock
          </Button>
        </div>
        <div className="flex flex-col gap-0.5 border-t border-border/60 pt-3">
          <NavLink
            to="/account"
            title="Account & Security (2FA, Passkeys, Password, Appearance)"
            className={({ isActive }) =>
              cn(
                "flex items-center gap-2.5 rounded-sm px-2.5 py-2 text-[15px] font-medium transition-colors",
                isActive ? "bg-surface-2 text-fg [&>svg]:text-accent" : "text-muted hover:bg-surface-2/60 hover:text-fg",
              )
            }
          >
            <UserRound className="h-4 w-4 shrink-0" aria-hidden />
            <span className="flex-1 truncate">{auth.status?.user?.username}</span>
          </NavLink>
          <button
            type="button"
            disabled={loggingOut}
            className="flex w-full cursor-pointer items-center gap-2.5 rounded-sm px-2.5 py-2 text-left text-[15px] font-medium text-muted transition-colors hover:bg-surface-2/60 hover:text-fg disabled:opacity-50"
            onClick={() => void logout()}
          >
            <LogOut className="h-4 w-4 shrink-0" aria-hidden />
            <span className="flex-1 truncate">{loggingOut ? "Logging out…" : "Log out"}</span>
          </button>
        </div>
      </aside>

      <div className={cn("flex min-w-0 flex-1 flex-col", isApproveDetail && "min-h-0")}>
        {/* Mobile top bar (desktop uses the sidebar; Account & Log out live in More and /account) */}
        <header className="sticky top-0 z-30 flex h-14 shrink-0 items-center gap-2 border-b border-border/70 bg-bg/95 px-3 backdrop-blur-xs sm:px-6 md:hidden">
          <Link
            to="/approvals"
            aria-label="MAST home"
            className="inline-flex min-h-11 shrink-0 items-center rounded-sm text-fg transition-opacity hover:opacity-85"
          >
            <Wordmark />
          </Link>
          <div className="min-w-1 flex-1" />
          <Button
            variant="danger"
            size="sm"
            className="min-h-11 shrink-0 gap-1.5 px-3 text-xs"
            aria-label="Panic Lock"
            title="Panic Lock"
            onClick={() => setPanicOpen(true)}
          >
            <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden />
            <span>Panic Lock</span>
          </Button>
        </header>

        <main
          className={cn(
            "mx-auto w-full max-w-5xl flex-1 px-4 sm:px-8 md:pt-8 md:pb-12",
            isApproveDetail
              ? "flex min-h-0 flex-col pt-2 pb-[max(0.75rem,env(safe-area-inset-bottom))]"
              : "pt-4 pb-[calc(4.75rem+env(safe-area-inset-bottom))]",
          )}
        >
          {logoutError && (
            <Alert tone="danger" className="mb-4 shrink-0">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span>{logoutError}</span>
                <div className="flex shrink-0 items-center gap-1.5">
                  <Button
                    ref={logoutRetryRef}
                    size="sm"
                    variant="ghost"
                    loading={loggingOut}
                    className="min-h-11 md:min-h-0"
                    onClick={() => void logout()}
                  >
                    Retry
                  </Button>
                  <Button size="sm" variant="ghost" className="min-h-11 md:min-h-0" onClick={clearLogoutError}>
                    Dismiss
                  </Button>
                </div>
              </div>
            </Alert>
          )}
          <Outlet />
        </main>
      </div>

      {/* Mobile "More" navigation sheet */}
      {moreOpen && (
        <>
          <div
            className="fixed inset-0 z-40 bg-scrim/50 md:hidden"
            aria-hidden="true"
            onClick={() => closeMore(true)}
          />
          <nav
            ref={moreSheetRef}
            id="mobile-more-menu"
            aria-label="More navigation"
            className="fixed inset-x-3 bottom-[calc(4.25rem+env(safe-area-inset-bottom))] z-50 max-h-[78dvh] overflow-y-auto rounded-sm border border-border-strong bg-surface p-2 shadow-lg md:hidden"
          >
            <div className="mb-1 flex items-center justify-between border-b border-border/60 px-2 pb-1">
              <span className="text-xs font-medium uppercase tracking-[0.08em] text-muted">More</span>
              <button
                type="button"
                aria-label="Close menu"
                onClick={() => closeMore(true)}
                className="-mr-1 inline-flex h-11 w-11 items-center justify-center rounded-sm text-muted hover:bg-surface-2 hover:text-fg"
              >
                <X className="h-4 w-4" aria-hidden />
              </button>
            </div>
            <div className="flex flex-col gap-2">
              {mobileMoreGroups.map((group) => (
                <div key={group.id} className="flex flex-col gap-0.5">
                  <div className="px-2.5 pt-1 text-[11px] font-medium uppercase tracking-[0.08em] text-muted/85">
                    {group.label}
                  </div>
                  {group.items.map(({ to, label, icon: Icon, match }) => {
                    const active = match(loc.pathname, tabParam);
                    return (
                      <Link
                        key={to}
                        to={to}
                        aria-current={active ? "page" : undefined}
                        onClick={() => closeMore(false)}
                        className={cn(
                          "flex min-h-11 items-center gap-3 rounded-sm px-2.5 py-2 text-[15px] font-medium transition-colors",
                          active ? "bg-surface-2 text-fg [&>svg]:text-accent" : "text-muted hover:bg-surface-2/60 hover:text-fg",
                        )}
                      >
                        <Icon className="h-4 w-4 shrink-0" aria-hidden />
                        <span className="flex-1">{label}</span>
                        <ChevronRight className="h-4 w-4 shrink-0 text-muted" aria-hidden />
                      </Link>
                    );
                  })}
                </div>
              ))}
            </div>
            <div className="mt-2 flex flex-col gap-0.5 border-t border-border/70 pt-2">
              <Link
                to="/account"
                aria-current={inAccount ? "page" : undefined}
                onClick={() => closeMore(false)}
                className={cn(
                  "flex min-h-11 items-center gap-3 rounded-sm px-2.5 py-2 text-[15px] font-medium transition-colors",
                  inAccount ? "bg-surface-2 text-fg [&>svg]:text-accent" : "text-muted hover:bg-surface-2/60 hover:text-fg",
                )}
              >
                <UserRound className="h-4 w-4 shrink-0" aria-hidden />
                <span className="flex-1 truncate">Account &amp; Security</span>
                {auth.status?.user?.username && (
                  <span className="max-w-28 truncate font-mono text-xs font-normal text-muted">
                    @{auth.status.user.username}
                  </span>
                )}
                <ChevronRight className="h-4 w-4 shrink-0 text-muted" aria-hidden />
              </Link>
              <button
                type="button"
                disabled={loggingOut}
                onClick={() => {
                  closeMore(false);
                  void logout();
                }}
                className="flex min-h-11 w-full cursor-pointer items-center gap-3 rounded-sm px-2.5 py-2 text-left text-[15px] font-medium text-deny-ink transition-colors hover:bg-deny/10 disabled:opacity-50"
              >
                <LogOut className="h-4 w-4 shrink-0" aria-hidden />
                <span className="flex-1">{loggingOut ? "Logging out…" : "Log out"}</span>
              </button>
            </div>
          </nav>
        </>
      )}

      {/* Mobile bottom nav (5 spacious slots; hidden on focused /approve/:id detail screen) */}
      {!isApproveDetail && (
        <nav
          aria-label="Mobile"
          className="pb-safe fixed inset-x-0 bottom-0 z-30 grid grid-cols-5 border-t border-border bg-surface md:hidden"
        >
          {MOBILE_PRIMARY.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              aria-label={to === "/approvals" && count > 0 ? `${label} (${count} pending)` : undefined}
              className={({ isActive }) => {
                const active = to === "/approvals" ? inApprovalsInbox : isActive;
                return cn(
                  "relative flex min-h-13 flex-col items-center justify-center gap-0.5 pt-1.5 text-[11px] font-medium transition-colors",
                  active
                    ? "text-fg [&>svg]:text-accent before:absolute before:inset-x-3 before:top-0 before:h-0.5 before:rounded-b-xs before:bg-accent"
                    : "text-muted",
                );
              }}
            >
              <Icon className="h-5 w-5" aria-hidden />
              {label}
              {to === "/approvals" && count > 0 && (
                <span
                  aria-hidden
                  className="absolute right-[22%] top-1 rounded-sm bg-ask-fill px-1 font-mono text-[10px] font-medium text-on-ask-fill"
                >
                  {count}
                </span>
              )}
            </NavLink>
          ))}
          <button
            ref={moreBtnRef}
            type="button"
            aria-expanded={moreOpen}
            aria-controls="mobile-more-menu"
            aria-label={activeMoreLabel ? `More (current: ${activeMoreLabel})` : undefined}
            onClick={() => (moreOpen ? closeMore(false) : setMoreOpen(true))}
            className={cn(
              "relative flex min-h-13 flex-col items-center justify-center gap-0.5 pt-1.5 text-[11px] font-medium transition-colors",
              moreOpen || inMore
                ? "text-fg [&>svg]:text-accent before:absolute before:inset-x-3 before:top-0 before:h-0.5 before:rounded-b-xs before:bg-accent"
                : "text-muted",
            )}
          >
            <Ellipsis className="h-5 w-5" aria-hidden />
            More
            {inMore && !moreOpen && (
              <span aria-hidden className="absolute right-[30%] top-1.5 h-1.5 w-1.5 rounded-full bg-accent" />
            )}
          </button>
        </nav>
      )}

      <PanicLockDialog open={panicOpen} onClose={() => setPanicOpen(false)} onLocked={markLocked} />
    </div>
  );
}
