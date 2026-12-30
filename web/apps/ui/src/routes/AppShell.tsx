import { useEffect, useMemo, useRef, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate, useSearchParams } from "react-router-dom";
import {
  Bot,
  Boxes,
  ChevronRight,
  Ellipsis,
  Inbox,
  KeyRound,
  Lock,
  LogOut,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  Users,
  Vault as VaultIcon,
  X,
} from "lucide-react";
import { Wordmark } from "@/components/Logo";
import { ThemeSwitcher } from "@/components/ThemeSwitcher";
import { Button } from "@/components/ui/button";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { ApprovalsProvider, useApprovals } from "@/app/ApprovalsContext";
import { cn } from "@/lib/cn";
import { useVaults, vaultDisplayLabel, VaultsProvider } from "@/lib/vaults";
import { PanicLockDialog } from "./vaults/PanicLock";

type NavItem = { to: string; label: string; icon: typeof VaultIcon; adminOnly?: boolean };
type NavGroup = { id: string; label?: string; items: NavItem[] };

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

const MOBILE_MORE: NavItem[] = [
  { to: "/bundles", label: "Bundles", icon: Boxes },
  { to: "/audit", label: "Audit", icon: ScrollText },
  { to: "/users", label: "Users", icon: Users, adminOnly: true },
];

export function AppShell() {
  return (
    <ApprovalsProvider>
      <VaultsProvider>
        <ShellLayout />
      </VaultsProvider>
    </ApprovalsProvider>
  );
}

function ShellLayout() {
  const api = useApi();
  const auth = useAuth();
  const nav = useNavigate();
  const loc = useLocation();
  const [searchParams] = useSearchParams();
  const { pendingCount: count } = useApprovals();
  const [panicOpen, setPanicOpen] = useState(false);
  const [moreOpen, setMoreOpen] = useState(false);
  const moreBtnRef = useRef<HTMLButtonElement | null>(null);
  const moreSheetRef = useRef<HTMLElement | null>(null);
  const { vaults = [], markLocked } = useVaults();
  const isAdmin = auth.status?.user?.role === "admin";
  const navGroups = useMemo(
    () =>
      NAV_GROUPS.map((g) => ({ ...g, items: g.items.filter((n) => !n.adminOnly || isAdmin) })).filter(
        (g) => g.items.length > 0,
      ),
    [isAdmin],
  );
  const mobileMoreItems = useMemo(() => MOBILE_MORE.filter((n) => !n.adminOnly || isAdmin), [isAdmin]);
  const activeMoreItem = mobileMoreItems.find(
    (item) => loc.pathname === item.to || loc.pathname.startsWith(`${item.to}/`),
  );
  const inMore = Boolean(activeMoreItem);

  const inVaults = loc.pathname === "/vaults" || loc.pathname.startsWith("/vaults/");
  const inAgents = loc.pathname === "/agents";
  const inApprovals = loc.pathname === "/approvals" || loc.pathname.startsWith("/approve/");

  const closeMore = (restoreFocus = false) => {
    setMoreOpen(false);
    if (restoreFocus) moreBtnRef.current?.focus();
  };

  useEffect(() => {
    setMoreOpen(false);
  }, [loc.pathname, loc.search]);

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
  const tabParam = searchParams.get("tab");
  const activeAgentsTab = tabParam === "policies" || tabParam === "grants" ? "policies" : "identities";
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

  const logout = async () => {
    try {
      await api.logout();
    } finally {
      await auth.refresh();
      nav("/login", { replace: true });
    }
  };

  return (
    <div data-mast-shell className="flex min-h-dvh">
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
                    : to === "/agents" && inAgents
                      ? [
                          { key: "identities", to: "/agents", label: "Identities", active: activeAgentsTab === "identities", locked: false, badge: 0 },
                          { key: "policies", to: "/agents?tab=policies", label: "Policies", active: activeAgentsTab === "policies", locked: false, badge: 0 },
                        ]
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
        <div className="mt-auto flex flex-col gap-3 border-t border-border/60 pt-4">
          <Button
            variant="ghost"
            size="sm"
            className="w-full justify-start border border-deny/30 text-deny-ink hover:border-deny-fill hover:bg-deny-fill hover:text-on-deny-fill"
            onClick={() => setPanicOpen(true)}
          >
            <ShieldAlert className="h-3.5 w-3.5" /> Panic Lock
          </Button>
          <div className="flex flex-col items-start gap-1 px-1 text-[13px] text-muted">
            <ThemeSwitcher className="-ml-1 mb-1" />
            <NavLink
              to="/account"
              title="Account & Security (2FA, Passkeys, Password)"
              className={({ isActive }) =>
                cn(
                  "flex w-full items-center gap-2 rounded-sm px-1.5 py-1.5 text-[13px] transition-colors",
                  isActive ? "bg-surface-2 font-medium text-fg" : "text-muted hover:bg-surface-2/60 hover:text-fg",
                )
              }
            >
              <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden />
              <span className="truncate">{auth.status?.user?.username}</span>
            </NavLink>
            <Button
              variant="ghost"
              size="sm"
              className="h-8 w-full justify-start gap-2 px-1.5 text-[13px] font-normal text-muted hover:bg-surface-2/60 hover:text-fg"
              onClick={logout}
            >
              <LogOut className="h-3.5 w-3.5 shrink-0" aria-hidden />
              <span>Log out</span>
            </Button>
          </div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        {/* Mobile top bar (desktop uses the sidebar) */}
        <header className="sticky top-0 z-30 flex h-12 items-center gap-1.5 bg-bg/95 px-4 backdrop-blur-xs sm:px-6 md:hidden">
          <Link
            to="/approvals"
            aria-label="MAST home"
            className="inline-flex rounded-sm text-fg transition-opacity hover:opacity-85"
          >
            <Wordmark />
          </Link>
          <div className="flex-1" />
          <Button
            variant="ghost"
            size="sm"
            className="h-8 gap-1 border border-deny/30 px-2 text-xs text-deny-ink hover:border-deny-fill hover:bg-deny-fill hover:text-on-deny-fill"
            aria-label="Panic Lock"
            title="Panic Lock"
            onClick={() => setPanicOpen(true)}
          >
            <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden />
            <span>Panic Lock</span>
          </Button>
          <NavLink
            to="/account"
            className={({ isActive }) =>
              cn(
                "inline-flex h-8 items-center gap-1.5 rounded-sm px-2 text-xs font-medium transition-colors",
                isActive ? "bg-surface-2 text-fg" : "text-muted hover:bg-surface-2 hover:text-fg",
              )
            }
            aria-label="Account & Security"
            title="Account & Security (2FA, Passkeys, Password)"
          >
            <ShieldCheck className="h-4 w-4 shrink-0" aria-hidden />
            <span className="hidden sm:inline">Security</span>
          </NavLink>
          <Button variant="ghost" size="icon" className="h-8 w-8" aria-label="Log out" title="Log out" onClick={logout}>
            <LogOut className="h-4 w-4 shrink-0" aria-hidden />
          </Button>
        </header>

        <main className="mx-auto w-full max-w-5xl flex-1 px-4 py-6 pb-24 sm:px-8 md:py-8 md:pb-12">
          <Outlet />
          <ThemeSwitcher className="mt-10 justify-center md:hidden" />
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
            className="fixed inset-x-3 bottom-[4.25rem] z-50 max-h-[70dvh] overflow-y-auto rounded-sm border border-border-strong bg-surface p-2 shadow-lg md:hidden"
          >
            <div className="mb-1 flex items-center justify-between px-2 py-1">
              <span className="text-[11px] font-medium uppercase tracking-[0.08em] text-muted">More</span>
              <button
                type="button"
                aria-label="Close menu"
                onClick={() => closeMore(true)}
                className="inline-flex h-7 w-7 items-center justify-center rounded-sm text-muted hover:bg-surface-2 hover:text-fg"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="flex flex-col gap-0.5">
              {mobileMoreItems.map(({ to, label, icon: Icon }) => (
                <NavLink
                  key={to}
                  to={to}
                  onClick={() => closeMore(false)}
                  className={({ isActive }) =>
                    cn(
                      "flex min-h-11 items-center gap-3 rounded-sm px-2.5 py-2 text-[15px] font-medium transition-colors",
                      isActive ? "bg-surface-2 text-fg [&>svg]:text-accent" : "text-muted hover:bg-surface-2/60 hover:text-fg",
                    )
                  }
                >
                  <Icon className="h-4 w-4 shrink-0" aria-hidden />
                  <span className="flex-1">{label}</span>
                  <ChevronRight className="h-4 w-4 shrink-0 text-muted" aria-hidden />
                </NavLink>
              ))}
            </div>
          </nav>
        </>
      )}

      {/* Mobile bottom nav (5 spacious slots) */}
      <nav
        aria-label="Mobile"
        className="pb-safe fixed inset-x-0 bottom-0 z-30 grid grid-cols-5 border-t border-border bg-surface md:hidden"
      >
        {MOBILE_PRIMARY.map(({ to, label, icon: Icon }) => (
          <NavLink
            key={to}
            to={to}
            className={({ isActive }) => {
              const active = isActive || (to === "/approvals" && inApprovals);
              return cn(
                "relative flex min-h-13 flex-col items-center justify-center gap-0.5 pt-1.5 text-[11px] font-medium transition-colors",
                active ? "text-fg [&>svg]:text-accent" : "text-muted",
              );
            }}
          >
            <Icon className="h-5 w-5" aria-hidden />
            {label}
            {to === "/approvals" && count > 0 && (
              <span className="absolute right-[22%] top-1 rounded-sm bg-ask-fill px-1 font-mono text-[10px] font-medium text-on-ask-fill">{count}</span>
            )}
          </NavLink>
        ))}
        <button
          ref={moreBtnRef}
          type="button"
          aria-expanded={moreOpen}
          aria-controls="mobile-more-menu"
          aria-label={activeMoreItem ? `More (current: ${activeMoreItem.label})` : undefined}
          onClick={() => (moreOpen ? closeMore(false) : setMoreOpen(true))}
          className={cn(
            "relative flex min-h-13 flex-col items-center justify-center gap-0.5 pt-1.5 text-[11px] font-medium transition-colors",
            moreOpen || inMore ? "text-fg [&>svg]:text-accent" : "text-muted",
          )}
        >
          <Ellipsis className="h-5 w-5" aria-hidden />
          More
          {inMore && !moreOpen && (
            <span aria-hidden className="absolute right-[30%] top-1.5 h-1.5 w-1.5 rounded-full bg-accent" />
          )}
        </button>
      </nav>

      <PanicLockDialog open={panicOpen} onClose={() => setPanicOpen(false)} onLocked={markLocked} />
    </div>
  );
}
