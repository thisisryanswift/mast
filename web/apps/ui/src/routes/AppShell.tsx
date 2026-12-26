import { useMemo, useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { Bell, Bot, Boxes, Fingerprint, KeyRound, LogOut, ScrollText, ShieldAlert, Users, Vault as VaultIcon, Inbox } from "lucide-react";
import { Wordmark } from "@/components/Logo";
import { PqBadge } from "@/components/badges";
import { ThemeSwitcher } from "@/components/ThemeSwitcher";
import { Button } from "@/components/ui/button";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { ApprovalsProvider, useApprovals } from "@/app/ApprovalsContext";
import { cn } from "@/lib/cn";
import { PanicLockDialog } from "./vaults/PanicLock";
import { ChangePasswordDialog } from "./account/ChangePasswordDialog";
import { PasskeysDialog } from "./account/PasskeysDialog";

type NavItem = { to: string; label: string; icon: typeof VaultIcon; adminOnly?: boolean };

const NAV: NavItem[] = [
  { to: "/vaults", label: "Vaults", icon: VaultIcon },
  { to: "/agents", label: "Agents", icon: Bot },
  { to: "/bundles", label: "Bundles", icon: Boxes },
  { to: "/approvals", label: "Approvals", icon: Inbox },
  { to: "/audit", label: "Audit", icon: ScrollText },
  { to: "/users", label: "Users", icon: Users, adminOnly: true },
];

export function AppShell() {
  return (
    <ApprovalsProvider>
      <ShellLayout />
    </ApprovalsProvider>
  );
}

function ShellLayout() {
  const api = useApi();
  const auth = useAuth();
  const nav = useNavigate();
  const { pendingCount: count } = useApprovals();
  const [panicOpen, setPanicOpen] = useState(false);
  const [passkeyOpen, setPasskeyOpen] = useState(false);
  const [passwordOpen, setPasswordOpen] = useState(false);
  const isAdmin = auth.status?.user?.role === "admin";
  const navItems = useMemo(() => NAV.filter((n) => !n.adminOnly || isAdmin), [isAdmin]);

  const logout = async () => {
    try {
      await api.logout();
    } finally {
      await auth.refresh();
      nav("/login", { replace: true });
    }
  };

  return (
    <div className="flex min-h-dvh">
      {/* Desktop sidebar */}
      <aside className="sticky top-0 hidden h-dvh w-56 shrink-0 flex-col border-r border-border bg-surface px-3 py-4 md:flex">
        <div className="px-2 pb-6">
          <Wordmark />
        </div>
        <nav aria-label="Primary" className="flex flex-col gap-0.5">
          {navItems.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              className={({ isActive }) =>
                cn(
                  "flex items-center gap-2.5 rounded-sm px-2.5 py-2 text-sm transition-colors",
                  isActive ? "bg-surface-2 text-fg [&>svg]:text-accent" : "text-muted hover:bg-surface-2 hover:text-fg",
                )
              }
            >
              <Icon className="h-4 w-4" aria-hidden />
              <span className="flex-1">{label}</span>
              {to === "/approvals" && count > 0 && (
                <span aria-label={`${count} pending approvals`} className="rounded-sm bg-ask-fill px-1.5 font-mono text-[11px] font-medium text-on-ask-fill">{count}</span>
              )}
            </NavLink>
          ))}
        </nav>
        <div className="mt-auto flex flex-col items-start gap-2 px-2 text-xs text-muted">
          <ThemeSwitcher className="-ml-1.5" />
          <PqBadge />
          <span className="max-w-full truncate">Signed in as {auth.status?.user?.username}</span>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top bar */}
        <header className="sticky top-0 z-30 flex h-14 items-center gap-0.5 border-b border-border bg-bg px-3 sm:gap-2 sm:px-4">
          <div className="md:hidden">
            <Wordmark />
          </div>
          <div className="flex-1" />
          <NavLink
            to="/approvals"
            className="relative inline-flex h-9 w-9 items-center justify-center rounded-sm text-muted hover:bg-surface-2 hover:text-fg"
            aria-label={`Pending approvals: ${count}`}
          >
            <Bell className="h-4 w-4" aria-hidden />
            {count > 0 && (
              <span className="absolute -right-0.5 -top-0.5 min-w-4 rounded-sm bg-ask-fill px-1 text-center font-mono text-[10px] font-medium leading-4 text-on-ask-fill">
                {count}
              </span>
            )}
          </NavLink>
          <Button variant="ghost" size="icon" aria-label="Manage Passkeys" onClick={() => setPasskeyOpen(true)}>
            <Fingerprint className="h-4 w-4" />
          </Button>
          <Button variant="ghost" size="icon" aria-label="Change Password" onClick={() => setPasswordOpen(true)}>
            <KeyRound className="h-4 w-4" />
          </Button>
          <Button variant="danger" size="sm" onClick={() => setPanicOpen(true)}>
            <ShieldAlert className="h-4 w-4" /> <span className="hidden sm:inline">Panic Lock</span>
          </Button>
          <Button variant="ghost" size="icon" aria-label="Log out" onClick={logout}>
            <LogOut className="h-4 w-4" />
          </Button>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 pb-24 sm:px-6 md:pb-10">
          <Outlet />
          <ThemeSwitcher className="mt-10 justify-center md:hidden" />
        </main>
      </div>

      {/* Mobile bottom nav */}
      <nav
        aria-label="Mobile"
        className="pb-safe fixed inset-x-0 bottom-0 z-30 grid border-t border-border bg-surface md:hidden"
        style={{ gridTemplateColumns: `repeat(${navItems.length}, minmax(0, 1fr))` }}
      >
        {navItems.map(({ to, label, icon: Icon }) => (
          <NavLink
            key={to}
            to={to}
            className={({ isActive }) =>
              cn("relative flex flex-col items-center gap-0.5 pt-2 text-[11px]", isActive ? "text-fg" : "text-muted")
            }
          >
            <Icon className="h-5 w-5" aria-hidden />
            {label}
            {to === "/approvals" && count > 0 && (
              <span className="absolute right-[28%] top-1 rounded-sm bg-ask-fill px-1 font-mono text-[10px] font-medium text-on-ask-fill">{count}</span>
            )}
          </NavLink>
        ))}
      </nav>

      <PanicLockDialog open={panicOpen} onClose={() => setPanicOpen(false)} />
      <ChangePasswordDialog open={passwordOpen} onClose={() => setPasswordOpen(false)} />
      <PasskeysDialog open={passkeyOpen} onClose={() => setPasskeyOpen(false)} />
    </div>
  );
}
