import { useState, type FormEvent } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { Bell, Bot, Fingerprint, LogOut, ScrollText, ShieldAlert, Vault as VaultIcon, Inbox } from "lucide-react";
import { Wordmark } from "@/components/Logo";
import { PqBadge } from "@/components/badges";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Input, Field } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { useResource } from "@/lib/hooks";
import { errorMessage } from "@/lib/api";
import { createPasskey, isWebAuthnAvailable } from "@/lib/webauthn";
import { cn } from "@/lib/cn";
import { PanicLockDialog } from "./vaults/PanicLock";

const NAV = [
  { to: "/vaults", label: "Vaults", icon: VaultIcon },
  { to: "/agents", label: "Agents", icon: Bot },
  { to: "/approvals", label: "Approvals", icon: Inbox },
  { to: "/audit", label: "Audit", icon: ScrollText },
] as const;

export function AppShell() {
  const api = useApi();
  const auth = useAuth();
  const nav = useNavigate();
  const pending = useResource(() => api.listApprovals("pending").then((r) => r.approvals.length), [], 10_000);
  const [panicOpen, setPanicOpen] = useState(false);
  const [passkeyOpen, setPasskeyOpen] = useState(false);
  const count = pending.data ?? 0;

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
      <aside className="sticky top-0 hidden h-dvh w-56 shrink-0 flex-col border-r border-border bg-surface/60 px-3 py-4 md:flex">
        <div className="px-2 pb-6">
          <Wordmark />
        </div>
        <nav aria-label="Primary" className="flex flex-col gap-0.5">
          {NAV.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              className={({ isActive }) =>
                cn(
                  "flex items-center gap-2.5 rounded-md px-2.5 py-2 text-sm transition-colors",
                  isActive ? "bg-surface-2 text-fg" : "text-muted hover:bg-surface-2/60 hover:text-fg",
                )
              }
            >
              <Icon className="h-4 w-4" aria-hidden />
              <span className="flex-1">{label}</span>
              {to === "/approvals" && count > 0 && (
                <span className="rounded-full bg-amber-500 px-1.5 text-[11px] font-semibold tabular-nums text-black">{count}</span>
              )}
            </NavLink>
          ))}
        </nav>
        <div className="mt-auto flex flex-col gap-2 px-2 text-[11px] text-muted">
          <PqBadge />
          <span className="truncate">Signed in as {auth.status?.user?.username}</span>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top bar */}
        <header className="sticky top-0 z-30 flex h-14 items-center gap-2 border-b border-border bg-bg/85 px-4 backdrop-blur">
          <div className="md:hidden">
            <Wordmark />
          </div>
          <div className="flex-1" />
          <NavLink
            to="/approvals"
            className="relative inline-flex h-9 w-9 items-center justify-center rounded-md text-muted hover:bg-surface-2 hover:text-fg"
            aria-label={`Pending approvals: ${count}`}
          >
            <Bell className="h-4 w-4" />
            {count > 0 && (
              <span className="absolute -right-0.5 -top-0.5 min-w-4 rounded-full bg-amber-500 px-1 text-center text-[10px] font-bold leading-4 text-black">
                {count}
              </span>
            )}
          </NavLink>
          {isWebAuthnAvailable() && (
            <Button variant="ghost" size="icon" aria-label="Register a Passkey" onClick={() => setPasskeyOpen(true)}>
              <Fingerprint className="h-4 w-4" />
            </Button>
          )}
          <Button variant="danger" size="sm" onClick={() => setPanicOpen(true)}>
            <ShieldAlert className="h-4 w-4" /> <span className="hidden sm:inline">Panic Lock</span>
          </Button>
          <Button variant="ghost" size="icon" aria-label="Log out" onClick={logout}>
            <LogOut className="h-4 w-4" />
          </Button>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 pb-24 sm:px-6 md:pb-10">
          <Outlet context={{ refreshPending: pending.reload }} />
        </main>
      </div>

      {/* Mobile bottom nav */}
      <nav
        aria-label="Mobile"
        className="pb-safe fixed inset-x-0 bottom-0 z-30 grid grid-cols-4 border-t border-border bg-surface/95 backdrop-blur md:hidden"
      >
        {NAV.map(({ to, label, icon: Icon }) => (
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
              <span className="absolute right-[28%] top-1 rounded-full bg-amber-500 px-1 text-[10px] font-bold text-black">{count}</span>
            )}
          </NavLink>
        ))}
      </nav>

      <PanicLockDialog open={panicOpen} onClose={() => setPanicOpen(false)} />
      <RegisterPasskeyDialog open={passkeyOpen} onClose={() => setPasskeyOpen(false)} />
    </div>
  );
}

function RegisterPasskeyDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const api = useApi();
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);

  const close = () => {
    setLabel("");
    setError(null);
    setDone(null);
    onClose();
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const l = label.trim() || "Passkey";
      const start = await api.passkeyRegisterStart(l);
      const credential = await createPasskey(start.publicKey);
      const r = await api.passkeyRegisterFinish({ challenge_id: start.challenge_id, label: l, credential });
      setDone(r.passkey.label);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onClose={close} size="sm" title="Register a Passkey" description="Use Face ID, Touch ID, Windows Hello, or a security key for login and step-up.">
      {done ? (
        <Alert tone="success" title="Passkey registered">
          “{done}” can now be used for sign-in and step-up approvals.
        </Alert>
      ) : (
        <form onSubmit={submit} className="flex flex-col gap-4">
          {error && <Alert tone="danger">{error}</Alert>}
          <Field label="Label">
            {(id) => <Input id={id} placeholder="e.g. iPhone, YubiKey" value={label} onChange={(e) => setLabel(e.target.value)} />}
          </Field>
          <Button type="submit" variant="primary" loading={busy}>
            <Fingerprint className="h-4 w-4" /> Create Passkey
          </Button>
        </form>
      )}
    </Dialog>
  );
}
