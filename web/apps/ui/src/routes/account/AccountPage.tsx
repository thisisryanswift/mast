import { useCallback, useEffect, useState } from "react";
import { Fingerprint, KeyRound, ShieldCheck, SunMoon } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import { ThemeSwitcher } from "@/components/ThemeSwitcher";
import { Badge } from "@/components/ui/badge";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { useResource } from "@/lib/hooks";
import { ChangePasswordSection } from "./ChangePasswordDialog";
import { PasskeysSection } from "./PasskeysDialog";
import { TwoFactorSection } from "./TwoFactorDialog";

/**
 * Full-page Account & Security console (`/account`) so sensitive multi-step flows
 * (2FA enrollment, shown-once recovery codes, Passkey registration, password changes)
 * cannot be accidentally dismissed by clicking outside a modal.
 */
export function AccountPage() {
  const api = useApi();
  const auth = useAuth();
  const me = useResource(() => api.me(), []);
  const [dirty, setDirty] = useState({ twoFactor: false, passkeys: false, password: false });
  const hasActiveWork = dirty.twoFactor || dirty.passkeys || dirty.password;

  const setTwoFactorDirty = useCallback((v: boolean) => setDirty((d) => (d.twoFactor === v ? d : { ...d, twoFactor: v })), []);
  const setPasskeysDirty = useCallback((v: boolean) => setDirty((d) => (d.passkeys === v ? d : { ...d, passkeys: v })), []);
  const setPasswordDirty = useCallback((v: boolean) => setDirty((d) => (d.password === v ? d : { ...d, password: v })), []);

  // Warn before browser refresh/close while recovery codes or an in-progress security form are active.
  useEffect(() => {
    if (!hasActiveWork) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [hasActiveWork]);

  const user = me.data?.user ?? auth.status?.user;

  return (
    <>
      <PageHeader
        plate="key"
        title="Account & Security"
        description={
          user ? (
            <span className="inline-flex flex-wrap items-center gap-2">
              <code className="font-mono">@{user.username}</code>
              <Badge>{user.role}</Badge>
            </span>
          ) : (
            "Manage two-factor authentication, Passkeys, and your account password."
          )
        }
      />

      <div className="flex flex-col gap-6">
        <section
          id="two-factor"
          aria-labelledby="account-2fa-heading"
          className="rounded-sm border border-border bg-surface p-5"
        >
          <div className="mb-4 flex items-start gap-2.5 border-b border-border/70 pb-3">
            <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-accent" aria-hidden />
            <div>
              <h2 id="account-2fa-heading" className="text-lg font-semibold text-fg">
                Two-Factor Authentication (2FA)
              </h2>
              <p className="text-sm text-muted">
                Require an authenticator code or Passkey second factor after password sign-in, and manage recovery codes.
              </p>
            </div>
          </div>
          <TwoFactorSection me={me} onDirtyChange={setTwoFactorDirty} recoveryOverlay />
        </section>

        <section
          id="passkeys"
          aria-labelledby="account-passkeys-heading"
          className="rounded-sm border border-border bg-surface p-5"
        >
          <div className="mb-4 flex items-start gap-2.5 border-b border-border/70 pb-3">
            <Fingerprint className="mt-0.5 h-5 w-5 shrink-0 text-accent" aria-hidden />
            <div>
              <h2 id="account-passkeys-heading" className="text-lg font-semibold text-fg">
                Passkeys
              </h2>
              <p className="text-sm text-muted">
                Face ID, Touch ID, Windows Hello, or hardware security keys for sign-in and step-up approvals.
              </p>
            </div>
          </div>
          <PasskeysSection me={me} onDirtyChange={setPasskeysDirty} />
        </section>

        <section
          id="password"
          aria-labelledby="account-password-heading"
          className="rounded-sm border border-border bg-surface p-5"
        >
          <div className="mb-4 flex items-start gap-2.5 border-b border-border/70 pb-3">
            <KeyRound className="mt-0.5 h-5 w-5 shrink-0 text-accent" aria-hidden />
            <div>
              <h2 id="account-password-heading" className="text-lg font-semibold text-fg">
                Change Password
              </h2>
              <p className="text-sm text-muted">
                Your other active sessions are signed out, and your per-User post-quantum keypair is re-sealed automatically.
              </p>
            </div>
          </div>
          <ChangePasswordSection onDirtyChange={setPasswordDirty} />
        </section>

        <section
          id="appearance"
          aria-labelledby="account-appearance-heading"
          className="rounded-sm border border-border bg-surface p-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-start gap-2.5">
              <SunMoon className="mt-0.5 h-5 w-5 shrink-0 text-accent" aria-hidden />
              <div>
                <h2 id="account-appearance-heading" className="text-lg font-semibold text-fg">
                  Appearance
                </h2>
                <p className="text-sm text-muted">
                  Match your system theme, or keep MAST in light or dark mode.
                </p>
              </div>
            </div>
            <ThemeSwitcher />
          </div>
        </section>
      </div>
    </>
  );
}
