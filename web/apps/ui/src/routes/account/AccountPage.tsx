import { useCallback, useEffect, useId, useRef, useState } from "react";
import { LogOut, X } from "lucide-react";
import { LoadError, LoadingSkeleton } from "@/components/Loaded";
import { PageHeader } from "@/components/PageHeader";
import { ThemeSwitcher } from "@/components/ThemeSwitcher";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { useApi } from "@/app/ApiContext";
import { useOptionalAuth } from "@/app/AuthContext";
import { useLogout } from "@/app/useLogout";
import { useResource } from "@/lib/hooks";
import { LEDGER_ROW_TOP } from "../services/serviceMeta";
import { PasskeysRow } from "./PasskeysRow";
import { PasswordRow } from "./PasswordRow";
import { ProfilePostureSection } from "./ProfilePostureSection";
import { TwoFactorRow } from "./TwoFactorRow";

/**
 * Full-page Account & Security Admiralty Ledger (`/account`).
 * Displays User profile, sign-in protection, credentials (2FA, Passkeys, password),
 * and appearance preferences with progressive disclosure for multi-step flows.
 */
export function AccountPage() {
  const api = useApi();
  const auth = useOptionalAuth();
  const me = useResource(() => api.me(), []);
  const { logout, pending: loggingOut, error: logoutError } = useLogout();

  const profileHeadingId = useId();
  const credentialsHeadingId = useId();
  const preferencesHeadingId = useId();

  const policyCheckboxRef = useRef<HTMLInputElement | null>(null);
  const totpTriggerRef = useRef<HTMLButtonElement | null>(null);
  const passkeyTriggerRef = useRef<HTMLButtonElement | null>(null);

  const [registerPasskeyOpen, setRegisterPasskeyOpen] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [dirty, setDirty] = useState({
    profile: false,
    twoFactor: false,
    passkeys: false,
    password: false,
  });
  const hasActiveWork = dirty.profile || dirty.twoFactor || dirty.passkeys || dirty.password;

  const setProfileDirty = useCallback(
    (v: boolean) => setDirty((d) => (d.profile === v ? d : { ...d, profile: v })),
    [],
  );
  const setTwoFactorDirty = useCallback(
    (v: boolean) => setDirty((d) => (d.twoFactor === v ? d : { ...d, twoFactor: v })),
    [],
  );
  const setPasskeysDirty = useCallback(
    (v: boolean) => setDirty((d) => (d.passkeys === v ? d : { ...d, passkeys: v })),
    [],
  );
  const setPasswordDirty = useCallback(
    (v: boolean) => setDirty((d) => (d.password === v ? d : { ...d, password: v })),
    [],
  );

  // Warn before browser refresh/close while an in-progress security form is open.
  useEffect(() => {
    if (!hasActiveWork) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [hasActiveWork]);

  const hasAnyStrongFactor = Boolean(me.data?.mfa?.totp_enabled || (me.data?.passkeys.length ?? 0) > 0);
  const stepUpUntil = Math.max(me.data?.step_up_valid_until ?? 0, auth?.status?.step_up_valid_until ?? 0);
  const stepUpActive = stepUpUntil > Date.now();

  const jumpToPolicy = useCallback(() => {
    window.setTimeout(() => {
      policyCheckboxRef.current?.scrollIntoView?.({ block: "center" });
      policyCheckboxRef.current?.focus();
    }, 0);
  }, []);

  const jumpToTwoFactor = useCallback(() => {
    window.setTimeout(() => {
      totpTriggerRef.current?.scrollIntoView?.({ block: "center" });
      totpTriggerRef.current?.focus();
    }, 0);
  }, []);

  const jumpToPasskeys = useCallback(() => {
    setRegisterPasskeyOpen(true);
    window.setTimeout(() => {
      document.getElementById("passkeys")?.scrollIntoView?.({ block: "center" });
    }, 0);
  }, []);

  return (
    <>
      <PageHeader
        plate="key"
        title="Account & Security"
        description="Manage your User profile, sign-in protection, credentials, and appearance."
      />

      {statusMsg && (
        <div
          role="status"
          aria-live="polite"
          className="mb-5 flex items-center justify-between gap-3 rounded-sm border border-allow/35 bg-allow/10 px-3.5 py-2.5 text-sm text-allow-ink"
        >
          <span className="min-w-0 break-words [overflow-wrap:anywhere]">{statusMsg}</span>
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

      <div className="flex flex-col gap-8">
        {me.error && !me.data ? (
          <LoadError
            title="Could not load your User settings"
            error={me.error}
            reloading={me.reloading}
            onRetry={me.reload}
          />
        ) : !me.data ? (
          <LoadingSkeleton what="User settings" />
        ) : (
          <>
            <ProfilePostureSection
              me={me}
              sectionHeadingId={profileHeadingId}
              policyCheckboxRef={policyCheckboxRef}
              onDirtyChange={setProfileDirty}
              onNotice={setStatusMsg}
            />

            <section id="credentials" aria-labelledby={credentialsHeadingId}>
              <div className="flex flex-wrap items-baseline justify-between gap-2 pb-2">
                <h2
                  id={credentialsHeadingId}
                  className="font-sans text-xs font-semibold uppercase tracking-[0.06em] text-muted"
                >
                  Credentials &amp; Factors
                </h2>
              </div>
              <div className="rounded-sm border border-border bg-surface px-4 sm:px-5">
                <dl className="divide-y divide-border/70 text-sm">
                  <TwoFactorRow
                    me={me}
                    primaryCta={!hasAnyStrongFactor}
                    setupTriggerRef={totpTriggerRef}
                    onDirtyChange={setTwoFactorDirty}
                    onNotice={setStatusMsg}
                    onJumpToPasskeys={jumpToPasskeys}
                    onJumpToPolicy={jumpToPolicy}
                  />
                  <PasskeysRow
                    me={me}
                    registerOpen={registerPasskeyOpen}
                    onRegisterOpenChange={setRegisterPasskeyOpen}
                    registerBtnRef={passkeyTriggerRef}
                    onDirtyChange={setPasskeysDirty}
                    onNotice={setStatusMsg}
                    onJumpToTwoFactor={jumpToTwoFactor}
                    onJumpToPolicy={jumpToPolicy}
                  />
                  <PasswordRow
                    username={me.data.user.username}
                    stepUpActive={stepUpActive}
                    onDirtyChange={setPasswordDirty}
                    onNotice={setStatusMsg}
                  />
                </dl>
              </div>
            </section>
          </>
        )}

        <section id="appearance" aria-labelledby={preferencesHeadingId}>
          <div className="flex flex-wrap items-baseline justify-between gap-2 pb-2">
            <h2
              id={preferencesHeadingId}
              className="font-sans text-xs font-semibold uppercase tracking-[0.06em] text-muted"
            >
              Preferences
            </h2>
          </div>
          <div className="rounded-sm border border-border bg-surface px-4 sm:px-5">
            <dl className="divide-y divide-border/70 text-sm">
              <div className={LEDGER_ROW_TOP}>
                <dt className="text-xs font-medium text-muted sm:pt-0.5">Appearance</dt>
                <dd className="flex min-w-0 flex-wrap items-center justify-between gap-3">
                  <p className="text-xs text-muted">
                    Match your system theme, or keep MAST in light or dark mode.
                  </p>
                  <ThemeSwitcher />
                </dd>
              </div>
              <div className={LEDGER_ROW_TOP}>
                <dt className="text-xs font-medium text-muted sm:pt-0.5">Session</dt>
                <dd className="flex min-w-0 flex-col gap-2">
                  <div className="flex min-w-0 flex-wrap items-center justify-between gap-3">
                    <p className="text-xs text-muted">Sign out of MAST on this browser.</p>
                    <Button
                      variant="secondary"
                      size="sm"
                      loading={loggingOut}
                      onClick={() => void logout()}
                      className="min-h-11 text-deny-ink md:min-h-0"
                    >
                      <LogOut className="h-3.5 w-3.5 shrink-0" aria-hidden /> Log out
                    </Button>
                  </div>
                  {logoutError && <Alert tone="danger">{logoutError}</Alert>}
                </dd>
              </div>
            </dl>
          </div>
        </section>
      </div>
    </>
  );
}
