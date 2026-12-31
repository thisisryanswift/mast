import {
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type FormEvent,
  type RefObject,
} from "react";
import { Loader2, Pencil } from "lucide-react";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { useApi } from "@/app/ApiContext";
import { useOptionalAuth } from "@/app/AuthContext";
import { ApiError } from "@/lib/api";
import { formatDuration, formatTime, relativeTime } from "@/lib/format";
import type { Resource } from "@/lib/hooks";
import type { MeResponse, PatchUserRequest, UserRole } from "@/lib/types";
import { LEDGER_ROW_TOP } from "../services/serviceMeta";
import { useAccountChange } from "./useAccountChange";

export const ROLE_LABEL: Record<UserRole, string> = { admin: "Admin", member: "Member" };

const MAX_DISPLAY_NAME = 128;

export function ProfilePostureSection({
  me,
  sectionHeadingId,
  policyCheckboxRef,
  onDirtyChange,
  onNotice,
}: {
  me: Resource<MeResponse>;
  sectionHeadingId: string;
  policyCheckboxRef: RefObject<HTMLInputElement | null>;
  onDirtyChange?: (dirty: boolean) => void;
  onNotice: (message: string) => void;
}) {
  const api = useApi();
  const auth = useOptionalAuth();
  const data = me.data!;
  const user = data.user;
  const mfa = data.mfa;
  const totpEnabled = mfa?.totp_enabled ?? false;
  const requireStrongAuth = mfa?.require_strong_auth ?? false;
  const passkeyCount = data.passkeys.length;
  const hasAnyStrongFactor = totpEnabled || passkeyCount > 0;

  // Profile self-edit state
  const [editing, setEditing] = useState(false);
  const [displayName, setDisplayName] = useState(user.display_name);
  const [email, setEmail] = useState(user.email ?? "");
  const profileChange = useAccountChange();
  const editBtnRef = useRef<HTMLButtonElement | null>(null);
  const restoreEditFocus = useRef(false);

  // Strong-auth policy state
  const [confirmEnable, setConfirmEnable] = useState(false);
  const policyChange = useAccountChange();

  // Live step-up status ticker (runs only while a step-up window is active)
  const stepUpUntil = Math.max(data.step_up_valid_until ?? 0, auth?.status?.step_up_valid_until ?? 0) || null;
  const [now, setNow] = useState(() => Date.now());
  const stepUpRemaining = stepUpUntil ? stepUpUntil - now : 0;
  useEffect(() => {
    if (!stepUpUntil || stepUpUntil <= Date.now()) return;
    setNow(Date.now());
    const id = window.setInterval(() => {
      const t = Date.now();
      setNow(t);
      if (t >= stepUpUntil) window.clearInterval(id);
    }, 1000);
    return () => window.clearInterval(id);
  }, [stepUpUntil]);

  useEffect(() => {
    onDirtyChange?.(editing || profileChange.busy || policyChange.busy);
  }, [editing, profileChange.busy, policyChange.busy, onDirtyChange]);

  useLayoutEffect(() => {
    if (!editing && restoreEditFocus.current) {
      restoreEditFocus.current = false;
      editBtnRef.current?.focus();
    }
  }, [editing]);

  const openEdit = () => {
    setDisplayName(user.display_name);
    setEmail(user.email ?? "");
    profileChange.setError(null);
    setEditing(true);
  };

  const closeEdit = (restoreFocus: boolean) => {
    restoreEditFocus.current = restoreFocus;
    profileChange.setError(null);
    setEditing(false);
  };

  const trimmedName = displayName.trim();
  const trimmedEmail = email.trim();
  const normalizedEmail = trimmedEmail === "" ? null : trimmedEmail;
  const nameTooLong = Array.from(trimmedName).length > MAX_DISPLAY_NAME;
  const profileUnchanged = trimmedName === user.display_name && normalizedEmail === (user.email ?? null);

  const saveProfile = (e: FormEvent) => {
    e.preventDefault();
    if (!trimmedName) return profileChange.setError("Display name is required.");
    if (nameTooLong) return profileChange.setError(`Display name must be ${MAX_DISPLAY_NAME} characters or fewer.`);
    const nameChanged = trimmedName !== user.display_name;
    const emailChanged = normalizedEmail !== (user.email ?? null);
    let patch: PatchUserRequest;
    if (nameChanged && emailChanged) {
      patch = { display_name: trimmedName, email: normalizedEmail };
    } else if (nameChanged) {
      patch = { display_name: trimmedName };
    } else if (emailChanged) {
      patch = { email: normalizedEmail };
    } else {
      closeEdit(true);
      return;
    }
    void profileChange.attempt(async (signal) => {
      const res = await api.patchUser(user.id, patch, signal);
      me.setData((d) => (d ? { ...d, user: res.user } : d));
      void auth?.refresh();
      closeEdit(true);
      onNotice("Profile updated.");
    });
  };

  const applyStrongAuth = async (next: boolean, signal: AbortSignal) => {
    const { require_strong_auth } = await api.updateMfaPolicy(next, signal);
    me.setData((d) =>
      d
        ? {
            ...d,
            mfa: {
              totp_enabled: false,
              recovery_codes_remaining: 0,
              ...d.mfa,
              require_strong_auth,
            },
          }
        : d,
    );
    if (require_strong_auth) {
      onNotice("Strong auth is now required for sign-in and step-up. Your other active sessions were signed out.");
    } else if (totpEnabled) {
      onNotice("Strong auth requirement turned off. Your authenticator app (2FA) still protects password sign-in.");
    } else {
      onNotice("Strong auth requirement turned off. Password-only sign-in is now allowed.");
    }
  };

  const onToggleStrongAuth = (next: boolean) => {
    policyChange.setError(null);
    if (next) {
      setConfirmEnable(true);
      return;
    }
    void policyChange.attempt(async (signal) => {
      await applyStrongAuth(false, signal);
    });
  };

  const factorsSummary = (() => {
    const parts: string[] = [];
    if (totpEnabled) parts.push("Authenticator app (2FA)");
    if (passkeyCount > 0) parts.push(`${passkeyCount} ${passkeyCount === 1 ? "Passkey" : "Passkeys"}`);
    return parts.join(" · ");
  })();

  const postureBadge = requireStrongAuth
    ? { tone: "allow" as const, label: "Strong auth required" }
    : totpEnabled
      ? { tone: "allow" as const, label: "Protected by 2FA" }
      : passkeyCount > 0
        ? { tone: "info" as const, label: "Passkey available" }
        : { tone: "neutral" as const, label: "Password only" };

  return (
    <section id="profile" aria-labelledby={sectionHeadingId}>
      <div className="flex flex-wrap items-baseline justify-between gap-2 pb-2">
        <h2 id={sectionHeadingId} className="font-sans text-xs font-semibold uppercase tracking-[0.06em] text-muted">
          Profile &amp; Sign-In Posture
        </h2>
      </div>

      <div className="rounded-sm border border-border bg-surface px-4 sm:px-5">
        <dl className="divide-y divide-border/70 text-sm">
          {/* Identity & self-profile row */}
          <div className={LEDGER_ROW_TOP}>
            <dt className="text-xs font-medium text-muted sm:pt-0.5">Profile</dt>
            <dd className="min-w-0">
              <div className="flex flex-col items-start gap-2.5 sm:flex-row sm:items-start sm:justify-between sm:gap-3">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="break-words [overflow-wrap:anywhere] font-medium text-fg">
                      {user.display_name}
                    </span>
                    <code className="break-all font-mono text-xs text-muted">@{user.username}</code>
                    <Badge tone={user.role === "admin" ? "info" : "neutral"}>{ROLE_LABEL[user.role]}</Badge>
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-muted">
                    <span className="break-all">{user.email ?? "No email set"}</span>
                    <span aria-hidden>·</span>
                    <span>
                      Joined{" "}
                      <time dateTime={new Date(user.created_at).toISOString()} title={formatTime(user.created_at)}>
                        {relativeTime(user.created_at)}
                      </time>
                    </span>
                    <span aria-hidden>·</span>
                    {stepUpRemaining > 0 ? (
                      <span className="font-medium text-allow-ink">
                        Step-up active ({formatDuration(stepUpRemaining, "ceil")})
                      </span>
                    ) : (
                      <span>Step-up prompts on sensitive actions</span>
                    )}
                  </div>
                </div>
                {!editing && (
                  <Button
                    ref={editBtnRef}
                    size="sm"
                    variant="secondary"
                    className="min-h-11 shrink-0 sm:min-h-8"
                    onClick={openEdit}
                  >
                    <Pencil className="h-3.5 w-3.5 shrink-0" aria-hidden /> Edit profile
                  </Button>
                )}
              </div>

              {editing && (
                <form
                  onSubmit={saveProfile}
                  noValidate
                  className="mt-4 flex max-w-lg flex-col gap-3.5 border-t border-border/70 pt-4"
                >
                  {profileChange.error && <Alert tone="danger">{profileChange.error}</Alert>}
                  <Field label="Display name">
                    {(id) => (
                      <Input
                        id={id}
                        value={displayName}
                        onChange={(e) => {
                          setDisplayName(e.target.value);
                          if (profileChange.error) profileChange.setError(null);
                        }}
                        disabled={profileChange.busy}
                        aria-invalid={!trimmedName || nameTooLong || undefined}
                        autoFocus
                        required
                      />
                    )}
                  </Field>
                  <Field label="Email" hint="Optional. Leave blank to clear.">
                    {(id) => (
                      <Input
                        id={id}
                        type="email"
                        value={email}
                        onChange={(e) => {
                          setEmail(e.target.value);
                          if (profileChange.error) profileChange.setError(null);
                        }}
                        disabled={profileChange.busy}
                        placeholder="you@example.com"
                      />
                    )}
                  </Field>
                  <div className="flex flex-wrap justify-end gap-2">
                    <Button
                      variant="ghost"
                      className="min-h-11 sm:min-h-0"
                      disabled={profileChange.busy}
                      onClick={() => closeEdit(true)}
                    >
                      Cancel
                    </Button>
                    <Button
                      type="submit"
                      variant="primary"
                      className="min-h-11 sm:min-h-0"
                      loading={profileChange.busy}
                      disabled={profileUnchanged || !trimmedName || nameTooLong}
                    >
                      Save profile
                    </Button>
                  </div>
                </form>
              )}
            </dd>
          </div>

          {/* Sign-in protection row */}
          <div id="sign-in-posture" className={LEDGER_ROW_TOP}>
            <dt className="text-xs font-medium text-muted sm:pt-0.5">Sign-in protection</dt>
            <dd className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone={postureBadge.tone}>{postureBadge.label}</Badge>
                <span className="text-xs text-muted">
                  {factorsSummary || "No strong factors enrolled yet"}
                </span>
              </div>

              <label className="mt-3 flex min-h-11 cursor-pointer items-start gap-2.5 text-sm has-disabled:cursor-not-allowed has-disabled:opacity-60 sm:min-h-0">
                <input
                  ref={policyCheckboxRef}
                  id="strong-auth-policy"
                  type="checkbox"
                  className="mt-0.5 h-4 w-4 shrink-0"
                  checked={requireStrongAuth}
                  disabled={policyChange.busy || (!requireStrongAuth && !hasAnyStrongFactor)}
                  onChange={(e) => onToggleStrongAuth(e.target.checked)}
                />
                <span className="flex min-w-0 flex-1 flex-col gap-0.5">
                  <span className="inline-flex flex-wrap items-center gap-2 font-medium text-fg">
                    <span>Require 2FA or Passkey for sign-in and step-up</span>
                    {policyChange.busy && (
                      <span className="inline-flex items-center gap-1 text-xs font-normal text-muted">
                        <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> Saving…
                      </span>
                    )}
                  </span>
                  <span className="text-xs text-muted">
                    {!hasAnyStrongFactor && !requireStrongAuth
                      ? "Enroll an authenticator app or register a Passkey below first."
                      : requireStrongAuth
                        ? "Password-only sign-in and password-only step-up are blocked. Configured OIDC SSO, if any, remains available."
                        : "Blocks password-only sign-in and password-only step-up. Enabling signs out your other active sessions. Configured OIDC SSO, if any, remains available."}
                  </span>
                </span>
              </label>

              {policyChange.error && (
                <Alert tone="danger" className="mt-3">
                  {policyChange.error}
                </Alert>
              )}
            </dd>
          </div>
        </dl>
      </div>

      <ConfirmDialog
        open={confirmEnable}
        title="Require 2FA or Passkey?"
        confirmLabel="Enable requirement"
        confirmVariant="primary"
        restoreFocusRef={policyCheckboxRef}
        onClose={() => setConfirmEnable(false)}
        onConfirm={async (signal) => {
          try {
            await applyStrongAuth(true, signal);
          } catch (err) {
            if (err instanceof ApiError && err.stepUpCancelled) {
              setConfirmEnable(false);
              return;
            }
            throw err;
          }
        }}
      >
        <p className="text-muted">
          Password-only sign-in and password-only step-up will be disabled for your User.{" "}
          <strong className="font-medium text-fg">Your other active sessions will be signed out immediately.</strong>
        </p>
        <p className="text-xs text-muted">
          Enrolled strong factors: <span className="text-fg">{factorsSummary}</span>.
        </p>
      </ConfirmDialog>
    </section>
  );
}
