import {
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type ChangeEvent,
  type FormEvent,
} from "react";
import { Eye, EyeOff, KeyRound } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field, Input } from "@/components/ui/input";
import { useApi } from "@/app/ApiContext";
import { ApiError, errorMessage } from "@/lib/api";
import { LEDGER_ROW_TOP } from "../services/serviceMeta";
import { useAccountChange } from "./useAccountChange";

const MIN_PASSWORD = 12;
const BLANK = { current: "", next: "", confirm: "" };
type PasswordField = keyof typeof BLANK;

export function PasswordRow({
  username,
  stepUpActive,
  onDirtyChange,
  onNotice,
}: {
  username: string;
  stepUpActive: boolean;
  onDirtyChange?: (dirty: boolean) => void;
  onNotice: (message: string) => void;
}) {
  const api = useApi();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState(BLANK);
  const [reveal, setReveal] = useState(false);
  const [invalidField, setInvalidField] = useState<PasswordField | null>(null);
  const { busy, error, setError, attempt } = useAccountChange();
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const restoreFocus = useRef(false);

  const dirty = open && (busy || Boolean(form.current || form.next || form.confirm));
  useEffect(() => {
    onDirtyChange?.(dirty);
  }, [dirty, onDirtyChange]);

  useLayoutEffect(() => {
    if (!open && restoreFocus.current) {
      restoreFocus.current = false;
      triggerRef.current?.focus();
    }
  }, [open]);

  const close = (shouldRestoreFocus: boolean) => {
    restoreFocus.current = shouldRestoreFocus;
    setForm(BLANK);
    setReveal(false);
    setInvalidField(null);
    setError(null);
    setOpen(false);
  };

  const set = (k: PasswordField) => (e: ChangeEvent<HTMLInputElement>) => {
    setForm((f) => ({ ...f, [k]: e.target.value }));
    if (error) setError(null);
    if (invalidField === k || (k === "next" && invalidField === "confirm")) setInvalidField(null);
  };

  const nextLength = Array.from(form.next).length;
  const lengthMet = nextLength >= MIN_PASSWORD;
  const confirmTyped = form.confirm.length > 0;
  const passwordsMatch = confirmTyped && form.next === form.confirm;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!form.current) {
      setInvalidField("current");
      return setError("Enter your current password.");
    }
    if (nextLength < MIN_PASSWORD) {
      setInvalidField("next");
      return setError(`New password must be at least ${MIN_PASSWORD} characters.`);
    }
    if (form.next !== form.confirm) {
      setInvalidField("confirm");
      return setError("New passwords do not match.");
    }
    setInvalidField(null);
    void attempt(
      async (signal) => {
        await api.changePassword({ current_password: form.current, new_password: form.next }, signal);
        close(true);
        onNotice("Password changed. Your other active sessions have been signed out.");
      },
      {
        formatError: (err) => {
          if (err instanceof ApiError && err.status === 403 && /invalid password/i.test(err.message)) {
            setInvalidField("current");
            return "Invalid password. If you sign in exclusively with OIDC SSO, your User has no local password to change.";
          }
          return errorMessage(err);
        },
      },
    );
  };

  const inputType = reveal ? "text" : "password";

  return (
    <div id="password" className={LEDGER_ROW_TOP}>
      <dt className="text-xs font-medium text-muted sm:pt-0.5">Password</dt>
      <dd className="min-w-0">
        <div className="flex flex-col items-start gap-2.5 sm:flex-row sm:items-start sm:justify-between sm:gap-3">
          <div className="min-w-0 flex-1">
            <p className="text-sm font-medium text-fg">User password</p>
            <p className="mt-0.5 text-xs text-muted">
              Signs out your other active sessions and keeps your Vaults accessible under the new password automatically
              (your per-User post-quantum keypair is re-sealed).
            </p>
          </div>
          {!open && (
            <Button
              ref={triggerRef}
              size="sm"
              variant="secondary"
              className="min-h-11 shrink-0 sm:min-h-8"
              onClick={() => {
                setError(null);
                setInvalidField(null);
                setOpen(true);
              }}
            >
              <KeyRound className="h-3.5 w-3.5 shrink-0" aria-hidden /> Change password
            </Button>
          )}
        </div>

        {open && (
          /* noValidate: inline checks report clearly instead of browser tooltip bubbles. */
          <form
            onSubmit={submit}
            noValidate
            className="mt-4 flex max-w-lg flex-col gap-3.5 border-t border-border/70 pt-4"
          >
            {/* Visually hidden username field so password managers associate updates with the right User. */}
            <input
              type="text"
              name="username"
              autoComplete="username"
              value={username}
              readOnly
              tabIndex={-1}
              aria-hidden="true"
              className="sr-only"
            />

            {!stepUpActive && (
              <p className="text-xs text-muted">
                Your step-up window has expired — you’ll be asked to verify your identity before saving.
              </p>
            )}

            {error && <Alert tone="danger">{error}</Alert>}

            <Field label="Current password">
              {(id) => (
                <Input
                  id={id}
                  type={inputType}
                  autoComplete="current-password"
                  required
                  disabled={busy}
                  aria-invalid={invalidField === "current" || undefined}
                  value={form.current}
                  onChange={set("current")}
                  autoFocus
                />
              )}
            </Field>

            <Field
              label="New password"
              hint={
                <span className={lengthMet ? "text-allow-ink" : undefined}>
                  At least {MIN_PASSWORD} characters ({nextLength} / {MIN_PASSWORD}).
                </span>
              }
            >
              {(id) => (
                <Input
                  id={id}
                  type={inputType}
                  autoComplete="new-password"
                  required
                  minLength={MIN_PASSWORD}
                  disabled={busy}
                  aria-invalid={invalidField === "next" || undefined}
                  value={form.next}
                  onChange={set("next")}
                />
              )}
            </Field>

            <Field
              label="Confirm new password"
              hint={
                confirmTyped ? (
                  <span className={passwordsMatch ? "text-allow-ink" : "text-deny-ink"}>
                    {passwordsMatch ? "Passwords match." : "Passwords do not match."}
                  </span>
                ) : undefined
              }
            >
              {(id) => (
                <Input
                  id={id}
                  type={inputType}
                  autoComplete="new-password"
                  required
                  minLength={MIN_PASSWORD}
                  disabled={busy}
                  aria-invalid={invalidField === "confirm" || (confirmTyped && !passwordsMatch) || undefined}
                  value={form.confirm}
                  onChange={set("confirm")}
                />
              )}
            </Field>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <Button
                size="sm"
                variant="ghost"
                className="min-h-11 sm:min-h-0"
                disabled={busy}
                aria-pressed={reveal}
                onClick={() => setReveal((r) => !r)}
              >
                {reveal ? (
                  <>
                    <EyeOff className="h-3.5 w-3.5" aria-hidden /> Hide passwords
                  </>
                ) : (
                  <>
                    <Eye className="h-3.5 w-3.5" aria-hidden /> Show passwords
                  </>
                )}
              </Button>
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="ghost"
                  className="min-h-11 sm:min-h-0"
                  disabled={busy}
                  onClick={() => close(true)}
                >
                  Cancel
                </Button>
                <Button type="submit" variant="primary" className="min-h-11 sm:min-h-0" loading={busy}>
                  Change password
                </Button>
              </div>
            </div>
          </form>
        )}
      </dd>
    </div>
  );
}
