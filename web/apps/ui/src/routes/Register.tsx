import { useEffect, useState, type ChangeEvent, type FormEvent } from "react";
import { Link, Navigate, useNavigate, useSearchParams } from "react-router-dom";
import { Eye, EyeOff, Loader2, UserPlus } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input, Field } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { ApiError, errorMessage } from "@/lib/api";
import { AuthLayout } from "./AuthLayout";

export const MIN_PASSWORD = 12;
const USERNAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
type RegisterField = "invite_token" | "username" | "display_name" | "email" | "password" | "confirm";

/** Invite-token registration: creates a User + default Vault and signs them in. */
export function RegisterPage() {
  const api = useApi();
  const auth = useAuth();
  const nav = useNavigate();
  const [params] = useSearchParams();
  const initialToken = params.get("token") ?? "";
  const [tokenFromLink] = useState(() => Boolean(initialToken));
  const [editingToken, setEditingToken] = useState(() => !initialToken);
  const [form, setForm] = useState({
    invite_token: initialToken,
    username: "",
    display_name: "",
    email: "",
    password: "",
    confirm: "",
  });
  const [reveal, setReveal] = useState(false);
  const [invalidField, setInvalidField] = useState<RegisterField | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Scrub the single-use invite token from the browser URL bar/history once captured in state.
  useEffect(() => {
    if (!initialToken || typeof window === "undefined") return;
    try {
      const url = new URL(window.location.href);
      if (url.searchParams.has("token")) {
        url.searchParams.delete("token");
        window.history.replaceState(window.history.state, "", url.pathname + url.search + url.hash);
      }
    } catch {
      /* ignore non-standard test/history environments */
    }
  }, [initialToken]);

  if (auth.loading) {
    return (
      <AuthLayout title="Create your User" subtitle="Checking server status.">
        <div role="status" className="flex items-center justify-center gap-2 py-6 text-sm text-muted">
          <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
          <span>Loading…</span>
        </div>
      </AuthLayout>
    );
  }
  if (!auth.status) {
    return (
      <AuthLayout title="Create your User" subtitle="Accept your single-use MAST invite.">
        <div className="flex flex-col gap-4">
          <Alert tone="danger" title="Cannot reach MAST">
            {auth.error ?? "Unable to contact the MAST server."}
          </Alert>
          <Button variant="secondary" size="lg" className="min-h-11" onClick={() => void auth.refresh()}>
            Retry
          </Button>
        </div>
      </AuthLayout>
    );
  }
  if (!auth.status.initialized) return <Navigate to="/setup" replace />;
  if (auth.status.authenticated) return <Navigate to="/approvals" replace />;

  const set = (k: RegisterField) => (e: ChangeEvent<HTMLInputElement>) => {
    setForm((f) => ({ ...f, [k]: e.target.value }));
    if (error) setError(null);
    if (invalidField === k || (k === "password" && invalidField === "confirm")) setInvalidField(null);
  };

  const passwordLen = Array.from(form.password).length;
  const lengthMet = passwordLen >= MIN_PASSWORD;
  const confirmTyped = form.confirm.length > 0;
  const passwordsMatch = confirmTyped && form.password === form.confirm;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    if (!form.invite_token.trim()) {
      setEditingToken(true);
      setInvalidField("invite_token");
      return setError("An invite token is required.");
    }
    const normalizedUsername = form.username.trim().toLowerCase();
    if (!USERNAME_RE.test(normalizedUsername)) {
      setInvalidField("username");
      return setError("Username must start with a letter or digit and use only lowercase letters, digits, and dashes.");
    }
    if (passwordLen < MIN_PASSWORD) {
      setInvalidField("password");
      return setError(`Password must be at least ${MIN_PASSWORD} characters.`);
    }
    if (form.password !== form.confirm) {
      setInvalidField("confirm");
      return setError("Passwords do not match.");
    }
    setBusy(true);
    setError(null);
    setInvalidField(null);
    try {
      await api.register({
        invite_token: form.invite_token.trim(),
        username: normalizedUsername,
        display_name: form.display_name.trim() || normalizedUsername,
        email: form.email.trim() || undefined,
        password: form.password,
      });
      setForm((f) => ({ ...f, password: "", confirm: "", invite_token: "" }));
      await auth.refresh();
      nav("/approvals", { replace: true });
    } catch (err) {
      const msg = errorMessage(err);
      setError(msg);
      if (err instanceof ApiError && (err.status === 403 || err.status === 404 || /invite|token/i.test(msg))) {
        setEditingToken(true);
        setInvalidField("invite_token");
      }
    } finally {
      setBusy(false);
    }
  };

  const pwType = reveal ? "text" : "password";

  return (
    <AuthLayout title="Create your User" subtitle="Accept your single-use MAST invite. A default Vault is created for you.">
      <form onSubmit={submit} noValidate className="flex flex-col gap-4">
        {error && <Alert tone="danger">{error}</Alert>}
        {editingToken ? (
          <Field label="Invite token">
            {(id) => (
              <Input
                id={id}
                className="font-mono"
                autoComplete="off"
                value={form.invite_token}
                disabled={busy}
                aria-invalid={invalidField === "invite_token" || undefined}
                onChange={set("invite_token")}
                autoFocus={!tokenFromLink}
                required
              />
            )}
          </Field>
        ) : (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-sm border border-border bg-bg px-3 py-2 text-xs text-muted">
            <span>Invite link loaded.</span>
            <button
              type="button"
              disabled={busy}
              onClick={() => setEditingToken(true)}
              className="font-medium text-fg underline underline-offset-2 hover:text-accent"
            >
              Use a different token
            </button>
          </div>
        )}
        <Field label="Username" hint="Lowercase letters, digits, and dashes; starts with a letter or digit.">
          {(id) => (
            <Input
              id={id}
              value={form.username}
              disabled={busy}
              aria-invalid={invalidField === "username" || undefined}
              onChange={set("username")}
              autoComplete="username"
              autoFocus={tokenFromLink && !editingToken}
              required
            />
          )}
        </Field>
        <Field label="Display name" hint="Optional. Defaults to your username if left blank.">
          {(id) => <Input id={id} value={form.display_name} disabled={busy} onChange={set("display_name")} autoComplete="name" />}
        </Field>
        <Field label="Email (optional)" hint="Leave blank to use the email on your invite, if one was set.">
          {(id) => <Input id={id} type="email" value={form.email} disabled={busy} onChange={set("email")} autoComplete="email" />}
        </Field>
        <Field
          label="Password"
          hint={
            <span className={lengthMet ? "text-allow-ink" : undefined}>
              At least {MIN_PASSWORD} characters ({passwordLen} / {MIN_PASSWORD}). Derived with Argon2id; never stored
              in plaintext.
            </span>
          }
        >
          {(id) => (
            <Input
              id={id}
              type={pwType}
              value={form.password}
              disabled={busy}
              aria-invalid={invalidField === "password" || undefined}
              onChange={set("password")}
              autoComplete="new-password"
              required
            />
          )}
        </Field>
        <Field
          label="Confirm password"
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
              type={pwType}
              value={form.confirm}
              disabled={busy}
              aria-invalid={invalidField === "confirm" || (confirmTyped && !passwordsMatch) || undefined}
              onChange={set("confirm")}
              autoComplete="new-password"
              required
            />
          )}
        </Field>
        <div className="flex justify-start">
          <Button
            size="sm"
            variant="ghost"
            className="-ml-3 min-h-11 sm:min-h-0"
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
        </div>
        <Button type="submit" variant="primary" size="lg" className="min-h-11" loading={busy}>
          <UserPlus className="h-4 w-4" aria-hidden /> Create User
        </Button>
      </form>
      <p className="mt-5 text-center text-sm text-muted">
        Already registered?{" "}
        <Link
          to="/login"
          className="inline-flex min-h-11 items-center text-accent hover:underline sm:min-h-0"
        >
          Sign in
        </Link>
      </p>
    </AuthLayout>
  );
}
