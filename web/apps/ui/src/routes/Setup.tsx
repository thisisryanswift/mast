import { useState, type ChangeEvent, type FormEvent } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { Eye, EyeOff, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input, Field } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { errorMessage } from "@/lib/api";
import { AuthLayout } from "./AuthLayout";

const MIN_PASSWORD = 12;
const USERNAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
type SetupField = "setup_token" | "username" | "display_name" | "email" | "password" | "confirm";

export function SetupPage() {
  const api = useApi();
  const auth = useAuth();
  const nav = useNavigate();
  const [form, setForm] = useState({
    setup_token: "",
    username: "",
    display_name: "",
    email: "",
    password: "",
    confirm: "",
  });
  const [reveal, setReveal] = useState(false);
  const [invalidField, setInvalidField] = useState<SetupField | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (auth.loading) {
    return (
      <AuthLayout title="Initialize MAST" subtitle="Checking server status.">
        <div role="status" className="flex items-center justify-center gap-2 py-6 text-sm text-muted">
          <Loader2 className="h-4 w-4 animate-spin" aria-hidden />
          <span>Loading…</span>
        </div>
      </AuthLayout>
    );
  }
  if (!auth.status) {
    return (
      <AuthLayout title="Initialize MAST" subtitle="Create the first Admin User and password.">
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
  if (auth.status.authenticated) return <Navigate to="/approvals" replace />;
  if (auth.status.initialized) return <Navigate to="/login" replace />;

  const tokenRequired = auth.status.setup_token_required === true;

  const set = (k: SetupField) => (e: ChangeEvent<HTMLInputElement>) => {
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
    const setupToken = form.setup_token.trim();
    if (tokenRequired && !setupToken) {
      setInvalidField("setup_token");
      return setError("Enter the setup token this server was started with.");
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
      await api.setup({
        username: normalizedUsername,
        display_name: form.display_name.trim() || normalizedUsername,
        email: form.email.trim() || undefined,
        password: form.password,
        ...(tokenRequired && { setup_token: setupToken }),
      });
      setForm((f) => ({ ...f, setup_token: "", password: "", confirm: "" }));
      await auth.refresh();
      nav("/approvals", { replace: true });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const pwType = reveal ? "text" : "password";

  return (
    <AuthLayout
      title="Initialize MAST"
      subtitle="Create the first Admin User and password. A default Personal Vault is created for you."
    >
      <form onSubmit={submit} noValidate className="flex flex-col gap-4">
        {error && <Alert tone="danger">{error}</Alert>}
        {tokenRequired && (
          <Field label="Setup token" hint="Proves that you run this server. Find it in the server's startup log or configuration.">
            {(id) => (
              <Input
                id={id}
                // Masked whatever "Show passwords" says.
                type="password"
                className="min-h-11 font-mono"
                value={form.setup_token}
                disabled={busy}
                aria-invalid={invalidField === "setup_token" || undefined}
                onChange={set("setup_token")}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                autoFocus
                required
              />
            )}
          </Field>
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
              autoFocus={!tokenRequired}
              required
            />
          )}
        </Field>
        <Field label="Display name (optional)" hint="Defaults to your username if left blank.">
          {(id) => <Input id={id} value={form.display_name} disabled={busy} onChange={set("display_name")} autoComplete="name" />}
        </Field>
        <Field label="Email (optional)">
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
          Initialize MAST
        </Button>
      </form>
    </AuthLayout>
  );
}
