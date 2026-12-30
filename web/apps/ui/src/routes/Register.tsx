import { useState, type FormEvent } from "react";
import { Link, Navigate, useNavigate, useSearchParams } from "react-router-dom";
import { UserPlus } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input, Field } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { errorMessage } from "@/lib/api";
import { AuthLayout } from "./AuthLayout";

export const MIN_PASSWORD = 12;
const USERNAME_PATTERN = "[a-z0-9][a-z0-9_.-]{1,31}";

/** Invite-token registration: creates a User + default Vault and signs them in. */
export function RegisterPage() {
  const api = useApi();
  const auth = useAuth();
  const nav = useNavigate();
  const [params] = useSearchParams();
  const [form, setForm] = useState({
    invite_token: params.get("token") ?? "",
    username: "",
    display_name: "",
    email: "",
    password: "",
    confirm: "",
  });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (auth.status && !auth.status.initialized) return <Navigate to="/setup" replace />;
  if (auth.status?.authenticated) return <Navigate to="/approvals" replace />;

  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm((f) => ({ ...f, [k]: e.target.value }));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!form.invite_token.trim()) return setError("An invite token is required.");
    if (form.password.length < MIN_PASSWORD) return setError(`Password must be at least ${MIN_PASSWORD} characters.`);
    if (form.password !== form.confirm) return setError("Passwords do not match.");
    setBusy(true);
    setError(null);
    try {
      await api.register({
        invite_token: form.invite_token.trim(),
        username: form.username.trim(),
        display_name: form.display_name.trim() || form.username.trim(),
        email: form.email.trim() || undefined,
        password: form.password,
      });
      setForm((f) => ({ ...f, password: "", confirm: "", invite_token: "" }));
      await auth.refresh();
      nav("/approvals", { replace: true });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const tokenFromLink = !!params.get("token");

  return (
    <AuthLayout title="Create your account" subtitle="Accept your single-use MAST invite. A default Vault is created for you.">
      <form onSubmit={submit} className="flex flex-col gap-4">
        {error && <Alert tone="danger">{error}</Alert>}
        {!tokenFromLink && (
          <Field label="Invite token">
            {(id) => <Input id={id} className="font-mono" autoComplete="off" value={form.invite_token} onChange={set("invite_token")} required />}
          </Field>
        )}
        <Field label="Username">
          {(id) => <Input id={id} value={form.username} onChange={set("username")} autoComplete="username" required pattern={USERNAME_PATTERN} />}
        </Field>
        <Field label="Display name">
          {(id) => <Input id={id} value={form.display_name} onChange={set("display_name")} autoComplete="name" />}
        </Field>
        <Field label="Email (optional)">
          {(id) => <Input id={id} type="email" value={form.email} onChange={set("email")} autoComplete="email" />}
        </Field>
        <Field label="Password" hint={`At least ${MIN_PASSWORD} characters. Derived with Argon2id; never stored in plaintext.`}>
          {(id) => <Input id={id} type="password" value={form.password} onChange={set("password")} autoComplete="new-password" required />}
        </Field>
        <Field label="Confirm password">
          {(id) => <Input id={id} type="password" value={form.confirm} onChange={set("confirm")} autoComplete="new-password" required />}
        </Field>
        <Button type="submit" variant="primary" size="lg" loading={busy}>
          <UserPlus className="h-4 w-4" /> Create account
        </Button>
      </form>
      <p className="mt-6 text-center text-sm text-muted">
        Already have an account?{" "}
        <Link to="/login" className="text-accent hover:underline">
          Sign in
        </Link>
      </p>
    </AuthLayout>
  );
}
