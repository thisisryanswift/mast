import { useState, type FormEvent } from "react";
import { Navigate, useNavigate } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Input, Field } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { errorMessage } from "@/lib/api";
import { AuthLayout } from "./AuthLayout";

const MIN_PASSWORD = 12;

export function SetupPage() {
  const api = useApi();
  const auth = useAuth();
  const nav = useNavigate();
  const [form, setForm] = useState({ username: "", display_name: "", email: "", password: "", confirm: "" });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (auth.status?.initialized) return <Navigate to="/login" replace />;

  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm((f) => ({ ...f, [k]: e.target.value }));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (form.password.length < MIN_PASSWORD) return setError(`Master password must be at least ${MIN_PASSWORD} characters.`);
    if (form.password !== form.confirm) return setError("Passwords do not match.");
    setBusy(true);
    setError(null);
    try {
      await api.setup({
        username: form.username.trim(),
        display_name: form.display_name.trim() || form.username.trim(),
        email: form.email.trim() || undefined,
        password: form.password,
      });
      setForm((f) => ({ ...f, password: "", confirm: "" }));
      await auth.refresh();
      nav("/approvals", { replace: true });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthLayout title="Initialize MAST" subtitle="Create the first admin User and master password. A default Vault is created for you.">
      <form onSubmit={submit} className="flex flex-col gap-4">
        {error && <Alert tone="danger">{error}</Alert>}
        <Field label="Username">
          {(id) => <Input id={id} value={form.username} onChange={set("username")} autoComplete="username" required pattern="[a-z0-9][a-z0-9_.-]{1,31}" />}
        </Field>
        <Field label="Display name">
          {(id) => <Input id={id} value={form.display_name} onChange={set("display_name")} autoComplete="name" />}
        </Field>
        <Field label="Email (optional)">
          {(id) => <Input id={id} type="email" value={form.email} onChange={set("email")} autoComplete="email" />}
        </Field>
        <Field label="Master password" hint={`At least ${MIN_PASSWORD} characters. Derived with Argon2id; never stored in plaintext.`}>
          {(id) => <Input id={id} type="password" value={form.password} onChange={set("password")} autoComplete="new-password" required />}
        </Field>
        <Field label="Confirm master password">
          {(id) => <Input id={id} type="password" value={form.confirm} onChange={set("confirm")} autoComplete="new-password" required />}
        </Field>
        <Button type="submit" variant="primary" size="lg" loading={busy}>
          Create admin &amp; continue
        </Button>
      </form>
    </AuthLayout>
  );
}
