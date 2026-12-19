import { useState, type FormEvent } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { Fingerprint, LogIn } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input, Field } from "@/components/ui/input";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { errorMessage } from "@/lib/api";
import { getPasskeyAssertion, isWebAuthnAvailable } from "@/lib/webauthn";
import { AuthLayout } from "./AuthLayout";

export function LoginPage() {
  const api = useApi();
  const auth = useAuth();
  const nav = useNavigate();
  const loc = useLocation();
  const from = (loc.state as { from?: string } | null)?.from ?? "/vaults";
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<"password" | "passkey" | null>(null);

  if (auth.status && !auth.status.initialized) return <Navigate to="/setup" replace />;
  if (auth.status?.authenticated) return <Navigate to={from} replace />;

  const done = async () => {
    setPassword("");
    await auth.refresh();
    nav(from, { replace: true });
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy("password");
    setError(null);
    try {
      await api.login({ username: username.trim(), password });
      await done();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const passkey = async () => {
    if (!username.trim()) return setError("Enter your username to sign in with a Passkey.");
    setBusy("passkey");
    setError(null);
    try {
      const start = await api.passkeyLoginStart(username.trim());
      const credential = await getPasskeyAssertion(start.publicKey);
      await api.passkeyLoginFinish({ challenge_id: start.challenge_id, credential });
      await done();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  return (
    <AuthLayout title="Sign in" subtitle="Unlock the MAST management console.">
      <form onSubmit={submit} className="flex flex-col gap-4">
        {error && <Alert tone="danger">{error}</Alert>}
        <Field label="Username">
          {(id) => (
            <Input id={id} value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username webauthn" required />
          )}
        </Field>
        <Field label="Password">
          {(id) => (
            <Input id={id} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
          )}
        </Field>
        <Button type="submit" variant="primary" size="lg" loading={busy === "password"} disabled={!!busy || !password}>
          <LogIn className="h-4 w-4" /> Sign in
        </Button>
        {isWebAuthnAvailable() && (
          <Button size="lg" onClick={passkey} loading={busy === "passkey"} disabled={!!busy}>
            <Fingerprint className="h-4 w-4" /> Sign in with Passkey
          </Button>
        )}
      </form>
    </AuthLayout>
  );
}
