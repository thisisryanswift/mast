import { useState, type ChangeEvent, type FormEvent } from "react";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import { Field, Input } from "@/components/ui/input";
import { useApi } from "@/app/ApiContext";
import { errorMessage } from "@/lib/api";

const MIN_PASSWORD = 12;
const BLANK = { current: "", next: "", confirm: "" };

/** Changes the signed-in User's own password. Unmounts on close, which drops the typed passwords. */
export function ChangePasswordDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  if (!open) return null;
  return <ChangePasswordPanel onClose={onClose} />;
}

function ChangePasswordPanel({ onClose }: { onClose: () => void }) {
  const api = useApi();
  const [form, setForm] = useState(BLANK);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [changed, setChanged] = useState(false);

  const set = (k: keyof typeof BLANK) => (e: ChangeEvent<HTMLInputElement>) =>
    setForm((f) => ({ ...f, [k]: e.target.value }));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!form.current) return setError("Enter your current password.");
    if (Array.from(form.next).length < MIN_PASSWORD) return setError(`New password must be at least ${MIN_PASSWORD} characters.`);
    if (form.next !== form.confirm) return setError("New passwords do not match.");
    setBusy(true);
    setError(null);
    try {
      await api.changePassword({ current_password: form.current, new_password: form.next });
      setForm(BLANK);
      setChanged(true);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  if (changed) {
    return (
      <Dialog open onClose={onClose} title="Change Password" footer={<Button variant="primary" onClick={onClose}>Done</Button>}>
        <Alert tone="success" title="Password changed">
          Your other active sessions have been signed out. Use the new password from now on.
        </Alert>
      </Dialog>
    );
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title="Change Password"
      description="Your other active sessions are signed out, and your per-User post-quantum keypair is re-sealed under the new password automatically."
    >
      {/* noValidate: the checks above report inline instead of in browser bubbles. */}
      <form onSubmit={submit} noValidate className="flex flex-col gap-4">
        {error && <Alert tone="danger">{error}</Alert>}
        <Field label="Current password">
          {(id) => (
            <Input id={id} type="password" autoComplete="current-password" required value={form.current} onChange={set("current")} />
          )}
        </Field>
        <Field label="New password" hint={`At least ${MIN_PASSWORD} characters.`}>
          {(id) => (
            <Input id={id} type="password" autoComplete="new-password" required minLength={MIN_PASSWORD} value={form.next} onChange={set("next")} />
          )}
        </Field>
        <Field label="Confirm new password">
          {(id) => (
            <Input id={id} type="password" autoComplete="new-password" required minLength={MIN_PASSWORD} value={form.confirm} onChange={set("confirm")} />
          )}
        </Field>
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={onClose} disabled={busy}>Cancel</Button>
          <Button type="submit" variant="primary" loading={busy}>Change password</Button>
        </div>
      </form>
    </Dialog>
  );
}
