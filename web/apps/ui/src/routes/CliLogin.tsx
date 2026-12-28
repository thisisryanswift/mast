import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Check, X } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { ApiError, errorMessage } from "@/lib/api";
import { AuthLayout } from "./AuthLayout";

const LOGIN_ID = /^[\w-]{43}$/;
const USER_CODE = /^[A-Z2-9]{4}-[A-Z2-9]{4}$/;

/** Answers after which this login can no longer be decided. */
const ENDED: Record<number, { title: string; text: string }> = {
  404: { title: "Login not found", text: "It does not exist or was already used." },
  409: { title: "Already decided", text: "This login was already approved or denied." },
  410: { title: "Login expired", text: "It was not approved in time." },
};

/** Where `mast login --browser` sends the User to approve a CLI session. */
export function CliLoginPage() {
  const api = useApi();
  const { status } = useAuth();
  const [params] = useSearchParams();
  const id = params.get("id") ?? "";
  const code = params.get("code") ?? "";
  const label = params.get("label");
  const [busy, setBusy] = useState<"approve" | "deny" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [ended, setEnded] = useState<{ title: string; text: string } | null>(null);
  const [decision, setDecision] = useState<"approved" | "denied" | null>(null);

  const decide = async (verb: "approve" | "deny") => {
    setBusy(verb);
    setError(null);
    try {
      const body = { login_id: id, user_code: code };
      const res = await (verb === "approve" ? api.approveCliLogin(body) : api.denyCliLogin(body));
      setDecision(res.status);
    } catch (e) {
      const end = e instanceof ApiError ? ENDED[e.status] : undefined;
      if (end) setEnded(end);
      else setError(errorMessage(e));
    } finally {
      setBusy(null);
    }
  };

  const layout = (children: React.ReactNode) => (
    <AuthLayout title="CLI login" subtitle="A terminal is asking to sign in to MAST as you.">
      {children}
    </AuthLayout>
  );

  if (!LOGIN_ID.test(id) || !USER_CODE.test(code)) {
    return layout(
      <Alert tone="danger" title="Invalid link">
        This link is incomplete. Run <code>mast login</code> again and open the whole address it prints.
      </Alert>,
    );
  }
  if (ended) {
    return layout(
      <Alert tone="danger" title={ended.title}>
        {ended.text} Run <code>mast login</code> again if you still need to sign in.
      </Alert>,
    );
  }
  if (decision === "approved") {
    return layout(
      <Alert tone="success" title="CLI login approved">
        Return to your terminal. You can close this page.
      </Alert>,
    );
  }
  if (decision === "denied") {
    return layout(
      <Alert tone="info" title="CLI login denied">
        The terminal was not signed in. You can close this page.
      </Alert>,
    );
  }

  return layout(
    <div className="flex flex-col gap-4">
      <div className="rounded-sm border border-border-strong bg-surface-2 p-4 text-center">
        <p className="text-xs text-muted">Code</p>
        <p aria-label="Login code" className="font-mono text-3xl tracking-widest">
          {code}
        </p>
      </div>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
        <dt className="text-muted">Signs in as</dt>
        <dd className="min-w-0 break-words font-mono">@{status?.user?.username}</dd>
        {label && (
          <>
            <dt className="text-muted">Computer</dt>
            <dd className="min-w-0 break-words font-mono">
              {label.slice(0, 64)} <span className="font-sans text-muted">(as reported, not verified)</span>
            </dd>
          </>
        )}
      </dl>
      <Alert tone="warning" title="Did you start this?">
        Only approve if you just ran <code>mast login</code> and the code matches your terminal. The terminal gets the same
        access as you.
      </Alert>
      {error && <Alert tone="danger">{error}</Alert>}
      <div className="flex flex-col gap-2 sm:flex-row-reverse">
        <Button
          variant="primary"
          size="lg"
          className="flex-1"
          onClick={() => decide("approve")}
          loading={busy === "approve"}
          disabled={!!busy}
        >
          <Check className="h-4 w-4" aria-hidden /> Approve CLI login
        </Button>
        <Button size="lg" onClick={() => decide("deny")} loading={busy === "deny"} disabled={!!busy}>
          <X className="h-4 w-4" aria-hidden /> Deny
        </Button>
      </div>
    </div>,
  );
}
