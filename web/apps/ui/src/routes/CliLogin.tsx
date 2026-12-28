import { useCallback, useEffect, useState, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import { Check, Loader2, X } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { ApiError, errorMessage } from "@/lib/api";
import type { CliLoginDto } from "@/lib/types";
import { AuthLayout } from "./AuthLayout";

const LOGIN_ID = /^[\w-]{43}$/;
const USER_CODE = /^[A-Z2-9]{4}-[A-Z2-9]{4}$/;

type Ending = { title: string; text: string };

/** Answers after which this login can no longer be decided. */
const ENDED: Record<number, Ending> = {
  404: { title: "Login not found", text: "It does not exist or was already used." },
  409: { title: "Already decided", text: "This login was already approved or denied." },
  410: { title: "Login expired", text: "It was not approved in time." },
};

const consentChanged = (e: unknown) => e instanceof ApiError && e.details.consent_changed === true;

function Page({ children }: { children: ReactNode }) {
  return (
    <AuthLayout title="CLI login" subtitle="A terminal is asking to sign in to MAST as you.">
      {children}
    </AuthLayout>
  );
}

/** Where `mast login --browser` sends the User to approve a CLI session. */
export function CliLoginPage() {
  const [params] = useSearchParams();
  const id = params.get("id") ?? "";
  const code = params.get("code") ?? "";
  if (!LOGIN_ID.test(id) || !USER_CODE.test(code)) {
    return (
      <Page>
        <Alert tone="danger" title="Invalid link">
          This link is incomplete. Run <code>mast login</code> again and open the whole address it prints.
        </Alert>
      </Page>
    );
  }
  return (
    <Page>
      <Decision key={`${id} ${code}`} id={id} code={code} />
    </Page>
  );
}

function Decision({ id, code }: { id: string; code: string }) {
  const api = useApi();
  const { refresh } = useAuth();
  // What the User sees and what they decide on are the same answer from the server.
  const [shown, setShown] = useState<CliLoginDto | null>(null);
  const [switched, setSwitched] = useState(false);
  const [busy, setBusy] = useState<"load" | "approve" | "deny" | null>("load");
  const [error, setError] = useState<string | null>(null);
  const [ended, setEnded] = useState<Ending | null>(null);
  const [decision, setDecision] = useState<"approved" | "denied" | null>(null);

  const fail = useCallback((e: unknown) => {
    const end = e instanceof ApiError ? ENDED[e.status] : undefined;
    if (end) setEnded(end);
    else setError(errorMessage(e));
  }, []);

  const load = useCallback(async () => {
    setShown(null);
    setBusy("load");
    setError(null);
    try {
      setShown(await api.inspectCliLogin({ login_id: id, user_code: code }));
    } catch (e) {
      fail(e);
    } finally {
      setBusy(null);
    }
  }, [api, id, code, fail]);

  useEffect(() => {
    void load();
  }, [load]);

  const decide = async (verb: "approve" | "deny", consent_token: string) => {
    setBusy(verb);
    setError(null);
    try {
      const body = { login_id: id, user_code: code, consent_token };
      const res = await (verb === "approve" ? api.approveCliLogin(body) : api.denyCliLogin(body));
      setDecision(res.status);
      setBusy(null);
    } catch (e) {
      if (consentChanged(e)) {
        // Someone else is signed in by now. Show that, and let them decide afresh.
        setSwitched(true);
        await Promise.all([load(), refresh()]);
        return;
      }
      fail(e);
      setBusy(null);
    }
  };

  if (ended) {
    return (
      <Alert tone="danger" title={ended.title}>
        {ended.text} Run <code>mast login</code> again if you still need to sign in.
      </Alert>
    );
  }
  if (decision === "approved") {
    return (
      <Alert tone="success" title="CLI login approved">
        Return to your terminal. You can close this page.
      </Alert>
    );
  }
  if (decision === "denied") {
    return (
      <Alert tone="info" title="CLI login denied">
        The terminal was not signed in. You can close this page.
      </Alert>
    );
  }
  if (!shown) {
    return error ? (
      <div className="flex flex-col gap-4">
        <Alert tone="danger">{error}</Alert>
        <Button size="lg" onClick={() => void load()}>
          Try again
        </Button>
      </div>
    ) : (
      <div className="flex justify-center py-8 text-muted">
        <Loader2 className="h-5 w-5 animate-spin" aria-label="Loading" />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      {switched && (
        <Alert tone="warning" title="The signed-in account changed">
          Nothing was decided. Check who this would sign in as before you go on.
        </Alert>
      )}
      <div className="rounded-sm border border-border-strong bg-surface-2 p-4 text-center">
        <p className="text-xs text-muted">Code</p>
        <p aria-label="Login code" className="font-mono text-3xl tracking-widest">
          {code}
        </p>
      </div>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
        <dt className="text-muted">Signs in as</dt>
        <dd aria-label="Signs in as" className="min-w-0 break-words font-mono">
          @<bdi>{shown.user.username}</bdi>
        </dd>
        {shown.label && (
          <>
            <dt className="text-muted">Computer</dt>
            <dd className="min-w-0 break-words">
              <bdi className="font-mono">{shown.label}</bdi>{" "}
              <span className="text-muted">(as reported, not verified)</span>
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
          onClick={() => decide("approve", shown.consent_token)}
          loading={busy === "approve"}
          disabled={!!busy}
        >
          <Check className="h-4 w-4" aria-hidden /> Approve CLI login
        </Button>
        <Button
          size="lg"
          onClick={() => decide("deny", shown.consent_token)}
          loading={busy === "deny"}
          disabled={!!busy}
        >
          <X className="h-4 w-4" aria-hidden /> Deny
        </Button>
      </div>
    </div>
  );
}
