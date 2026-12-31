import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { Link, useLocation, useNavigate, useSearchParams } from "react-router-dom";
import { Check, Loader2, LogOut, X } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { useApi } from "@/app/ApiContext";
import { useAuth } from "@/app/AuthContext";
import { ApiError, errorMessage } from "@/lib/api";
import { formatDuration } from "@/lib/format";
import { useNow } from "@/lib/hooks";
import type { CliLoginDto } from "@/lib/types";
import { isAbortError } from "@/lib/webauthn";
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

function BackLink() {
  return (
    <div className="pt-2 text-center">
      <Link
        to="/approvals"
        className="inline-flex min-h-11 items-center text-xs text-muted underline-offset-4 hover:text-fg hover:underline sm:min-h-0"
      >
        Back to MAST
      </Link>
    </div>
  );
}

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
        <BackLink />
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
  const loc = useLocation();
  const nav = useNavigate();
  // What the User sees and what they decide on are the same answer from the server.
  const [shown, setShown] = useState<CliLoginDto | null>(null);
  const [expiresAt, setExpiresAt] = useState<number | null>(null);
  const [switched, setSwitched] = useState(false);
  const [busy, setBusy] = useState<"load" | "approve" | "deny" | "switch" | null>("load");
  const [error, setError] = useState<string | null>(null);
  const [ended, setEnded] = useState<Ending | null>(null);
  const [decision, setDecision] = useState<"approved" | "denied" | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const decidingRef = useRef(false);

  const now = useNow(expiresAt !== null && !ended && !decision ? 1000 : 0);
  const remainingMs = expiresAt !== null ? expiresAt - now : null;

  useEffect(() => {
    if (remainingMs !== null && remainingMs <= 0 && !ended && !decision && busy !== "approve" && busy !== "deny") {
      setEnded(ENDED[410]!);
    }
  }, [remainingMs, ended, decision, busy]);

  const fail = useCallback((e: unknown) => {
    if (isAbortError(e)) return;
    if (e instanceof ApiError && e.stepUpCancelled) return;
    const end = e instanceof ApiError ? ENDED[e.status] : undefined;
    if (end) setEnded(end);
    else setError(errorMessage(e));
  }, []);

  const load = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setShown(null);
    setExpiresAt(null);
    setBusy("load");
    setError(null);
    try {
      const dto = await api.inspectCliLogin({ login_id: id, user_code: code }, controller.signal);
      if (controller.signal.aborted) return;
      setShown(dto);
      if (typeof dto.expires_in === "number" && dto.expires_in > 0) {
        setExpiresAt(Date.now() + dto.expires_in * 1000);
      }
    } catch (e) {
      if (controller.signal.aborted) return;
      fail(e);
    } finally {
      if (!controller.signal.aborted) setBusy(null);
    }
  }, [api, id, code, fail]);

  useEffect(() => {
    void load();
    return () => abortRef.current?.abort();
  }, [load]);

  const decide = async (verb: "approve" | "deny", consent_token: string) => {
    if (decidingRef.current) return;
    if (remainingMs !== null && remainingMs <= 0) {
      setEnded(ENDED[410]!);
      return;
    }
    decidingRef.current = true;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setBusy(verb);
    setError(null);
    try {
      const body = { login_id: id, user_code: code, consent_token };
      const res = await (verb === "approve"
        ? api.approveCliLogin(body, controller.signal)
        : api.denyCliLogin(body, controller.signal));
      if (controller.signal.aborted) return;
      setDecision(res.status);
      setBusy(null);
    } catch (e) {
      if (controller.signal.aborted) return;
      if (consentChanged(e)) {
        // Someone else is signed in by now. Show that, and let them decide afresh.
        setSwitched(true);
        decidingRef.current = false;
        await Promise.all([load(), refresh()]);
        return;
      }
      fail(e);
      setBusy(null);
    } finally {
      decidingRef.current = false;
    }
  };

  const switchUser = async () => {
    if (busy) return;
    setBusy("switch");
    try {
      await api.logout();
    } finally {
      await refresh();
      nav("/login", { replace: true, state: { from: loc.pathname + loc.search } });
    }
  };

  if (ended) {
    return (
      <>
        <Alert tone="danger" title={ended.title}>
          {ended.text} Run <code>mast login</code> again if you still need to sign in.
        </Alert>
        <BackLink />
      </>
    );
  }
  if (decision === "approved") {
    return (
      <>
        <Alert tone="success" title="CLI login approved">
          Return to your terminal. You can close this page.
        </Alert>
        <BackLink />
      </>
    );
  }
  if (decision === "denied") {
    return (
      <>
        <Alert tone="info" title="CLI login denied">
          The terminal was not signed in. You can close this page.
        </Alert>
        <BackLink />
      </>
    );
  }
  if (!shown) {
    return error ? (
      <div className="flex flex-col gap-4">
        <Alert tone="danger">{error}</Alert>
        <Button size="lg" className="min-h-11" onClick={() => void load()}>
          Try again
        </Button>
        <BackLink />
      </div>
    ) : (
      <div role="status" className="flex items-center justify-center gap-2 py-8 text-sm text-muted">
        <Loader2 className="h-5 w-5 animate-spin" aria-hidden />
        <span className="sr-only">Loading CLI login…</span>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      {switched && (
        <Alert tone="warning" title="The signed-in User changed">
          Nothing was decided. Check who this would sign in as before you go on.
        </Alert>
      )}
      <div className="rounded-sm border border-border-strong bg-surface-2 p-4 text-center">
        <p className="text-xs text-muted">Code</p>
        <p aria-label="Login code" className="font-mono text-3xl tracking-widest">
          {code}
        </p>
        {remainingMs !== null && remainingMs > 0 && (
          <p className="mt-1 text-xs text-muted">Expires in {formatDuration(remainingMs, "ceil")}</p>
        )}
      </div>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
        <dt className="text-muted">Signs in as</dt>
        <dd className="flex min-w-0 flex-wrap items-center justify-between gap-2">
          <span aria-label="Signs in as" className="min-w-0 break-words font-mono">
            @<bdi>{shown.user.username}</bdi>
          </span>
          <button
            type="button"
            disabled={!!busy}
            onClick={() => void switchUser()}
            className="inline-flex items-center gap-1 text-xs text-muted underline-offset-4 hover:text-fg hover:underline"
          >
            <LogOut className="h-3 w-3" aria-hidden /> Switch User
          </button>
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
        Only approve if you just ran <code>mast login</code> and the code matches your terminal. The terminal gets the
        same access as you.
      </Alert>
      {error && <Alert tone="danger">{error}</Alert>}
      <div className="flex flex-col gap-2 sm:flex-row-reverse">
        <Button
          variant="primary"
          size="lg"
          className="min-h-11 flex-1"
          onClick={() => decide("approve", shown.consent_token)}
          loading={busy === "approve"}
          disabled={!!busy}
        >
          <Check className="h-4 w-4" aria-hidden /> Approve CLI login
        </Button>
        <Button
          size="lg"
          className="min-h-11"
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
