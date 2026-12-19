import { useState, type FormEvent } from "react";
import { ExternalLink, Plug } from "lucide-react";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import { Field, Textarea } from "@/components/ui/input";
import { Tabs } from "@/components/ui/tabs";
import { CopyButton } from "@/components/CopyButton";
import { useApi } from "@/app/ApiContext";
import { errorMessage } from "@/lib/api";
import type { OAuthCallbackMode, OAuthStartResponse, ServiceDto } from "@/lib/types";

export function ConnectOAuthDialog({
  service,
  onClose,
  onConnected,
}: {
  service: ServiceDto | null;
  onClose: () => void;
  onConnected: (s: ServiceDto) => void;
}) {
  const api = useApi();
  const [mode, setMode] = useState<OAuthCallbackMode>("server_callback");
  const [flow, setFlow] = useState<OAuthStartResponse | null>(null);
  const [pasted, setPasted] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<number | null>(null);

  const close = () => {
    setFlow(null);
    setPasted("");
    setError(null);
    setDone(null);
    onClose();
  };

  const start = async () => {
    if (!service) return;
    setBusy(true);
    setError(null);
    try {
      const r = await api.oauthStart(service.id, { callback_mode: mode });
      if (mode === "server_callback") {
        window.location.assign(r.authorize_url);
        return;
      }
      setFlow(r);
      window.open(r.authorize_url, "_blank", "noopener,noreferrer");
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const finish = async (e: FormEvent) => {
    e.preventDefault();
    if (!service || !flow) return;
    setBusy(true);
    setError(null);
    try {
      const r = await api.oauthPasteRedirect(service.id, { state: flow.state, pasted_redirect_url: pasted.trim() });
      setPasted("");
      setDone(r.tools_discovered);
      onConnected(r.service);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={!!service}
      onClose={close}
      title={
        <span className="inline-flex items-center gap-2">
          <Plug className="h-4 w-4 text-accent" /> Connect OAuth 2.1 — {service?.display_name}
        </span>
      }
      description="Authorization Code + PKCE (S256). Tokens are stored encrypted in the Vault and never reach Agents."
    >
      <div className="flex flex-col gap-4">
        {error && <Alert tone="danger">{error}</Alert>}
        {done !== null ? (
          <Alert tone="success" title="Connected">
            Credential stored. {done} tool{done === 1 ? "" : "s"} discovered.
          </Alert>
        ) : !flow ? (
          <>
            <Tabs
              items={[
                { key: "server_callback", label: "Direct callback" },
                { key: "paste_redirect", label: "Paste redirect URL" },
              ]}
              value={mode}
              onChange={setMode}
            />
            <p className="text-sm text-muted">
              {mode === "server_callback"
                ? "You’ll be redirected to the provider and back to MAST’s /oauth/callback automatically."
                : "For providers that only allow localhost or fixed redirect URIs: authorize in a new tab, then paste the final redirect URL (even if the page fails to load)."}
            </p>
            <div className="flex justify-end">
              <Button variant="primary" onClick={start} loading={busy}>
                <ExternalLink className="h-4 w-4" /> Start authorization
              </Button>
            </div>
          </>
        ) : (
          <form onSubmit={finish} className="flex flex-col gap-3">
            <div className="flex items-center gap-2 rounded-md border border-border bg-bg p-2">
              <code className="min-w-0 flex-1 truncate font-mono text-xs">{flow.authorize_url}</code>
              <CopyButton value={flow.authorize_url} label="Copy" />
              <a href={flow.authorize_url} target="_blank" rel="noopener noreferrer" className="text-xs text-accent hover:underline">
                Open
              </a>
            </div>
            <p className="text-xs text-muted">
              Expected redirect: <code className="font-mono">{flow.redirect_uri}</code>
            </p>
            <Field label="Pasted redirect URL">
              {(id) => (
                <Textarea id={id} required value={pasted} onChange={(e) => setPasted(e.target.value)} placeholder={`${flow.redirect_uri}?code=…&state=…`} />
              )}
            </Field>
            <div className="flex justify-end">
              <Button type="submit" variant="primary" loading={busy} disabled={!pasted.trim()}>
                Complete connection
              </Button>
            </div>
          </form>
        )}
      </div>
    </Dialog>
  );
}
