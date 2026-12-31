import { useId, useState } from "react";
import { ExternalLink, Plug } from "lucide-react";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import { Field, Textarea } from "@/components/ui/input";
import { Tabs } from "@/components/ui/tabs";
import { CopyButton } from "@/components/CopyButton";
import { useApi } from "@/app/ApiContext";
import type { OAuthCallbackMode, OAuthStartResponse, ServiceDto } from "@/lib/types";
import { useDialogWrite } from "@/lib/useDialogWrite";
import { ScopePicker, useScopeSelection } from "./ScopePicker";

type ConnectProps = {
  vaultLocked?: boolean;
  onConnected: (s: ServiceDto) => void;
  /** A request was cancelled, or refused because the Service is gone or its Vault locked. */
  onRefresh?: () => void;
};

export function ConnectOAuthDialog({
  service,
  onClose,
  ...props
}: ConnectProps & { service: ServiceDto | null; onClose: () => void }) {
  return (
    <Dialog
      open={!!service}
      onClose={onClose}
      title={
        <span className="inline-flex items-center gap-2">
          <Plug className="h-4 w-4 text-accent" aria-hidden /> Connect OAuth 2.1 — {service?.display_name}
        </span>
      }
      description="Authorization Code + PKCE (S256). Tokens are stored encrypted in the Vault and never reach Agents."
    >
      {/* Keyed, so nothing entered or loaded for one Service is ever used for another. */}
      {service && <ConnectOAuth key={service.id} service={service} onClose={onClose} {...props} />}
    </Dialog>
  );
}

function ConnectOAuth({
  service,
  vaultLocked = false,
  onClose,
  onConnected,
  onRefresh,
}: ConnectProps & { service: ServiceDto; onClose: () => void }) {
  const api = useApi();
  // Set when the Service was changed by someone else and loaded again.
  const [reloaded, setReloaded] = useState<ServiceDto | null>(null);
  const scopes = useScopeSelection(reloaded ?? service, setReloaded);
  const summaryId = useId();
  const [mode, setMode] = useState<OAuthCallbackMode>("server_callback");
  const [flow, setFlow] = useState<OAuthStartResponse | null>(null);
  const [pasted, setPasted] = useState("");
  const [done, setDone] = useState<number | null>(null);

  // Closing the dialog cancels both, so nobody is sent to the provider afterwards.
  const start = useDialogWrite(
    (signal) =>
      api.oauthStart(service.id, { callback_mode: mode, ...(scopes.scopes ? { scopes: scopes.scopes } : {}) }, signal),
    {
      onDone: (r) => {
        if (mode === "server_callback") return window.location.assign(r.authorize_url);
        setFlow(r);
        window.open(r.authorize_url, "_blank", "noopener,noreferrer");
      },
      onRefreshVaults: onRefresh,
    },
  );
  const finish = useDialogWrite(
    (signal) =>
      api.oauthPasteRedirect(service.id, { state: flow?.state ?? "", pasted_redirect_url: pasted.trim() }, signal),
    {
      onDone: (r) => {
        setPasted("");
        setDone(r.tools_discovered);
        onConnected(r.service);
      },
      onAborted: onRefresh,
      onRefreshVaults: onRefresh,
    },
  );
  const busy = start.pending;
  const error = start.error ?? finish.error;

  return (
    <div className="flex flex-col gap-4">
      {error && <Alert tone="danger">{error}</Alert>}
      {done !== null ? (
        <>
          <Alert tone="success" title="Connected">
            Credential stored. {done} tool{done === 1 ? "" : "s"} discovered.
          </Alert>
          <div className="flex justify-end">
            <Button variant="primary" className="min-h-11 sm:min-h-0" onClick={onClose}>
              Done
            </Button>
          </div>
        </>
      ) : !flow ? (
        <>
          {vaultLocked && (
            <Alert tone="warning" title="Vault is locked">
              Unlock this Vault before connecting OAuth 2.1 so MAST can store the encrypted Credential.
            </Alert>
          )}
          {scopes.conflict ? (
            <Alert tone="warning" title="This Service was changed">
              <p>{scopes.loadError ?? scopes.conflict}. Reload it to see what would be requested now.</p>
              <Button size="sm" className="mt-2 min-h-11 sm:min-h-0" onClick={scopes.reload} loading={scopes.loading} disabled={busy}>
                Reload Service
              </Button>
            </Alert>
          ) : (
            reloaded && (
              <Alert tone="info" title="Service reloaded">
                It connects to <code className="break-all font-mono">{reloaded.upstream_url}</code>. Check the scopes
                again before starting.
              </Alert>
            )
          )}
          {/* What is being started is fixed, so nothing on screen may change to something else. */}
          <fieldset disabled={busy || !!scopes.conflict || vaultLocked} className="flex min-w-0 flex-col gap-4">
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
            <ScopePicker selection={scopes} />
          </fieldset>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div id={summaryId} role="status" className="min-w-0 flex-1 text-[13px] text-muted">
              <p>{scopes.summary}</p>
              {scopes.problem && <p className="text-ask-ink">{scopes.problem}</p>}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button type="button" variant="ghost" className="min-h-11 sm:min-h-0" onClick={onClose}>
                Cancel
              </Button>
              <Button
                variant="primary"
                className="min-h-11 sm:min-h-0"
                onClick={start.run}
                loading={busy}
                disabled={!!scopes.problem || vaultLocked}
                aria-describedby={summaryId}
              >
                <ExternalLink className="h-4 w-4" aria-hidden /> Start authorization
              </Button>
            </div>
          </div>
        </>
      ) : (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void finish.run();
          }}
          className="flex flex-col gap-3"
        >
          <div className="flex items-center gap-2 rounded-sm border border-border bg-bg p-2">
            <code className="min-w-0 flex-1 truncate font-mono text-xs">{flow.authorize_url}</code>
            <CopyButton value={flow.authorize_url} label="Copy" />
            <a href={flow.authorize_url} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-11 items-center px-1 text-xs text-accent hover:underline sm:min-h-0">
              Open
            </a>
          </div>
          <p className="text-xs text-muted">
            Expected redirect: <code className="break-all font-mono">{flow.redirect_uri}</code>
          </p>
          <Field label="Pasted redirect URL">
            {(id) => (
              <Textarea id={id} required value={pasted} onChange={(e) => setPasted(e.target.value)} placeholder={`${flow.redirect_uri}?code=…&state=…`} />
            )}
          </Field>
          <div className="flex flex-wrap justify-end gap-2">
            <Button type="button" variant="ghost" className="min-h-11 sm:min-h-0" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" className="min-h-11 sm:min-h-0" loading={finish.pending} disabled={!pasted.trim()}>
              Complete connection
            </Button>
          </div>
        </form>
      )}
    </div>
  );
}
