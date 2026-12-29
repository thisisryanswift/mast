import { useCallback, useEffect, useRef, useState } from "react";
import { serviceEditPreviewRequest } from "@mast/sdk";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { Button } from "@/components/ui/button";
import { ApiError, errorMessage } from "@/lib/api";
import { useAction } from "@/lib/hooks";
import type { CredentialKind, PatchServiceRequest, ServiceDto, ServiceEditPreviewResponse } from "@/lib/types";

const TYPING_PAUSE_MS = 400;

/** What is deleted, and what it takes to have it again. */
const LOST_CREDENTIAL: Record<CredentialKind, string> = {
  generic_login: "Deletes the stored generic login. Set it again after saving.",
  oauth21_client: "Deletes the stored static OAuth client. Re-enter it before reconnecting.",
  oauth21_tokens: "Deletes the stored OAuth 2.1 tokens. Reconnect OAuth 2.1 after saving.",
  ssh_ca_key: "Deletes the stored SSH CA key. Regenerate the CA after saving.",
  static_secret: "Deletes the stored static secret. Rotate the Credential after saving.",
};

const count = (n: number, what: string) => `${n} ${what}${n === 1 ? "" : "s"}`;

/** Everything a User has to know before saving. Empty if there is nothing. */
function effectsOf(impact: ServiceEditPreviewResponse): string[] {
  return [
    impact.hosts_widened && "Lets this Service reach a host it cannot reach now.",
    ...impact.invalidated_credential_kinds.map((kind) => LOST_CREDENTIAL[kind]),
    impact.oauth_client_secret_cleared &&
      "Deletes the client secret of the stored static OAuth client, which becomes a public client.",
    impact.active_leases_revoked > 0 && `Revokes ${count(impact.active_leases_revoked, "active Lease")}.`,
    impact.pending_approvals_expired > 0 &&
      `Expires ${count(impact.pending_approvals_expired, "pending Approval Request")}.`,
    impact.oauth_flows_cleared && "Cancels the OAuth 2.1 enrollment in progress.",
    impact.discovered_tools_cleared && "Clears the discovered tools until they are synced again.",
  ].filter((effect) => typeof effect === "string");
}

/** The server's answer for one edit, or why there is none. `effects` is what is shown and gated. */
type Answer = { edit: string } & ({ impact: ServiceEditPreviewResponse; effects: string[] } | { error: string });

const isConflict = (e: unknown) => e instanceof ApiError && e.code === "conflict";

const STALE = "Nothing was saved, because this Service changed since you opened it.";

/**
 * What the server says `edit` would cost, asked again whenever typing pauses. `null` is no edit.
 * `review` is what stands between a User and saving something they were not told about.
 *
 * All of it is about `service` as it was loaded. Once the server has another revision, `stale`
 * stays set: the form shows a Service that no longer exists, so nothing in it can be saved.
 */
export function useEditPreview(service: ServiceDto, edit: PatchServiceRequest | null) {
  const api = useApi();
  const { id, service_revision } = service;
  const [stale, setStale] = useState(false);
  const [answer, setAnswer] = useState<Answer | null>(null);
  // Only what a preview is told is kept here, never a typed client secret.
  const request = edit && serviceEditPreviewRequest(edit);
  const current = request && JSON.stringify(request);
  const latest = useRef({ request, current });
  latest.current = { request, current };
  // Requests are numbered; one that was overtaken by a later one's answer says nothing anymore.
  const issued = useRef(0);
  const settled = useRef(0);

  /** Asks about the edit as it is now, and shows the answer unless it comes too late. */
  const ask = useCallback(async (): Promise<Answer> => {
    const { request, current } = latest.current;
    if (!request || !current) throw new Error("There is nothing to save.");
    const mine = ++issued.current;
    let result: Answer;
    try {
      const impact = await api.previewServiceEdit(id, { ...request, expected_service_revision: service_revision });
      if (impact.service_revision !== service_revision) throw new ApiError(409, "conflict", STALE);
      result = { edit: current, impact, effects: effectsOf(impact) };
    } catch (e) {
      if (isConflict(e)) {
        // True whatever else was asked meanwhile.
        setStale(true);
        throw new Error(STALE);
      }
      result = { edit: current, error: errorMessage(e) };
    }
    if (mine < settled.current || latest.current.current !== current) {
      throw new Error("Nothing was saved, because this change was checked again meanwhile. Save again.");
    }
    settled.current = mine;
    setAnswer(result);
    return result;
  }, [api, id, service_revision]);

  useEffect(() => {
    if (!current || stale) return;
    const t = setTimeout(() => void ask().catch(() => {}), TYPING_PAUSE_MS);
    return () => clearTimeout(t);
  }, [current, stale, ask]);

  // An answer about anything but the edit in the form now would be a wrong one.
  const shown = answer && answer.edit === current ? answer : null;

  /** Resolves once the impact of the edit is known and has been shown. Throws otherwise. */
  const review = async (): Promise<void> => {
    if (stale) throw new Error(STALE);
    if (shown && "impact" in shown) return;
    const result = await ask();
    // Why is shown with the impact.
    if ("error" in result) throw new Error("Nothing was saved, because the impact of this change is unknown.");
    if (result.effects.length > 0) throw new Error("Nothing was saved yet. Review the impact below, then save again.");
  };

  /** What a failed save means. A conflict is a Service that changed after the preview. */
  const refused = (e: unknown): unknown => {
    if (!isConflict(e)) return e;
    setStale(true);
    return new Error(STALE);
  };

  return { answer: stale ? null : shown, checking: Boolean(current && !stale && !shown), stale, review, refused };
}

/** Offers the only way on from a stale form. */
export function StaleServiceAlert({ onReload }: { onReload: () => Promise<void> }) {
  const reload = useAction(onReload);
  return (
    <Alert tone="danger" title="This Service changed since you opened it">
      <p>
        What you see here is out of date, so it cannot be saved. Reload the Service and make your changes again; the ones
        you made here are discarded.
      </p>
      {reload.error && <p className="mt-1 font-medium">{reload.error}</p>}
      <Button className="mt-2" loading={reload.pending} onClick={() => void reload.run()}>
        Reload Service
      </Button>
    </Alert>
  );
}

export function EditImpactAlert({ answer, checking }: { answer: Answer | null; checking: boolean }) {
  if (checking) {
    return (
      <p role="status" className="text-xs text-muted">
        Checking what this change affects…
      </p>
    );
  }
  if (!answer) return null;
  if ("error" in answer) {
    return (
      <Alert tone="warning" title="The impact of this change is unknown">
        {answer.error}
      </Alert>
    );
  }
  const { impact, effects } = answer;
  if (effects.length === 0) return null;
  return (
    <Alert
      tone="warning"
      title={impact.credentials_invalidated ? "This change invalidates stored Credentials" : "This change has side effects"}
    >
      <ul className="list-disc pl-4">
        {effects.map((effect) => (
          <li key={effect}>{effect}</li>
        ))}
      </ul>
    </Alert>
  );
}
