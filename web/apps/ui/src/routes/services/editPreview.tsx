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

/** The server's answer for one draft, or why there is none. `effects` is what is shown and gated. */
type Answer = { draft: number } & ({ impact: ServiceEditPreviewResponse; effects: string[] } | { error: string });

const isConflict = (e: unknown) => e instanceof ApiError && e.code === "conflict";

const STALE = "Nothing was saved, because this Service changed since you opened it.";

/**
 * What the server says `edit` would cost, asked again whenever typing pauses. `null` is no edit.
 * `review` is what stands between a User and saving something they were not told about.
 *
 * All of it is about `service` as it was loaded. Once the server has another revision, `stale`
 * stays set: the form shows a Service that no longer exists, so nothing in it can be saved.
 * `onStale` is called at that very moment, to stop a save that is under way.
 */
export function useEditPreview(service: ServiceDto, edit: PatchServiceRequest | null, onStale?: () => void) {
  const api = useApi();
  const { id, service_revision } = service;
  const [stale, setStale] = useState(false);
  const [answer, setAnswer] = useState<Answer | null>(null);
  // Only what a preview is told is kept here, never a typed client secret.
  const request = edit && serviceEditPreviewRequest(edit);
  const current = request && JSON.stringify(request);
  // Counts the drafts. One that is typed again after another is a new one: what the server said
  // about it before may no longer be so.
  const latest = useRef({ request, current, draft: 0 });
  if (latest.current.current !== current) latest.current = { request, current, draft: latest.current.draft + 1 };
  const { draft } = latest.current;
  // Requests are numbered; one that was overtaken by a later one's answer says nothing anymore.
  const issued = useRef(0);
  const settled = useRef(0);
  const askedAbout = useRef(-1);

  // Known at once to everything that is waiting, not only from the next render on.
  const staleNow = useRef(false);
  const onStaleNow = useRef(onStale);
  onStaleNow.current = onStale;
  const markStale = useCallback(() => {
    staleNow.current = true;
    setStale(true);
    onStaleNow.current?.();
  }, []);

  /** Asks about the edit as it is now, and shows the answer unless it comes too late. */
  const ask = useCallback(async (): Promise<Answer> => {
    const { request, draft } = latest.current;
    if (!request) throw new Error("There is nothing to save.");
    const mine = ++issued.current;
    askedAbout.current = draft;
    let result: Answer;
    try {
      const impact = await api.previewServiceEdit(id, { ...request, expected_service_revision: service_revision });
      if (impact.service_revision !== service_revision) throw new ApiError(409, "conflict", STALE);
      result = { draft, impact, effects: effectsOf(impact) };
    } catch (e) {
      // True whatever else was asked meanwhile.
      if (isConflict(e)) markStale();
      result = { draft, error: errorMessage(e) };
    }
    if (staleNow.current) throw new Error(STALE);
    if (mine < settled.current || latest.current.draft !== draft) {
      throw new Error("Nothing was saved, because this change was checked again meanwhile. Save again.");
    }
    settled.current = mine;
    setAnswer(result);
    return result;
  }, [api, id, service_revision, markStale]);

  useEffect(() => {
    if (!current || stale) return;
    const t = setTimeout(() => {
      // Not again if saving has asked already: by now the save itself may have changed the Service.
      if (askedAbout.current !== draft) void ask().catch(() => {});
    }, TYPING_PAUSE_MS);
    return () => clearTimeout(t);
  }, [current, draft, stale, ask]);

  // An answer about anything but the draft in the form now would be a wrong one.
  const shown = current && answer?.draft === draft ? answer : null;

  /** Resolves once the impact of the edit is known and has been shown. Throws otherwise. */
  const review = async (): Promise<void> => {
    if (staleNow.current) throw new Error(STALE);
    if (shown && "impact" in shown) return;
    const result = await ask();
    // Why is shown with the impact.
    if ("error" in result) throw new Error("Nothing was saved, because the impact of this change is unknown.");
    if (result.effects.length > 0) throw new Error("Nothing was saved yet. Review the impact below, then save again.");
  };

  /**
   * What a failed save means. A conflict is a Service that changed after the preview. If that came
   * out while the `PATCH` was under way (`sent`), nobody can tell which of the two was first.
   */
  const refused = (e: unknown, sent: boolean): unknown => {
    if (isConflict(e)) markStale();
    else if (staleNow.current && sent)
      return new Error("This Service changed while it was being saved. Reload it to see whether your changes were saved.");
    return staleNow.current ? new Error(STALE) : e;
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
