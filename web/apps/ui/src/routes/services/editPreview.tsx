import { useCallback, useEffect, useRef, useState } from "react";
import { serviceEditPreviewRequest } from "@mast/sdk";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { errorMessage } from "@/lib/api";
import type { CredentialKind, PatchServiceRequest, ServiceEditPreviewResponse } from "@/lib/types";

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
    impact.active_leases_revoked > 0 && `Revokes ${count(impact.active_leases_revoked, "active Lease")}.`,
    impact.pending_approvals_expired > 0 &&
      `Expires ${count(impact.pending_approvals_expired, "pending Approval Request")}.`,
    impact.oauth_flows_cleared && "Cancels the OAuth 2.1 enrollment in progress.",
    impact.discovered_tools_cleared && "Clears the discovered tools until they are synced again.",
  ].filter((effect) => typeof effect === "string");
}

/** The server's answer for one edit, or why there is none. `effects` is what is shown and gated. */
type Answer = { edit: string } & ({ impact: ServiceEditPreviewResponse; effects: string[] } | { error: string });

/**
 * What the server says `edit` would cost, asked again whenever typing pauses. `null` is no edit.
 * `review` is what stands between a User and saving something they were not told about.
 */
export function useEditPreview(serviceId: string, edit: PatchServiceRequest | null) {
  const api = useApi();
  const [answer, setAnswer] = useState<Answer | null>(null);
  // Identifies the edit without holding its client secret.
  const current = edit && JSON.stringify(serviceEditPreviewRequest(edit));
  const latest = useRef({ edit, current });
  latest.current = { edit, current };
  // Requests are numbered; one that was overtaken by a later one's answer says nothing anymore.
  const issued = useRef(0);
  const settled = useRef(0);

  /** Asks about the edit as it is now, and shows the answer unless it comes too late. */
  const ask = useCallback(async (): Promise<Answer> => {
    const { edit, current } = latest.current;
    if (!edit || !current) throw new Error("There is nothing to save.");
    const mine = ++issued.current;
    let result: Answer;
    try {
      const impact = await api.previewServiceEdit(serviceId, edit);
      result = { edit: current, impact, effects: effectsOf(impact) };
    } catch (e) {
      result = { edit: current, error: errorMessage(e) };
    }
    if (mine < settled.current || latest.current.current !== current) {
      throw new Error("Nothing was saved, because this change was checked again meanwhile. Save again.");
    }
    settled.current = mine;
    setAnswer(result);
    return result;
  }, [api, serviceId]);

  const refresh = useCallback(() => void ask().catch(() => {}), [ask]);

  useEffect(() => {
    if (!current) return;
    const t = setTimeout(refresh, TYPING_PAUSE_MS);
    return () => clearTimeout(t);
  }, [current, refresh]);

  /** The impact of the edit, once it has been shown. Throws if it is unknown or was not. */
  const review = async (): Promise<ServiceEditPreviewResponse> => {
    if (answer?.edit === current && "impact" in answer) return answer.impact;
    const result = await ask();
    // Why is shown with the impact.
    if ("error" in result) throw new Error("Nothing was saved, because the impact of this change is unknown.");
    if (result.effects.length > 0) throw new Error("Nothing was saved yet. Review the impact below, then save again.");
    return result.impact;
  };

  // The previous answer stays until the next one, so that a warning does not flicker.
  return { answer: current ? answer : null, review, refresh };
}

export function EditImpactAlert({ answer }: { answer: Answer | null }) {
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
