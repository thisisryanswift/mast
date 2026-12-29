import { useCallback, useEffect, useRef, useState } from "react";
import { serviceEditPreviewRequest } from "@mast/sdk";
import { Alert } from "@/components/ui/alert";
import { useApi } from "@/app/ApiContext";
import { errorMessage } from "@/lib/api";
import type { PatchServiceRequest, ServiceDto, ServiceEditPreviewResponse } from "@/lib/types";

const TYPING_PAUSE_MS = 400;

/** Whether saving takes anything away. Reaching more hosts is what was asked for, not a cost. */
function hasCost(impact: ServiceEditPreviewResponse): boolean {
  return (
    impact.credentials_invalidated ||
    impact.oauth_client_cleared ||
    impact.oauth_flows_cleared ||
    impact.discovered_tools_cleared ||
    impact.active_leases_revoked > 0 ||
    impact.pending_approvals_expired > 0
  );
}

/** The server's answer for one edit, or why there is none. */
type Answer = { edit: string } & ({ impact: ServiceEditPreviewResponse } | { error: string });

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

  /** Asks about the edit as it is now. An answer that comes too late is dropped. */
  const ask = useCallback(async (): Promise<ServiceEditPreviewResponse> => {
    const { edit, current } = latest.current;
    if (!edit || !current) throw new Error("There is nothing to save.");
    const settle = (result: Answer) => {
      if (latest.current.current === current) setAnswer(result);
    };
    try {
      const impact = await api.previewServiceEdit(serviceId, edit);
      settle({ edit: current, impact });
      return impact;
    } catch (e) {
      settle({ edit: current, error: errorMessage(e) });
      throw e;
    }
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
    let impact: ServiceEditPreviewResponse;
    try {
      impact = await ask();
    } catch {
      // Why is shown with the impact.
      throw new Error("Nothing was saved, because the impact of this change is unknown.");
    }
    if (hasCost(impact)) throw new Error("Nothing was saved yet. Review the impact below, then save again.");
    return impact;
  };

  // The previous answer stays until the next one, so that a warning does not flicker.
  return { answer: current ? answer : null, review, refresh };
}

const count = (n: number, what: string) => `${n} ${what}${n === 1 ? "" : "s"}`;

export function EditImpactAlert({ service, answer }: { service: ServiceDto; answer: Answer | null }) {
  if (!answer) return null;
  if ("error" in answer) {
    return (
      <Alert tone="warning" title="The impact of this change is unknown">
        {answer.error}
      </Alert>
    );
  }
  const { impact } = answer;
  if (!hasCost(impact)) return null;
  const isOAuth = service.auth_mode === "oauth21";
  const effects = [
    impact.hosts_widened && "Lets this Service reach a host it cannot reach now.",
    impact.oauth_client_cleared &&
      `Deletes the stored static OAuth client${service.has_credential ? " and current token" : ""}. Re-enter your OAuth client credentials before reconnecting.`,
    impact.credentials_invalidated &&
      !impact.oauth_client_cleared &&
      `Deletes the current ${isOAuth ? "token" : "Credential"}. You’ll need to ${isOAuth ? "reconnect OAuth 2.1" : "rotate the Credential"} after saving.`,
    impact.active_leases_revoked > 0 && `Revokes ${count(impact.active_leases_revoked, "active Lease")}.`,
    impact.pending_approvals_expired > 0 &&
      `Expires ${count(impact.pending_approvals_expired, "pending Approval Request")}.`,
    impact.oauth_flows_cleared && "Cancels the OAuth 2.1 enrollment in progress.",
    impact.discovered_tools_cleared && "Clears the discovered tools until they are synced again.",
  ].filter((effect) => typeof effect === "string");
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
