import { useCallback } from "react";
import { useApi } from "@/app/ApiContext";
import { Alert } from "@/components/ui/alert";
import { errorMessage } from "@/lib/api";
import { useResource } from "@/lib/hooks";
import { asNewRules } from "@/lib/policy";
import type { ServiceDto } from "@/lib/types";
import { PolicyEditor, type EvaluateDraft } from "../PolicyEditor";
import { GrantNotices } from "./GrantNotices";
import type { GrantNotice } from "./grantMeta";
import type { DraftGuard } from "./useDraftGuard";
import type { GrantSelection } from "./useGrantSelection";
import type { useGrantWrites } from "./useGrantWrites";

/** What the create and edit panes have in common: the editable terms of the selected pair's Grant. */
export function GrantPolicySection({
  service,
  selection,
  draft,
  writes,
  notice,
  setNotice,
  onCancel,
}: {
  /** The selected Service. */
  service: ServiceDto;
  selection: GrantSelection;
  draft: DraftGuard;
  writes: ReturnType<typeof useGrantWrites>;
  notice: GrantNotice | null;
  setNotice: (notice: GrantNotice | null) => void;
  onCancel: (() => void) | undefined;
}) {
  const api = useApi();
  const { activeGrant, crossAgent, selectedAgentId, selectedServiceId, target, label } = selection;
  const { revision, reload } = writes;

  const presetsFor = `${selectedServiceId}/${revision}`;
  const hasPresets = service.service_kind === "mcp_remote" || service.service_kind === "http_upstream";
  const presets = useResource(async () => {
    if (!hasPresets) return null;
    try {
      return { key: presetsFor, value: await api.getServicePresets(selectedServiceId), error: null };
    } catch (e) {
      return { key: presetsFor, value: undefined, error: errorMessage(e) };
    }
  }, [presetsFor, hasPresets]);
  const loaded = presets.data?.key === presetsFor ? presets.data : null;
  const outdated = !!loaded?.value && loaded.value.service_revision !== service.service_revision;
  const presetsUnavailable = outdated
    ? "the tool catalog changed since this page loaded."
    : service.enabled === false
      ? "this Service is disabled."
      : (loaded?.error ?? null);

  const evaluate = useCallback<EvaluateDraft>(
    (grant_id, unknown_tool_action, rules) =>
      api.previewPolicy(
        selectedServiceId,
        grant_id === null
          ? { unknown_tool_action, rules: asNewRules(rules) }
          : { grant_id, unknown_tool_action, rules },
      ),
    [api, selectedServiceId],
  );

  return (
    <>
      {crossAgent && (
        <Alert tone="warning" title="Cross-User Opt-In Grant">
          You are granting{" "}
          <code className="font-mono">
            @{crossAgent.owner_username} / {crossAgent.slug}
          </code>{" "}
          — an Agent owned by another User — access to your Service{" "}
          <code className="font-mono">
            {service.vault_slug}/{service.slug}
          </code>
          . Prefer <b>ask</b> rules so every call needs your approval. Revoke at any time.
        </Alert>
      )}
      <GrantNotices
        notice={notice}
        target={target}
        outdated={outdated}
        onDismiss={() => setNotice(null)}
        onReload={() => void reload()}
        onReloadTools={() => draft.requestDiscard(() => void reload())}
      />
      <PolicyEditor
        key={`${selectedAgentId}/${selectedServiceId}/${revision}`}
        service={service}
        grant={activeGrant}
        presets={outdated ? undefined : loaded?.value}
        presetsUnavailable={presetsUnavailable}
        evaluate={evaluate}
        onSave={writes.save}
        onCancel={onCancel}
        onStale={() => setNotice({ kind: "conflict", target, label })}
        onDraftChange={draft.onDraftChange}
        saving={writes.saving}
      />
    </>
  );
}
