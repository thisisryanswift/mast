import { useRef, useState } from "react";
import { useApi } from "@/app/ApiContext";
import { ApiError, errorMessage } from "@/lib/api";
import type { Resource } from "@/lib/hooks";
import type { GrantDto, PatchGrantRequest } from "@/lib/types";
import type { PolicyDraft } from "../PolicyEditor";
import type { GrantNotice } from "./grantMeta";
import type { DraftGuard } from "./useDraftGuard";
import type { GrantSelection } from "./useGrantSelection";
import type { GrantsData } from "./useGrantsData";

/**
 * Everything that changes a Grant on the server. Requests may complete after the User moved on to
 * another Grant, so outcomes are reported for the Grant they are about.
 */
export function useGrantWrites({
  resource,
  selection,
  draft,
  setNotice,
}: {
  resource: Resource<GrantsData>;
  selection: GrantSelection;
  draft: DraftGuard;
  setNotice: (notice: GrantNotice | null) => void;
}) {
  const api = useApi();
  const { activeGrant, knownAgent, selectedAgentId, selectedServiceId, target, label } = selection;
  const [savingTarget, setSavingTarget] = useState<string | null>(null);
  // Bumped to restart PolicyEditor from the latest Grant, discarding its draft.
  const [revision, setRevision] = useState(0);
  const targetRef = useRef(target);
  targetRef.current = target;

  const failed = (e: unknown): GrantNotice =>
    e instanceof ApiError && e.status === 409
      ? { kind: "conflict", target, label }
      : { kind: "error", message: errorMessage(e), target, label };
  const restart = () => {
    if (targetRef.current === target) setRevision((n) => n + 1);
  };
  const upsert = (g: GrantDto) =>
    resource.setData((d) => (d ? { ...d, grants: [...d.grants.filter((x) => x.id !== g.id), g] } : d));
  const applyPatched = (g: GrantDto) => {
    upsert(g);
    setNotice(null);
    if (!draft.live.current.dirty) restart();
  };

  const save = async (submitted: PolicyDraft) => {
    const updates = submitted.operation === "update" ? submitted.grant_id : null;
    if ((activeGrant?.id ?? null) !== updates) return setNotice({ kind: "conflict", target, label });
    if (submitted.operation === "create" && (!knownAgent || !selectedServiceId)) {
      return setNotice({ kind: "error", target, label, message: "Select an available Agent and Service." });
    }
    setSavingTarget(target);
    setNotice(null);
    const { settings, expected_service_revision } = submitted;
    try {
      const r =
        submitted.operation === "update"
          ? await api.putGrantRules(submitted.grant_id, {
              ...settings,
              rules: submitted.rules,
              expected_grant_revision: submitted.expected_grant_revision,
              expected_service_revision,
            })
          : await api.createGrant({
              agent_id: selectedAgentId,
              service_id: selectedServiceId,
              ...settings,
              rules: submitted.rules,
              expected_service_revision,
            });
      upsert(r.grant);
      selection.revealInRail(r.grant);
      const { dirty, signature } = draft.live.current;
      if (targetRef.current !== target) return;
      if (!dirty || signature === submitted.signature) {
        draft.clearDirty();
        restart();
        selection.showSaved(r.grant);
        setNotice({ kind: "saved", target, label });
      } else {
        setNotice({ kind: "conflict", target, label });
      }
    } catch (e) {
      setNotice(failed(e));
    } finally {
      setSavingTarget((s) => (s === target ? null : s));
    }
  };

  /** Replaces the draft with the server's current policy. A failed load keeps the draft. */
  const reload = async () => {
    const before = draft.live.current.signature;
    try {
      const [{ grants }, fresh] = await Promise.all([
        api.listGrants({ agent_id: selectedAgentId, service_id: selectedServiceId }),
        api.getService(selectedServiceId),
      ]);
      resource.setData((d) =>
        d
          ? {
              ...d,
              services: d.services.map((s) => (s.id === selectedServiceId ? fresh.service : s)),
              grants: [
                ...d.grants.filter((g) => g.agent_id !== selectedAgentId || g.service_id !== selectedServiceId),
                ...grants,
              ],
            }
          : d,
      );
      if (targetRef.current !== target || draft.live.current.signature !== before) return;
      restart();
      setNotice(null);
    } catch (e) {
      setNotice(failed(e));
    }
  };

  /**
   * Used by RestoreDialog; 409 surfaces the page's Discard & reload banner, since it takes a new
   * review. Rejects on any other failure.
   */
  const restore = async (id: string, request: PatchGrantRequest) => {
    try {
      const res = await api.patchGrant(id, request);
      applyPatched(res.grant);
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 409)) throw e;
      setNotice(failed(e));
    }
  };

  /** Never conditional: revoking has to work however out of date this page is. Rejects on failure. */
  const revoke = async (g: GrantDto, signal: AbortSignal) => {
    const res = await api.patchGrant(g.id, { revoked: true }, signal);
    applyPatched(res.grant);
  };

  /** Rejects on failure. */
  const remove = async (g: GrantDto, signal: AbortSignal) => {
    await api.deleteGrant(g.id, signal);
    resource.setData((d) => (d ? { ...d, grants: d.grants.filter((x) => x.id !== g.id) } : d));
    draft.clearDirty();
    selection.showList();
    restart();
  };

  return { revision, saving: savingTarget === target, save, reload, restore, revoke, remove };
}
