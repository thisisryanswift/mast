import { useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import type { GrantDto } from "@/lib/types";
import { grantMatchesQuery, type GrantLookup } from "./grantMeta";
import type { DraftGuard } from "./useDraftGuard";
import type { GrantsData } from "./useGrantsData";

/** Grants on the User's own Services, or those other Users gave to the User's Agents. */
export type GrantScope = "mine" | "shared";

/**
 * Which Grant the workbench shows and whether it is being viewed, edited or created. Follows the
 * `agent_id` and `service_id` URL params. Anything that would lose a draft asks `draft` first.
 */
export function useGrantSelection({
  data,
  lookup,
  draft,
  onNavigate,
}: {
  data: GrantsData | undefined;
  lookup: GrantLookup;
  draft: DraftGuard;
  /** The User moved on to another Grant or mode. */
  onNavigate: () => void;
}) {
  const [params] = useSearchParams();
  const paramAgentId = params.get("agent_id");
  const paramServiceId = params.get("service_id");

  const [scope, setScope] = useState<GrantScope>("mine");
  const [query, setQuery] = useState("");
  const [mode, setMode] = useState<"view" | "edit" | "new">(() => (paramAgentId || paramServiceId ? "new" : "view"));
  const [agentId, setAgentId] = useState(() => paramAgentId ?? "");
  const [serviceId, setServiceId] = useState(() => paramServiceId ?? "");
  const [selectedInboundId, setSelectedInboundId] = useState<string | null>(null);
  const [mobileDetailOpen, setMobileDetailOpen] = useState(() => Boolean(paramAgentId || paramServiceId));

  // Apply URL deep-link params once data loads (and when URL search params change).
  const appliedParamKey = useRef<string | null>(null);
  const paramKey = `${paramAgentId ?? ""}/${paramServiceId ?? ""}`;
  useEffect(() => {
    if (!data) return;
    if (appliedParamKey.current === paramKey) return;
    appliedParamKey.current = paramKey;

    if (paramAgentId || paramServiceId) {
      // An Agent alone always starts a new Grant; a Service alone opens its first one.
      const existing = paramServiceId
        ? data.grants.find((g) => g.service_id === paramServiceId && (!paramAgentId || g.agent_id === paramAgentId))
        : undefined;
      setQuery("");
      setScope("mine");
      setAgentId(existing?.agent_id ?? paramAgentId ?? "");
      setServiceId(existing?.service_id ?? paramServiceId ?? "");
      setMode(existing ? "view" : "new");
      setMobileDetailOpen(true);
      return;
    }

    // No URL deep-link: default to the first Grant (or Shared if the User only has inbound Grants).
    if (data.grants.length === 0 && data.inbound.length > 0) {
      setScope("shared");
      setSelectedInboundId(data.inbound[0]!.id);
    }
  }, [data, paramAgentId, paramServiceId, paramKey]);

  const trimmedQuery = query.trim();
  const { allGrants, allInbound, filteredGrants, filteredInbound } = useMemo(() => {
    const grants = data?.grants ?? [];
    const inbound = data?.inbound ?? [];
    return {
      allGrants: grants,
      allInbound: inbound,
      filteredGrants: grants.filter((g) => grantMatchesQuery(g, trimmedQuery, lookup)),
      filteredInbound: inbound.filter((g) => grantMatchesQuery(g, trimmedQuery, lookup)),
    };
  }, [data, trimmedQuery, lookup]);

  // In view mode on "mine", fall back to the first matching Grant if nothing explicit is chosen yet.
  const activeGrant = useMemo(() => {
    if (scope !== "mine") return null;
    const isSelected = (g: GrantDto) => g.agent_id === agentId && g.service_id === serviceId;
    if (mode !== "view") return allGrants.find(isSelected) ?? null;
    return filteredGrants.find(isSelected) ?? filteredGrants[0] ?? null;
  }, [scope, mode, allGrants, filteredGrants, agentId, serviceId]);

  const activeInbound = useMemo(() => {
    if (scope !== "shared") return null;
    return filteredInbound.find((g) => g.id === selectedInboundId) ?? filteredInbound[0] ?? null;
  }, [scope, filteredInbound, selectedInboundId]);

  // Effective Agent + Service for the editor and actions.
  const effectiveAgentId = mode === "view" ? (activeGrant?.agent_id ?? "") : agentId;
  const effectiveServiceId = mode === "view" ? (activeGrant?.service_id ?? "") : serviceId;
  const service = lookup.serviceById.get(effectiveServiceId) ?? null;
  const crossAgent = lookup.crossById.get(effectiveAgentId) ?? null;
  const knownAgent = Boolean(crossAgent || lookup.ownById.has(effectiveAgentId));

  // In "new" mode, resolve against loaded options so a stale/unlisted Agent ID cannot create a Grant blindly.
  // In "edit" mode, keep the opened pair pinned even if the Grant vanishes mid-reload so PolicyEditor reports stale.
  const selectedAgentId = mode === "edit" || knownAgent || activeGrant ? effectiveAgentId : "";
  const selectedServiceId = service ? service.id : "";

  const openGrant = (g: GrantDto) => {
    if (scope === "mine" && mode === "view" && activeGrant?.id === g.id) {
      setMobileDetailOpen(true);
      return;
    }
    draft.requestDiscard(() => {
      setScope("mine");
      setAgentId(g.agent_id);
      setServiceId(g.service_id);
      setMode("view");
      setMobileDetailOpen(true);
      onNavigate();
    });
  };

  const openInbound = (g: GrantDto) => {
    setSelectedInboundId(g.id);
    setMobileDetailOpen(true);
  };

  const openNew = () => {
    if (mode === "new") {
      setMobileDetailOpen(true);
      return;
    }
    draft.requestDiscard(() => {
      setScope("mine");
      setAgentId("");
      setServiceId("");
      setMode("new");
      setMobileDetailOpen(true);
      onNavigate();
    });
  };

  const changeScope = (next: GrantScope) => {
    if (scope === next) return;
    draft.requestDiscard(() => {
      setScope(next);
      setMode("view");
      onNavigate();
    });
  };

  /** Chooses the Agent and Service of a new Grant. */
  const selectPair = (nextAgent: string, nextService: string) => {
    if (nextAgent === selectedAgentId && nextService === selectedServiceId) return;
    draft.requestDiscard(() => {
      setAgentId(nextAgent);
      setServiceId(nextService);
      onNavigate();
    });
  };

  const startEditing = (g: GrantDto) => {
    setAgentId(g.agent_id);
    setServiceId(g.service_id);
    setMode("edit");
    onNavigate();
  };

  const leaveEditor = () => {
    onNavigate();
    if (mode === "new" && activeGrant === null && allGrants.length > 0) {
      setAgentId(allGrants[0]!.agent_id);
      setServiceId(allGrants[0]!.service_id);
    }
    setMode("view");
  };
  const cancelEditing = () => draft.requestDiscard(leaveEditor);
  const backToList = () =>
    draft.requestDiscard(() => {
      leaveEditor();
      setMobileDetailOpen(false);
    });

  const showSaved = (g: GrantDto) => {
    setAgentId(g.agent_id);
    setServiceId(g.service_id);
    setMode("view");
  };
  /** Clears the search if it would hide this Grant. */
  const revealInRail = (g: GrantDto) => {
    if (!grantMatchesQuery(g, trimmedQuery, lookup)) setQuery("");
  };

  const closeDetail = () => setMobileDetailOpen(false);
  const showList = () => {
    setMode("view");
    closeDetail();
  };

  return {
    scope,
    mode,
    query,
    setQuery,
    trimmedQuery,
    allGrants,
    allInbound,
    filteredGrants,
    filteredInbound,
    activeGrant,
    activeInbound,
    service,
    crossAgent,
    knownAgent,
    selectedAgentId,
    selectedServiceId,
    /** Identifies the selected pair, to recognize it again when a request completes. */
    target: `${selectedAgentId}/${selectedServiceId}`,
    label: activeGrant
      ? `${activeGrant.agent_slug} → ${activeGrant.vault_slug}/${activeGrant.service_slug}`
      : "the new Grant",
    showMobileDetail: mobileDetailOpen && Boolean(mode !== "view" || activeGrant || activeInbound),
    openGrant,
    openInbound,
    openNew,
    changeScope,
    selectPair,
    startEditing,
    cancelEditing,
    backToList,
    showSaved,
    revealInRail,
    closeDetail,
    showList,
  };
}

export type GrantSelection = ReturnType<typeof useGrantSelection>;
