import { useMemo } from "react";
import { useApi } from "@/app/ApiContext";
import { useResource } from "@/lib/hooks";
import type { AgentDto, DirectoryAgentDto, GrantDto, ServiceDto } from "@/lib/types";
import { loadVaultServicesSettled } from "@/lib/useVaultServices";
import { vaultDisplayLabel } from "@/lib/vaults";
import type { GrantLookup } from "./grantMeta";

export type GrantsData = {
  agents: AgentDto[];
  services: ServiceDto[];
  /** Labels of the Vaults whose Services could not be loaded. */
  failedVaults: string[];
  /** Grants on the User's own Services. */
  grants: GrantDto[];
  /** Grants other Users gave to the User's Agents. */
  inbound: GrantDto[];
  /** Agents of other Users that can be granted access. */
  crossAgents: DirectoryAgentDto[];
};

/** Loads the Grants with the Agents and Services they refer to. */
export function useGrantsData() {
  const api = useApi();

  const loadServices = async () => {
    const { vaults } = await api.listVaults();
    const { byVault, errors } = await loadVaultServicesSettled(api, vaults);
    return {
      services: vaults.flatMap((v) => byVault.get(v.id) ?? []),
      failedVaults: vaults.filter((v) => errors.has(v.id)).map((v) => vaultDisplayLabel(v, vaults)),
    };
  };

  const resource = useResource<GrantsData>(async () => {
    const [{ agents }, { services, failedVaults }, { grants }, directory] = await Promise.all([
      api.listAgents(),
      loadServices(),
      api.listGrants(),
      // Best-effort: without the directory only own Agents are offered.
      api.directory().catch(() => null),
    ]);
    const own = new Set(agents.map((a) => a.id));
    return {
      agents,
      services,
      failedVaults,
      grants: grants.filter((g) => g.direction !== "inbound"),
      inbound: grants.filter((g) => g.direction === "inbound"),
      crossAgents: (directory?.agents ?? []).filter((a) => !own.has(a.id)),
    };
  }, []);

  const { data } = resource;
  const lookup = useMemo<GrantLookup>(
    () => ({
      ownById: new Map(data?.agents.map((a) => [a.id, a])),
      crossById: new Map(data?.crossAgents.map((a) => [a.id, a])),
      serviceById: new Map(data?.services.map((s) => [s.id, s])),
    }),
    [data],
  );

  return { resource, lookup };
}
