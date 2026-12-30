import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useApi } from "@/app/ApiContext";
import { errorMessage, type ApiClient } from "./api";
import type { ServiceDto, VaultDto } from "./types";

type Loaded = {
  /** By Vault ID. A Vault that never loaded has none, which is not the same as an empty list. */
  byVault: ReadonlyMap<string, ServiceDto[]>;
  /** By Vault ID: why its latest load failed. */
  errors: ReadonlyMap<string, string>;
};

/** Loads the Services of each Vault. One that fails says so in `errors` and hides no other. */
export async function loadVaultServicesSettled(api: ApiClient, vaults: Pick<VaultDto, "id">[]): Promise<Loaded> {
  const byVault = new Map<string, ServiceDto[]>();
  const errors = new Map<string, string>();
  const results = await Promise.allSettled(vaults.map((v) => api.listServices(v.id)));
  results.forEach((r, i) => {
    const { id } = vaults[i]!;
    if (r.status === "fulfilled") byVault.set(id, r.value.services);
    else errors.set(id, errorMessage(r.reason));
  });
  return { byVault, errors };
}

/** The Services of several Vaults. For each Vault the newest request or local write wins. */
export function useVaultServices(vaultIds: string[]) {
  const api = useApi();
  const [{ byVault, errors }, setLoaded] = useState<Loaded>({ byVault: new Map(), errors: new Map() });
  /** The request that each Vault is waiting for. */
  const awaited = useRef(new Map<string, symbol>());
  const key = vaultIds.join();
  const ids = useMemo(() => (key ? key.split(",") : []), [key]);

  const load = useCallback(
    async (targets: string[]) => {
      const request = Symbol();
      for (const id of targets) awaited.current.set(id, request);
      const result = await loadVaultServicesSettled(api, targets.map((id) => ({ id })));
      const current = targets.filter((id) => awaited.current.get(id) === request);
      for (const id of current) awaited.current.delete(id);
      setLoaded((prev) => {
        const next = { byVault: new Map(prev.byVault), errors: new Map(prev.errors) };
        for (const id of current) {
          const services = result.byVault.get(id);
          if (services) {
            next.byVault.set(id, services);
            next.errors.delete(id);
          } else next.errors.set(id, result.errors.get(id)!);
        }
        return next;
      });
    },
    [api],
  );

  useEffect(() => void load(ids), [load, ids]);

  /** Loads one Vault again, or all of them. */
  const refresh = useCallback((vaultId?: string) => load(vaultId ? [vaultId] : ids), [load, ids]);

  /**
   * Applies what a write returned. A load that was under way may be older than the write, and one
   * that failed left nothing to apply it to, so both start over.
   */
  const setVaultServices = useCallback(
    (vaultId: string, update: (services: ServiceDto[]) => ServiceDto[]) => {
      setLoaded((prev) => {
        const services = prev.byVault.get(vaultId);
        return services ? { ...prev, byVault: new Map(prev.byVault).set(vaultId, update(services)) } : prev;
      });
      if (awaited.current.has(vaultId) || errors.has(vaultId)) void load([vaultId]);
    },
    [load, errors],
  );

  const services = useMemo(() => ids.flatMap((id) => byVault.get(id) ?? []), [ids, byVault]);
  /** Whether a Vault has neither Services nor an error to show yet. */
  const loading = ids.some((id) => !byVault.has(id) && !errors.has(id));
  return { byVault, services, errors, loading, refresh, setVaultServices };
}

export type VaultServices = ReturnType<typeof useVaultServices>;
