import { createContext, useCallback, useContext, useEffect, useMemo, type ReactNode } from "react";
import { useLocation } from "react-router-dom";
import { useApi } from "@/app/ApiContext";
import { VAULTS_CHANGED } from "./events";
import { useResource } from "./hooks";
import type { VaultDto } from "./types";

export type VaultsState = {
  /** `undefined` until they were loaded once, which is not the same as having none. */
  vaults: VaultDto[] | undefined;
  loading: boolean;
  error: string | null;
  refresh: () => Promise<void>;
  /** Applies what a write returned, without waiting for a refresh. */
  setVaults: (update: (vaults: VaultDto[]) => VaultDto[]) => void;
  /** Shows these Vaults as locked at once, then asks the server. */
  markLocked: (ids: string[]) => void;
};

const VaultsContext = createContext<VaultsState | null>(null);

/** Loads the Vaults on every page, unless `enabled` is false. The newest answer wins. */
function useVaultsState(enabled: boolean): VaultsState {
  const api = useApi();
  const { pathname } = useLocation();
  const { data, loading, error, reload, setData } = useResource(
    async () => (enabled ? (await api.listVaults()).vaults : undefined),
    [api, enabled, pathname],
  );

  const setVaults = useCallback<VaultsState["setVaults"]>((update) => setData((prev) => prev && update(prev)), [setData]);
  const markLocked = useCallback(
    (ids: string[]) => {
      setVaults((list) => list.map((v) => (ids.includes(v.id) ? { ...v, unlocked: false } : v)));
      void reload();
    },
    [setVaults, reload],
  );

  useEffect(() => {
    if (!enabled) return;
    const onChanged = () => void reload();
    window.addEventListener(VAULTS_CHANGED, onChanged);
    return () => window.removeEventListener(VAULTS_CHANGED, onChanged);
  }, [enabled, reload]);

  return useMemo(
    () => ({ vaults: data, loading, error, refresh: reload, setVaults, markLocked }),
    [data, loading, error, reload, setVaults, markLocked],
  );
}

/** One list of Vaults for everything inside. */
export function VaultsProvider({ children }: { children: ReactNode }) {
  return <VaultsContext.Provider value={useVaultsState(true)}>{children}</VaultsContext.Provider>;
}

/** The Vaults of the `VaultsProvider` around it, or its own if there is none. */
export function useVaults(): VaultsState {
  const shared = useContext(VaultsContext);
  const own = useVaultsState(!shared);
  return shared ?? own;
}

/** The name of a Vault, with as much more as it takes to tell it from the others in `all`. */
export function vaultDisplayLabel(v: VaultDto, all: VaultDto[]): string {
  const namesakes = all.filter((o) => o.id !== v.id && o.display_name === v.display_name);
  if (namesakes.length === 0) return v.display_name;
  // Slugs are unique per owner only, so Shared Vaults can have the same one.
  return namesakes.some((o) => o.slug === v.slug)
    ? `${v.display_name} (${v.slug} · ${v.id.slice(-4)})`
    : `${v.display_name} (${v.slug})`;
}
