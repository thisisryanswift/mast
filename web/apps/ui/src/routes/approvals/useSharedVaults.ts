import { useMemo } from "react";
import { useApi } from "@/app/ApiContext";
import { useResource } from "@/lib/hooks";

/** Vaults with several members, who each unlock them with their own account password (ADR-0006). */
export function useSharedVaults(): ReadonlySet<string> {
  const api = useApi();
  const vaults = useResource(() => api.listVaults().then((r) => r.vaults).catch(() => []), []);
  return useMemo(
    () => new Set((vaults.data ?? []).filter((v) => (v.member_count ?? 1) > 1).map((v) => v.id)),
    [vaults.data],
  );
}
