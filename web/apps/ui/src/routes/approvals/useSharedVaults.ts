import { useMemo } from "react";
import { useVaults } from "@/lib/vaults";

/** Vaults with several members, who each unlock them with their own account password (ADR-0006). */
export function useSharedVaults(): ReadonlySet<string> {
  const { vaults } = useVaults();
  return useMemo(
    () => new Set((vaults ?? []).filter((v) => (v.member_count ?? 1) > 1).map((v) => v.id)),
    [vaults],
  );
}
