import type { ApiClient } from "./api";
import type { ServiceDto } from "./types";

/** Every Service the signed-in User owns, across all of their Vaults. */
export async function listAllServices(api: ApiClient): Promise<ServiceDto[]> {
  const { vaults } = await api.listVaults();
  return (await Promise.all(vaults.map((v) => api.listServices(v.id).then((r) => r.services)))).flat();
}

/** Group Services by Vault slug, preserving order. */
export function groupByVault(services: ServiceDto[]): [string, ServiceDto[]][] {
  const m = new Map<string, ServiceDto[]>();
  for (const s of services) m.set(s.vault_slug, [...(m.get(s.vault_slug) ?? []), s]);
  return [...m.entries()];
}
