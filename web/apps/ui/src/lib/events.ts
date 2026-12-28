import type { VaultDto } from "./types";

/** Tiny cross-component signal: emitted after Panic Lock or Vault mutations. */
export const VAULTS_CHANGED = "mast:vaults-changed";

export function emitVaultsChanged(vaults?: VaultDto[]): void {
  window.dispatchEvent(new CustomEvent<{ vaults?: VaultDto[] }>(VAULTS_CHANGED, { detail: { vaults } }));
}
