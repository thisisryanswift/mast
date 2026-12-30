/** Tiny cross-component signal that the Vaults have to be loaded again, e.g. after a Panic Lock. */
export const VAULTS_CHANGED = "mast:vaults-changed";

export function emitVaultsChanged(): void {
  window.dispatchEvent(new Event(VAULTS_CHANGED));
}
