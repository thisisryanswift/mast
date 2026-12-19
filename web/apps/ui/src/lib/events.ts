/** Tiny cross-component signal: emitted after Panic Lock / lock-state changes. */
export const VAULTS_CHANGED = "mast:vaults-changed";

export function emitVaultsChanged(): void {
  window.dispatchEvent(new Event(VAULTS_CHANGED));
}
