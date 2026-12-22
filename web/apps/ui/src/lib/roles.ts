import type { VaultDto, VaultMemberRole } from "./types";

/**
 * The caller's role on a Vault. Servers predating Shared Vaults omit `my_role`; they only
 * list Vaults the caller owns. UI gating is cosmetic — the server enforces every role.
 */
export function vaultRole(v: Pick<VaultDto, "my_role">): VaultMemberRole {
  return v.my_role ?? "owner";
}

/** Owners manage membership, keys and Vault deletion. */
export const canManageVault = (v: Pick<VaultDto, "my_role">) => vaultRole(v) === "owner";

/** Owners and editors create, edit, rotate and delete Services; members only view and grant. */
export const canEditServices = (v: Pick<VaultDto, "my_role">) => vaultRole(v) !== "member";

export const ROLE_OPTIONS: { value: VaultMemberRole; label: string }[] = [
  { value: "owner", label: "owner" },
  { value: "editor", label: "editor" },
  { value: "member", label: "member" },
];
