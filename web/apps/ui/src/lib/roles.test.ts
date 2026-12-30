import { describe, expect, it } from "vitest";
import { canEditServices, canManageVault, vaultRole } from "./roles";
import type { VaultMemberRole } from "./types";

describe("vaultRole", () => {
  it.each(["owner", "editor", "member"] as const)("accepts %s", (my_role) => {
    expect(vaultRole({ my_role })).toBe(my_role);
  });

  it.each([undefined, null, "admin"])("treats %s as a member who may change nothing", (role) => {
    const vault = { my_role: role as VaultMemberRole };
    expect(vaultRole(vault)).toBe("member");
    expect(canEditServices(vault) || canManageVault(vault)).toBe(false);
  });
});
