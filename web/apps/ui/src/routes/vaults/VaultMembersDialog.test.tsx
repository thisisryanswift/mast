import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithApi, stubApi, vault } from "@/test/utils";
import type { AddVaultMemberRequest, VaultMemberDto, VaultMemberRole } from "@/lib/types";
import { VaultMembersDialog } from "./VaultMembersDialog";

const member = (over: Partial<VaultMemberDto>): VaultMemberDto => ({
  vault_id: "01VAULT",
  user_id: "u-admin",
  username: "admin",
  display_name: "Admin",
  role: "owner",
  has_pq_wrapper: true,
  created_at: 0,
  ...over,
});

const admin = member({});
const bob = member({ user_id: "u-bob", username: "bob", display_name: "Bob", role: "editor" });
const team = vault({ id: "v-team", slug: "team", display_name: "Team", lock_policy: "ram_locked", my_role: "owner", member_count: 2 });

function ownerApi(members: VaultMemberDto[] = [admin, bob]) {
  return stubApi({
    listVaultMembers: async () => ({ members }),
    directory: async () => ({
      users: [
        { id: "u-admin", username: "admin", display_name: "Admin" },
        { id: "u-bob", username: "bob", display_name: "Bob" },
        { id: "u-carol", username: "carol", display_name: "Carol" },
      ],
      agents: [],
    }),
    addVaultMember: async (_v: string, b: AddVaultMemberRequest) => ({
      member: member({ user_id: b.user_id, username: "carol", display_name: "Carol", role: b.role }),
    }),
    updateVaultMember: async (_v: string, userId: string, b: { role: VaultMemberRole }) => ({
      member: { ...(members.find((m) => m.user_id === userId) ?? bob), role: b.role },
    }),
    removeVaultMember: async () => undefined,
    rotateVaultKey: async () => ({ vault: { ...team, kek_version: 2 }, kek_version: 2, reencrypted_credentials: 3 }),
  });
}

const open = (api: ReturnType<typeof ownerApi>, v = team) =>
  renderWithApi(<VaultMembersDialog vault={v} onClose={() => {}} />, api);

describe("VaultMembersDialog", () => {
  it("lists members with role and PQ key-wrap status", async () => {
    const api = ownerApi();
    open(api);
    const list = await screen.findByRole("list", { name: "Vault members" });
    const bobRow = within(list).getByRole("listitem", { name: "Member bob" });
    expect(within(bobRow).getByText("@bob")).toBeInTheDocument();
    expect(within(bobRow).getByText("PQ wrapped")).toBeInTheDocument();
    expect(within(bobRow).getByLabelText("Role for bob")).toHaveValue("editor");
    expect(api.listVaultMembers).toHaveBeenCalledWith("v-team");
  });

  it("adds a member picked from the directory (excluding existing members)", async () => {
    const api = ownerApi();
    open(api);
    const picker = await screen.findByLabelText("User to add");
    await within(picker).findByRole("option", { name: "Carol (@carol)" });
    expect(within(picker).queryByRole("option", { name: /@bob/ })).not.toBeInTheDocument();

    await userEvent.selectOptions(picker, "u-carol");
    await userEvent.selectOptions(screen.getByLabelText("Role"), "editor");
    await userEvent.click(screen.getByRole("button", { name: /^add$/i }));

    expect(api.addVaultMember).toHaveBeenCalledWith("v-team", { user_id: "u-carol", role: "editor" });
    expect(await screen.findByRole("listitem", { name: "Member carol" })).toBeInTheDocument();
  });

  it("changes a member's role inline", async () => {
    const api = ownerApi();
    open(api);
    await userEvent.selectOptions(await screen.findByLabelText("Role for bob"), "member");
    expect(api.updateVaultMember).toHaveBeenCalledWith("v-team", "u-bob", { role: "member" });
    await waitFor(() => expect(screen.getByLabelText("Role for bob")).toHaveValue("member"));
  });

  it("removes a member, but never offers removing or demoting the sole owner", async () => {
    const api = ownerApi();
    open(api);
    expect(await screen.findByRole("button", { name: "Remove admin" })).toBeDisabled();
    expect(screen.getByLabelText("Role for admin")).toBeDisabled();

    await userEvent.click(screen.getByRole("button", { name: "Remove bob" }));
    expect(api.removeVaultMember).not.toHaveBeenCalled();
    const confirm = screen.getByRole("dialog", { name: /remove @bob/i });
    await userEvent.click(within(confirm).getByRole("button", { name: "Cancel" }));
    expect(api.removeVaultMember).not.toHaveBeenCalled();

    await userEvent.click(screen.getByRole("button", { name: "Remove bob" }));
    const confirmAgain = screen.getByRole("dialog", { name: /remove @bob/i });
    await userEvent.click(within(confirmAgain).getByRole("button", { name: "Remove member" }));
    expect(api.removeVaultMember).toHaveBeenCalledWith("v-team", "u-bob");
    await waitFor(() => expect(screen.queryByRole("listitem", { name: "Member bob" })).not.toBeInTheDocument());
  });

  it("rotates the Vault Key only after confirmation", async () => {
    const api = ownerApi();
    open(api);
    await userEvent.click(await screen.findByRole("button", { name: /rotate vault key/i }));
    expect(api.rotateVaultKey).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole("button", { name: /confirm rotate/i }));

    expect(api.rotateVaultKey).toHaveBeenCalledWith("v-team");
    expect(await screen.findByText(/rotated to KEK v2; 3 Credential\(s\) re-encrypted/)).toBeInTheDocument();
  });

  it("is read-only for non-owners: no picker, role selects, remove, or rotate", async () => {
    const api = stubApi({ listVaultMembers: async () => ({ members: [admin, bob] }) });
    open(api as ReturnType<typeof ownerApi>, { ...team, my_role: "editor" });
    const bobRow = await screen.findByRole("listitem", { name: "Member bob" });
    expect(within(bobRow).getByLabelText("Role editor")).toBeInTheDocument();
    expect(screen.queryByRole("form", { name: "Add member" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /remove/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /rotate vault key/i })).not.toBeInTheDocument();
  });
});
