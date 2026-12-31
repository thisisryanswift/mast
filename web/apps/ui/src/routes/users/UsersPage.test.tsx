import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { authStatus, renderWithAuth, stubApi, user } from "@/test/utils";
import { ApiError } from "@/lib/api";
import type { PatchUserRequest, UserDto, UserInviteDto } from "@/lib/types";
import { UsersPage } from "./UsersPage";

const invite = (over: Partial<UserInviteDto> = {}): UserInviteDto => ({
  id: "inv1",
  email: "carol@example.com",
  role: "member",
  created_by_user_id: "01USER",
  accepted_by_user_id: null,
  expires_at: Date.now() + 86_400_000,
  accepted_at: null,
  created_at: Date.now(),
  ...over,
});

const bob = (over: Partial<UserDto> = {}) => user({ id: "u2", username: "bob", display_name: "Bob", role: "member", ...over });
const row = (name: string) => screen.findByRole("listitem", { name: `User ${name}` });
const press = async (name: string) => userEvent.click(await screen.findByRole("button", { name }));
/** The server, for one User it stores. */
const patching = (stored: UserDto) => async (_id: string, patch: PatchUserRequest) => ({
  user: {
    ...stored,
    ...("display_name" in patch && patch.display_name !== undefined ? { display_name: patch.display_name } : {}),
    ...("email" in patch && patch.email !== undefined ? { email: patch.email } : {}),
    ...(patch.role ? { role: patch.role } : {}),
    ...(patch.disabled === undefined ? {} : { disabled_at: patch.disabled ? Date.now() : null }),
  },
});

function setup(role: "admin" | "member", extra: Parameters<typeof stubApi>[0] = {}) {
  const api = stubApi({
    authStatus: async () => authStatus({ authenticated: true, user: user({ role }) }),
    listUsers: async () => ({ users: [user(), bob()] }),
    listInvites: async () => ({ invites: [invite()] }),
    ...extra,
  });
  renderWithAuth(<UsersPage />, api, "/users", "/users");
  return api;
}

describe("UsersPage", () => {
  it("lists Users and pending Invites for admins", async () => {
    setup("admin");
    const users = await screen.findByRole("list", { name: "Users" });
    expect(within(users).getByText("@bob")).toBeInTheDocument();
    const inv = await screen.findByRole("listitem", { name: "Invite carol@example.com" });
    expect(within(inv).getByText("pending")).toBeInTheDocument();
  });

  it("says so in one line when there are no Invites", async () => {
    setup("admin", { listInvites: async () => ({ invites: [] }) });
    expect(
      await screen.findByText("No pending invites. Create an Invite to let someone register their own account."),
    ).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Invites" })).not.toBeInTheDocument();
  });

  it("shows each User's status, and actions on every row but one's own", async () => {
    setup("admin", {
      listUsers: async () => ({
        users: [
          user({ totp_enabled: true, require_strong_auth: true }),
          bob({ disabled_at: 1_700_000_000_000 }),
        ],
      }),
    });
    const mine = await row("admin");
    for (const text of ["(you)", "Admin", "2FA", "Strong auth"]) {
      expect(within(mine).getAllByText(text).length).toBeGreaterThan(0);
    }
    expect(within(mine).getAllByRole("button").map((b) => b.textContent?.trim())).toEqual(["Edit"]);

    const other = await row("bob");
    expect(within(other).getByText("Member")).toBeInTheDocument();
    expect(within(other).getByText("Disabled")).toBeInTheDocument();
    expect(within(other).queryByText("(you)")).not.toBeInTheDocument();
    // Bob has no second factor to reset.
    expect(within(other).getAllByRole("button").map((b) => b.textContent?.trim())).toEqual(["Edit", "Make admin", "Re-enable"]);
    expect(screen.getByRole("heading", { name: "Accounts (2)" })).toBeInTheDocument();
  });

  it("edits own display name and email inline and links to Account & Security", async () => {
    const me = user({ display_name: "Alice", email: "alice@example.com" });
    const api = setup("admin", {
      listUsers: async () => ({ users: [me, bob()] }),
      patchUser: patching(me),
    });
    await press("Edit Alice (@admin)");
    const form = await screen.findByRole("form", { name: "Edit profile for Alice (@admin)" });
    expect(within(form).getByRole("link", { name: /account & security/i })).toHaveAttribute("href", "/account");
    expect(within(form).getByRole("button", { name: "Save changes" })).toBeDisabled();

    const nameInput = within(form).getByLabelText("Display name");
    await userEvent.clear(nameInput);
    await userEvent.type(nameInput, "Alice Captain");
    const emailInput = within(form).getByLabelText("Email (optional)");
    await userEvent.clear(emailInput);
    await userEvent.click(within(form).getByRole("button", { name: "Save changes" }));

    expect(api.patchUser).toHaveBeenCalledWith("01USER", { display_name: "Alice Captain", email: null });
    expect(await within(await row("admin")).findByText("Alice Captain")).toBeInTheDocument();
    expect(screen.queryByRole("form", { name: /edit profile/i })).not.toBeInTheDocument();
  });

  it("promotes at once, and demotes after a confirmation", async () => {
    const api = setup("admin", { patchUser: patching(bob()) });
    await press("Make admin: Bob (@bob)");
    expect(api.patchUser).toHaveBeenCalledWith("u2", { role: "admin" });
    expect(await within(await row("bob")).findByText("Admin")).toBeInTheDocument();

    await press("Make member: Bob (@bob)");
    const dialog = await screen.findByRole("dialog", { name: "Make Bob (@bob) a member?" });
    expect(api.patchUser).toHaveBeenCalledTimes(1);
    await userEvent.click(within(dialog).getByRole("button", { name: "Make member" }));
    expect(api.patchUser).toHaveBeenLastCalledWith("u2", { role: "member" }, expect.any(AbortSignal));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(within(await row("bob")).getByText("Member")).toBeInTheDocument();
  });

  it("disables a User after a confirmation, and re-enables them at once", async () => {
    const api = setup("admin", { patchUser: patching(bob()) });
    await press("Disable Bob (@bob)");
    const dialog = await screen.findByRole("dialog", { name: "Disable Bob (@bob)?" });
    expect(dialog).toHaveTextContent(/immediately ends their sessions, blocks their Agents, and suspends Grants they created.*until you re-enable them/);
    expect(api.patchUser).not.toHaveBeenCalled();
    await userEvent.click(within(dialog).getByRole("button", { name: "Disable User" }));
    expect(api.patchUser).toHaveBeenLastCalledWith("u2", { disabled: true }, expect.any(AbortSignal));
    expect(await within(await row("bob")).findByText("Disabled")).toBeInTheDocument();

    await press("Re-enable Bob (@bob)");
    expect(api.patchUser).toHaveBeenLastCalledWith("u2", { disabled: false });
    await waitFor(() => expect(screen.queryByText("Disabled")).not.toBeInTheDocument());
    expect(screen.getByRole("button", { name: "Disable Bob (@bob)" })).toBeEnabled();
  });

  it.each([{ totp_enabled: true }, { require_strong_auth: true }])("resets the MFA of a User with %o", async (factor) => {
    const api = setup("admin", {
      listUsers: async () => ({ users: [user(), bob(factor)] }),
      resetUserMfa: async () => ({ user: bob(), changed: true }),
    });
    await press("Reset MFA for Bob (@bob)");
    const dialog = await screen.findByRole("dialog", { name: "Reset MFA for Bob (@bob)?" });
    for (const effect of [/TOTP/, /recovery codes/, /strong-auth login requirement/, /signs out/]) {
      expect(dialog).toHaveTextContent(effect);
    }
    // They may have no password, or be disabled.
    expect(dialog).toHaveTextContent(/Passkeys and any existing password stay unchanged/);
    expect(dialog).toHaveTextContent(/does not re-enable a disabled account/);
    expect(dialog).not.toHaveTextContent(/password works/);
    await userEvent.click(within(dialog).getByRole("button", { name: "Reset MFA" }));
    expect(api.resetUserMfa).toHaveBeenCalledWith("u2", expect.any(AbortSignal));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Reset MFA for Bob (@bob)" })).not.toBeInTheDocument());
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("tells Users with the same display name apart", async () => {
    const other = bob({ id: "u3", username: "bob2", totp_enabled: true });
    const api = setup("admin", {
      listUsers: async () => ({ users: [user(), bob({ totp_enabled: true }), other] }),
      patchUser: patching(other),
    });
    await row("bob2");
    const names = screen.getAllByRole("button").map((button) => button.getAttribute("aria-label"));
    const actions = names.filter((name) => name?.includes("Bob"));
    expect(actions).toHaveLength(8);
    expect(new Set(actions).size).toBe(8);

    for (const [action, title] of [
      ["Reset MFA for Bob (@bob2)", "Reset MFA for Bob (@bob2)?"],
      ["Disable Bob (@bob2)", "Disable Bob (@bob2)?"],
    ] as const) {
      await press(action);
      const dialog = await screen.findByRole("dialog", { name: title });
      expect(within(dialog).getByText(title)).toBeVisible();
      await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    }
    await press("Make admin: Bob (@bob2)");
    expect(api.patchUser).toHaveBeenCalledExactlyOnceWith("u3", { role: "admin" });
  });

  it("keeps the dialog open with what the server refused", async () => {
    const message = "Cannot demote or disable the last enabled admin";
    setup("admin", {
      patchUser: async () => {
        throw new ApiError(409, "conflict", message);
      },
    });
    await press("Disable Bob (@bob)");
    const dialog = await screen.findByRole("dialog", { name: "Disable Bob (@bob)?" });
    await userEvent.click(within(dialog).getByRole("button", { name: "Disable User" }));
    expect(await within(dialog).findByText(message)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(within(await row("bob")).queryByText("Disabled")).not.toBeInTheDocument();
  });

  it("shows why a change without a dialog failed, and reloads when the User is gone", async () => {
    const api = setup("admin", {
      patchUser: async () => {
        throw new ApiError(404, "not_found", "user not found");
      },
    });
    await press("Make admin: Bob (@bob)");
    expect(await screen.findByText("user not found")).toBeInTheDocument();
    expect(within(await row("bob")).getByText("Member")).toBeInTheDocument();
    await waitFor(() => expect(api.listUsers).toHaveBeenCalledTimes(2));
  });

  it("creates a single-use Invite and shows the one-time /register?token= link", async () => {
    const api = setup("admin", {
      createInvite: async () => ({ invite: invite({ id: "inv2", email: null, role: "admin" }), invite_token: "inv_tok_XYZ" }),
    });
    await userEvent.click(await screen.findByRole("button", { name: /create invite/i }));
    const dialog = await screen.findByRole("dialog", { name: "Create Invite" });
    await userEvent.selectOptions(within(dialog).getByLabelText("Role"), "admin");
    await userEvent.click(within(dialog).getByRole("button", { name: /create invite/i }));

    expect(api.createInvite).toHaveBeenCalledWith({ role: "admin", expires_in_hours: 72 });
    const shown = await screen.findByRole("dialog", { name: /copy the invite link/i });
    expect(within(shown).getByLabelText("Invite link")).toHaveTextContent(/\/register\?token=inv_tok_XYZ$/);
    expect(within(shown).getByRole("button", { name: "Done" })).toBeDisabled();
    await userEvent.click(within(shown).getByRole("checkbox"));
    await userEvent.click(within(shown).getByRole("button", { name: "Done" }));
    await waitFor(() => expect(screen.queryByText(/inv_tok_XYZ/)).not.toBeInTheDocument());
  });

  it("revokes an Invite", async () => {
    const api = setup("admin", { deleteInvite: async () => undefined });
    await userEvent.click(await screen.findByRole("button", { name: "Revoke invite carol@example.com" }));
    await userEvent.click(within(await screen.findByRole("dialog")).getByRole("button", { name: "Revoke Invite" }));
    expect(api.deleteInvite).toHaveBeenCalledWith("inv1");
    await waitFor(() => expect(screen.queryByRole("listitem", { name: "Invite carol@example.com" })).not.toBeInTheDocument());
  });

  it("refuses non-admins without calling admin endpoints", async () => {
    const api = setup("member");
    expect(await screen.findByText("Admins only")).toBeInTheDocument();
    expect(api.listUsers).not.toHaveBeenCalled();
  });
});
