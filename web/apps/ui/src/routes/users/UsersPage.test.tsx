import { describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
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

const bob = (over: Partial<UserDto> = {}) =>
  user({ id: "u2", username: "bob", display_name: "Bob", role: "member", ...over });
const indexRow = (name: string) => screen.findByRole("listitem", { name: `User ${name}` });
const selectUser = async (username: string) => {
  const item = await indexRow(username);
  await userEvent.click(within(item).getByRole("button"));
};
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
  it("lists Users in the 2-pane workbench and separates Pending invites from History", async () => {
    const expiredInv = invite({
      id: "inv-exp",
      email: "expired@example.com",
      expires_at: Date.now() - 2 * 86_400_000,
    });
    const acceptedInv = invite({
      id: "inv-acc",
      email: null,
      role: "admin",
      accepted_by_user_id: "u2",
      accepted_at: Date.now() - 3_600_000,
    });
    setup("admin", { listInvites: async () => ({ invites: [invite(), expiredInv, acceptedInv] }) });

    expect(await screen.findByRole("heading", { name: "Users (2)" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Invites (1 pending)" })).toBeInTheDocument();

    const users = await screen.findByRole("list", { name: "Users" });
    expect(within(users).getByText("@bob")).toBeInTheDocument();

    const pendingList = await screen.findByRole("list", { name: "Pending Invites" });
    const inv = within(pendingList).getByRole("listitem", { name: "Invite carol@example.com" });
    expect(within(inv).getByText("Pending")).toBeInTheDocument();
    expect(within(inv).getByText(/@admin/)).toBeInTheDocument();
    expect(within(inv).getByRole("button", { name: "Revoke invite carol@example.com" })).toHaveTextContent("Revoke");

    // History stays tucked inside collapsible <details> with acceptor + creator attribution and "Expired" copy.
    const historySummary = screen.getByText(/History \(1 accepted · 1 expired\)/);
    await userEvent.click(historySummary);
    const historyList = screen.getByRole("list", { name: "Invite history" });
    const accRow = within(historyList).getByRole("listitem", { name: "Invite inv-acc" });
    expect(within(accRow).getByText("Any email (open link)")).toBeInTheDocument();
    expect(within(accRow).getByText("Accepted")).toBeInTheDocument();
    expect(within(accRow).getByText(/@bob/)).toBeInTheDocument();

    const expRow = within(historyList).getByRole("listitem", { name: "Invite expired@example.com" });
    expect(within(expRow).getByText("Expired")).toBeInTheDocument();
    expect(expRow).toHaveTextContent(/Expired 2 days ago/);
    expect(expRow).not.toHaveTextContent(/expires 2 days ago/i);
    expect(within(expRow).getByRole("button", { name: "Remove expired invite expired@example.com" })).toHaveTextContent(
      "Remove",
    );
  });

  it("says so cleanly when there are no Invites", async () => {
    setup("admin", { listInvites: async () => ({ invites: [] }) });
    expect(
      await screen.findByText("No invites yet. Create an Invite to generate a single-use registration link."),
    ).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Pending Invites" })).not.toBeInTheDocument();
  });

  it("filters Users by search query and status chips", async () => {
    setup("admin", {
      listUsers: async () => ({
        users: [user(), bob({ disabled_at: 1_700_000_000_000 })],
      }),
    });
    await screen.findByRole("list", { name: "Users" });

    await userEvent.click(screen.getByRole("button", { name: "Disabled (1)" }));
    const list = screen.getByRole("list", { name: "Users" });
    expect(within(list).getByText("@bob")).toBeInTheDocument();
    expect(within(list).queryByText("@admin")).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "All (2)" }));
    const search = screen.getByRole("searchbox", { name: "Search users" });
    await userEvent.type(search, "nobody-matches");
    expect(await screen.findByText(/No Users match “nobody-matches”/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(within(screen.getByRole("list", { name: "Users" })).getByText("@admin")).toBeInTheDocument();
  });

  it("shows each User's status and keeps self-destructive actions off your own inspector", async () => {
    setup("admin", {
      listUsers: async () => ({
        users: [
          user({ totp_enabled: true, require_strong_auth: true }),
          bob({ disabled_at: 1_700_000_000_000 }),
        ],
      }),
    });
    const ownDetail = await screen.findByLabelText("Details for Admin (@admin)");
    for (const text of ["(you)", "Admin", "2FA", "Strong auth"]) {
      expect(within(ownDetail).getAllByText(text).length).toBeGreaterThan(0);
    }
    expect(within(ownDetail).getAllByRole("button").map((b) => b.textContent?.trim())).toEqual(["All Users", "Edit"]);
    expect(within(ownDetail).getByRole("link", { name: /account & security/i })).toHaveAttribute("href", "/account");

    await selectUser("bob");
    const bobDetail = await screen.findByLabelText("Details for Bob (@bob)");
    expect(within(bobDetail).getAllByText("Member").length).toBeGreaterThan(0);
    expect(within(bobDetail).getAllByText("Disabled").length).toBeGreaterThan(0);
    expect(within(bobDetail).queryByText("(you)")).not.toBeInTheDocument();
    // Bob has no second factor to reset.
    expect(within(bobDetail).getAllByRole("button").map((b) => b.textContent?.trim())).toEqual([
      "All Users",
      "Edit",
      "Re-enable",
      "Make admin",
    ]);
  });

  it("edits own display name and email inline, validates blank name, guards dirty switch, and links to Account & Security", async () => {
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
    expect(await within(form).findByText("Display name is required.")).toBeInTheDocument();
    expect(within(form).getByRole("button", { name: "Save changes" })).toBeDisabled();

    await userEvent.type(nameInput, "Alice Captain");
    expect(within(form).queryByText("Display name is required.")).not.toBeInTheDocument();

    // Switching Users while dirty prompts before discarding edits.
    await selectUser("bob");
    const discard = await screen.findByRole("dialog", { name: "Discard unsaved changes?" });
    await userEvent.click(within(discard).getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("form", { name: "Edit profile for Alice (@admin)" })).toBeInTheDocument();

    const emailInput = within(form).getByLabelText("Email (optional)");
    await userEvent.clear(emailInput);
    await userEvent.click(within(form).getByRole("button", { name: "Save changes" }));

    expect(api.patchUser).toHaveBeenCalledWith(
      "01USER",
      { display_name: "Alice Captain", email: null },
      expect.any(AbortSignal),
    );
    expect(await screen.findByRole("status")).toHaveTextContent("Updated Alice Captain (@admin).");
    expect(await screen.findByLabelText("Details for Alice Captain (@admin)")).toBeInTheDocument();
    expect(screen.queryByRole("form", { name: /edit profile/i })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Edit Alice Captain (@admin)" })).toHaveFocus();
  });

  it("closes inline edit on document Escape and restores focus to Edit", async () => {
    setup("admin");
    await press("Edit Admin (@admin)");
    await screen.findByRole("form", { name: "Edit profile for Admin (@admin)" });
    await userEvent.keyboard("{Escape}");
    expect(screen.queryByRole("form", { name: /edit profile/i })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Edit Admin (@admin)" })).toHaveFocus();
  });

  it("confirms both Make admin and Make member before patching", async () => {
    let current = bob();
    const api = setup("admin", {
      patchUser: async (id, patch) => {
        const res = await patching(current)(id, patch);
        current = res.user;
        return res;
      },
    });
    await selectUser("bob");

    await press("Make admin: Bob (@bob)");
    const promoteDialog = await screen.findByRole("dialog", { name: "Make Bob (@bob) an Admin?" });
    expect(promoteDialog).toHaveTextContent(/full instance-wide authority/i);
    expect(api.patchUser).not.toHaveBeenCalled();
    await userEvent.click(within(promoteDialog).getByRole("button", { name: "Make admin" }));
    expect(api.patchUser).toHaveBeenLastCalledWith("u2", { role: "admin" }, expect.any(AbortSignal));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(screen.getByRole("status")).toHaveTextContent("Bob (@bob) is now an Admin.");

    await press("Make member: Bob (@bob)");
    const demoteDialog = await screen.findByRole("dialog", { name: "Make Bob (@bob) a member?" });
    expect(api.patchUser).toHaveBeenCalledTimes(1);
    await userEvent.click(within(demoteDialog).getByRole("button", { name: "Make member" }));
    expect(api.patchUser).toHaveBeenLastCalledWith("u2", { role: "member" }, expect.any(AbortSignal));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(screen.getByRole("status")).toHaveTextContent("Bob (@bob) is now a Member.");
  });

  it("confirms both Disable and Re-enable", async () => {
    let current = bob();
    const api = setup("admin", {
      patchUser: async (id, patch) => {
        const res = await patching(current)(id, patch);
        current = res.user;
        return res;
      },
    });
    await selectUser("bob");

    await press("Disable Bob (@bob)");
    const disableDialog = await screen.findByRole("dialog", { name: "Disable Bob (@bob)?" });
    expect(disableDialog).toHaveTextContent(
      /immediately ends their sessions, blocks their Agents, and suspends Grants they created.*until you re-enable them/,
    );
    expect(api.patchUser).not.toHaveBeenCalled();
    await userEvent.click(within(disableDialog).getByRole("button", { name: "Disable User" }));
    expect(api.patchUser).toHaveBeenLastCalledWith("u2", { disabled: true }, expect.any(AbortSignal));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(screen.getByRole("status")).toHaveTextContent("Disabled Bob (@bob).");

    await press("Re-enable Bob (@bob)");
    const reenableDialog = await screen.findByRole("dialog", { name: "Re-enable Bob (@bob)?" });
    expect(reenableDialog).toHaveTextContent(/immediately reactivates any unrevoked, unexpired Agent tokens and Grants/);
    expect(api.patchUser).toHaveBeenCalledTimes(1);
    await userEvent.click(within(reenableDialog).getByRole("button", { name: "Re-enable User" }));
    expect(api.patchUser).toHaveBeenLastCalledWith("u2", { disabled: false }, expect.any(AbortSignal));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(screen.getByRole("status")).toHaveTextContent("Re-enabled Bob (@bob).");
    expect(screen.getByRole("button", { name: "Disable Bob (@bob)" })).toBeEnabled();
  });

  it.each([{ totp_enabled: true }, { require_strong_auth: true }])(
    "resets the MFA of an active User with %o without the disabled caveat",
    async (factor) => {
      const api = setup("admin", {
        listUsers: async () => ({ users: [user(), bob(factor)] }),
        resetUserMfa: async () => ({ user: bob(), changed: true }),
      });
      await selectUser("bob");
      await press("Reset MFA for Bob (@bob)");
      const dialog = await screen.findByRole("dialog", { name: "Reset MFA for Bob (@bob)?" });
      for (const effect of [/TOTP/, /recovery codes/, /strong-auth login requirement/, /Signs out/]) {
        expect(dialog).toHaveTextContent(effect);
      }
      expect(dialog).toHaveTextContent(/Passkeys and any existing password stay unchanged/);
      expect(dialog).not.toHaveTextContent(/does not re-enable/i);
      await userEvent.click(within(dialog).getByRole("button", { name: "Reset MFA" }));
      expect(api.resetUserMfa).toHaveBeenCalledWith("u2", expect.any(AbortSignal));
      await waitFor(() => expect(screen.queryByRole("button", { name: "Reset MFA for Bob (@bob)" })).not.toBeInTheDocument());
      expect(screen.getByRole("status")).toHaveTextContent("Reset MFA for Bob (@bob) and signed out active sessions.");
    },
  );

  it("shows the disabled caveat on Reset MFA when the User is disabled and reports changed=false", async () => {
    setup("admin", {
      listUsers: async () => ({ users: [user(), bob({ totp_enabled: true, disabled_at: 1_700_000_000_000 })] }),
      resetUserMfa: async () => ({ user: bob({ disabled_at: 1_700_000_000_000 }), changed: false }),
    });
    await selectUser("bob");
    await press("Reset MFA for Bob (@bob)");
    const dialog = await screen.findByRole("dialog", { name: "Reset MFA for Bob (@bob)?" });
    expect(dialog).toHaveTextContent(/does not re-enable their disabled User/);
    await userEvent.click(within(dialog).getByRole("button", { name: "Reset MFA" }));
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Bob (@bob) had no active TOTP or strong-auth requirement to reset.",
    );
  });

  it("tells Users with the same display name apart", async () => {
    const other = bob({ id: "u3", username: "bob2", totp_enabled: true });
    const api = setup("admin", {
      listUsers: async () => ({ users: [user(), bob({ totp_enabled: true }), other] }),
      patchUser: patching(other),
    });
    await selectUser("bob2");

    for (const [action, title] of [
      ["Reset MFA for Bob (@bob2)", "Reset MFA for Bob (@bob2)?"],
      ["Disable Bob (@bob2)", "Disable Bob (@bob2)?"],
      ["Make admin: Bob (@bob2)", "Make Bob (@bob2) an Admin?"],
    ] as const) {
      await press(action);
      const dialog = await screen.findByRole("dialog", { name: title });
      expect(within(dialog).getByText(title)).toBeVisible();
      if (action.startsWith("Make admin")) {
        await userEvent.click(within(dialog).getByRole("button", { name: "Make admin" }));
      } else {
        await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
      }
    }
    expect(api.patchUser).toHaveBeenCalledExactlyOnceWith("u3", { role: "admin" }, expect.any(AbortSignal));
  });

  it("keeps the dialog open with what the server refused", async () => {
    const message = "Cannot demote or disable the last enabled admin";
    setup("admin", {
      patchUser: async () => {
        throw new ApiError(409, "conflict", message);
      },
    });
    await selectUser("bob");
    await press("Disable Bob (@bob)");
    const dialog = await screen.findByRole("dialog", { name: "Disable Bob (@bob)?" });
    await userEvent.click(within(dialog).getByRole("button", { name: "Disable User" }));
    expect(await within(dialog).findByText(message)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  it("preserves a 404 edit error in the page alert when reload removes the User", async () => {
    let calls = 0;
    const api = setup("admin", {
      listUsers: async () => (++calls === 1 ? { users: [user(), bob()] } : { users: [user()] }),
      patchUser: async () => {
        throw new ApiError(404, "not_found", "user not found");
      },
    });
    await selectUser("bob");
    await press("Edit Bob (@bob)");
    const form = await screen.findByRole("form", { name: "Edit profile for Bob (@bob)" });
    await userEvent.type(within(form).getByLabelText("Display name"), " Updated");
    await userEvent.click(within(form).getByRole("button", { name: "Save changes" }));

    expect(await screen.findByText(/Could not update Bob \(@bob\): user not found/)).toBeInTheDocument();
    await waitFor(() => expect(api.listUsers).toHaveBeenCalledTimes(2));
  });

  it("creates an Admin Invite with clear warnings, focuses Copy link, handles clipboard errors, and traps Tab", async () => {
    const writeText = vi.fn().mockRejectedValueOnce(new Error("denied"));
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });

    const api = setup("admin", {
      createInvite: async () => ({ invite: invite({ id: "inv2", email: null, role: "admin" }), invite_token: "inv_tok_XYZ" }),
    });
    await userEvent.click(await screen.findByRole("button", { name: /create invite/i }));
    const dialog = await screen.findByRole("dialog", { name: "Create Invite" });
    expect(dialog).toHaveTextContent(/MAST does not send emails/i);
    expect(within(dialog).getByRole("button", { name: "Cancel" })).toBeInTheDocument();

    await userEvent.selectOptions(within(dialog).getByLabelText("Role"), "admin");
    expect(within(dialog).getByText("Admin invite")).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: /create invite/i }));

    expect(api.createInvite).toHaveBeenCalledWith({ role: "admin", expires_in_hours: 72 }, expect.any(AbortSignal));
    const shown = await screen.findByRole("dialog", { name: /copy the invite link/i });
    expect(shown).toHaveTextContent(/register a single Admin User/i);
    const code = within(shown).getByLabelText("Invite link");
    expect(code).toHaveTextContent(/\/register\?token=inv_tok_XYZ$/);
    expect(code).toHaveClass("select-all");

    const copyBtn = within(shown).getByRole("button", { name: "Copy link" });
    expect(copyBtn).toHaveFocus();

    // Clipboard failure surfaces visible + accessible guidance instead of failing silently.
    await userEvent.click(copyBtn);
    expect(await within(shown).findByText(/copy failed — the value above is selected/i)).toBeInTheDocument();

    // Refresh/unload is guarded while an uncopied one-time invite link is visible.
    const beforeUnload = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(beforeUnload);
    expect(beforeUnload.defaultPrevented).toBe(true);

    // Tab wraps within the open dialog (focus trap).
    const checkbox = within(shown).getByRole("checkbox");
    checkbox.focus();
    fireEvent.keyDown(document, { key: "Tab" });
    expect(within(shown).getByRole("button", { name: "Copy failed" })).toHaveFocus();

    expect(within(shown).getByRole("button", { name: "Done" })).toBeDisabled();
    await userEvent.click(checkbox);
    await userEvent.click(within(shown).getByRole("button", { name: "Done" }));
    await waitFor(() => expect(screen.queryByText(/inv_tok_XYZ/)).not.toBeInTheDocument());
  });

  it("names the invite when revoking and passes AbortSignal", async () => {
    const api = setup("admin", { deleteInvite: async () => undefined });
    await userEvent.click(await screen.findByRole("button", { name: "Revoke invite carol@example.com" }));
    const dialog = await screen.findByRole("dialog", { name: "Revoke Member invite for carol@example.com?" });
    expect(dialog).toHaveTextContent(/single-use Member registration link stops working immediately/i);
    await userEvent.click(within(dialog).getByRole("button", { name: "Revoke Invite" }));
    expect(api.deleteInvite).toHaveBeenCalledWith("inv1", expect.any(AbortSignal));
    await waitFor(() => expect(screen.queryByRole("listitem", { name: "Invite carol@example.com" })).not.toBeInTheDocument());
    expect(screen.getByRole("status")).toHaveTextContent("Revoked Member invite for carol@example.com.");
  });

  it("refuses non-admins without calling admin endpoints and links to Account & Security", async () => {
    const api = setup("member");
    expect(await screen.findByText("Admins only")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /account & security/i })).toHaveAttribute("href", "/account");
    expect(api.listUsers).not.toHaveBeenCalled();
  });
});
