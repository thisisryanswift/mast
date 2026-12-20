import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { authStatus, renderWithAuth, stubApi, user } from "@/test/utils";
import type { UserInviteDto } from "@/lib/types";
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

function setup(role: "admin" | "member", extra: Parameters<typeof stubApi>[0] = {}) {
  const api = stubApi({
    authStatus: async () => authStatus({ authenticated: true, user: user({ role }) }),
    listUsers: async () => ({ users: [user(), user({ id: "u2", username: "bob", display_name: "Bob", role: "member" })] }),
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
