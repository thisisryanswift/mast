import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { authStatus, renderWithAuth, stubApi, user, vault } from "@/test/utils";
import type { RegisterRequest } from "@/lib/types";
import { RegisterPage } from "./Register";

describe("RegisterPage (invite registration)", () => {
  it("uses the invite token from the link, registers, refreshes auth, and lands on /approvals", async () => {
    let registered = false;
    const api = stubApi({
      authStatus: async () => (registered ? authStatus({ authenticated: true, user: user({ username: "bob", role: "member" }) }) : authStatus()),
      register: async (_b: RegisterRequest) => {
        registered = true;
        return { user: user({ username: "bob" }), default_vault: vault() };
      },
    });
    renderWithAuth(<RegisterPage />, api, "/register?token=inv_abc123", "/register");

    await screen.findByRole("heading", { name: "Create your User" });
    expect(screen.queryByLabelText("Invite token")).not.toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Username"), "bob");
    await userEvent.type(screen.getByLabelText("Display name"), "Bob");
    await userEvent.type(screen.getByLabelText("Password"), "correct horse battery");
    await userEvent.type(screen.getByLabelText("Confirm password"), "correct horse battery");
    await userEvent.click(screen.getByRole("button", { name: /create user/i }));

    expect(api.register).toHaveBeenCalledWith({
      invite_token: "inv_abc123",
      username: "bob",
      display_name: "Bob",
      email: undefined,
      password: "correct horse battery",
    });
    expect(await screen.findByLabelText("location")).toHaveTextContent("/approvals");
  });

  it("asks for the token when opened without a link and validates passwords locally", async () => {
    const api = stubApi({ authStatus: async () => authStatus(), register: async () => ({}) });
    renderWithAuth(<RegisterPage />, api, "/register", "/register");

    await userEvent.type(await screen.findByLabelText("Invite token"), "tok");
    await userEvent.type(screen.getByLabelText("Username"), "bob");
    await userEvent.type(screen.getByLabelText("Password"), "short");
    await userEvent.type(screen.getByLabelText("Confirm password"), "short");
    await userEvent.click(screen.getByRole("button", { name: /create user/i }));

    expect(await screen.findByText(/at least 12 characters/)).toBeInTheDocument();
    expect(api.register).not.toHaveBeenCalled();
  });

  it("shows the server error for an invalid or used invite and reveals the invite token field", async () => {
    const { ApiError } = await import("@/lib/api");
    const api = stubApi({
      authStatus: async () => authStatus(),
      register: async () => {
        throw new ApiError(403, "forbidden", "Invite is invalid or already used");
      },
    });
    renderWithAuth(<RegisterPage />, api, "/register?token=used", "/register");
    await userEvent.type(await screen.findByLabelText("Username"), "bob");
    await userEvent.type(screen.getByLabelText("Password"), "correct horse battery");
    await userEvent.type(screen.getByLabelText("Confirm password"), "correct horse battery");
    await userEvent.click(screen.getByRole("button", { name: /create user/i }));
    expect(await screen.findByText("Invite is invalid or already used")).toBeInTheDocument();
    expect(screen.getByLabelText("Invite token")).toBeInTheDocument();
  });
});
