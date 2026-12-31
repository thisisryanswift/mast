import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { createApiClient } from "@/lib/api";
import { renderWithApi, stubApi, user } from "@/test/utils";
import { AccountPage } from "./AccountPage";

const OLD = "old-password-123";
const NEXT = "new-password-456";

function meResponse() {
  return {
    user: user({ username: "alice" }),
    passkeys: [],
    mfa: { totp_enabled: false, recovery_codes_remaining: 0, require_strong_auth: false },
    step_up_valid_until: Date.now() + 60_000,
  };
}

async function openAndFill(current: string, next: string, confirm: string) {
  await userEvent.click(await screen.findByRole("button", { name: /change password/i }));
  if (current) await userEvent.type(screen.getByLabelText("Current password"), current);
  await userEvent.type(screen.getByLabelText("New password"), next);
  await userEvent.type(screen.getByLabelText("Confirm new password"), confirm);
  await userEvent.click(screen.getByRole("button", { name: "Change password" }));
}

describe("PasswordRow", () => {
  it.each([
    ["a missing current password", "", NEXT, NEXT, /enter your current password/i],
    ["a short new password", OLD, "short", "short", /at least 12 characters\.$/i],
    ["a mismatched confirmation", OLD, NEXT, `${NEXT}x`, /do not match/i],
  ])("rejects %s without calling the server and clears errors on edit", async (_case, current, next, confirm, message) => {
    const api = stubApi({
      me: async () => meResponse(),
      changePassword: async () => ({ changed: true }),
    });
    renderWithApi(<AccountPage />, api, "/account");
    await openAndFill(current, next, confirm);
    expect(screen.getByRole("alert")).toHaveTextContent(message);
    expect(api.changePassword).not.toHaveBeenCalled();

    // Typing clears the stale error immediately.
    await userEvent.type(screen.getByLabelText("Current password"), "x");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("supports password reveal toggle, Cancel focus restoration, and posts to /auth/change-password", async () => {
    const fetch = vi.fn(async (url: RequestInfo | URL, _init?: RequestInit) => {
      if (String(url).endsWith("/auth/me")) {
        return new Response(JSON.stringify(meResponse()), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ changed: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });
    renderWithApi(<AccountPage />, createApiClient({ fetch }), "/account");

    // Open and test Cancel restoring focus.
    const trigger = await screen.findByRole("button", { name: /change password/i });
    await userEvent.click(trigger);
    expect(screen.getByLabelText("Current password")).toHaveAttribute("type", "password");
    await userEvent.click(screen.getByRole("button", { name: /show passwords/i }));
    expect(screen.getByLabelText("Current password")).toHaveAttribute("type", "text");
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("button", { name: /change password/i })).toHaveFocus();

    // Submit a valid password change.
    await openAndFill(OLD, NEXT, NEXT);
    expect(await screen.findByRole("status")).toHaveTextContent(/password changed/i);
    const changeCall = fetch.mock.calls.find(([u]) => String(u).endsWith("/auth/change-password"));
    expect(changeCall).toBeDefined();
    expect(changeCall![1]!.method).toBe("POST");
    expect(JSON.parse(changeCall![1]!.body as string)).toEqual({ current_password: OLD, new_password: NEXT });
    expect(screen.queryByLabelText("Current password")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /change password/i })).toHaveFocus();
  });

  it("shows a 403 wrong-password refusal inline with OIDC guidance and keeps the form open", async () => {
    const onUnauthorized = vi.fn();
    const fetch = vi.fn(async (url: RequestInfo | URL) => {
      if (String(url).endsWith("/auth/me")) {
        return new Response(JSON.stringify(meResponse()), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ error: { code: "forbidden", message: "Invalid password" } }), {
        status: 403,
        headers: { "Content-Type": "application/json" },
      });
    });
    renderWithApi(<AccountPage />, createApiClient({ fetch, onUnauthorized }), "/account");
    await openAndFill("wrong-password", NEXT, NEXT);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(/invalid password/i);
    expect(alert).toHaveTextContent(/oidc sso/i);
    expect(screen.getByLabelText("New password")).toHaveValue(NEXT);
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it("triggers session reset on 401 expired session", async () => {
    const onUnauthorized = vi.fn();
    const fetch = vi.fn(async (url: RequestInfo | URL) => {
      if (String(url).endsWith("/auth/me")) {
        return new Response(JSON.stringify(meResponse()), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ error: { code: "unauthorized", message: "Authentication required" } }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      });
    });
    renderWithApi(<AccountPage />, createApiClient({ fetch, onUnauthorized }), "/account");
    await openAndFill(OLD, NEXT, NEXT);
    expect(await screen.findByRole("alert")).toHaveTextContent("Authentication required");
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });
});
