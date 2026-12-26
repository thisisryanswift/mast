import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { createApiClient } from "@/lib/api";
import { authStatus, renderWithApi, renderWithAuth, stubApi, user } from "@/test/utils";
import { AppShell } from "../AppShell";
import { ChangePasswordDialog } from "./ChangePasswordDialog";

const OLD = "old-password-123";
const NEXT = "new-password-456";

async function fill(current: string, next: string, confirm: string) {
  if (current) await userEvent.type(screen.getByLabelText("Current password"), current);
  await userEvent.type(screen.getByLabelText("New password"), next);
  await userEvent.type(screen.getByLabelText("Confirm new password"), confirm);
  await userEvent.click(screen.getByRole("button", { name: "Change password" }));
}

const respond = (status: number, body: unknown) =>
  vi.fn(async (_url: RequestInfo | URL, _init?: RequestInit) => new Response(JSON.stringify(body), { status }));

describe("ChangePasswordDialog", () => {
  it.each([
    ["a missing current password", "", NEXT, NEXT, /enter your current password/i],
    ["a short new password", OLD, "short", "short", /at least 12 characters\.$/i],
    ["a mismatched confirmation", OLD, NEXT, `${NEXT}x`, /do not match/i],
  ])("rejects %s without calling the server", async (_case, current, next, confirm, message) => {
    const api = stubApi({ changePassword: async () => ({ changed: true }) });
    renderWithApi(<ChangePasswordDialog open onClose={() => {}} />, api);
    await fill(current, next, confirm);
    expect(screen.getByRole("alert")).toHaveTextContent(message);
    expect(api.changePassword).not.toHaveBeenCalled();
  });

  it("posts to /auth/change-password and confirms", async () => {
    const fetch = respond(200, { changed: true });
    renderWithApi(<ChangePasswordDialog open onClose={() => {}} />, createApiClient({ fetch }));
    expect(screen.getByRole("dialog")).toHaveAccessibleDescription(/other active sessions are signed out.*re-sealed/i);
    await fill(OLD, NEXT, NEXT);

    expect(await screen.findByText("Password changed")).toBeVisible();
    const [url, init] = fetch.mock.calls[0]!;
    expect(url).toBe("/api/v1/auth/change-password");
    expect(init!.method).toBe("POST");
    expect(JSON.parse(init!.body as string)).toEqual({ current_password: OLD, new_password: NEXT });
    expect(screen.queryByLabelText("Current password")).not.toBeInTheDocument();
  });

  it("shows a 403 wrong-password refusal inline and keeps the form open", async () => {
    const onUnauthorized = vi.fn();
    const fetch = respond(403, { error: { code: "forbidden", message: "Invalid password" } });
    renderWithApi(<ChangePasswordDialog open onClose={() => {}} />, createApiClient({ fetch, onUnauthorized }));
    await fill("wrong-password", NEXT, NEXT);
    expect(await screen.findByRole("alert")).toHaveTextContent("Invalid password");
    expect(screen.getByLabelText("New password")).toHaveValue(NEXT);
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it("triggers session reset on 401 expired session", async () => {
    const onUnauthorized = vi.fn();
    const fetch = respond(401, { error: { code: "unauthorized", message: "Authentication required" } });
    renderWithApi(<ChangePasswordDialog open onClose={() => {}} />, createApiClient({ fetch, onUnauthorized }));
    await fill(OLD, NEXT, NEXT);
    expect(await screen.findByRole("alert")).toHaveTextContent("Authentication required");
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it("opens from the top bar, beside Passkeys", async () => {
    const api = stubApi({
      authStatus: async () => authStatus({ authenticated: true, user: user() }),
      listApprovals: async () => ({ approvals: [] }),
      approvalsStreamUrl: () => "/api/v1/approvals/stream",
    });
    renderWithAuth(<AppShell />, api, "/", "/");
    expect(await screen.findByRole("button", { name: "Manage Passkeys" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Change Password" }));
    expect(screen.getByRole("dialog", { name: "Change Password" })).toBeInTheDocument();
  });
});
