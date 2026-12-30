import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { ApiProvider } from "./ApiContext";
import { AuthProvider } from "./AuthContext";
import { AppRoutes } from "@/App";
import { createApiClient } from "@/lib/api";
import { authStatus, user, vault } from "@/test/utils";

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

describe("mid-session 401 handling", () => {
  it("re-reads auth state and redirects to /login with a session-expired notice", async () => {
    let sessionAlive = true;
    const fetch = async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/auth/status")) {
        return json(200, sessionAlive ? authStatus({ authenticated: true, user: user() }) : authStatus());
      }
      if (url.endsWith("/auth/oidc/providers")) return json(200, { providers: [] });
      if (url.includes("/approvals")) return json(200, { approvals: [] });
      if (url.endsWith("/vaults")) {
        // The session cookie expires between the status check and the first data load.
        sessionAlive = false;
        return json(401, { error: { code: "unauthorized", message: "Session expired" } });
      }
      return json(200, { vaults: [vault()] });
    };
    const api = createApiClient({ fetch: fetch as typeof globalThis.fetch });

    render(
      <ApiProvider client={api}>
        <MemoryRouter initialEntries={["/vaults"]}>
          <AuthProvider>
            <AppRoutes />
          </AuthProvider>
        </MemoryRouter>
      </ApiProvider>,
    );

    expect(await screen.findByRole("heading", { name: "Sign in" }, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.getByText("Session expired")).toBeInTheDocument();
  });
});
