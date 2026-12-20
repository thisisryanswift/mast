import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import { authStatus, renderWithAuth, stubApi } from "@/test/utils";
import { LoginPage } from "./Login";

describe("LoginPage", () => {
  it("renders 'Sign in with <Provider>' links for configured OIDC providers", async () => {
    renderWithAuth(
      <LoginPage />,
      stubApi({
        authStatus: async () => authStatus(),
        oidcProviders: async () => ({ providers: [{ id: "kanidm", display_name: "Kanidm" }] }),
      }),
      "/login",
      "/login",
    );
    const link = await screen.findByRole("link", { name: /sign in with kanidm/i });
    expect(link).toHaveAttribute("href", "/api/v1/auth/oidc/login?provider=kanidm");
    expect(screen.getByRole("link", { name: /register/i })).toHaveAttribute("href", "/register");
  });

  it("hides OIDC buttons when providers cannot be loaded", async () => {
    renderWithAuth(
      <LoginPage />,
      stubApi({
        authStatus: async () => authStatus(),
        oidcProviders: async () => {
          throw new Error("404");
        },
      }),
      "/login",
      "/login",
    );
    await screen.findByRole("heading", { name: "Sign in" });
    expect(screen.queryByRole("link", { name: /sign in with/i })).not.toBeInTheDocument();
    expect(screen.getByText(/have an invite/i)).toBeInTheDocument();
  });
});
