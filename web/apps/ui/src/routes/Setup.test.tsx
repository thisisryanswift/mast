import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ApiError } from "@/lib/api";
import type { AuthStatusDto, SetupRequest } from "@/lib/types";
import { authStatus, renderWithAuth, stubApi, user, vault } from "@/test/utils";
import { SetupPage } from "./Setup";

const PASSWORD = "correct horse battery";

/** An uninitialized server that knows the new Admin once `setup` succeeded. */
function setupApi(over: Partial<AuthStatusDto>, refusal?: ApiError) {
  let done = false;
  return stubApi({
    authStatus: async () =>
      done ? authStatus({ authenticated: true, user: user() }) : authStatus({ initialized: false, ...over }),
    setup: async (_b: SetupRequest) => {
      if (refusal) throw refusal;
      done = true;
      return { user: user(), default_vault: vault() };
    },
  });
}

const render = (api: ReturnType<typeof setupApi>) => renderWithAuth(<SetupPage />, api, "/setup", "/setup");

async function fillAccount() {
  await userEvent.type(await screen.findByLabelText("Username"), "admin");
  await userEvent.type(screen.getByLabelText("Password"), PASSWORD);
  await userEvent.type(screen.getByLabelText("Confirm password"), PASSWORD);
}
const submit = () => userEvent.click(screen.getByRole("button", { name: "Initialize MAST" }));

describe("SetupPage", () => {
  it.each([{}, { setup_token_required: false }])("asks for no setup token unless it is required: %o", async (over) => {
    const api = setupApi(over);
    render(api);
    await fillAccount();
    expect(screen.queryByLabelText("Setup token")).not.toBeInTheDocument();
    await submit();

    expect(await screen.findByLabelText("location")).toHaveTextContent("/approvals");
    expect(api.setup).toHaveBeenCalledWith({
      username: "admin",
      display_name: "admin",
      email: undefined,
      password: PASSWORD,
    });
  });

  it("asks for a required setup token first, and sends it without the whitespace of a paste", async () => {
    const api = setupApi({ setup_token_required: true });
    render(api);
    const token = await screen.findByLabelText("Setup token");
    expect(token).toHaveFocus();
    // Tall enough to tap on a phone.
    expect(token).toHaveClass("min-h-11");
    expect(token).toHaveAttribute("type", "password");
    await fillAccount();
    await submit();
    expect(screen.getByText("Enter the setup token this server was started with.")).toBeInTheDocument();
    expect(token).toHaveAttribute("aria-invalid", "true");
    expect(api.setup).not.toHaveBeenCalled();

    await userEvent.type(token, " setup-token ");
    expect(token).not.toHaveAttribute("aria-invalid");
    await submit();
    expect(await screen.findByLabelText("location")).toHaveTextContent("/approvals");
    expect(api.setup).toHaveBeenCalledWith(expect.objectContaining({ username: "admin", setup_token: "setup-token" }));
  });

  it("reports a refused setup token and keeps what was entered, with the token masked", async () => {
    const refusal = new ApiError(403, "forbidden", "A valid setup token is required");
    render(setupApi({ setup_token_required: true }, refusal));
    await userEvent.type(await screen.findByLabelText("Setup token"), "wrong");
    await fillAccount();
    await submit();
    expect(await screen.findByText("A valid setup token is required")).toBeInTheDocument();
    const token = screen.getByLabelText("Setup token");
    expect(token).toHaveValue("wrong");
    expect(token).toHaveAttribute("type", "password");
    expect(screen.getByLabelText("Username")).toHaveValue("admin");
    // That button is about the account password only.
    await userEvent.click(screen.getByRole("button", { name: "Show passwords" }));
    expect(screen.getByLabelText("Password")).toHaveAttribute("type", "text");
    expect(token).toHaveAttribute("type", "password");
  });
});
