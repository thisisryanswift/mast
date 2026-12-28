import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ApiProvider } from "@/app/ApiContext";
import { ApiError, type ApiClient } from "@/lib/api";
import type { OAuthMetadataResponse, ServiceDto } from "@/lib/types";
import { renderWithApi, service, stubApi } from "@/test/utils";
import { ConnectOAuthDialog } from "./ConnectOAuth";

const META: OAuthMetadataResponse = {
  scopes_supported: ["mail.read", "mail.search", "cards:read", "agentic"],
  configured_scopes: [],
  sensitive_scopes: ["cards:read", "agentic"],
};
const FLOW = {
  state: "st",
  authorize_url: "https://auth.example.com/authorize?state=st",
  redirect_uri: "http://127.0.0.1:0/callback",
  callback_mode: "paste_redirect",
  expires_at: 0,
};

let open: ReturnType<typeof vi.spyOn>;
beforeEach(() => {
  open = vi.spyOn(window, "open").mockReturnValue(null);
});
afterEach(() => {
  open.mockRestore();
});

function setup(over: Parameters<typeof stubApi>[0] = {}, svc: ServiceDto = service()) {
  const api = stubApi({ oauthMetadata: async () => META, oauthStart: async () => FLOW, ...over });
  const dialog = (s: ServiceDto | null) => <ConnectOAuthDialog service={s} onClose={() => {}} onConnected={() => {}} />;
  const view = renderWithApi(dialog(svc), api);
  const show = (s: ServiceDto | null) =>
    view.rerender(
      <ApiProvider client={api}>
        <MemoryRouter>{dialog(s)}</MemoryRouter>
      </ApiProvider>,
    );
  return { api, show };
}

const toggleSection = () => userEvent.click(screen.getByRole("button", { name: /scope selection/i }));
const custom = async () => {
  await toggleSection();
  await userEvent.click(screen.getByRole("radio", { name: "Custom scopes" }));
};
const box = (scope: string) => screen.getByRole("checkbox", { name: new RegExp(`^${scope}`) });
const startButton = () => screen.getByRole("button", { name: /start authorization/i });
/** Starts in paste mode, which jsdom can follow, and returns the request body. */
const start = async (api: ApiClient) => {
  await userEvent.click(screen.getByRole("tab", { name: /paste redirect/i }));
  await userEvent.click(startButton());
  await screen.findByLabelText("Pasted redirect URL");
  return vi.mocked(api.oauthStart).mock.calls[0]!;
};

describe("ConnectOAuthDialog scopes", () => {
  it("names no scopes and contacts no provider unless asked to", async () => {
    const { api } = setup();
    expect(screen.getByRole("button", { name: /scope selection/i })).toHaveAttribute("aria-expanded", "false");
    expect(screen.getByText("Requesting the provider’s default scopes")).toBeInTheDocument();
    expect(await start(api)).toEqual(["01SVC", { callback_mode: "paste_redirect" }]);
    expect(api.oauthMetadata).not.toHaveBeenCalled();
  });

  it("still omits scopes after looking at the section in default mode", async () => {
    const { api } = setup();
    await custom();
    await screen.findByRole("list", { name: "Scopes" });
    await userEvent.click(screen.getByRole("radio", { name: "Provider default" }));
    expect(await start(api)).toEqual(["01SVC", { callback_mode: "paste_redirect" }]);
  });

  it("starts custom scopes without the sensitive ones", async () => {
    const { api } = setup();
    await custom();
    await screen.findByRole("list", { name: "Scopes" });
    expect(box("mail.read")).toBeChecked();
    expect(box("cards:read")).not.toBeChecked();
    expect(screen.getByRole("checkbox", { name: "agentic Sensitive" })).not.toBeChecked();
    expect(screen.getByText("Requesting 2 of 4 scopes · 2 sensitive excluded")).toBeInTheDocument();

    await userEvent.click(box("cards:read"));
    expect(screen.getByText("Requesting 3 of 4 scopes · 1 sensitive included · 1 sensitive excluded")).toBeInTheDocument();
    expect(await start(api)).toEqual([
      "01SVC",
      { callback_mode: "paste_redirect", scopes: ["mail.read", "mail.search", "cards:read"] },
    ]);
  });

  it("never sends an empty choice", async () => {
    const { api } = setup();
    await custom();
    await userEvent.click(await screen.findByRole("button", { name: "Clear" }));
    expect(startButton()).toBeDisabled();
    expect(screen.getByText(/choose at least one scope/i)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Select all" }));
    expect(screen.getByText("Requesting 4 of 4 scopes · 2 sensitive included")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Select non-sensitive" }));
    expect(box("agentic")).not.toBeChecked();
    expect(startButton()).toBeEnabled();
    expect(api.oauthStart).not.toHaveBeenCalled();
  });

  it("changes only the scopes a search shows", async () => {
    setup();
    await custom();
    await userEvent.type(await screen.findByRole("searchbox", { name: "Search scopes" }), "MAIL");
    expect(screen.getAllByRole("checkbox")).toHaveLength(2);
    await userEvent.click(screen.getByRole("button", { name: "Select all" }));
    await userEvent.clear(screen.getByRole("searchbox"));
    expect(box("cards:read")).not.toBeChecked();
    expect(box("agentic")).not.toBeChecked();
  });

  it("adds scopes the provider does not list, and refuses invalid ones", async () => {
    const { api } = setup();
    await custom();
    await screen.findByRole("list", { name: "Scopes" });
    const extra = screen.getByLabelText("Additional scopes");
    await userEvent.type(extra, 'offline_access, a"b');
    expect(screen.getByText('Not a valid scope: a"b')).toBeInTheDocument();
    expect(startButton()).toBeDisabled();
    await userEvent.clear(extra);
    // `agentic` is listed, so typing it checks it instead of adding it twice.
    await userEvent.type(extra, "offline_access,agentic  offline_access");
    expect(box("agentic")).toBeChecked();
    expect(
      screen.getByText("Requesting 3 of 4 scopes + 1 added · 1 sensitive included · 1 sensitive excluded"),
    ).toBeInTheDocument();
    expect((await start(api))[1].scopes).toEqual(["mail.read", "mail.search", "agentic", "offline_access"]);
  });

  it("accepts scopes by hand when discovery fails", async () => {
    const { api } = setup({
      oauthMetadata: async () => ({
        scopes_supported: [],
        configured_scopes: [],
        sensitive_scopes: [],
        discovery_error: "OAuth discovery timed out",
      }),
    });
    await custom();
    expect(await screen.findByRole("alert")).toHaveTextContent(/OAuth discovery timed out/);
    expect(startButton()).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Additional scopes"), "mail.read");
    expect(screen.getByText("Requesting 1 scope")).toBeInTheDocument();
    expect((await start(api))[1].scopes).toEqual(["mail.read"]);
  });

  it("retries a failed metadata request", async () => {
    const { api } = setup();
    vi.mocked(api.oauthMetadata).mockRejectedValueOnce(new ApiError(423, "vault_locked", "Vault is locked"));
    await custom();
    expect(await screen.findByRole("alert")).toHaveTextContent(/Vault is locked/);
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("list", { name: "Scopes" })).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("starts from a static client's own scopes", async () => {
    const { api } = setup({
      oauthMetadata: async () => ({ ...META, configured_scopes: ["mail.read", "cards:read", "legacy"] }),
    });
    await toggleSection();
    expect(await screen.findByText("Requesting the 3 scopes configured on this OAuth client")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("radio", { name: "Custom scopes" }));
    // Sensitive and unclassified scopes need an explicit choice, configured or not.
    expect(box("mail.read")).toBeChecked();
    for (const scope of ["mail.search", "cards:read", "legacy"]) expect(box(scope)).not.toBeChecked();
    expect((await start(api))[1].scopes).toEqual(["mail.read"]);
  });
});

describe("ConnectOAuthDialog across Services", () => {
  it("drops a late answer and the choice made for another Service", async () => {
    const answers = new Map<string, (m: OAuthMetadataResponse) => void>();
    const signals = new Map<string, AbortSignal>();
    const { show } = setup({
      oauthMetadata: ((id: string, signal: AbortSignal) => {
        signals.set(id, signal);
        return new Promise<OAuthMetadataResponse>((resolve) => answers.set(id, resolve));
      }) as never,
    });
    await custom();
    expect(startButton()).toBeDisabled();

    show(service({ id: "other", display_name: "Other" }));
    expect(signals.get("01SVC")!.aborted).toBe(true);
    expect(screen.getByRole("button", { name: /scope selection/i })).toHaveAttribute("aria-expanded", "false");
    await custom();
    await act(async () => answers.get("01SVC")!(META));
    expect(screen.queryByText("mail.read")).not.toBeInTheDocument();
    await act(async () => answers.get("other")!({ ...META, scopes_supported: ["other.read"], sensitive_scopes: [] }));
    expect(within(screen.getByRole("list", { name: "Scopes" })).getAllByRole("listitem")).toHaveLength(1);

    show(null);
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("does not open the provider after the dialog was closed", async () => {
    let answer!: (flow: typeof FLOW) => void;
    const { api, show } = setup({ oauthStart: () => new Promise((resolve) => (answer = resolve)) });
    await userEvent.click(screen.getByRole("tab", { name: /paste redirect/i }));
    await userEvent.click(startButton());
    await waitFor(() => expect(api.oauthStart).toHaveBeenCalled());
    show(null);
    await act(async () => answer(FLOW));
    expect(open).not.toHaveBeenCalled();
    show(service());
    expect(startButton()).toBeEnabled();
  });
});
