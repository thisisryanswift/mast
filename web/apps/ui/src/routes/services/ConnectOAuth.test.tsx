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
  configured_scopes_truncated: false,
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
  const [id, body] = vi.mocked(api.oauthStart).mock.calls[0]!;
  return [id, body] as const;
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
        configured_scopes_truncated: false,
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

describe("ConnectOAuthDialog keeps to the choice on screen", () => {
  it.each([
    ["its checkbox", () => userEvent.click(box("agentic"))],
    ["Select non-sensitive", () => userEvent.click(screen.getByRole("button", { name: "Select non-sensitive" }))],
    ["Clear", () => userEvent.click(screen.getByRole("button", { name: "Clear" }))],
  ])("removes a typed sensitive scope with %s", async (_, removeIt) => {
    const { api } = setup();
    await custom();
    await screen.findByRole("list", { name: "Scopes" });
    const extra = screen.getByLabelText("Additional scopes");
    await userEvent.type(extra, "agentic offline_access");
    expect(box("agentic")).toBeChecked();
    expect(box("agentic")).toBeEnabled();
    await removeIt();
    expect(box("agentic")).not.toBeChecked();
    expect(extra).toHaveValue("offline_access");
    const sent = (await start(api))[1].scopes;
    expect(sent).toContain("offline_access");
    expect(sent).not.toContain("agentic");
  });

  it("leaves nothing to start after clearing typed duplicates", async () => {
    setup();
    await custom();
    await screen.findByRole("list", { name: "Scopes" });
    await userEvent.type(screen.getByLabelText("Additional scopes"), "agentic");
    await userEvent.click(screen.getByRole("button", { name: "Clear" }));
    expect(startButton()).toBeDisabled();
  });

  it("drops sensitive scopes, checked or typed, when Custom is chosen again", async () => {
    const { api } = setup();
    await custom();
    await screen.findByRole("list", { name: "Scopes" });
    await userEvent.click(box("mail.search"));
    await userEvent.click(box("cards:read"));
    await userEvent.type(screen.getByLabelText("Additional scopes"), "agentic extra.read");
    await userEvent.click(screen.getByRole("radio", { name: "Provider default" }));
    await userEvent.click(screen.getByRole("radio", { name: "Custom scopes" }));
    expect(screen.getByText("Requesting 1 of 4 scopes + 1 added · 2 sensitive excluded")).toBeInTheDocument();
    expect((await start(api))[1].scopes).toEqual(["mail.read", "extra.read"]);
  });

  it("does not add the provider's scopes to a manual choice after a retry", async () => {
    const { api } = setup();
    vi.mocked(api.oauthMetadata).mockResolvedValueOnce({
      ...META,
      scopes_supported: [],
      sensitive_scopes: [],
      discovery_error: "OAuth discovery timed out",
    });
    await custom();
    await screen.findByRole("alert");
    await userEvent.type(screen.getByLabelText("Additional scopes"), "manual mail.read");
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    await screen.findByRole("list", { name: "Scopes" });
    expect(screen.getByText("Requesting 1 of 4 scopes + 1 added · 2 sensitive excluded")).toBeInTheDocument();
    expect((await start(api))[1].scopes).toEqual(["mail.read", "manual"]);
  });

  it("does not add the provider's scopes to what was typed before they arrived", async () => {
    let answer!: (m: OAuthMetadataResponse) => void;
    const { api } = setup({ oauthMetadata: () => new Promise((resolve) => (answer = resolve)) });
    await custom();
    await userEvent.type(screen.getByLabelText("Additional scopes"), "manual");
    await act(async () => answer(META));
    expect(box("mail.read")).not.toBeChecked();
    expect((await start(api))[1].scopes).toEqual(["manual"]);
  });

  it("freezes the choice while starting, and unfreezes it after an error", async () => {
    let fail!: (e: Error) => void;
    const { api } = setup({ oauthStart: () => new Promise((_, reject) => (fail = reject)) });
    await custom();
    await screen.findByRole("list", { name: "Scopes" });
    await userEvent.click(box("agentic"));
    await userEvent.click(startButton());

    const controls = () => [
      ...screen.getAllByRole("tab"),
      ...screen.getAllByRole("radio"),
      ...screen.getAllByRole("checkbox"),
      screen.getByRole("searchbox"),
      screen.getByLabelText("Additional scopes"),
      ...["Select all", "Select non-sensitive", "Clear"].map((name) => screen.getByRole("button", { name })),
      screen.getByRole("button", { name: /scope selection/i }),
    ];
    for (const control of controls()) expect(control).toBeDisabled();
    await userEvent.click(box("agentic"));
    await userEvent.click(screen.getByRole("tab", { name: /paste redirect/i }));
    expect(box("agentic")).toBeChecked();
    expect(screen.getByText("Requesting 3 of 4 scopes · 1 sensitive included · 1 sensitive excluded")).toBeInTheDocument();
    expect(vi.mocked(api.oauthStart).mock.calls[0]![1].scopes).toContain("agentic");
    expect(screen.getByRole("button", { name: "Close" })).toBeEnabled();

    await act(async () => fail(new Error("Registration failed")));
    expect(screen.getByRole("alert")).toHaveTextContent("Registration failed");
    for (const control of controls()) expect(control).toBeEnabled();
    await userEvent.click(box("agentic"));
    expect(box("agentic")).not.toBeChecked();
  });

  it("drops an earlier sensitive choice when the provider's answer comes after choosing Custom again", async () => {
    let answer!: (m: OAuthMetadataResponse) => void;
    const { api } = setup({ oauthMetadata: () => new Promise((resolve) => (answer = resolve)) });
    await custom();
    const typeExtra = (text: string) => userEvent.type(screen.getByLabelText("Additional scopes"), text);
    await typeExtra("agentic manual");
    await userEvent.click(screen.getByRole("radio", { name: "Provider default" }));
    await userEvent.click(screen.getByRole("radio", { name: "Custom scopes" }));
    // Chosen after entering Custom again, so it stays.
    await typeExtra(" cards:read");
    await act(async () => answer(META));
    expect(box("agentic")).not.toBeChecked();
    expect(box("cards:read")).toBeChecked();
    expect(screen.getByLabelText("Additional scopes")).toHaveValue("manual cards:read");
    expect((await start(api))[1].scopes).toEqual(["cards:read", "manual"]);
  });

  it("keeps a sensitive scope typed again after choosing Custom again, also across a failed load", async () => {
    const { api } = setup();
    vi.mocked(api.oauthMetadata).mockResolvedValueOnce({
      ...META,
      scopes_supported: [],
      sensitive_scopes: [],
      discovery_error: "OAuth discovery timed out",
    });
    await custom();
    await screen.findByRole("alert");
    const extra = () => screen.getByLabelText("Additional scopes");
    await userEvent.type(extra(), "agentic cards:read");
    await userEvent.click(screen.getByRole("radio", { name: "Provider default" }));
    await userEvent.click(screen.getByRole("radio", { name: "Custom scopes" }));
    await userEvent.clear(extra());
    await userEvent.type(extra(), "agentic");
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    await screen.findByRole("list", { name: "Scopes" });
    expect((await start(api))[1].scopes).toEqual(["agentic"]);
  });

  it("warns instead of counting when configured scopes cannot all be shown", async () => {
    setup({ oauthMetadata: async () => ({ ...META, configured_scopes: ["mail.read"], configured_scopes_truncated: true }) });
    await toggleSection();
    expect(await screen.findByRole("alert")).toHaveTextContent(/some configured scopes are not shown/i);
    expect(screen.getByRole("status")).toHaveTextContent(
      "Requesting every scope configured on this OAuth client, including some that cannot be shown",
    );
  });

  it("does not take an unreadable configuration for none at all", async () => {
    setup({ oauthMetadata: async () => ({ ...META, configured_scopes_truncated: true }) });
    await custom();
    await screen.findByRole("list", { name: "Scopes" });
    expect(screen.getByRole("radio", { name: "Provider default" })).toHaveAccessibleDescription(
      "Requests the scopes configured on this OAuth client, which cannot be shown.",
    );
    for (const checkbox of screen.getAllByRole("checkbox")) expect(checkbox).not.toBeChecked();
    expect(startButton()).toBeDisabled();
  });
});

describe("ConnectOAuthDialog when the Service changes meanwhile", () => {
  const conflict = () => new ApiError(409, "conflict", "Service endpoint changed; retry");

  it.each(["Provider default", "Custom scopes"])("blocks %s until the Service is reloaded", async (mode) => {
    let fail!: (e: Error) => void;
    const moved = service({ upstream_url: "https://moved.example.com/mcp" });
    const { api } = setup({ getService: async () => ({ service: moved }) });
    vi.mocked(api.oauthMetadata).mockImplementationOnce(() => new Promise((_, reject) => (fail = reject)));
    await custom();
    await userEvent.type(screen.getByLabelText("Additional scopes"), "for.the.old.one");
    await userEvent.click(screen.getByRole("radio", { name: mode }));

    await act(async () => fail(conflict()));
    expect(screen.getByRole("alert")).toHaveTextContent("Service endpoint changed; retry");
    expect(startButton()).toBeDisabled();
    expect(screen.getByRole("radio", { name: mode })).toBeDisabled();
    await userEvent.click(startButton());

    // A reload that fails for another reason does not lift it.
    vi.mocked(api.oauthMetadata).mockRejectedValueOnce(new ApiError(423, "vault_locked", "Vault is locked"));
    await userEvent.click(screen.getByRole("button", { name: "Reload Service" }));
    expect(await screen.findByText(/Vault is locked/)).toBeInTheDocument();
    expect(startButton()).toBeDisabled();
    expect(api.oauthStart).not.toHaveBeenCalled();

    await userEvent.click(screen.getByRole("button", { name: "Reload Service" }));
    expect(await screen.findByText("https://moved.example.com/mcp")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(startButton()).toBeEnabled();
    const [, body] = await start(api);
    expect(body.scopes).toEqual(mode === "Custom scopes" ? ["mail.read", "mail.search"] : undefined);
  });
});

describe("ConnectOAuthDialog limits", () => {
  const withScopes = async (scopes: string[]) => {
    setup({ oauthMetadata: async () => ({ ...META, scopes_supported: scopes, sensitive_scopes: [] }) });
    await custom();
    await screen.findByRole("list", { name: "Scopes" });
    return screen.getByLabelText("Additional scopes");
  };

  it("allows 256 different scopes and no more", async () => {
    const extra = await withScopes(Array.from({ length: 256 }, (_, i) => `s${i}`));
    expect(startButton()).toBeEnabled();
    // Already chosen, so it does not count twice.
    await userEvent.type(extra, "s0");
    expect(startButton()).toBeEnabled();
    await userEvent.type(extra, " x");
    expect(screen.getByText("Choose at most 256 scopes. 257 are chosen.")).toBeInTheDocument();
    expect(startButton()).toBeDisabled();
  });

  it("allows 8192 characters, spaces between scopes included, and no more", async () => {
    // 31 of 255 characters with a space each leave exactly 256 for the last one.
    const extra = await withScopes(Array.from({ length: 31 }, (_, i) => String(i).padStart(255, "0")));
    await userEvent.click(extra);
    await userEvent.paste("z".repeat(256));
    expect(startButton()).toBeEnabled();
    await userEvent.clear(extra);
    await userEvent.paste(`${"z".repeat(254)} y`);
    expect(startButton()).toBeEnabled();
    await userEvent.clear(extra);
    await userEvent.paste(`${"z".repeat(255)} y`);
    expect(screen.getByText("The chosen scopes are too long together: 8193 of 8192 characters.")).toBeInTheDocument();
    expect(startButton()).toBeDisabled();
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

describe("ConnectOAuthDialog refusals", () => {
  it("shows why a disabled Service cannot be connected, and lets the User try again", async () => {
    setup({
      oauthStart: async () => {
        throw new ApiError(403, "forbidden", "Service does not accept OAuth");
      },
    });
    await userEvent.click(startButton());
    expect(await screen.findByRole("alert")).toHaveTextContent("Service does not accept OAuth");
    expect(startButton()).toBeEnabled();
  });

  it("keeps a pasted redirect URL that the server refuses", async () => {
    const { api } = setup({
      oauthPasteRedirect: async () => {
        throw new ApiError(409, "conflict", "This enrollment has expired");
      },
    });
    await start(api);
    const url = "http://127.0.0.1:0/callback?code=c&state=st";
    await userEvent.type(screen.getByLabelText("Pasted redirect URL"), url);
    await userEvent.click(screen.getByRole("button", { name: "Complete connection" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("This enrollment has expired");
    expect(screen.getByLabelText("Pasted redirect URL")).toHaveValue(url);
  });
});
