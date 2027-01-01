import { describe, expect, it, vi } from "vitest";
import { Link, Route, Routes, useLocation } from "react-router-dom";
import { act, cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { deferred, editImpact, renderWithApi, service, stubApi, vault } from "@/test/utils";
import { ApiError, createApiClient, type ApiClient } from "@/lib/api";
import { emitVaultsChanged } from "@/lib/events";
import type { ErrorCode, PatchServiceRequest, ServiceDto, ServiceEditPreviewResponse, VaultDto } from "@/lib/types";
import { EditServicePane } from "./ServiceDialogs";
import { AllServicesPage, ServicesPage } from "./ServicesPage";

const proxySvc = service({
  id: "http1",
  slug: "openai",
  display_name: "OpenAI",
  service_kind: "http_upstream",
  upstream_url: "https://api.openai.com",
  mcp_transport: null,
  auth_mode: "static_bearer",
  discovered_tools: [],
});
const sshSvc = service({ id: "ssh1", slug: "prod", display_name: "Prod SSH", service_kind: "ssh_target", auth_mode: "ssh_ca", upstream_url: null, mcp_transport: null });

async function conflict() {
  throw new ApiError(409, "conflict", "the Service changed since this edit was reviewed; review it again");
}

function renderPage(services: ServiceDto[], extra: Parameters<typeof stubApi>[0] = {}): ApiClient {
  const api = stubApi({
    listVaults: async () => ({ vaults: [vault()] }),
    listServices: async () => ({ services }),
    previewServiceEdit: async () => editImpact(),
    ...extra,
  });
  renderWithApi(
    <Routes>
      <Route path="/vaults/:slug/services" element={<ServicesPage />} />
    </Routes>,
    api,
    "/vaults/personal/services",
  );
  return api;
}

describe("ServicesPage — Slice 3 kinds", () => {
  it("shows the /proxy URL for HTTP upstreams, and no MCP tool controls", async () => {
    renderPage([proxySvc]);
    const card = await screen.findByRole("generic", { name: "Service OpenAI" });
    expect(within(card).getByLabelText("Agent endpoint")).toHaveTextContent("/proxy/personal/openai/<path>");
    expect(within(card).queryByRole("button", { name: /sync tools/i })).not.toBeInTheDocument();
    expect(within(card).getByText("HTTP proxy")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /download mitm ca cert/i })).not.toBeInTheDocument();
  });

  it("reveals the SSH CA public key on demand", async () => {
    const api = renderPage([sshSvc], {
      getSshCaPublicKey: async () => ({ service_id: "ssh1", ca_public_key: "ssh-ed25519 AAAA mast" }),
    });
    const card = await screen.findByRole("generic", { name: "Service Prod SSH" });
    await userEvent.click(within(card).getByRole("button", { name: /show ca public key/i }));
    expect(await within(card).findByLabelText("SSH CA public key")).toHaveTextContent("ssh-ed25519 AAAA mast");
    expect(api.getSshCaPublicKey).toHaveBeenCalledWith("ssh1");
  });
});

describe("ServicesPage — management", () => {
  it("rotates a static credential via PUT /credential", async () => {
    const api = renderPage([proxySvc], {
      rotateCredential: async () => ({ service: { ...proxySvc, has_credential: true } }),
    });
    const card = await screen.findByRole("generic", { name: "Service OpenAI" });
    await userEvent.click(within(card).getByRole("button", { name: /rotate credential/i }));
    const dialog = await screen.findByRole("dialog", { name: /rotate credential/i });
    await userEvent.type(within(dialog).getByLabelText("New Bearer token"), "sk-new");
    await userEvent.click(within(dialog).getByRole("button", { name: /rotate credential/i }));

    expect(api.rotateCredential).toHaveBeenCalledWith(
      "http1",
      { static_secret: { value: "sk-new" }, expected_service_revision: "s1" },
      expect.any(AbortSignal),
    );
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("regenerates an SSH CA only after explicit acknowledgement, and shows the old key nowhere afterwards", async () => {
    let current = "ssh-ed25519 OLDKEY";
    const api = renderPage([sshSvc], {
      getSshCaPublicKey: async () => ({ service_id: "ssh1", ca_public_key: current }),
      rotateCredential: async () => {
        current = "ssh-ed25519 NEWKEY";
        return { service: { ...sshSvc }, ssh_ca_public_key: current };
      },
    });
    const card = within(await screen.findByRole("generic", { name: "Service Prod SSH" }));
    await userEvent.click(card.getByRole("button", { name: /show ca public key/i }));
    expect(await card.findByLabelText("SSH CA public key")).toHaveTextContent("OLDKEY");

    await userEvent.click(card.getByRole("button", { name: /regenerate ca/i }));
    const dialog = within(await screen.findByRole("dialog", { name: /regenerate ssh ca/i }));
    const go = dialog.getByRole("button", { name: /regenerate ca/i });
    expect(go).toBeDisabled();
    await userEvent.click(dialog.getByRole("checkbox"));
    await userEvent.click(go);
    expect(api.rotateCredential).toHaveBeenCalledWith(
      "ssh1",
      { generate_ssh_ca: true, expected_service_revision: "s1" },
      expect.any(AbortSignal),
    );
    const shown = within(await screen.findByRole("dialog", { name: "New SSH CA generated" }));
    expect(shown.getByLabelText("SSH CA public key")).toHaveTextContent("NEWKEY");
    await userEvent.click(shown.getByRole("button", { name: "Done" }));

    expect(card.queryByLabelText("SSH CA public key")).not.toBeInTheDocument();
    await userEvent.click(card.getByRole("button", { name: /show ca public key/i }));
    expect(await card.findByLabelText("SSH CA public key")).toHaveTextContent("NEWKEY");
  });

  it("warns that changing upstream_url invalidates the Credential, and PATCHes only changed fields", async () => {
    const api = renderPage([proxySvc], {
      patchService: async () => ({ service: { ...proxySvc, upstream_url: "https://api.other.test" } }),
      previewServiceEdit: async () => editImpact({ invalidated_credential_kinds: ["static_secret"], hosts_widened: true }),
    });
    const card = await screen.findByRole("generic", { name: "Service OpenAI" });
    await userEvent.click(within(card).getByRole("button", { name: "Edit OpenAI" }));
    const dialog = await screen.findByRole("region", { name: "Edit OpenAI" });
    const url = within(dialog).getByLabelText("Upstream URL");
    await userEvent.clear(url);
    await userEvent.type(url, "https://api.other.test");
    expect(await within(dialog).findByText(/invalidates stored credentials/i)).toBeInTheDocument();
    expect(within(dialog).getByText(/rotate the credential after saving/i)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: /save changes/i }));

    expect(api.previewServiceEdit).toHaveBeenLastCalledWith("http1", {
      upstream_url: "https://api.other.test",
      expected_service_revision: "s1",
    });
    expect(api.patchService).toHaveBeenCalledWith("http1", {
      upstream_url: "https://api.other.test",
      expected_service_revision: "s1",
    }, expect.any(AbortSignal));
  });

  it("edits HTTP proxy allowed_hosts/path_prefix and OAuth client credentials from Edit Service", async () => {
    const todoistSvc = service({
      id: "td1",
      slug: "todoist",
      display_name: "Todoist",
      service_kind: "http_upstream",
      upstream_url: "https://api.todoist.com",
      mcp_transport: null,
      auth_mode: "oauth21",
      has_credential: false,
      allowed_hosts: ["api.todoist.com"],
      path_prefix: "/api/v1",
      discovered_tools: [],
    });
    const api = renderPage([todoistSvc], {
      patchService: async () => ({ service: { ...todoistSvc, allowed_hosts: ["api.todoist.com", "*.todoist.com"] } }),
    });
    const card = await screen.findByRole("generic", { name: "Service Todoist" });
    await userEvent.click(within(card).getByRole("button", { name: "Edit Todoist" }));
    const dialog = await screen.findByRole("region", { name: "Edit Todoist" });

    // OAuth client fields open automatically when not yet connected
    await userEvent.clear(within(dialog).getByLabelText(/allowed hosts/i));
    await userEvent.type(within(dialog).getByLabelText(/allowed hosts/i), "api.todoist.com, *.todoist.com");
    await userEvent.type(within(dialog).getByLabelText("Client ID"), "cid-123");
    await userEvent.type(within(dialog).getByLabelText(/client secret/i), "sec-456");
    await userEvent.type(within(dialog).getByLabelText("Scopes"), "data:read");
    await userEvent.type(within(dialog).getByLabelText(/authorize url/i), "https://app.todoist.com/oauth/authorize");
    await userEvent.type(within(dialog).getByLabelText(/token url/i), "https://api.todoist.com/oauth/access_token");
    await userEvent.click(within(dialog).getByRole("button", { name: /save changes/i }));

    expect(api.patchService).toHaveBeenCalledWith("td1", {
      expected_service_revision: "s1",
      proxy_config: { allowed_hosts: ["api.todoist.com", "*.todoist.com"] },
      oauth_client: {
        client_id: "cid-123",
        client_secret: "sec-456",
        scopes: ["data:read"],
        authorize_url: "https://app.todoist.com/oauth/authorize",
        token_url: "https://api.todoist.com/oauth/access_token",
      },
    }, expect.any(AbortSignal));
  });

  it("warns when replacing OAuth client or widening allowed_hosts on a connected Service", async () => {
    const connectedOAuth = service({
      id: "go1",
      slug: "google",
      display_name: "Google",
      service_kind: "http_upstream",
      upstream_url: "https://www.googleapis.com",
      mcp_transport: null,
      auth_mode: "oauth21",
      has_credential: true,
      allowed_hosts: ["www.googleapis.com"],
      discovered_tools: [],
    });
    renderPage([connectedOAuth], {
      previewServiceEdit: async (_id: string, edit: PatchServiceRequest) =>
        editImpact({
          invalidated_credential_kinds: edit.proxy_config?.allowed_hosts?.length === 2 ? ["oauth21_tokens"] : [],
        }),
    });
    const card = await screen.findByRole("generic", { name: "Service Google" });
    await userEvent.click(within(card).getByRole("button", { name: "Edit Google" }));
    const dialog = await screen.findByRole("region", { name: "Edit Google" });

    expect(within(dialog).queryByText(/invalidates stored credentials/i)).not.toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: /^advanced/i }));
    await userEvent.type(within(dialog).getByLabelText(/allowed hosts/i), ", gmail.googleapis.com");
    expect(await within(dialog).findByText(/invalidates stored credentials/i)).toBeInTheDocument();
    expect(within(dialog).getByText(/reconnect oauth 2\.1 after saving/i)).toBeInTheDocument();
  });

  it("blocks submit when OAuth fields are filled with blank Client ID or Basic auth lacks secret", async () => {
    const oauthSvc = service({
      id: "td2",
      slug: "todoist2",
      display_name: "Todoist 2",
      service_kind: "http_upstream",
      upstream_url: "https://api.todoist.com/",
      mcp_transport: null,
      auth_mode: "oauth21",
      has_credential: false,
      discovered_tools: [],
    });
    const api = renderPage([oauthSvc], {
      patchService: async () => ({ service: oauthSvc }),
    });
    const card = await screen.findByRole("generic", { name: "Service Todoist 2" });
    await userEvent.click(within(card).getByRole("button", { name: "Edit Todoist 2" }));
    const dialog = await screen.findByRole("region", { name: "Edit Todoist 2" });

    // Fill only client secret with blank Client ID -> must NOT silently close or drop
    await userEvent.type(within(dialog).getByLabelText(/client secret/i), "sec-only");
    await userEvent.click(within(dialog).getByRole("button", { name: /save changes/i }));
    expect(await within(dialog).findByText(/client id is required/i)).toBeInTheDocument();
    expect(api.patchService).not.toHaveBeenCalled();

    // Clear secret, fill Client ID, pick HTTP Basic -> must block without secret
    await userEvent.clear(within(dialog).getByLabelText(/client secret/i));
    await userEvent.type(within(dialog).getByLabelText("Client ID"), "cid-1");
    await userEvent.selectOptions(within(dialog).getByLabelText(/token auth method/i), "basic");
    await userEvent.click(within(dialog).getByRole("button", { name: /save changes/i }));
    expect(await within(dialog).findByText(/http basic.*requires a client secret/i)).toBeInTheDocument();
    expect(api.patchService).not.toHaveBeenCalled();
  });

  it("prefills non-secret OAuth metadata and sends preserve_client_secret when updating scopes", async () => {
    const prefilled = service({
      id: "td3",
      slug: "todoist3",
      display_name: "Todoist 3",
      service_kind: "http_upstream",
      upstream_url: "https://api.todoist.com/",
      mcp_transport: null,
      auth_mode: "oauth21",
      has_credential: true,
      has_oauth_client: true,
      oauth_client: {
        client_id: "cid-existing",
        has_client_secret: true,
        scopes: ["data:read"],
        authorize_url: "https://app.todoist.com/oauth/authorize",
        token_url: "https://api.todoist.com/oauth/access_token",
        issuer: null,
        token_auth_method: "post",
      },
      discovered_tools: [],
    });
    const api = renderPage([prefilled], {
      patchService: async () => ({ service: prefilled }),
      previewServiceEdit: async () => editImpact({ invalidated_credential_kinds: ["oauth21_tokens"] }),
    });
    const card = await screen.findByRole("generic", { name: "Service Todoist 3" });
    await userEvent.click(within(card).getByRole("button", { name: "Edit Todoist 3" }));
    const dialog = await screen.findByRole("region", { name: "Edit Todoist 3" });

    await userEvent.click(within(dialog).getByRole("button", { name: /^advanced/i }));
    await userEvent.click(within(dialog).getByRole("button", { name: /static oauth client credentials/i }));
    expect(within(dialog).getByLabelText("Client ID")).toHaveValue("cid-existing");
    expect(within(dialog).getByLabelText("Scopes")).toHaveValue("data:read");
    // Merely expanding the disclosure to inspect fields must NOT warn about invalidating tokens
    expect(within(dialog).queryByText(/invalidates stored credentials/i)).not.toBeInTheDocument();
    expect(api.previewServiceEdit).not.toHaveBeenCalled();

    await userEvent.type(within(dialog).getByLabelText("Scopes"), " task:add");
    expect(await within(dialog).findByText(/invalidates stored credentials/i)).toBeInTheDocument();
    // Collapsing after editing must keep unsaved changes visible and STILL submit them on Save
    await userEvent.click(within(dialog).getByRole("button", { name: /static oauth client credentials/i }));
    expect(within(dialog).getByText("Unsaved changes")).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole("button", { name: /save changes/i }));
    expect(api.patchService).toHaveBeenCalledWith("td3", {
      expected_service_revision: "s1",
      oauth_client: {
        client_id: "cid-existing",
        preserve_client_secret: true,
        scopes: ["data:read", "task:add"],
        authorize_url: "https://app.todoist.com/oauth/authorize",
        token_url: "https://api.todoist.com/oauth/access_token",
      },
    }, expect.any(AbortSignal));
  });

  it("switches a stored client to HTTP Basic without asking for its secret again", async () => {
    const stored = service({
      id: "td5",
      display_name: "Todoist 5",
      service_kind: "http_upstream",
      auth_mode: "oauth21",
      has_oauth_client: true,
      oauth_client: {
        client_id: "cid-existing",
        has_client_secret: true,
        scopes: [],
        authorize_url: "https://app.todoist.com/oauth/authorize",
        token_url: "https://api.todoist.com/oauth/access_token",
        issuer: null,
        token_auth_method: "post",
      },
    });
    const api = renderPage([stored], { patchService: async () => ({ service: stored }) });
    await userEvent.click(await screen.findByRole("button", { name: "Edit Todoist 5" }));
    const dialog = await screen.findByRole("region", { name: "Edit Todoist 5" });
    await userEvent.click(within(dialog).getByRole("button", { name: /^advanced/i }));
    await userEvent.click(within(dialog).getByRole("button", { name: /static oauth client credentials/i }));
    await userEvent.selectOptions(within(dialog).getByLabelText("Token auth method"), "basic");
    await userEvent.click(within(dialog).getByRole("button", { name: /save changes/i }));

    expect(api.patchService).toHaveBeenCalledWith("td5", {
      expected_service_revision: "s1",
      oauth_client: {
        client_id: "cid-existing",
        preserve_client_secret: true,
        authorize_url: "https://app.todoist.com/oauth/authorize",
        token_url: "https://api.todoist.com/oauth/access_token",
        token_auth_method: "basic",
      },
    }, expect.any(AbortSignal));
  });

  it("never sends preserve_client_secret when token_url changes on an existing static OAuth client", async () => {
    const prefilled = service({
      id: "td4",
      slug: "todoist4",
      display_name: "Todoist 4",
      service_kind: "http_upstream",
      upstream_url: "https://api.todoist.com/",
      mcp_transport: null,
      auth_mode: "oauth21",
      has_credential: true,
      has_oauth_client: true,
      oauth_client: {
        client_id: "cid-existing",
        has_client_secret: true,
        scopes: ["data:read"],
        authorize_url: "https://app.todoist.com/oauth/authorize",
        token_url: "https://api.todoist.com/oauth/access_token",
        issuer: null,
        token_auth_method: "post",
      },
      discovered_tools: [],
    });
    const api = renderPage([prefilled], {
      patchService: async () => ({ service: prefilled }),
    });
    const card = await screen.findByRole("generic", { name: "Service Todoist 4" });
    await userEvent.click(within(card).getByRole("button", { name: "Edit Todoist 4" }));
    const dialog = await screen.findByRole("region", { name: "Edit Todoist 4" });

    await userEvent.click(within(dialog).getByRole("button", { name: /^advanced/i }));
    await userEvent.click(within(dialog).getByRole("button", { name: /static oauth client credentials/i }));
    const tokenInput = within(dialog).getByLabelText(/token url/i);
    await userEvent.clear(tokenInput);
    await userEvent.type(tokenInput, "https://other.example.com/oauth/token");
    await userEvent.click(within(dialog).getByRole("button", { name: /save changes/i }));

    expect(api.patchService).toHaveBeenCalledWith("td4", {
      expected_service_revision: "s1",
      oauth_client: {
        client_id: "cid-existing",
        scopes: ["data:read"],
        authorize_url: "https://app.todoist.com/oauth/authorize",
        token_url: "https://other.example.com/oauth/token",
      },
    }, expect.any(AbortSignal));
  });

  /** Opens the dialog of `proxySvc` and moves it to another host. */
  async function moveOpenAi(extra: Parameters<typeof stubApi>[0]) {
    const api = renderPage([proxySvc], { patchService: async () => ({ service: proxySvc }), ...extra });
    await userEvent.click(await screen.findByRole("button", { name: "Edit OpenAI" }));
    const dialog = within(await screen.findByRole("region", { name: "Edit OpenAI" }));
    await userEvent.clear(dialog.getByLabelText("Upstream URL"));
    await userEvent.type(dialog.getByLabelText("Upstream URL"), "https://api.other.test");
    return { api, dialog, save: () => userEvent.click(dialog.getByRole("button", { name: /save changes/i })) };
  }

  it("lists everything the server says an edit costs", async () => {
    const { dialog } = await moveOpenAi({
      previewServiceEdit: async () =>
        editImpact({
          hosts_widened: true,
          invalidated_credential_kinds: ["generic_login", "oauth21_client", "oauth21_tokens"],
          oauth_flows_cleared: true,
          discovered_tools_cleared: true,
          active_leases_revoked: 1,
          pending_approvals_expired: 3,
        }),
    });
    const alert = await dialog.findByRole("alert");
    expect(within(alert).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "Lets this Service reach a host it cannot reach now.",
      "Deletes the stored generic login. Set it again after saving.",
      "Deletes the stored static OAuth client. Re-enter it before reconnecting.",
      "Deletes the stored OAuth 2.1 tokens. Reconnect OAuth 2.1 after saving.",
      "Revokes 1 active Lease.",
      "Expires 3 pending Approval Requests.",
      "Cancels the OAuth 2.1 enrollment in progress.",
      "Clears the discovered tools until they are synced again.",
    ]);
  });

  it("names the login an OAuth Service without tokens would lose", async () => {
    const loginOnly = service({
      id: "lo1",
      display_name: "Login only",
      service_kind: "http_upstream",
      auth_mode: "oauth21",
      has_credential: false,
      allowed_hosts: ["api.example.com"],
    });
    renderPage([loginOnly], {
      previewServiceEdit: async () => editImpact({ invalidated_credential_kinds: ["generic_login"] }),
    });
    await userEvent.click(await screen.findByRole("button", { name: "Edit Login only" }));
    const dialog = within(await screen.findByRole("region", { name: "Edit Login only" }));
    await userEvent.type(dialog.getByLabelText(/allowed hosts/i), ", other.example.com");
    expect(await dialog.findByText("Deletes the stored generic login. Set it again after saving.")).toBeInTheDocument();
    expect(dialog.queryByText(/reconnect oauth/i)).not.toBeInTheDocument();
  });

  it("asks before reaching a new host even if nothing is lost", async () => {
    const { api, dialog, save } = await moveOpenAi({
      previewServiceEdit: async () => editImpact({ hosts_widened: true }),
    });
    await save();
    expect(await dialog.findByText("Lets this Service reach a host it cannot reach now.")).toBeInTheDocument();
    expect(dialog.getByText(/review the impact below/i)).toBeInTheDocument();
    expect(api.patchService).not.toHaveBeenCalled();
    await save();
    expect(api.patchService).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["empty", {}],
    ["incomplete", { ...editImpact(), hosts_widened: undefined }],
    ["mistyped", { ...editImpact(), active_leases_revoked: "0" }],
    ["without a revision", { ...editImpact(), service_revision: "" }],
  ])("sends no PATCH after a successful but invalid preview: %s", async (_what, body) => {
    const sent: string[] = [];
    const fetch = async (url: string, init?: RequestInit) => {
      sent.push(`${init?.method} ${url}`);
      return new Response(JSON.stringify(body), { status: 200 });
    };
    const real = createApiClient({ fetch: fetch as typeof globalThis.fetch });
    const { dialog, save } = await moveOpenAi({
      previewServiceEdit: real.previewServiceEdit,
      patchService: real.patchService,
    });
    await save();
    expect(await dialog.findByText(/nothing was saved, because the impact/i)).toBeInTheDocument();
    expect(dialog.getByText(/incomplete or invalid/i)).toBeInTheDocument();
    await save();
    expect(new Set(sent)).toEqual(new Set(["POST /api/v1/services/http1/edit-preview"]));
  });

  it("keeps a newer failure when an older preview succeeds late", async () => {
    const previews: { resolve: (impact: ServiceEditPreviewResponse) => void; reject: (e: Error) => void }[] = [];
    const { api, dialog, save } = await moveOpenAi({
      previewServiceEdit: () =>
        new Promise<ServiceEditPreviewResponse>((resolve, reject) => previews.push({ resolve, reject })),
    });
    // The first is sent when typing pauses, the second by saving while that is still open.
    await waitFor(() => expect(previews).toHaveLength(1));
    await save();
    await waitFor(() => expect(previews).toHaveLength(2));
    previews[1]!.reject(new ApiError(500, "internal_error", "newer failure"));
    expect(await dialog.findByText("newer failure")).toBeInTheDocument();
    await act(async () => previews[0]!.resolve(editImpact()));
    expect(dialog.getByText("newer failure")).toBeInTheDocument();
    // And it does not count as reviewed: saving asks again.
    await save();
    await waitFor(() => expect(previews).toHaveLength(3));
    expect(api.patchService).not.toHaveBeenCalled();
  });

  it("warns about Leases even if no Credential is lost", async () => {
    const { dialog } = await moveOpenAi({
      previewServiceEdit: async () => editImpact({ hosts_widened: true, active_leases_revoked: 2 }),
    });
    expect(await dialog.findByText("This change has side effects")).toBeInTheDocument();
    expect(dialog.getByText("Revokes 2 active Leases.")).toBeInTheDocument();
    expect(dialog.queryByText(/invalidates stored credentials/i)).not.toBeInTheDocument();
  });

  it("shows an impact that was not seen yet instead of saving", async () => {
    const { api, dialog, save } = await moveOpenAi({
      previewServiceEdit: async () => editImpact({ invalidated_credential_kinds: ["static_secret"] }),
    });
    await save();
    expect(await dialog.findByText(/review the impact below/i)).toBeInTheDocument();
    expect(dialog.getByText(/invalidates stored credentials/i)).toBeInTheDocument();
    expect(api.patchService).not.toHaveBeenCalled();
    await save();
    expect(api.patchService).toHaveBeenCalledTimes(1);
  });

  it("saves nothing while the impact is unknown", async () => {
    let known = false;
    const { api, dialog, save } = await moveOpenAi({
      previewServiceEdit: async () => {
        if (!known) throw new ApiError(422, "validation_error", "upstream_url is not a valid URL");
        return editImpact();
      },
    });
    expect(await dialog.findByText("The impact of this change is unknown")).toBeInTheDocument();
    expect(dialog.getByText("upstream_url is not a valid URL")).toBeInTheDocument();
    await save();
    expect(await dialog.findByText(/nothing was saved/i)).toBeInTheDocument();
    expect(api.patchService).not.toHaveBeenCalled();
    known = true;
    await save();
    await waitFor(() => expect(screen.queryByRole("region", { name: "Edit OpenAI" })).not.toBeInTheDocument());
    expect(api.patchService).toHaveBeenCalledTimes(1);
  });

  /** Previews that answer only when told to. */
  function deferredPreviews() {
    const pending: ((impact: ServiceEditPreviewResponse) => void)[] = [];
    const previewServiceEdit = () => new Promise<ServiceEditPreviewResponse>((resolve) => pending.push(resolve));
    const answer = (impact = editImpact()) =>
      act(async () => {
        for (const resolve of pending) resolve(impact);
      });
    return { previewServiceEdit, pending, answer };
  }

  it.each<[string, (dialog: ReturnType<typeof within>) => unknown]>([
    ["Cancel", (dialog) => userEvent.click(dialog.getByRole("button", { name: "Cancel" }))],
    ["Escape", () => userEvent.keyboard("{Escape}")],
    ["leaving the page", () => cleanup()],
  ])("does not save after %s while the impact is checked", async (_way, leave) => {
    const { previewServiceEdit, pending, answer } = deferredPreviews();
    const { api, dialog, save } = await moveOpenAi({ previewServiceEdit });
    await save();
    await waitFor(() => expect(pending).not.toHaveLength(0));
    await leave(dialog);
    expect(screen.queryByRole("region", { name: "Edit OpenAI" })).not.toBeInTheDocument();
    await answer();
    expect(api.patchService).not.toHaveBeenCalled();
  });

  it("does not save a client secret that was edited while the impact is checked", async () => {
    const { previewServiceEdit, pending, answer } = deferredPreviews();
    const svc = service({ id: "cs1", display_name: "Secretive", has_credential: false });
    const api = renderPage([svc], { previewServiceEdit, patchService: async () => ({ service: svc }) });
    await userEvent.click(await screen.findByRole("button", { name: "Edit Secretive" }));
    const dialog = within(await screen.findByRole("region", { name: "Edit Secretive" }));
    const save = () => userEvent.click(dialog.getByRole("button", { name: /save changes/i }));
    await userEvent.type(dialog.getByLabelText("Client ID"), "cid");
    await userEvent.type(dialog.getByLabelText(/client secret/i), "dummy");
    await save();
    await waitFor(() => expect(pending).not.toHaveLength(0));
    // The preview is not told the secret, so for it this is the same edit.
    await userEvent.type(dialog.getByLabelText(/client secret/i), "2");
    await answer();
    expect(await dialog.findByText(/the form changed while its impact was checked/i)).toBeInTheDocument();
    expect(api.patchService).not.toHaveBeenCalled();

    await save();
    expect(api.patchService).toHaveBeenCalledTimes(1);
    expect(api.patchService).toHaveBeenCalledWith("cs1", {
      oauth_client: { client_id: "cid", client_secret: "dummy2" },
      expected_service_revision: "s1",
    }, expect.any(AbortSignal));
  });

  it("does not save when the preview turns out to be about another revision", async () => {
    const { previewServiceEdit, pending, answer } = deferredPreviews();
    const { api, dialog, save } = await moveOpenAi({ previewServiceEdit });
    await save();
    await waitFor(() => expect(pending).not.toHaveLength(0));
    await answer(editImpact({ service_revision: "s2" }));
    expect(await dialog.findByText("This Service changed since you opened it")).toBeInTheDocument();
    // Neither now nor by insisting, and whatever else is typed.
    await save();
    await userEvent.type(dialog.getByLabelText("Display name"), "!");
    await save();
    expect(dialog.getByText(/nothing was saved, because this service changed/i)).toBeInTheDocument();
    expect(api.patchService).not.toHaveBeenCalled();
  });

  it.each<[string, Parameters<typeof stubApi>[0], number]>([
    ["preview", { previewServiceEdit: conflict }, 0],
    ["PATCH", { patchService: conflict }, 1],
  ])("starts over from the current Service after a 409 from the %s", async (_from, extra, patches) => {
    const current = { ...proxySvc, upstream_url: "https://moved.example.com", service_revision: "s2" };
    const { api, dialog, save } = await moveOpenAi({ ...extra, getService: async () => ({ service: current }) });
    await save();
    expect(await dialog.findByText("This Service changed since you opened it")).toBeInTheDocument();
    await save();
    expect(api.patchService).toHaveBeenCalledTimes(patches);

    await userEvent.click(dialog.getByRole("button", { name: "Reload Service" }));
    await waitFor(() => expect(screen.queryByText("This Service changed since you opened it")).not.toBeInTheDocument());
    const reloaded = within(screen.getByRole("region", { name: "Edit OpenAI" }));
    expect(reloaded.getByLabelText("Upstream URL")).toHaveValue("https://moved.example.com");
  });

  const ways: [string, (dialog: ReturnType<typeof within>, unmount: () => void) => unknown][] = [
    ["Cancel", (dialog) => userEvent.click(dialog.getByRole("button", { name: "Cancel" }))],
    ["Escape", () => userEvent.keyboard("{Escape}")],
    ["an input", (dialog) => userEvent.type(dialog.getByLabelText("Display name"), "!")],
    ["unmounting", (_dialog, unmount) => unmount()],
  ];
  it.each(ways.flatMap(([way, act]) => (["step-up", "response"] as const).map((during) => [way, during, act] as const)))(
    "takes a save back on %s during its %s",
    async (_way, during, interrupt) => {
      const patches: RequestInit[] = [];
      const stepUp = deferred<boolean>();
      const late = deferred<Response>();
      const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });
      const fetch = async (_url: string, init?: RequestInit) => {
        if (init?.method !== "PATCH") return json(200, editImpact());
        patches.push(init);
        if (during === "response") return late.promise;
        return patches.length === 1
          ? json(403, { error: { code: "step_up_required", message: "Step-up required" } })
          : json(200, { service: proxySvc });
      };
      const onStepUpRequired = vi.fn(() => stepUp.promise);
      const api = createApiClient({ fetch: fetch as typeof globalThis.fetch, onStepUpRequired });
      const onSaved = vi.fn();
      const onClose = vi.fn();
      const { unmount } = renderWithApi(
        <EditServicePane service={proxySvc} onClose={onClose} onSaved={onSaved} onReloaded={vi.fn()} />,
        api,
      );
      const dialog = within(screen.getByRole("region", { name: "Edit OpenAI" }));
      await userEvent.type(dialog.getByLabelText("Display name"), " 2");
      await userEvent.click(dialog.getByRole("button", { name: /save changes/i }));
      await waitFor(() => expect(patches).toHaveLength(1));
      if (during === "step-up") await waitFor(() => expect(onStepUpRequired).toHaveBeenCalled());

      await interrupt(dialog, unmount);
      expect(patches[0]!.signal!.aborted).toBe(true);
      const closes = onClose.mock.calls.length;
      await act(async () => {
        stepUp.resolve(true);
        late.resolve(json(200, { service: proxySvc }));
        await new Promise((r) => setTimeout(r, 20));
      });
      expect(patches).toHaveLength(1);
      expect(onSaved).not.toHaveBeenCalled();
      expect(onClose).toHaveBeenCalledTimes(closes);
    },
  );

  /** Two previews of one draft: from the pause in typing, and from saving during it. */
  async function twoPreviews(extra: Parameters<typeof stubApi>[0] = {}) {
    const previews: ReturnType<typeof deferred<ServiceEditPreviewResponse>>[] = [];
    const opened = await moveOpenAi({
      previewServiceEdit: () => {
        previews.push(deferred<ServiceEditPreviewResponse>());
        return previews.at(-1)!.promise;
      },
      ...extra,
    });
    await waitFor(() => expect(previews).toHaveLength(1));
    await opened.save();
    await waitFor(() => expect(previews).toHaveLength(2));
    return { ...opened, previews };
  }
  const other = editImpact({ service_revision: "s2" });

  it.each([
    ["before the one that saving waits for", 0, 1],
    ["after it", 1, 0],
  ])("never saves once a preview found another revision: %s", async (_when, first, second) => {
    const { api, dialog, previews } = await twoPreviews();
    // In one go, before React can render what the first one means.
    await act(async () => {
      previews[first]!.resolve(first === 0 ? other : editImpact());
      previews[second]!.resolve(second === 0 ? other : editImpact());
    });
    expect(await dialog.findByText("This Service changed since you opened it")).toBeInTheDocument();
    if (first === 0) expect(api.patchService).not.toHaveBeenCalled();
    expect(screen.getByRole("region", { name: "Edit OpenAI" })).toBeInTheDocument();
    const patches = vi.mocked(api.patchService).mock.calls;
    for (const [, , signal] of patches) expect(signal!.aborted).toBe(true);
  });

  it("does not repeat a PATCH after step-up once a late preview found another revision", async () => {
    const stepUp = deferred<boolean>();
    const patches: RequestInit[] = [];
    const real = createApiClient({
      fetch: (async (_url: string, init?: RequestInit) => {
        patches.push(init!);
        return patches.length === 1
          ? new Response(JSON.stringify({ error: { code: "step_up_required", message: "Step-up" } }), { status: 403 })
          : new Response(JSON.stringify({ service: proxySvc }), { status: 200 });
      }) as typeof globalThis.fetch,
      onStepUpRequired: () => stepUp.promise,
    });
    const { dialog, save, previews } = await twoPreviews({ patchService: real.patchService });
    await act(async () => previews[1]!.resolve(editImpact()));
    await waitFor(() => expect(patches).toHaveLength(1));
    await act(async () => previews[0]!.resolve(other));
    expect(await dialog.findByText("This Service changed since you opened it")).toBeInTheDocument();
    await act(async () => stepUp.resolve(true));
    expect(await dialog.findByText(/reload it to see whether your changes were saved/i)).toBeInTheDocument();
    await save();
    expect(patches).toHaveLength(1);
  });

  it("asks again about a draft that was typed again", async () => {
    const answers = [deferred<ServiceEditPreviewResponse>(), deferred<ServiceEditPreviewResponse>()];
    let asked = 0;
    const { api, dialog, save } = await moveOpenAi({ previewServiceEdit: () => answers[asked++]!.promise });
    const warning = "Lets this Service reach a host it cannot reach now.";
    await waitFor(() => expect(asked).toBe(1));
    await act(async () => answers[0]!.resolve(editImpact({ hosts_widened: true })));
    expect(dialog.getByText(warning)).toBeInTheDocument();
    // Another draft and back, faster than it could be asked about.
    await userEvent.type(dialog.getByLabelText("Upstream URL"), "x{Backspace}");
    expect(dialog.queryByText(warning)).not.toBeInTheDocument();
    expect(dialog.getByRole("status")).toHaveTextContent("Checking what this change affects");
    await save();
    await waitFor(() => expect(asked).toBe(2));
    expect(api.patchService).not.toHaveBeenCalled();
    await act(async () => answers[1]!.resolve(editImpact()));
    await waitFor(() => expect(api.patchService).toHaveBeenCalledTimes(1));
  });

  it("does not preview again what is being saved", async () => {
    const patched = deferred<{ service: ServiceDto }>();
    const { api, save } = await moveOpenAi({ patchService: () => patched.promise });
    await save();
    await waitFor(() => expect(api.patchService).toHaveBeenCalled());
    const previews = vi.mocked(api.previewServiceEdit).mock.calls.length;
    await act(() => new Promise((r) => setTimeout(r, 600)));
    expect(api.previewServiceEdit).toHaveBeenCalledTimes(previews);
    await act(async () => patched.resolve({ service: proxySvc }));
    await waitFor(() => expect(screen.queryByRole("region", { name: "Edit OpenAI" })).not.toBeInTheDocument());
  });

  it.each<[string, (unmount: () => void) => unknown]>([
    ["closing", () => userEvent.keyboard("{Escape}")],
    ["unmounting", (unmount) => unmount()],
  ])("ignores a reloaded Service that arrives after %s", async (_way, leave) => {
    const reloaded = deferred<{ service: ServiceDto }>();
    const api = stubApi({ previewServiceEdit: conflict, getService: () => reloaded.promise });
    const [onSaved, onReloaded, onClose] = [vi.fn(), vi.fn(), vi.fn()];
    const { unmount } = renderWithApi(
      <EditServicePane service={proxySvc} onClose={onClose} onSaved={onSaved} onReloaded={onReloaded} />,
      api,
    );
    await userEvent.type(screen.getByLabelText("Display name"), " 2");
    await userEvent.click(await screen.findByRole("button", { name: "Reload Service" }));
    await waitFor(() => expect(api.getService).toHaveBeenCalled());
    await leave(unmount);
    await act(async () => reloaded.resolve({ service: { ...proxySvc, service_revision: "s2" } }));
    expect(onSaved).not.toHaveBeenCalled();
    expect(onReloaded).not.toHaveBeenCalled();
  });

  it("drops a warning as soon as it is about another edit", async () => {
    const later = deferred<ServiceEditPreviewResponse>();
    const { dialog } = await moveOpenAi({
      previewServiceEdit: async (_id: string, edit: PatchServiceRequest) =>
        edit.upstream_url ? editImpact({ hosts_widened: true }) : later.promise,
    });
    const warning = "Lets this Service reach a host it cannot reach now.";
    expect(await dialog.findByText(warning)).toBeInTheDocument();
    await userEvent.type(dialog.getByLabelText("Display name"), " 2");
    await userEvent.clear(dialog.getByLabelText("Upstream URL"));
    await userEvent.type(dialog.getByLabelText("Upstream URL"), "https://api.openai.com");
    // Only the name differs now, and what that costs is not known yet.
    expect(dialog.queryByText(warning)).not.toBeInTheDocument();
    expect(dialog.getByRole("status")).toHaveTextContent("Checking what this change affects");
    await waitFor(() => expect(dialog.queryByText(warning)).not.toBeInTheDocument());
    await act(async () => later.resolve(editImpact()));
    await waitFor(() => expect(dialog.queryByRole("status")).not.toBeInTheDocument());
    expect(dialog.queryByText(warning)).not.toBeInTheDocument();
  });

  it("asks before a static OAuth client loses its secret", async () => {
    const { api, dialog, save } = await moveOpenAi({
      previewServiceEdit: async () => editImpact({ oauth_client_secret_cleared: true }),
    });
    await save();
    expect(
      await dialog.findByText("Deletes the client secret of the stored static OAuth client, which becomes a public client."),
    ).toBeInTheDocument();
    expect(api.patchService).not.toHaveBeenCalled();
    await save();
    expect(api.patchService).toHaveBeenCalledTimes(1);
  });

  it("shows Refresh token stored, Unlock to check, and Credential expired appropriately for OAuth Services", async () => {
    const past = Date.now() - 60_000;
    const refreshable = service({
      id: "td-refresh",
      slug: "todoist",
      display_name: "Todoist",
      auth_mode: "oauth21",
      has_credential: true,
      has_refresh_token: true,
      credential_expires_at: past,
    });
    const lockedUnknown = service({
      id: "td-locked",
      slug: "locked-oauth",
      display_name: "Locked OAuth",
      auth_mode: "oauth21",
      has_credential: true,
      credential_expires_at: past,
    });
    const nonRefreshable = service({
      id: "td-expired",
      slug: "legacy",
      display_name: "Legacy OAuth",
      auth_mode: "oauth21",
      has_credential: true,
      has_refresh_token: false,
      credential_expires_at: past,
    });
    renderPage([refreshable, lockedUnknown, nonRefreshable]);

    const refreshCard = await screen.findByRole("generic", { name: "Service Todoist" });
    expect(within(refreshCard).getByText("Refresh token stored")).toBeInTheDocument();
    expect(within(refreshCard).queryByText("Credential expired")).not.toBeInTheDocument();

    const index = screen.getByRole("list", { name: "Services" });
    await userEvent.click(within(index).getByRole("button", { name: /locked oauth/i }));
    const lockedCard = await screen.findByRole("generic", { name: "Service Locked OAuth" });
    expect(within(lockedCard).getByText(/expired · unlock to check/i)).toBeInTheDocument();

    await userEvent.click(within(index).getByRole("button", { name: /legacy oauth/i }));
    const expiredCard = await screen.findByRole("generic", { name: "Service Legacy OAuth" });
    expect(within(expiredCard).getByText("Credential expired")).toBeInTheDocument();
  });

  it("deletes a Service after typing its slug", async () => {
    const api = renderPage([proxySvc], { deleteService: async () => undefined });
    const card = await screen.findByRole("generic", { name: "Service OpenAI" });
    await userEvent.click(within(card).getByRole("button", { name: "Delete OpenAI" }));
    const dialog = await screen.findByRole("dialog", { name: /delete openai/i });
    const confirm = within(dialog).getByRole("button", { name: "Delete Service" });
    expect(confirm).toBeDisabled();
    await userEvent.type(within(dialog).getByLabelText(/to confirm/i), "openai");
    await userEvent.click(confirm);

    expect(api.deleteService).toHaveBeenCalledWith("http1", expect.any(AbortSignal));
    await waitFor(() => expect(screen.queryByRole("generic", { name: "Service OpenAI" })).not.toBeInTheDocument());
  });

  it("Shared Vault member role: can view Services but not add, edit, rotate or delete them", async () => {
    const api = stubApi({
      listVaults: async () => ({ vaults: [vault({ my_role: "member", member_count: 3 })] }),
      listServices: async () => ({ services: [service(), proxySvc] }),
    });
    renderWithApi(
      <Routes>
        <Route path="/vaults/:slug/services" element={<ServicesPage />} />
      </Routes>,
      api,
      "/vaults/personal/services",
    );
    const card = await screen.findByRole("generic", { name: "Service GitHub" });
    expect(within(card).getByLabelText("Agent endpoint")).toHaveTextContent("/mcp/personal/github");
    expect(screen.queryByRole("button", { name: /add service/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^edit /i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^delete /i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /rotate credential|reconnect|sync tools/i })).not.toBeInTheDocument();
  });

  it("Shared Vault editor role keeps Service management", async () => {
    renderPage([service()], { listVaults: async () => ({ vaults: [vault({ my_role: "editor" })] }) });
    const card = await screen.findByRole("generic", { name: "Service GitHub" });
    expect(within(card).getByRole("button", { name: "Edit GitHub" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /add service/i })).toBeInTheDocument();
  });
});

const REFUSALS: [number, ErrorCode][] = [
  [403, "forbidden"],
  [404, "not_found"],
  [409, "conflict"],
  [423, "vault_locked"],
];

/** Like `fetch`: never answers, and rejects with an `AbortError` once it is aborted. */
const untilAborted = (signal: AbortSignal) =>
  new Promise<never>((_, reject) => signal.addEventListener("abort", () => reject(signal.reason)));

describe("ServicesPage — dialogs outlive refusals and refreshes", () => {
  async function openRotate() {
    await userEvent.click(await screen.findByRole("button", { name: "Rotate Credential" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Rotate Credential" }));
    await userEvent.type(dialog.getByLabelText("New Bearer token"), "sk-new");
    return { dialog, submit: () => userEvent.click(dialog.getByRole("button", { name: "Rotate Credential" })) };
  }

  it.each(REFUSALS)("keeps the typed Credential and says why when a rotation is refused with %i", async (status, code) => {
    renderPage([proxySvc], {
      rotateCredential: async () => {
        throw new ApiError(status, code, "the server said no");
      },
    });
    const { dialog, submit } = await openRotate();
    await submit();
    expect(await dialog.findByRole("alert")).toHaveTextContent("the server said no");
    expect(dialog.getByLabelText("New Bearer token")).toHaveValue("sk-new");
  });

  it("still shows the refusal when the refresh after it no longer finds the Vault", async () => {
    let vaults = [vault()];
    renderPage([proxySvc], {
      listVaults: async () => ({ vaults }),
      rotateCredential: async () => {
        vaults = [];
        throw new ApiError(404, "not_found", "Service not found");
      },
    });
    const { dialog, submit } = await openRotate();
    await submit();
    expect(await screen.findByText("Vault not found")).toBeInTheDocument();
    expect(dialog.getByRole("alert")).toHaveTextContent("Service not found");
  });

  it("starts a rotation empty after another one was closed", async () => {
    renderPage([proxySvc]);
    await openRotate();
    await userEvent.keyboard("{Escape}");
    await userEvent.click(screen.getByRole("button", { name: "Rotate Credential" }));
    expect(screen.getByLabelText("New Bearer token")).toHaveValue("");
  });

  it("shows why OAuth cannot be connected for a disabled Service", async () => {
    renderPage([service({ enabled: false })], {
      oauthStart: async () => {
        throw new ApiError(403, "forbidden", "Service does not accept OAuth");
      },
    });
    await userEvent.click(await screen.findByRole("button", { name: "Reconnect" }));
    const dialog = within(await screen.findByRole("dialog", { name: /connect oauth 2\.1/i }));
    await userEvent.click(dialog.getByRole("button", { name: /start authorization/i }));
    expect(await dialog.findByRole("alert")).toHaveTextContent("Service does not accept OAuth");
  });

  /** Types into Edit Service, then lets the lists catch up with a change made elsewhere. */
  async function editDuringChange(extra: Parameters<typeof stubApi>[0] = {}) {
    let changed = false;
    const other = vault({ id: "v-new", slug: "new", display_name: "New" });
    const api = stubApi({
      listVaults: async () => ({ vaults: changed ? [vault({ kek_version: 2 }), other] : [vault()] }),
      listServices: async (id: string) => ({
        services: id === "v-new" ? [] : [{ ...proxySvc, ...(changed ? { service_revision: "s2", display_name: "OpenAI 2" } : {}) }],
      }),
      previewServiceEdit: async () => editImpact(),
      ...extra,
    });
    renderWithApi(<AllServicesPage />, api);
    await userEvent.click(await screen.findByRole("button", { name: "Edit OpenAI" }));
    const dialog = within(await screen.findByRole("region", { name: "Edit OpenAI" }));
    await userEvent.type(dialog.getByLabelText("Display name"), " draft");
    changed = true;
    act(() => emitVaultsChanged());
    await screen.findByRole("button", { name: /OpenAI 2/ });
    return { api, dialog };
  }

  it("keeps an edit while the Service moves on and the Vault Key is rotated", async () => {
    const { dialog } = await editDuringChange();
    expect(dialog.getByLabelText("Display name")).toHaveValue("OpenAI draft");
  });

  it("offers to reload when that edit is saved against the old revision", async () => {
    const { api, dialog } = await editDuringChange({ patchService: conflict });
    await userEvent.click(dialog.getByRole("button", { name: /save changes/i }));
    expect(await dialog.findByRole("button", { name: "Reload Service" })).toBeInTheDocument();
    expect(vi.mocked(api.patchService).mock.calls[0]![1].expected_service_revision).toBe("s1");
  });

  it("drops the row of a delete that the server completed although it was cancelled", async () => {
    let deleted = false;
    renderPage([], {
      listServices: async () => ({ services: deleted ? [] : [proxySvc] }),
      deleteService: (_id: string, signal: AbortSignal) => {
        deleted = true;
        return untilAborted(signal);
      },
    });
    await userEvent.click(await screen.findByRole("button", { name: "Delete OpenAI" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Delete OpenAI?" }));
    await userEvent.type(dialog.getByLabelText(/to confirm/i), "openai");
    await userEvent.click(dialog.getByRole("button", { name: "Delete Service" }));
    await userEvent.click(dialog.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("generic", { name: "Service OpenAI" })).not.toBeInTheDocument());
  });
});

describe("ServicesPage — locked Vaults", () => {
  const locked = { listVaults: async () => ({ vaults: [vault({ unlocked: false })] }) };

  it("does not offer to rotate a Credential", async () => {
    renderPage([proxySvc], locked);
    const rotate = await screen.findByRole("button", { name: "Rotate Credential" });
    expect(rotate).toBeDisabled();
    expect(rotate).toHaveAttribute("title", expect.stringMatching(/unlock the vault first/i));
  });

  it("does not claim that an expired Credential can be refreshed", async () => {
    renderPage([service({ has_refresh_token: true, credential_expires_at: Date.now() - 60_000 })], locked);
    expect(await screen.findByText(/expired · unlock to check/i)).toBeInTheDocument();
    expect(screen.queryByText("Refresh token stored")).not.toBeInTheDocument();
  });
});

function LocationSearchProbe() {
  return <output aria-label="search">{useLocation().search}</output>;
}

describe("ServicesPage — which Vault", () => {
  const renderAt = (route: string, vaults: VaultDto[]) =>
    renderWithApi(
      <Routes>
        <Route path="/vaults/:slug/services" element={<><ServicesPage /><LocationSearchProbe /></>} />
      </Routes>,
      stubApi({ listVaults: async () => ({ vaults }), listServices: async () => ({ services: [] }) }),
      route,
    );

  it("keeps the Vault when the OAuth result is dismissed", async () => {
    renderAt("/vaults/personal/services?vault_id=01VAULT&oauth=connected&service=github", [vault()]);
    await userEvent.click(await screen.findByRole("button", { name: "Dismiss" }));
    expect(screen.getByLabelText("search")).toHaveTextContent(/^\?vault_id=01VAULT$/);
  });

  it("does not show another Vault of the same slug for an unknown vault_id", async () => {
    renderAt("/vaults/personal/services?vault_id=gone", [vault()]);
    expect(await screen.findByText("Vault not found")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Add Service" })).not.toBeInTheDocument();
  });

  it("asks which Vault is meant when several share the slug", async () => {
    renderAt("/vaults/personal/services", [vault({ id: "01AAAA" }), vault({ id: "01BBBB" })]);
    await userEvent.click(await screen.findByRole("button", { name: "Personal (personal · BBBB)" }));
    expect(screen.getByLabelText("search")).toHaveTextContent("?vault_id=01BBBB");
    expect(await screen.findByText("No Services in Personal (personal · BBBB)")).toBeInTheDocument();
  });
});

describe("AllServicesPage (/services)", () => {
  const vPersonal = vault({ id: "v-personal", slug: "personal", display_name: "Personal", unlocked: true });
  const vWork = vault({ id: "v-work", slug: "work", display_name: "Work", unlocked: false });
  const sLinear = service({ id: "s-linear", vault_id: "v-personal", vault_slug: "personal", slug: "linear", display_name: "Linear" });
  const sStripe = service({
    id: "s-stripe",
    vault_id: "v-work",
    vault_slug: "work",
    slug: "stripe",
    display_name: "Stripe API",
    service_kind: "http_upstream",
    auth_mode: "static_bearer",
    upstream_url: "https://api.stripe.com",
    mcp_transport: null,
  });

  const renderAll = (api: ApiClient, route = "/services") =>
    renderWithApi(
      <Routes>
        <Route path="/services" element={<AllServicesPage />} />
      </Routes>,
      api,
      route,
    );

  it("lists Services across Vaults, filters by Vault, and adds an OAuth Service with immediate Connect dialog", async () => {
    const created = service({
      id: "s-new",
      vault_id: "v-personal",
      vault_slug: "personal",
      slug: "sentry",
      display_name: "Sentry",
      auth_mode: "oauth21",
      has_credential: false,
    });
    const api = stubApi({
      listVaults: async () => ({ vaults: [vPersonal, vWork] }),
      listServices: async (vaultId: string) => ({
        services: vaultId === "v-personal" ? [sLinear] : [sStripe],
      }),
      createService: async () => ({ service: created }),
      oauthMetadata: async () => ({
        scopes_supported: [],
        configured_scopes: [],
        sensitive_scopes: [],
        configured_scopes_truncated: false,
      }),
    });

    renderAll(api);

    const index = await screen.findByRole("list", { name: "Services" });
    expect(within(index).getByRole("button", { name: /linear/i })).toBeInTheDocument();
    expect(within(index).getByRole("button", { name: /stripe api/i })).toBeInTheDocument();
    // First Service is selected in the editorial inspector; clicking another switches the inspector.
    expect(screen.getByRole("generic", { name: "Service Linear" })).toBeInTheDocument();
    await userEvent.click(within(index).getByRole("button", { name: /stripe api/i }));
    expect(screen.getByRole("generic", { name: "Service Stripe API" })).toBeInTheDocument();

    // Filter to Work only via the Vault dropdown
    const vaultFilter = screen.getByLabelText("Filter by Vault");
    await userEvent.selectOptions(vaultFilter, "v-work");
    expect(within(screen.getByRole("list", { name: "Services" })).queryByRole("button", { name: /linear/i })).not.toBeInTheDocument();
    expect(screen.getByRole("generic", { name: "Service Stripe API" })).toBeInTheDocument();

    // Filter by kind and search, then clear filters
    await userEvent.selectOptions(vaultFilter, "");
    expect(within(screen.getByRole("list", { name: "Services" })).getByRole("button", { name: /linear/i })).toBeInTheDocument();

    await userEvent.selectOptions(screen.getByLabelText("Filter by kind"), "http_upstream");
    expect(within(screen.getByRole("list", { name: "Services" })).queryByRole("button", { name: /linear/i })).not.toBeInTheDocument();
    expect(screen.getByRole("generic", { name: "Service Stripe API" })).toBeInTheDocument();

    await userEvent.type(screen.getByLabelText("Search services"), "nope");
    expect(screen.getByText("No matching Services")).toBeInTheDocument();
    await userEvent.click(screen.getAllByRole("button", { name: "Clear filters" })[0]!);
    expect(within(screen.getByRole("list", { name: "Services" })).getByRole("button", { name: /linear/i })).toBeInTheDocument();
    expect(within(screen.getByRole("list", { name: "Services" })).getByRole("button", { name: /stripe api/i })).toBeInTheDocument();

    // Create an OAuth Service and land directly on Connect OAuth 2.1 (and select the new Service)

    await userEvent.click(screen.getByRole("button", { name: "Add Service" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    const pane = await screen.findByRole("region", { name: "Add Service" });
    await userEvent.type(within(pane).getByLabelText("Display name"), "Sentry");
    await userEvent.type(within(pane).getByLabelText("Upstream MCP URL"), "https://mcp.sentry.dev/mcp");
    await userEvent.click(within(pane).getByRole("button", { name: "Save & Connect OAuth 2.1" }));

    expect(api.createService).toHaveBeenCalledWith(
      "v-personal",
      expect.objectContaining({ slug: "sentry", auth_mode: "oauth21" }),
      expect.any(AbortSignal),
    );
    expect(await screen.findByRole("dialog", { name: /connect oauth 2\.1 — sentry/i })).toBeInTheDocument();
    expect(screen.getByRole("generic", { name: "Service Sentry" })).toBeInTheDocument();
  });

  it("guides Users to create a Vault first when no Vaults exist", async () => {
    const api = stubApi({ listVaults: async () => ({ vaults: [] }) });
    renderAll(api);
    expect(await screen.findByText("Create a Vault first")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /go to vaults/i })).toHaveAttribute("href", "/vaults");
  });

  it("names a Vault that fails to load, keeps the others visible, and retries it", async () => {
    let fail = true;
    const api = stubApi({
      listVaults: async () => ({ vaults: [vPersonal, vWork] }),
      listServices: async (vaultId: string) => {
        if (fail && vaultId === "v-work") throw new Error("upstream unavailable");
        return { services: vaultId === "v-personal" ? [sLinear] : [sStripe] };
      },
    });
    renderAll(api);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Could not load Services in Work");
    expect(alert).toHaveTextContent("upstream unavailable");
    expect(screen.getByRole("generic", { name: "Service Linear" })).toBeInTheDocument();

    fail = false;
    await userEvent.click(within(alert).getByRole("button", { name: "Retry" }));
    expect(await within(screen.getByRole("list", { name: "Services" })).findByRole("button", { name: /stripe api/i })).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("offers a retry instead of Create a Vault first when the Vaults fail to load", async () => {
    let fail = true;
    renderAll(
      stubApi({
        listVaults: async () => {
          if (fail) throw new Error("the server is down");
          return { vaults: [vPersonal] };
        },
        listServices: async () => ({ services: [sLinear] }),
      }),
    );
    expect(await screen.findByText("the server is down")).toBeInTheDocument();
    expect(screen.queryByText("Create a Vault first")).not.toBeInTheDocument();
    fail = false;
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("generic", { name: "Service Linear" })).toBeInTheDocument();
  });

  it.each([
    ["an ambiguous slug", "vault=alpha", "Select a specific Vault"],
    ["an unknown Vault ID", "vault_id=missing", "Vault not found"],
    ["an unknown slug", "vault=missing", "Vault not found"],
    ["a read-only Vault", "vault_id=v-ro", "No Services in Beta"],
  ])("offers no other Vault to add to for %s", async (_what, query, title) => {
    const vaults = [
      vault({ id: "v-a1", slug: "alpha", display_name: "Alpha One" }),
      vault({ id: "v-a2", slug: "alpha", display_name: "Alpha Two" }),
      vault({ id: "v-ro", slug: "beta", display_name: "Beta", my_role: "member" }),
    ];
    renderAll(stubApi({ listVaults: async () => ({ vaults }), listServices: async () => ({ services: [] }) }), `/services?${query}`);
    expect(await screen.findByText(title)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Add Service" })).not.toBeInTheDocument();
  });

  it("closes Delete once the User may only view the Vault", async () => {
    let role: "owner" | "member" = "owner";
    renderAll(
      stubApi({
        listVaults: async () => ({ vaults: [{ ...vPersonal, my_role: role }] }),
        listServices: async () => ({ services: [sLinear] }),
      }),
    );
    await userEvent.click(await screen.findByRole("button", { name: "Delete Linear" }));
    expect(screen.getByRole("dialog", { name: "Delete Linear?" })).toBeInTheDocument();
    role = "member";
    act(() => emitVaultsChanged());
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("refreshes per-Vault ServicesPage on VAULTS_CHANGED so Panic Lock updates Add Service warning", async () => {
    let unlocked = true;
    const api = stubApi({
      listVaults: async () => ({ vaults: [{ ...vPersonal, unlocked }] }),
      listServices: async () => ({ services: [sLinear] }),
    });
    renderWithApi(
      <Routes>
        <Route path="/vaults/:slug/services" element={<ServicesPage />} />
      </Routes>,
      api,
      "/vaults/personal/services",
    );
    expect(await screen.findByRole("generic", { name: "Service Linear" })).toBeInTheDocument();

    unlocked = false;
    act(() => emitVaultsChanged());
    await waitFor(() => expect(screen.getByLabelText("Vault locked")).toBeInTheDocument());

    await userEvent.click(screen.getByRole("button", { name: "Add Service" }));
    expect(await screen.findByText(/vault “personal” is locked/i)).toBeInTheDocument();
  });

  it("edits a Service inline in the detail pane and exits edit when switching Services", async () => {
    const patchService = vi.fn();
    const api = stubApi({
      listVaults: async () => ({ vaults: [vPersonal, vWork] }),
      listServices: async (id: string) => ({ services: id === "v-personal" ? [sLinear] : [sStripe] }),
      patchService,
    });
    renderWithApi(<AllServicesPage />, api);

    const card = await screen.findByRole("generic", { name: "Service Linear" });
    await userEvent.click(within(card).getByRole("button", { name: "Edit Linear" }));

    const editor = await screen.findByRole("region", { name: "Edit Linear" });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(screen.getByRole("list", { name: "Services" })).toBeInTheDocument();

    await userEvent.type(within(editor).getByLabelText("Display name"), " draft");
    await userEvent.click(screen.getByRole("button", { name: /Stripe API/ }));

    expect(screen.queryByRole("region", { name: "Edit Linear" })).not.toBeInTheDocument();
    expect(screen.getByRole("generic", { name: "Service Stripe API" })).toBeInTheDocument();
    expect(patchService).not.toHaveBeenCalled();
  });

  it("shows token hint, updated time, MAST endpoint explanation, and collapses Advanced by default", async () => {
    const hinted = service({
      id: "s-hint",
      vault_id: "v-personal",
      vault_slug: "personal",
      slug: "acme",
      display_name: "Acme API (read)",
      service_kind: "http_upstream",
      auth_mode: "static_bearer",
      upstream_url: "https://public.example.test/",
      mcp_transport: null,
      path_prefix: "/v1",
      credential_hint: "••••9f2a",
      credential_updated_at: Date.now() - 3 * 86_400_000,
    });
    renderWithApi(
      <AllServicesPage />,
      stubApi({
        listVaults: async () => ({ vaults: [vPersonal] }),
        listServices: async () => ({ services: [hinted] }),
      }),
    );

    const card = await screen.findByRole("generic", { name: "Service Acme API (read)" });
    expect(within(card).getByText("MAST endpoint")).toBeInTheDocument();
    expect(within(card).getByLabelText("Token hint")).toHaveTextContent("••••9f2a");
    expect(within(card).getByText(/Static Bearer · updated/)).toBeInTheDocument();

    await userEvent.click(within(card).getByRole("button", { name: "Edit Acme API (read)" }));
    const editor = await screen.findByRole("region", { name: "Edit Acme API (read)" });
    expect(within(editor).getByText(/fixed by vault\/slug/i)).toBeInTheDocument();
    expect(within(editor).queryByLabelText(/allowed hosts/i)).not.toBeInTheDocument();
    expect(within(editor).getByRole("button", { name: /^advanced/i })).toHaveTextContent("Path /v1");

    await userEvent.click(within(editor).getByRole("button", { name: /^advanced/i }));
    expect(within(editor).getByLabelText(/allowed hosts/i)).toBeInTheDocument();
    expect(within(editor).getByLabelText(/path prefix/i)).toHaveValue("/v1");
  });

  it("ignores Escape in the Services search box so an unsaved inline edit is not lost", async () => {
    renderWithApi(
      <AllServicesPage />,
      stubApi({
        listVaults: async () => ({ vaults: [vPersonal] }),
        listServices: async () => ({ services: [sLinear] }),
      }),
    );

    await userEvent.click(await screen.findByRole("button", { name: "Edit Linear" }));
    const editor = await screen.findByRole("region", { name: "Edit Linear" });
    await userEvent.type(within(editor).getByLabelText("Display name"), " draft");

    const search = screen.getByLabelText("Search services");
    await userEvent.click(search);
    await userEvent.type(search, "lin{Escape}");

    expect(screen.getByRole("region", { name: "Edit Linear" })).toBeInTheDocument();
    expect(within(editor).getByLabelText("Display name")).toHaveValue("Linear draft");
  });

  it("exits inline edit when switching Vaults in the dropdown or via per-Vault route navigation", async () => {
    const patchService = vi.fn();
    const vOther = vault({ id: "v-work", slug: "work", display_name: "Work", unlocked: true });
    const api = stubApi({
      listVaults: async () => ({ vaults: [vPersonal, vOther] }),
      listServices: async (id: string) => ({ services: id === "v-personal" ? [sLinear] : [sStripe] }),
      patchService,
    });

    // 1. Dropdown Vault switch on /services
    renderAll(api);
    await userEvent.click(await screen.findByRole("button", { name: "Edit Linear" }));
    await screen.findByRole("region", { name: "Edit Linear" });
    await userEvent.selectOptions(screen.getByLabelText("Filter by Vault"), "v-work");
    expect(screen.queryByRole("region", { name: "Edit Linear" })).not.toBeInTheDocument();
    expect(await screen.findByRole("generic", { name: "Service Stripe API" })).toBeInTheDocument();
    expect(patchService).not.toHaveBeenCalled();

    // 2. Sidebar route switch between /vaults/personal/services and /vaults/work/services
    cleanup();
    renderWithApi(
      <>
        <Link to="/vaults/work/services?vault_id=v-work">Go to Work</Link>
        <Routes>
          <Route path="/vaults/:slug/services" element={<ServicesPage />} />
        </Routes>
      </>,
      api,
      "/vaults/personal/services?vault_id=v-personal",
    );
    await userEvent.click(await screen.findByRole("button", { name: "Edit Linear" }));
    await screen.findByRole("region", { name: "Edit Linear" });
    await userEvent.click(screen.getByRole("link", { name: "Go to Work" }));
    expect(screen.queryByRole("region", { name: "Edit Linear" })).not.toBeInTheDocument();
    expect(await screen.findByRole("generic", { name: "Service Stripe API" })).toBeInTheDocument();
    expect(patchService).not.toHaveBeenCalled();
  });

  it("hides a cached token hint in Display and Edit as soon as the Vault locks", async () => {
    let unlocked = true;
    const hinted = service({
      id: "s-hint-lock",
      vault_id: "v-personal",
      vault_slug: "personal",
      slug: "acme",
      display_name: "Acme API",
      service_kind: "http_upstream",
      auth_mode: "static_bearer",
      upstream_url: "https://api.example.test/",
      mcp_transport: null,
      credential_hint: "••••9f2a",
    });
    renderWithApi(
      <AllServicesPage />,
      stubApi({
        listVaults: async () => ({ vaults: [{ ...vPersonal, unlocked }] }),
        listServices: async () => ({ services: [hinted] }),
      }),
    );

    const card = await screen.findByRole("generic", { name: "Service Acme API" });
    expect(within(card).getByLabelText("Token hint")).toHaveTextContent("••••9f2a");

    unlocked = false;
    act(() => emitVaultsChanged());
    await waitFor(() => expect(within(card).queryByLabelText("Token hint")).not.toBeInTheDocument());

    await userEvent.click(within(card).getByRole("button", { name: "Edit Acme API" }));
    const editor = await screen.findByRole("region", { name: "Edit Acme API" });
    expect(within(editor).queryByText("••••9f2a")).not.toBeInTheDocument();
  });

  it("keeps the Vault picker visible when a filtered Vault fails to load or its last Service is deleted", async () => {
    let services = [sLinear];
    const vOther = vault({ id: "v-work", slug: "work", display_name: "Work", unlocked: true });
    const api = stubApi({
      listVaults: async () => ({ vaults: [vPersonal, vOther] }),
      listServices: async (id: string) => {
        if (id === "v-work") throw new Error("boom");
        return { services };
      },
      deleteService: async () => {
        services = [];
        return { deleted: true };
      },
    });
    renderAll(api, "/services?vault_id=v-personal");

    // Open mobile detail via index click, then delete the sole Service in this Vault
    const list = await screen.findByRole("list", { name: "Services" });
    await userEvent.click(within(list).getByRole("button", { name: /Linear/ }));
    await userEvent.click(await screen.findByRole("button", { name: "Delete Linear" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Delete Linear?" }));
    await userEvent.type(dialog.getByLabelText(/to confirm/i), "linear");
    await userEvent.click(dialog.getByRole("button", { name: "Delete Service" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());

    // Index pane is visible again (not hidden by mobileDetailOpen) with working Vault picker
    const picker = screen.getByLabelText("Filter by Vault");
    expect(picker.closest(".hidden")).toBeNull();

    // Switching to a Vault whose load failed still keeps the picker visible so user can switch away
    await userEvent.selectOptions(picker, "v-work");
    expect(await screen.findByText(/could not load services in work/i)).toBeInTheDocument();
    expect(screen.getByLabelText("Filter by Vault")).toBeInTheDocument();
  });

  it("omits attention text in the index for a locked expired OAuth Service so index and detail agree", async () => {
    const expiredLocked = service({
      id: "s-locked-oauth",
      vault_id: "v-work",
      vault_slug: "work",
      display_name: "Locked OAuth",
      auth_mode: "oauth21",
      has_credential: true,
      has_refresh_token: true,
      credential_expires_at: Date.now() - 60_000,
    });
    renderWithApi(
      <AllServicesPage />,
      stubApi({
        listVaults: async () => ({ vaults: [vWork] }),
        listServices: async () => ({ services: [expiredLocked] }),
      }),
    );
    expect(await screen.findByText(/expired · unlock to check/i)).toBeInTheDocument();
    const list = screen.getByRole("list", { name: "Services" });
    expect(within(list).getByRole("button", { name: /Locked OAuth/ })).not.toHaveTextContent(/expired|no credential/i);
  });
});
