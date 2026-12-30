import type { ReactElement } from "react";
import { describe, expect, it, vi } from "vitest";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { ApiProvider } from "@/app/ApiContext";
import { ApiError, type ApiClient } from "@/lib/api";
import { deferred, renderWithApi, service, stubApi, vault } from "@/test/utils";
import type { CreateServiceRequest, CreateServiceResponse } from "@/lib/types";
import { AddServiceDialog, blankServiceForm, buildCreateServiceRequest } from "./AddService";

const base = { ...blankServiceForm, display_name: "Thing", slug: "thing" };

describe("buildCreateServiceRequest", () => {
  it("http_upstream: auth mode, header/prefix/cookie/placeholder and SSRF allowlist", () => {
    expect(
      buildCreateServiceRequest({
        ...base,
        service_kind: "http_upstream",
        upstream_url: " https://api.example.com ",
        http_auth: "static_header",
        header_name: "X-Api-Key",
        secret: "s3cret",
        header_prefix: "Token ",
        cookie_name: "",
        placeholder: "{{MAST_SECRET}}",
        allowed_cidrs: "10.0.5.0/24, fd00::/64",
      }),
    ).toEqual({
      slug: "thing",
      display_name: "Thing",
      audit_redaction_mode: "truncated_scrubbed",
      service_kind: "http_upstream",
      upstream_url: "https://api.example.com",
      auth_mode: "static_header",
      static_secret: { header_name: "X-Api-Key", value: "s3cret" },
      proxy_config: { header_prefix: "Token", placeholder: "{{MAST_SECRET}}", allowed_cidrs: ["10.0.5.0/24", "fd00::/64"] },
    });
  });

  it("http_upstream: path prefix in proxy config, separate cookie value only inside the encrypted static secret", () => {
    const r = buildCreateServiceRequest({
      ...base,
      service_kind: "http_upstream",
      upstream_url: "https://api.example.com",
      http_auth: "static_header",
      header_name: "X-Api-Key",
      secret: "placeholder-secret",
      placeholder: "{{MAST_SECRET}}",
      cookie_name: "session",
      cookie_value: "cookie-secret",
      path_prefix: " /v1/read ",
    });
    expect(r.proxy_config).toEqual({ cookie_name: "session", placeholder: "{{MAST_SECRET}}", path_prefix: "/v1/read" });
    expect(r.static_secret).toEqual({ header_name: "X-Api-Key", value: "placeholder-secret", cookie_value: "cookie-secret" });
    expect(JSON.stringify(r.proxy_config)).not.toContain("cookie-secret");
  });

  it("http_upstream supports OAuth 2.1 (DCR when no client ID, static client otherwise) without a static secret", () => {
    const dcr = buildCreateServiceRequest({ ...base, service_kind: "http_upstream", upstream_url: "https://api.example.com", http_auth: "oauth21", secret: "ignored" });
    expect(dcr).toMatchObject({ service_kind: "http_upstream", auth_mode: "oauth21" });
    expect(dcr.static_secret).toBeUndefined();
    expect(dcr.oauth_client).toBeUndefined();

    const fixed = buildCreateServiceRequest({
      ...base,
      service_kind: "http_upstream",
      upstream_url: "https://api.example.com",
      http_auth: "oauth21",
      client_id: "cid",
      scopes: "read write",
    });
    expect(fixed.oauth_client).toEqual({ client_id: "cid", scopes: ["read", "write"] });
  });

  it.each([
    ["mcp_remote", { auth: "oauth_static" }],
    ["http_upstream", { http_auth: "oauth21" }],
  ] as const)("%s refuses an OAuth client with HTTP Basic but no secret", (service_kind, auth) => {
    const form = { ...base, ...auth, service_kind, upstream_url: "https://x.test", client_id: "cid", token_auth_method: "basic" as const };
    expect(() => buildCreateServiceRequest(form)).toThrow(/http basic.*requires a client secret/i);
    expect(buildCreateServiceRequest({ ...form, client_secret: "cs" }).oauth_client).toEqual({
      client_id: "cid",
      client_secret: "cs",
      token_auth_method: "basic",
    });
  });

  it("http_upstream with HTTP Basic sends a login, not a static secret", () => {
    const r = buildCreateServiceRequest({ ...base, service_kind: "http_upstream", upstream_url: "https://x.test", http_auth: "http_basic", basic_username: "svc", secret: "pw" });
    expect(r).toMatchObject({ auth_mode: "http_basic", generic_login: { username: "svc", password: "pw" } });
    expect(r.static_secret).toBeUndefined();
    expect(r.proxy_config).toBeUndefined();
  });

  it("ssh_target asks the server to generate an SSH CA", () => {
    expect(buildCreateServiceRequest({ ...base, service_kind: "ssh_target" })).toEqual({
      slug: "thing",
      display_name: "Thing",
      audit_redaction_mode: "truncated_scrubbed",
      service_kind: "ssh_target",
      auth_mode: "ssh_ca",
      generate_ssh_ca: true,
    });
  });

  it("generic_secret defaults break-glass checkout to OFF", () => {
    const r = buildCreateServiceRequest({ ...base, service_kind: "generic_secret", login_username: "me", login_password: "pw", login_url: "https://app.test" });
    expect(r.generic_login).toEqual({ username: "me", password: "pw", url: "https://app.test", allow_break_glass_checkout: false });
    expect(r.upstream_url).toBe("https://app.test");
  });
});

describe("AddServiceDialog", () => {
  it("creates an SSH target and displays the generated TrustedUserCAKeys public key", async () => {
    const created = service({ id: "ssh1", service_kind: "ssh_target", auth_mode: "ssh_ca", display_name: "Prod SSH", slug: "prod-ssh", upstream_url: null });
    const api = stubApi({
      createService: async () => ({ service: created }),
      getSshCaPublicKey: async () => ({ service_id: "ssh1", ca_public_key: "ssh-ed25519 AAAAC3Nza mast-ca" }),
    });
    renderWithApi(<AddServiceDialog open vaults={[vault()]} onClose={() => {}} onCreated={() => {}} />, api);

    await userEvent.click(screen.getByRole("radio", { name: /ssh target/i }));
    await userEvent.type(screen.getByLabelText("Display name"), "Prod SSH");
    await userEvent.click(screen.getByRole("button", { name: "Add Service" }));

    const body = (api.createService as unknown as { mock: { calls: [string, CreateServiceRequest][] } }).mock.calls[0]![1];
    expect(body).toMatchObject({ service_kind: "ssh_target", auth_mode: "ssh_ca", generate_ssh_ca: true, slug: "prod-ssh" });
    const dialog = await screen.findByRole("dialog", { name: /ssh ca ready/i });
    expect(await within(dialog).findByLabelText("SSH CA public key")).toHaveTextContent("ssh-ed25519 AAAAC3Nza mast-ca");
    expect(within(dialog).getAllByText(/TrustedUserCAKeys/).length).toBeGreaterThan(0);
  });

  it("does not submit an OAuth client with HTTP Basic until it has a secret", async () => {
    const api = stubApi({ createService: async () => ({ service: service() }) });
    renderWithApi(<AddServiceDialog open vaults={[vault()]} onClose={() => {}} onCreated={() => {}} />, api);
    await userEvent.type(screen.getByLabelText("Display name"), "Mail");
    await userEvent.type(screen.getByLabelText("Upstream MCP URL"), "https://mcp.example.com/mcp");
    await userEvent.selectOptions(screen.getByLabelText("Authentication"), "oauth_static");
    await userEvent.type(screen.getByLabelText("Client ID"), "cid");
    expect(screen.getByLabelText("Client secret (optional)")).not.toBeRequired();
    await userEvent.selectOptions(screen.getByLabelText("Token auth method"), "basic");

    expect(screen.getByLabelText("Client secret")).toBeRequired();
    await userEvent.click(screen.getByRole("button", { name: "Save & Connect OAuth 2.1" }));
    expect(api.createService).not.toHaveBeenCalled();

    await userEvent.type(screen.getByLabelText("Client secret"), "cs");
    await userEvent.click(screen.getByRole("button", { name: "Save & Connect OAuth 2.1" }));
    expect(api.createService).toHaveBeenCalledWith(
      vault().id,
      expect.objectContaining({ oauth_client: { client_id: "cid", client_secret: "cs", token_auth_method: "basic" } }),
      expect.any(AbortSignal),
    );
  });

  it("asks for no secret while an HTTP Service without a client ID registers its own client", async () => {
    renderWithApi(<AddServiceDialog open vaults={[vault()]} onClose={() => {}} onCreated={() => {}} />, stubApi({}));
    await userEvent.click(screen.getByRole("radio", { name: /http/i }));
    await userEvent.selectOptions(screen.getByLabelText("Credential injection"), "oauth21");
    await userEvent.selectOptions(screen.getByLabelText("Token auth method"), "basic");
    expect(screen.getByLabelText("Client secret (optional)")).not.toBeRequired();
    await userEvent.type(screen.getByLabelText(/client id/i), "cid");
    expect(screen.getByLabelText("Client secret")).toBeRequired();
  });

  it("generic login: break-glass toggle is off by default and must be explicitly enabled", async () => {
    const api = stubApi({ createService: async () => ({ service: service({ service_kind: "generic_secret" }) }) });
    renderWithApi(<AddServiceDialog open vaults={[vault()]} onClose={() => {}} onCreated={() => {}} />, api);

    await userEvent.click(screen.getByRole("radio", { name: /login \/ password/i }));
    await userEvent.type(screen.getByLabelText("Display name"), "Bank");
    await userEvent.type(screen.getByLabelText("Username"), "me@example.com");
    await userEvent.type(screen.getByLabelText("Password"), "hunter2hunter2");
    await userEvent.click(screen.getByRole("button", { name: /advanced options/i }));
    const toggle = screen.getByRole("checkbox", { name: /allow break-glass checkout/i });
    expect(toggle).not.toBeChecked();
    await userEvent.click(toggle);
    expect(screen.getByText(/raw secrets leave mast/i)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Add Service" }));

    const body = (api.createService as unknown as { mock: { calls: [string, CreateServiceRequest][] } }).mock.calls[0]![1];
    expect(body.generic_login).toMatchObject({ username: "me@example.com", allow_break_glass_checkout: true });
  });

  it("http_upstream shows the /proxy URL hint and keeps advanced proxy fields behind Advanced options", async () => {
    renderWithApi(<AddServiceDialog open vaults={[vault()]} onClose={() => {}} onCreated={() => {}} />, stubApi({}));
    await userEvent.click(screen.getByRole("radio", { name: /api token \/ http proxy/i }));
    await userEvent.type(screen.getByLabelText("Display name"), "OpenAI");
    expect(screen.getByText("/proxy/personal/openai/…")).toBeInTheDocument();
    expect(screen.queryByLabelText(/ssrf egress allowlist/i)).not.toBeInTheDocument();

    const advBtn = screen.getByRole("button", { name: /advanced options/i });
    await userEvent.click(advBtn);
    const cidr = screen.getByLabelText(/ssrf egress allowlist/i);
    expect(cidr).toBeInTheDocument();
    await userEvent.type(cidr, "192.0.2.0/24, 2001:db8::/32");
    await userEvent.click(advBtn);
    expect(within(advBtn).getByText("Customized")).toBeInTheDocument();
  });

  it("lets the User choose among multiple Vaults, warns on locked Vaults, and signals connectOAuth for OAuth 2.1", async () => {
    const vLocked = vault({ id: "01VLOCK", slug: "work", display_name: "Work", unlocked: false });
    const vOpen = vault({ id: "01VOPEN", slug: "personal", display_name: "Personal", unlocked: true });
    const created = service({ id: "svc-oauth", vault_id: "01VOPEN", auth_mode: "oauth21" });
    const calls: { service: typeof created; connectOAuth?: boolean }[] = [];
    const api = stubApi({ createService: async () => ({ service: created }) });

    renderWithApi(
      <AddServiceDialog
        open
        vaults={[vLocked, vOpen]}
        onClose={() => {}}
        onCreated={(s, opts) => calls.push({ service: s, connectOAuth: opts?.connectOAuth })}
      />,
      api,
    );

    const vaultSelect = screen.getByLabelText("Vault");
    // Defaults to the first unlocked Vault
    expect(vaultSelect).toHaveValue("01VOPEN");
    expect(screen.queryByText(/is locked/i)).not.toBeInTheDocument();

    // Selecting a locked Vault shows a warning
    await userEvent.selectOptions(vaultSelect, "01VLOCK");
    expect(screen.getByText(/vault “work” is locked/i)).toBeInTheDocument();

    // Switch back to Personal and create an OAuth 2.1 MCP Service
    await userEvent.selectOptions(vaultSelect, "01VOPEN");
    await userEvent.type(screen.getByLabelText("Display name"), "Linear");
    await userEvent.type(screen.getByLabelText("Upstream MCP URL"), "https://mcp.example.test/mcp");
    await userEvent.click(screen.getByRole("button", { name: "Save & Connect OAuth 2.1" }));

    expect(api.createService).toHaveBeenCalledWith(
      "01VOPEN",
      expect.objectContaining({ slug: "linear", auth_mode: "oauth21" }),
      expect.any(AbortSignal),
    );
    expect(calls).toEqual([{ service: created, connectOAuth: true }]);
  });

  it("clears secrets on manual Vault switch and refuses to cross Vault boundaries if access is lost", async () => {
    const vA = vault({ id: "vA", slug: "alpha", display_name: "Alpha", unlocked: true });
    const vB = vault({ id: "vB", slug: "beta", display_name: "Beta", unlocked: true });
    const api = stubApi({ createService: async () => ({ service: service() }) });
    const view = renderWithApi(
      <AddServiceDialog open vaults={[vA, vB]} onClose={() => {}} onCreated={() => {}} />,
      api,
    );

    await userEvent.click(screen.getByRole("radio", { name: /login \/ password/i }));
    await userEvent.type(screen.getByLabelText("Display name"), "Bank");
    await userEvent.type(screen.getByLabelText("Username"), "alice");
    await userEvent.type(screen.getByLabelText("Password"), "alpha-only-secret");

    // Manual switch clears typed password so it never crosses Vaults
    await userEvent.selectOptions(screen.getByLabelText("Vault"), "vB");
    expect(screen.getByLabelText("Password")).toHaveValue("");
    await userEvent.selectOptions(screen.getByLabelText("Vault"), "vA");
    await userEvent.type(screen.getByLabelText("Password"), "alpha-secret-2");

    // Alpha loses edit permission while Beta remains editable -> must NOT fall back to Beta
    view.rerender(
      <ApiProvider client={api}>
        <MemoryRouter>
          <AddServiceDialog open vaults={[vB]} onClose={() => {}} onCreated={() => {}} />
        </MemoryRouter>
      </ApiProvider>,
    );

    expect(await screen.findByText("Target Vault unavailable")).toBeInTheDocument();
    expect(screen.getByLabelText("Password")).toHaveValue("");
    expect(screen.getByRole("button", { name: "Add Service" })).toBeDisabled();
    expect(api.createService).not.toHaveBeenCalled();
  });

  it("invalidates the draft if the fixed route Vault changes while open", async () => {
    const vA = vault({ id: "vA", slug: "alpha", display_name: "Alpha", unlocked: true });
    const vB = vault({ id: "vB", slug: "beta", display_name: "Beta", unlocked: true });
    const api = stubApi({ createService: async () => ({ service: service() }) });
    const view = renderWithApi(
      <AddServiceDialog open vaults={[vA]} onClose={() => {}} onCreated={() => {}} />,
      api,
    );

    await userEvent.click(screen.getByRole("radio", { name: /api token \/ http proxy/i }));
    await userEvent.type(screen.getByLabelText("Bearer token"), "tok-alpha");

    view.rerender(
      <ApiProvider client={api}>
        <MemoryRouter>
          <AddServiceDialog open vaults={[vB]} onClose={() => {}} onCreated={() => {}} />
        </MemoryRouter>
      </ApiProvider>,
    );

    expect(await screen.findByText("Target Vault unavailable")).toBeInTheDocument();
    expect(screen.getByLabelText("Bearer token")).toHaveValue("");
    expect(screen.getByRole("button", { name: "Add Service" })).toBeDisabled();
  });

  it("drops inaccessible cookie_value when switching from static_header to static_bearer", async () => {
    const api = stubApi({ createService: async () => ({ service: service({ service_kind: "http_upstream" }) }) });
    renderWithApi(<AddServiceDialog open vaults={[vault()]} onClose={() => {}} onCreated={() => {}} />, api);

    await userEvent.click(screen.getByRole("radio", { name: /api token \/ http proxy/i }));
    await userEvent.type(screen.getByLabelText("Display name"), "API");
    await userEvent.type(screen.getByLabelText("Upstream base URL"), "https://api.example.test");
    await userEvent.selectOptions(screen.getByLabelText("Credential injection"), "static_header");
    await userEvent.click(screen.getByRole("button", { name: /advanced options/i }));
    await userEvent.type(screen.getByLabelText(/cookie name/i), "sid");
    await userEvent.type(screen.getByLabelText(/separate cookie value/i), "cookie-secret");

    await userEvent.selectOptions(screen.getByLabelText("Credential injection"), "static_bearer");
    await userEvent.type(screen.getByLabelText("Bearer token"), "bearer-only");
    await userEvent.click(screen.getByRole("button", { name: "Add Service" }));

    const body = (api.createService as unknown as { mock: { calls: [string, CreateServiceRequest][] } }).mock.calls[0]![1];
    expect(body.static_secret).toEqual({ value: "bearer-only" });
    expect(body.proxy_config).toBeUndefined();
  });

  it("recomputes the unlocked default on fresh reopen after a cancelled locked choice", async () => {
    const vLocked = vault({ id: "vLock", slug: "work", display_name: "Work", unlocked: false });
    const vOpen = vault({ id: "vOpen", slug: "personal", display_name: "Personal", unlocked: true });
    const api = stubApi({});
    const view = renderWithApi(
      <AddServiceDialog open vaults={[vLocked, vOpen]} onClose={() => {}} onCreated={() => {}} />,
      api,
    );

    await userEvent.selectOptions(screen.getByLabelText("Vault"), "vLock");
    expect(screen.getByLabelText("Vault")).toHaveValue("vLock");

    // Close and reopen
    view.rerender(
      <ApiProvider client={api}>
        <MemoryRouter>
          <AddServiceDialog open={false} vaults={[vLocked, vOpen]} onClose={() => {}} onCreated={() => {}} />
        </MemoryRouter>
      </ApiProvider>,
    );
    view.rerender(
      <ApiProvider client={api}>
        <MemoryRouter>
          <AddServiceDialog open vaults={[vLocked, vOpen]} onClose={() => {}} onCreated={() => {}} />
        </MemoryRouter>
      </ApiProvider>,
    );
    expect(screen.getByLabelText("Vault")).toHaveValue("vOpen");
  });

  it("cancels an in-flight create when dismissed, so that a late answer cannot clobber a new draft", async () => {
    const first = deferred<CreateServiceResponse>();
    const signals: AbortSignal[] = [];
    const onCreated = vi.fn();
    let openState = true;
    const api = stubApi({
      createService: (_vaultId: string, _b: CreateServiceRequest, signal?: AbortSignal) => {
        if (signal) signals.push(signal);
        return first.promise;
      },
    });
    const renderDlg = (open: boolean) => (
      <ApiProvider client={api}>
        <MemoryRouter>
          <AddServiceDialog
            open={open}
            vaults={[vault()]}
            onClose={() => {
              openState = false;
            }}
            onCreated={onCreated}
          />
        </MemoryRouter>
      </ApiProvider>
    );
    const view = renderWithApi(<div />, api);
    view.rerender(renderDlg(true));

    await userEvent.type(screen.getByLabelText("Display name"), "First");
    await userEvent.type(screen.getByLabelText("Upstream MCP URL"), "https://first.example.test/mcp");
    await userEvent.click(screen.getByRole("button", { name: "Save & Connect OAuth 2.1" }));
    await waitFor(() => expect(signals).toHaveLength(1));

    // Dismiss while pending, then reopen and start typing a new draft
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(openState).toBe(false);
    expect(signals[0]!.aborted).toBe(true);
    view.rerender(renderDlg(false));
    view.rerender(renderDlg(true));

    await userEvent.type(screen.getByLabelText("Display name"), "Second");

    // Late resolution of the cancelled first request must NOT fire onCreated or erase "Second"
    await act(async () => {
      first.resolve({ service: service({ id: "old", display_name: "First" }) });
    });
    expect(onCreated).not.toHaveBeenCalled();
    expect(screen.getByLabelText("Display name")).toHaveValue("Second");
  });

  const add = (props: Partial<Parameters<typeof AddServiceDialog>[0]> = {}) => (
    <AddServiceDialog open vaults={[vault()]} onClose={() => {}} onCreated={() => {}} {...props} />
  );
  const rerendered = (api: ApiClient, ui: ReactElement) => (
    <ApiProvider client={api}>
      <MemoryRouter>{ui}</MemoryRouter>
    </ApiProvider>
  );

  /** Fills in an HTTP Service with a Bearer token, ready to be added. */
  async function fillHttp() {
    await userEvent.click(screen.getByRole("radio", { name: /api token \/ http proxy/i }));
    await userEvent.type(screen.getByLabelText("Display name"), "Local API");
    await userEvent.type(screen.getByLabelText("Upstream base URL"), "http://localhost:9000");
    await userEvent.type(screen.getByLabelText("Bearer token"), "tok-1");
  }

  it("keeps the typed Credential when a non-Admin is refused with 403", async () => {
    const onClose = vi.fn();
    const refuse = async () => {
      throw new ApiError(403, "forbidden", "Loopback upstream URLs require an administrator");
    };
    renderWithApi(add({ onClose }), stubApi({ createService: refuse }));
    await fillHttp();
    await userEvent.click(screen.getByRole("button", { name: "Add Service" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Loopback upstream URLs require an administrator");
    expect(screen.getByLabelText("Bearer token")).toHaveValue("tok-1");
    expect(onClose).not.toHaveBeenCalled();
  });

  it("keeps the draft when the Vault got locked, and adds it once a recheck finds it unlocked", async () => {
    let unlocked = false; // it was locked after the page had loaded it
    const api = stubApi({
      createService: async () => {
        if (!unlocked) throw new ApiError(423, "vault_locked", "Vault is locked");
        return { service: service({ service_kind: "http_upstream", auth_mode: "static_bearer" }) };
      },
    });
    const onCreated = vi.fn();
    const onRefresh = () => view.rerender(rerendered(api, add({ vaults: [vault({ unlocked })], onCreated, onRefresh })));
    const view = renderWithApi(add({ onCreated, onRefresh }), api);
    await fillHttp();
    await userEvent.click(screen.getByRole("button", { name: "Add Service" }));
    expect(await screen.findByText("Vault is locked")).toBeInTheDocument();
    expect(screen.getByLabelText("Bearer token")).toHaveValue("tok-1");

    await userEvent.click(screen.getByRole("button", { name: "Recheck Vault" }));
    expect(screen.getByRole("button", { name: "Add Service" })).toBeDisabled();
    unlocked = true;
    await userEvent.click(screen.getByRole("button", { name: "Recheck Vault" }));
    await userEvent.click(screen.getByRole("button", { name: "Add Service" }));
    await waitFor(() => expect(onCreated).toHaveBeenCalledTimes(1));
    const [first, second] = vi.mocked(api.createService).mock.calls.map(([, body]) => body);
    expect(second).toEqual(first);
    expect(second!.static_secret).toEqual({ value: "tok-1" });
  });

  it("clears a typed Credential when the Vault gets locked meanwhile", async () => {
    const api = stubApi({});
    const view = renderWithApi(add(), api);
    await fillHttp();
    view.rerender(rerendered(api, add({ vaults: [vault({ unlocked: false })] })));
    expect(screen.getByLabelText("Bearer token")).toHaveValue("");
    expect(screen.getByLabelText("Display name")).toHaveValue("Local API");
  });

  it("stores no Credential in a locked Vault, but registers an OAuth Service", async () => {
    renderWithApi(add({ vaults: [vault({ unlocked: false })] }), stubApi({}));
    expect(screen.getByRole("button", { name: "Save & Connect OAuth 2.1" })).toBeEnabled();
    await userEvent.selectOptions(screen.getByLabelText("Authentication"), "oauth_static");
    expect(screen.getByRole("button", { name: "Save & Connect OAuth 2.1" })).toBeDisabled();
    expect(screen.getByRole("alert")).toHaveTextContent(/unlock it on the vaults page/i);
  });

  it("moves through the kinds with the arrow keys", async () => {
    renderWithApi(add(), stubApi({}));
    const radios = screen.getAllByRole("radio");
    radios[0]!.focus();
    await userEvent.keyboard("{ArrowRight}");
    expect(radios[1]).toHaveFocus();
    expect(radios[1]).toBeChecked();
    await userEvent.keyboard("{ArrowUp}{ArrowLeft}");
    expect(radios[3]).toHaveFocus();
    expect(radios.map((radio) => radio.tabIndex)).toEqual([-1, -1, -1, 0]);
  });

  it("does not submit an audit redaction that a Login cannot show", async () => {
    const api = stubApi({ createService: async () => ({ service: service({ service_kind: "generic_secret" }) }) });
    renderWithApi(add(), api);
    await userEvent.click(screen.getByRole("button", { name: /advanced options/i }));
    await userEvent.selectOptions(screen.getByLabelText("Audit redaction"), "keys_only");
    await userEvent.click(screen.getByRole("radio", { name: /login \/ password/i }));
    await userEvent.type(screen.getByLabelText("Display name"), "Bank");
    await userEvent.type(screen.getByLabelText("Username"), "alice");
    await userEvent.type(screen.getByLabelText("Password"), "pw");
    await userEvent.click(screen.getByRole("button", { name: "Add Service" }));
    expect(vi.mocked(api.createService).mock.calls[0]![1].audit_redaction_mode).toBe("truncated_scrubbed");
  });
});
