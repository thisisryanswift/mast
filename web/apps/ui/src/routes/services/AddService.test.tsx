import { describe, expect, it } from "vitest";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { renderWithApi, service, stubApi, vault } from "@/test/utils";
import type { CreateServiceRequest } from "@/lib/types";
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
    renderWithApi(<AddServiceDialog open vault={vault()} onClose={() => {}} onCreated={() => {}} />, api);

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
    renderWithApi(<AddServiceDialog open vault={vault()} onClose={() => {}} onCreated={() => {}} />, api);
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
    );
  });

  it("asks for no secret while an HTTP Service without a client ID registers its own client", async () => {
    renderWithApi(<AddServiceDialog open vault={vault()} onClose={() => {}} onCreated={() => {}} />, stubApi({}));
    await userEvent.click(screen.getByRole("radio", { name: /http/i }));
    await userEvent.selectOptions(screen.getByLabelText("Credential injection"), "oauth21");
    await userEvent.selectOptions(screen.getByLabelText("Token auth method"), "basic");
    expect(screen.getByLabelText("Client secret (optional)")).not.toBeRequired();
    await userEvent.type(screen.getByLabelText(/client id/i), "cid");
    expect(screen.getByLabelText("Client secret")).toBeRequired();
  });

  it("generic login: break-glass toggle is off by default and must be explicitly enabled", async () => {
    const api = stubApi({ createService: async () => ({ service: service({ service_kind: "generic_secret" }) }) });
    renderWithApi(<AddServiceDialog open vault={vault()} onClose={() => {}} onCreated={() => {}} />, api);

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
    renderWithApi(<AddServiceDialog open vault={vault()} onClose={() => {}} onCreated={() => {}} />, stubApi({}));
    await userEvent.click(screen.getByRole("radio", { name: /api token \/ http proxy/i }));
    await userEvent.type(screen.getByLabelText("Display name"), "OpenAI");
    expect(screen.getByText("/proxy/personal/openai/…")).toBeInTheDocument();
    expect(screen.queryByLabelText(/ssrf egress allowlist/i)).not.toBeInTheDocument();

    const advBtn = screen.getByRole("button", { name: /advanced options/i });
    await userEvent.click(advBtn);
    const cidr = screen.getByLabelText(/ssrf egress allowlist/i);
    expect(cidr).toBeInTheDocument();
    await userEvent.type(cidr, "10.0.5.0/24");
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

    expect(api.createService).toHaveBeenCalledWith("01VOPEN", expect.objectContaining({ slug: "linear", auth_mode: "oauth21" }));
    expect(calls).toEqual([{ service: created, connectOAuth: true }]);
  });
});
