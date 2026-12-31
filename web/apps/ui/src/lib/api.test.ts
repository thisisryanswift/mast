import { MastAdminClient, MastSdkError } from "@mast/sdk";
import { describe, expect, it, vi } from "vitest";
import { deferred, editImpact } from "@/test/utils";
import { ApiError, createApiClient } from "./api";

function jsonResponse(status: number, body: unknown): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function headersOf(call: unknown[]): Record<string, string> {
  return (call[1] as RequestInit).headers as Record<string, string>;
}

describe("api client", () => {
  it("sends X-MAST-CSRF and credentials on every mutating method, but not on GET", async () => {
    const fetch = vi.fn(async (..._args: unknown[]) => jsonResponse(200, { ok: true }));
    const api = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch });

    await api.listVaults();
    await api.lockVault("v1");
    await api.patchVault("v1", { display_name: "x" });
    await api.putGrantRules("g1", { rules: [] });
    fetch.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await api.deleteAgent("a1");

    const [get, post, patch, put, del] = fetch.mock.calls;
    expect((get![1] as RequestInit).method).toBe("GET");
    expect(headersOf(get!)["X-MAST-CSRF"]).toBeUndefined();
    for (const [call, method] of [[post, "POST"], [patch, "PATCH"], [put, "PUT"], [del, "DELETE"]] as const) {
      const init = call![1] as RequestInit;
      expect(init.method).toBe(method);
      expect(headersOf(call!)["X-MAST-CSRF"]).toBe("1");
    }
    for (const call of fetch.mock.calls) expect((call[1] as RequestInit).credentials).toBe("include");
  });

  it("reads OAuth metadata at the contract path and can be aborted", async () => {
    const fetch = vi.fn(async (..._args: unknown[]) => jsonResponse(200, { scopes_supported: [] }));
    const api = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch });
    const { signal } = new AbortController();
    await api.oauthMetadata("s/1", signal);
    const [url, init] = fetch.mock.calls[0] as [string, RequestInit];
    expect(`${init.method} ${url}`).toBe("GET /api/v1/services/s%2F1/oauth/metadata");
    expect(init.signal).toBe(signal);
  });

  it("Shared Vault members, Vault Key rotation and passkey key-type use contract paths and bodies", async () => {
    const fetch = vi.fn(async (..._args: unknown[]) => jsonResponse(200, {}));
    const api = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch });

    await api.listVaultMembers("v1");
    await api.addVaultMember("v1", { user_id: "u2", role: "editor" });
    await api.updateVaultMember("v1", "u2", { role: "member" });
    fetch.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await api.removeVaultMember("v1", "u2");
    await api.rotateVaultKey("v1");
    await api.passkeyRegisterStart("YubiKey", "security_key");
    await api.passkeyRegisterStart("Laptop");

    const calls = fetch.mock.calls.map((c) => {
      const init = c[1] as RequestInit;
      return [`${init.method} ${c[0] as string}`, init.body ? JSON.parse(init.body as string) : undefined];
    });
    expect(calls).toEqual([
      ["GET /api/v1/vaults/v1/members", undefined],
      ["POST /api/v1/vaults/v1/members", { user_id: "u2", role: "editor" }],
      ["PATCH /api/v1/vaults/v1/members/u2", { role: "member" }],
      ["DELETE /api/v1/vaults/v1/members/u2", undefined],
      ["POST /api/v1/vaults/v1/rotate-key", {}],
      ["POST /api/v1/auth/passkeys/register/start", { label: "YubiKey", authenticator_type: "security_key" }],
      ["POST /api/v1/auth/passkeys/register/start", { label: "Laptop" }],
    ]);
    expect(api.approvalsStreamUrl()).toBe("/api/v1/approvals/stream");
  });

  it("builds contract paths and JSON bodies", async () => {
    const fetch = vi.fn(async (..._args: unknown[]) => jsonResponse(200, {}));
    const api = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch });

    await api.decideApproval("ap/1", { decision: "approve_lease", lease_ttl_seconds: 900 });
    await api.listAudit({
      decision: "deny", limit: 50, agent_id: undefined,
      event_type: "auth.setup,auth.login", exclude_event_types: "auth.login",
    });

    expect(fetch.mock.calls[0]![0]).toBe("/api/v1/approvals/ap%2F1/decide");
    expect(JSON.parse((fetch.mock.calls[0]![1] as RequestInit).body as string)).toEqual({
      decision: "approve_lease",
      lease_ttl_seconds: 900,
    });
    expect(fetch.mock.calls[1]![0]).toBe(
      "/api/v1/audit?decision=deny&limit=50&event_type=auth.setup%2Cauth.login&exclude_event_types=auth.login",
    );
  });

  it("returns undefined for 204 No Content", async () => {
    const fetch = vi.fn(async () => new Response(null, { status: 204 }));
    const api = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch });
    await expect(api.logout()).resolves.toBeUndefined();
  });

  it("maps the error envelope to a typed ApiError", async () => {
    const fetch = vi.fn(async () =>
      jsonResponse(423, { error: { code: "vault_locked", message: "Vault is locked", details: { vault_id: "v1" } } }),
    );
    const api = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch });
    const err = await api.syncTools("s1").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 423, code: "vault_locked", message: "Vault is locked", details: { vault_id: "v1" } });
  });

  it("falls back to a status-derived code for non-envelope errors", async () => {
    const fetch = vi.fn(async () => new Response("<html>bad gateway</html>", { status: 401, statusText: "Unauthorized" }));
    const api = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch });
    await expect(api.me()).rejects.toMatchObject({ status: 401, code: "unauthorized" });
  });

  it.each([
    [410, { error: { code: "not_found", message: "Expired" } }, "not_found", "Expired"],
    [409, { error: { code: "conflict", message: "Changed", details: { consent_changed: true } } }, "conflict", "Changed"],
    [423, "<html>locked</html>", "vault_locked", "Request failed (423)"],
    [500, null, "internal_error", "Request failed (500)"],
    [418, { error: "teapot" }, "internal_error", "Request failed (418)"],
    [403, { error: { code: "unexpected", message: {}, details: 3 } }, "forbidden", "Request failed (403)"],
  ])("reads a %i error like the SDK does", async (status, body, code, message) => {
    const fetch = async () => jsonResponse(status, body);
    const expected = {
      status,
      code,
      message,
      details: status === 409 ? { consent_changed: true } : {},
    };
    const ui = await createApiClient({ fetch }).listVaults().catch((e: unknown) => e);
    const sdk = await new MastAdminClient({ baseUrl: "", fetch }).listVaults().catch((e: unknown) => e);
    expect(ui).toBeInstanceOf(ApiError);
    expect(ui).toMatchObject(expected);
    expect(sdk).toBeInstanceOf(MastSdkError);
    expect(sdk).toMatchObject(expected);
  });

  it("on step_up_required runs the step-up handler and retries the request once", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse(403, { error: { code: "step_up_required", message: "Step-up required" } }))
      .mockResolvedValueOnce(jsonResponse(201, { agent: { id: "a1" } }));
    const onStepUpRequired = vi.fn(async () => true);
    const api = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch, onStepUpRequired });

    await expect(api.createAgent({ slug: "a", display_name: "A" })).resolves.toEqual({ agent: { id: "a1" } });
    expect(onStepUpRequired).toHaveBeenCalledTimes(1);
    expect(fetch).toHaveBeenCalledTimes(2);
    expect((fetch.mock.calls[1]![1] as RequestInit).body).toBe((fetch.mock.calls[0]![1] as RequestInit).body);
  });

  it("repeats exactly the same request after step-up, CSRF header, session cookie and signal included", async () => {
    const fetch = vi
      .fn(async (..._args: unknown[]) => jsonResponse(200, {}))
      .mockResolvedValueOnce(jsonResponse(403, { error: { code: "step_up_required", message: "Step-up required" } }))
      .mockResolvedValueOnce(jsonResponse(200, {}))
      .mockResolvedValueOnce(jsonResponse(403, { error: { code: "step_up_required", message: "Step-up required" } }));
    const api = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch, onStepUpRequired: async () => true });
    const { signal } = new AbortController();

    await api.putGrantRules("g1", { rules: [] });
    await api.oauthMetadata("s1", signal);

    const [put, putAgain, get, getAgain] = fetch.mock.calls;
    expect(putAgain).toEqual(put);
    expect(putAgain).toEqual([
      "/api/v1/grants/g1/rules",
      {
        method: "PUT",
        headers: { Accept: "application/json", "X-MAST-CSRF": "1", "Content-Type": "application/json" },
        credentials: "include",
        body: '{"rules":[]}',
      },
    ]);
    expect(getAgain).toEqual(get);
    expect((getAgain![1] as RequestInit).signal).toBe(signal);
    expect(headersOf(getAgain!)).toEqual({ Accept: "application/json" });
  });

  it("knows a failed upstream authentication from other upstream failures", async () => {
    const fetch = async () => jsonResponse(502, { error: { code: "upstream_auth_failed", message: "Credential refused" } });
    await expect(createApiClient({ fetch }).syncTools("s1")).rejects.toMatchObject({
      status: 502,
      code: "upstream_auth_failed",
      message: "Credential refused",
    });
  });

  it.each([
    [401, { code: "step_up_required", message: "Session expired" }, 1],
    [500, { code: "step_up_required", message: "Broken" }, 0],
    [403, { code: "step_up_required", message: {} }, 0],
    [403, { code: "step_up_required", message: "m", details: 3 }, 0],
  ])("neither prompts for step-up nor repeats a mutation refused with %i %j", async (status, error, signedOut) => {
    const fetch = vi.fn(async () => jsonResponse(status, { error }));
    const onStepUpRequired = vi.fn(async () => true);
    const onUnauthorized = vi.fn();
    const api = createApiClient({ fetch, onStepUpRequired, onUnauthorized });

    const err = await api.deleteVault("v1").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status, isStepUpRequired: false });
    expect(onStepUpRequired).not.toHaveBeenCalled();
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(onUnauthorized).toHaveBeenCalledTimes(signedOut);
  });

  it.each([true, false])("does not repeat a request aborted during step-up (verified: %s)", async (verified) => {
    const fetch = vi.fn(async (..._args: unknown[]) =>
      jsonResponse(403, { error: { code: "step_up_required", message: "Step-up required" } }),
    );
    const { promise, resolve } = deferred<boolean>();
    const onStepUpRequired = vi.fn(() => promise);
    const api = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch, onStepUpRequired });
    const controller = new AbortController();
    const patched = api.patchService("s1", { enabled: false }, controller.signal);
    const refused = expect(patched).rejects.toMatchObject({ name: "AbortError" });
    await vi.waitFor(() => expect(onStepUpRequired).toHaveBeenCalled());
    controller.abort();
    resolve(verified);
    await refused;
    expect(fetch).toHaveBeenCalledTimes(1);
    expect((fetch.mock.calls[0]![1] as RequestInit).signal).toBe(controller.signal);
  });

  it("does not ask for a step-up for a request that was aborted already", async () => {
    const controller = new AbortController();
    const fetch = vi.fn(async () => {
      controller.abort();
      return jsonResponse(403, { error: { code: "step_up_required", message: "Step-up required" } });
    });
    const onStepUpRequired = vi.fn(async () => true);
    const api = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch, onStepUpRequired });
    const patched = api.patchService("s1", { enabled: false }, controller.signal);
    await expect(patched).rejects.toMatchObject({ name: "AbortError" });
    expect(onStepUpRequired).not.toHaveBeenCalled();
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("surfaces step_up_required when the User cancels step-up", async () => {
    const fetch = vi.fn(async () => jsonResponse(403, { error: { code: "step_up_required", message: "Step-up required" } }));
    const api = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch, onStepUpRequired: async () => false });
    await expect(api.panicLock()).rejects.toMatchObject({ code: "step_up_required" });
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("does not loop if the retried request still requires step-up", async () => {
    const fetch = vi.fn(async () => jsonResponse(403, { error: { code: "step_up_required", message: "again" } }));
    const handler = vi.fn(async () => true);
    const api = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch, onStepUpRequired: handler });
    await expect(api.deleteVault("v1")).rejects.toMatchObject({ code: "step_up_required" });
    expect(handler).toHaveBeenCalledTimes(1);
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("notifies the unauthorized handler on a mid-session 401, but not for /auth/* (login, step-up)", async () => {
    const fetch = vi.fn(async () => jsonResponse(401, { error: { code: "unauthorized", message: "Session expired" } }));
    const onUnauthorized = vi.fn();
    const api = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch, onUnauthorized });

    await expect(api.listVaults()).rejects.toMatchObject({ status: 401 });
    expect(onUnauthorized).toHaveBeenCalledTimes(1);

    await expect(api.login({ username: "a", password: "wrong" })).rejects.toMatchObject({ status: 401 });
    await expect(api.stepUpPassword("wrong")).rejects.toMatchObject({ status: 401 });
    await expect(api.authStatus()).rejects.toMatchObject({ status: 401 });
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it("builds Slice 3–4 contract paths", async () => {
    const fetch = vi.fn(async (..._args: unknown[]) => jsonResponse(200, {}));
    const api = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch });

    await api.rotateCredential("s1", { generate_ssh_ca: true });
    await api.getSshCaPublicKey("s1");
    await api.register({ invite_token: "t", username: "bob", display_name: "Bob", password: "x".repeat(12) });
    await api.oidcProviders();
    await api.directory();
    await api.createInvite({ role: "member" });
    await api.deleteInvite("i1");
    await api.createBundle({ slug: "dev", display_name: "Dev", services: [{ service_id: "s1", tool_prefix: "gh" }] });
    await api.patchBundle("b1", { display_name: "D" });
    await api.deleteBundle("b1");

    expect(fetch.mock.calls.map(([u, i]) => `${(i as RequestInit).method} ${u as string}`)).toEqual([
      "PUT /api/v1/services/s1/credential",
      "GET /api/v1/services/s1/ssh/ca-pubkey",
      "POST /api/v1/auth/register",
      "GET /api/v1/auth/oidc/providers",
      "GET /api/v1/users/directory",
      "POST /api/v1/users/invites",
      "DELETE /api/v1/users/invites/i1",
      "POST /api/v1/bundles",
      "PATCH /api/v1/bundles/b1",
      "DELETE /api/v1/bundles/b1",
    ]);
    expect(JSON.parse((fetch.mock.calls[0]![1] as RequestInit).body as string)).toEqual({ generate_ssh_ca: true });
    expect(api.oidcLoginUrl("google work")).toBe("/api/v1/auth/oidc/login?provider=google+work");
  });

  it("previews a Service edit without its client secret", async () => {
    const fetch = vi.fn().mockResolvedValue(jsonResponse(200, editImpact()));
    const api = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch });
    await api.previewServiceEdit("s1", { oauth_client: { client_id: "c", client_secret: "never-previewed" } });
    const [url, init] = fetch.mock.calls[0]! as [string, RequestInit];
    expect(`${init.method} ${url}`).toBe("POST /api/v1/services/s1/edit-preview");
    expect(JSON.parse(init.body as string)).toEqual({ oauth_client: { client_id: "c", client_secret_withheld: true } });
  });

  it("downloads the MITM CA PEM and maps a disabled proxy to not_found", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(new Response("-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n", { status: 200 }))
      .mockResolvedValueOnce(jsonResponse(404, { error: { code: "not_found", message: "MITM proxy disabled" } }));
    const api = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch });

    await expect(api.downloadCaCert()).resolves.toContain("BEGIN CERTIFICATE");
    expect(fetch.mock.calls[0]![0]).toBe("/api/v1/ca/cert");
    await expect(api.downloadCaCert()).rejects.toMatchObject({ status: 404, code: "not_found" });
  });
});
