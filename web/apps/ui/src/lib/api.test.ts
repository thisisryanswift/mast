import { describe, expect, it, vi } from "vitest";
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
    await api.putGrantRules("g1", []);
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

  it("builds contract paths and JSON bodies", async () => {
    const fetch = vi.fn(async (..._args: unknown[]) => jsonResponse(200, {}));
    const api = createApiClient({ fetch: fetch as unknown as typeof globalThis.fetch });

    await api.decideApproval("ap/1", { decision: "approve_lease", lease_ttl_seconds: 900 });
    await api.listAudit({ decision: "deny", limit: 50, agent_id: undefined });

    expect(fetch.mock.calls[0]![0]).toBe("/api/v1/approvals/ap%2F1/decide");
    expect(JSON.parse((fetch.mock.calls[0]![1] as RequestInit).body as string)).toEqual({
      decision: "approve_lease",
      lease_ttl_seconds: 900,
    });
    expect(fetch.mock.calls[1]![0]).toBe("/api/v1/audit?decision=deny&limit=50");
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
});
