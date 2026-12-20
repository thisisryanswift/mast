import { describe, expect, it, vi } from "vitest";
import { MastAdminClient, type FetchLike } from "./index.js";

const BASE = "https://mast.test";

function json(status: number, body: unknown, headers?: HeadersInit): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: headers ?? { "Content-Type": "application/json" },
  });
}

describe("MastAdminClient", () => {
  it("sends X-MAST-CSRF only on mutating requests", async () => {
    const fetch = vi.fn<FetchLike>(async () => json(200, {}));
    const c = new MastAdminClient({ baseUrl: BASE, fetch });

    await c.listBundles();
    await c.createBundle({ slug: "dev", display_name: "Dev", services: [{ service_id: "s1", tool_prefix: "gh" }] });

    const [get, post] = fetch.mock.calls;
    expect(get![0]).toBe(`${BASE}/api/v1/bundles`);
    expect(new Headers(get![1]!.headers).get("x-mast-csrf")).toBeNull();
    expect(post![1]!.method).toBe("POST");
    expect(new Headers(post![1]!.headers).get("x-mast-csrf")).toBe("1");
    expect(JSON.parse(post![1]!.body as string)).toEqual({
      slug: "dev",
      display_name: "Dev",
      services: [{ service_id: "s1", tool_prefix: "gh" }],
    });
  });

  it("captures the mast_session cookie on login and replays it, without leaking it via toJSON", async () => {
    const headers = new Headers({ "Content-Type": "application/json" });
    headers.append("Set-Cookie", "mast_session=sess-secret; HttpOnly; Path=/; SameSite=Lax");
    const fetch = vi
      .fn<FetchLike>()
      .mockResolvedValueOnce(json(200, { user: { id: "u" }, step_up_valid_until: 1 }, headers))
      .mockResolvedValueOnce(json(200, { vaults: [] }));
    const c = new MastAdminClient({ baseUrl: BASE, fetch });

    await c.login("alice", "pw");
    await c.listVaults();

    expect(c.hasSession).toBe(true);
    expect(new Headers(fetch.mock.calls[1]![1]!.headers).get("cookie")).toBe("mast_session=sess-secret");
    expect(JSON.stringify(c)).not.toContain("sess-secret");
  });

  it("rotates credentials and manages invites at contract paths", async () => {
    const fetch = vi
      .fn<FetchLike>()
      .mockResolvedValueOnce(json(200, { service: { id: "s1" }, ssh_ca_public_key: "ssh-ed25519 CA" }))
      .mockResolvedValueOnce(json(201, { invite: { id: "i1" }, invite_token: "inv_tok" }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    const c = new MastAdminClient({ baseUrl: BASE, sessionCookie: "s", fetch });

    const rot = await c.rotateCredential("s1", { generate_ssh_ca: true });
    const inv = await c.createInvite({ role: "member", expires_in_hours: 48 });
    await c.deleteInvite("i1");

    expect(rot.ssh_ca_public_key).toBe("ssh-ed25519 CA");
    expect(inv.invite_token).toBe("inv_tok");
    expect(fetch.mock.calls.map(([u, i]) => `${i!.method} ${u}`)).toEqual([
      `PUT ${BASE}/api/v1/services/s1/credential`,
      `POST ${BASE}/api/v1/users/invites`,
      `DELETE ${BASE}/api/v1/users/invites/i1`,
    ]);
  });

  it("surfaces step_up_required as a typed error", async () => {
    const fetch = vi.fn<FetchLike>(async () =>
      json(403, { error: { code: "step_up_required", message: "Step-up required" } }),
    );
    await expect(new MastAdminClient({ baseUrl: BASE, fetch }).deleteBundle("b1")).rejects.toMatchObject({
      status: 403,
      code: "step_up_required",
    });
  });
});
