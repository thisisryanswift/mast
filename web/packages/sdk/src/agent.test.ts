import { describe, expect, it, vi } from "vitest";
import {
  MCP_PROTOCOL_VERSION,
  MastAgentClient,
  MastApprovalPendingError,
  MastPolicyDeniedError,
  MastSdkError,
  SUPPORTED_MCP_PROTOCOL_VERSIONS,
  encodeMcpHeaderValue,
  parseMcpCallResult,
  unwrapMcpOutcome,
  type FetchLike,
} from "./index.js";

const TOKEN = "mast_ag_test_token_0123456789";
const BASE = "https://mast.test";

type Call = { url: string; init: RequestInit; headers: Headers; body: Record<string, unknown> | null };

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

/**
 * Fake MAST MCP endpoint: answers initialize (with a session id), accepts the
 * initialized notification, then routes tools/* to `onRpc`.
 */
function fakeMcp(onRpc: (method: string, params: Record<string, unknown> | undefined, id: number) => Response) {
  const calls: Call[] = [];
  const fetch = vi.fn<FetchLike>(async (url, init = {}) => {
    const body = typeof init.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : null;
    calls.push({ url, init, headers: new Headers(init.headers), body });
    const method = body?.method as string | undefined;
    const id = body?.id as number;
    if (method === "server/discover") {
      return json(200, { jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found" } });
    }
    if (method === "initialize") {
      return json(200, { jsonrpc: "2.0", id, result: { protocolVersion: "2025-06-18", capabilities: {} } }, {
        "mcp-session-id": "sess-1",
      });
    }
    if (method === "notifications/initialized") return new Response(null, { status: 202 });
    return onRpc(method ?? "", body?.params as Record<string, unknown> | undefined, id);
  });
  return { fetch, calls };
}

const client = (fetch: FetchLike) => new MastAgentClient({ baseUrl: `${BASE}/`, token: TOKEN, fetch });

describe("MastAgentClient — construction", () => {
  it("rejects a missing token instead of sending unauthenticated requests", () => {
    expect(() => new MastAgentClient({ baseUrl: BASE, token: "  " })).toThrow(/token/);
  });

  it("never reveals the token when serialized", () => {
    const c = client(vi.fn<FetchLike>());
    expect(JSON.stringify(c)).not.toContain(TOKEN);
  });
});

describe("MastAgentClient — MCP", () => {
  it("initializes once per endpoint, then sends Bearer + session id on tools/call", async () => {
    const { fetch, calls } = fakeMcp((_m, _p, id) =>
      json(200, { jsonrpc: "2.0", id, result: { content: [{ type: "text", text: "ok" }] } }),
    );
    const c = client(fetch);

    const first = await c.mcpCall("/mcp/personal/github", "list_repos", { org: "acme" });
    await c.mcpCall("/mcp/personal/github", "list_repos", {});

    expect(first).toEqual({ status: "ok", result: { content: [{ type: "text", text: "ok" }] } });
    expect(calls.map((c) => c.body?.method)).toEqual([
      "server/discover",
      "initialize",
      "notifications/initialized",
      "tools/call",
      "tools/call",
    ]);
    for (const call of calls) {
      expect(call.url).toBe(`${BASE}/mcp/personal/github`);
      expect(call.headers.get("authorization")).toBe(`Bearer ${TOKEN}`);
      expect(call.init.credentials).toBe("omit");
    }
    expect(calls[3]!.headers.get("mcp-session-id")).toBe("sess-1");
    expect(calls[3]!.body?.params).toEqual({ name: "list_repos", arguments: { org: "acme" } });
  });

  it("lists tools on a bundle endpoint, following pagination cursors", async () => {
    const { fetch, calls } = fakeMcp((_m, params, id) =>
      params?.cursor
        ? json(200, { jsonrpc: "2.0", id, result: { tools: [{ name: "gh__create_issue" }] } })
        : json(200, { jsonrpc: "2.0", id, result: { tools: [{ name: "gh__list_repos" }], nextCursor: "p2" } }),
    );
    const tools = await client(fetch).mcpListTools("/mcp/bundles/dev");

    expect(tools.map((t) => t.name)).toEqual(["gh__list_repos", "gh__create_issue"]);
    expect(calls.every((c) => c.url === `${BASE}/mcp/bundles/dev`)).toBe(true);
  });

  it("parses Streamable HTTP SSE responses", async () => {
    const { fetch } = fakeMcp(
      (_m, _p, id) =>
        new Response(
          `event: message\ndata: {"jsonrpc":"2.0","method":"notifications/progress"}\n\n` +
            `event: message\ndata: {"jsonrpc":"2.0","id":${id},"result":{"content":[{"type":"text","text":"streamed"}]}}\n\n`,
          { status: 200, headers: { "Content-Type": "text/event-stream" } },
        ),
    );
    const out = await client(fetch).mcpCall("/mcp/personal/github", "list_repos");
    expect(out.status).toBe("ok");
    expect(out.result.content).toEqual([{ type: "text", text: "streamed" }]);
  });

  it("surfaces pending_approval as a typed outcome and unwraps it to MastApprovalPendingError", async () => {
    const { fetch } = fakeMcp((_m, _p, id) =>
      json(200, {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: "{}" }],
          structuredContent: {
            mast_error: "pending_approval",
            approval_id: "01APPROVAL",
            review_path: "/approve/01APPROVAL",
            expires_at: 1_800_000_000_000,
            retry_hint: "retry the identical call after approval",
          },
        },
      }),
    );
    const out = await client(fetch).mcpCall("/mcp/personal/github", "create_issue", { title: "x" });

    expect(out).toMatchObject({
      status: "pending_approval",
      approvalId: "01APPROVAL",
      reviewPath: "/approve/01APPROVAL",
      expiresAt: 1_800_000_000_000,
    });
    const err = (() => {
      try {
        unwrapMcpOutcome(out);
      } catch (e) {
        return e;
      }
    })();
    expect(err).toBeInstanceOf(MastApprovalPendingError);
    expect(err).toBeInstanceOf(MastSdkError);
    expect((err as MastApprovalPendingError).approvalId).toBe("01APPROVAL");
  });

  it("surfaces policy_denied with reason and cooldown", async () => {
    const { fetch } = fakeMcp((_m, _p, id) =>
      json(200, {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [],
          structuredContent: { mast_error: "policy_denied", reason: "Denied by rule", cooldown_until: 123 },
        },
      }),
    );
    const out = await client(fetch).mcpCall("/mcp/personal/github", "delete_repo");

    expect(out).toMatchObject({ status: "policy_denied", reason: "Denied by rule", cooldownUntil: 123 });
    expect(() => unwrapMcpOutcome(out)).toThrow(MastPolicyDeniedError);
  });

  it("distinguishes upstream tool errors from MAST refusals", async () => {
    const { fetch } = fakeMcp((_m, _p, id) =>
      json(200, { jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: "repo missing" }] } }),
    );
    const out = await client(fetch).mcpCall("/mcp/personal/github", "get_repo");
    expect(out.status).toBe("tool_error");
    expect(unwrapMcpOutcome(out).content).toEqual([{ type: "text", text: "repo missing" }]);
  });

  it("throws MastSdkError(mcp_error) for JSON-RPC error objects", async () => {
    const { fetch } = fakeMcp((_m, _p, id) =>
      json(200, { jsonrpc: "2.0", id, error: { code: -32602, message: "Unknown tool" } }),
    );
    await expect(client(fetch).mcpCall("/mcp/personal/github", "nope")).rejects.toMatchObject({
      name: "MastSdkError",
      code: "mcp_error",
      message: "Unknown tool",
      details: { rpc_code: -32602 },
    });
  });

  it("fails closed with a typed 401 when the token is rejected, and retries initialize next time", async () => {
    let reject = true;
    const fetch = vi.fn<FetchLike>(async (_url, init = {}) => {
      if (reject) return json(401, { error: { code: "unauthorized", message: "Invalid Agent token" } });
      const body = JSON.parse(init.body as string) as { id?: number; method: string };
      if (body.method === "server/discover") {
        return json(200, { jsonrpc: "2.0", id: body.id, result: { supportedVersions: ["2026-07-28"], capabilities: {} } });
      }
      return json(200, { jsonrpc: "2.0", id: body.id, result: { tools: [] } });
    });
    const c = client(fetch);

    await expect(c.mcpListTools("/mcp/personal/github")).rejects.toMatchObject({
      status: 401,
      code: "unauthorized",
      message: "Invalid Agent token",
    });
    reject = false;
    await expect(c.mcpListTools("/mcp/personal/github")).resolves.toEqual([]);
  });

  it("invalidates a stale cached MCP session on 404 and retries once with a fresh initialize", async () => {
    let sessionN = 0;
    let live = "";
    const calls: { method: string; session: string | null }[] = [];
    const fetch = vi.fn<FetchLike>(async (_url, init = {}) => {
      const body = JSON.parse(init.body as string) as { id?: number; method: string };
      const session = new Headers(init.headers).get("mcp-session-id");
      calls.push({ method: body.method, session });
      if (body.method === "server/discover") {
        return json(200, { jsonrpc: "2.0", id: body.id, error: { code: -32601, message: "Method not found" } });
      }
      if (body.method === "initialize") {
        live = `sess-${++sessionN}`;
        return json(200, { jsonrpc: "2.0", id: body.id, result: {} }, { "mcp-session-id": live });
      }
      if (body.method === "notifications/initialized") return new Response(null, { status: 202 });
      if (session !== live) return json(404, { error: { code: "not_found", message: "Unknown MCP session" } });
      return json(200, { jsonrpc: "2.0", id: body.id, result: { content: [{ type: "text", text: "ok" }] } });
    });
    const c = client(fetch);

    await c.mcpCall("/mcp/personal/github", "t");
    live = "server-restarted";
    const second = await c.mcpCall("/mcp/personal/github", "t");

    expect(second.status).toBe("ok");
    expect(calls.map((x) => `${x.method}@${x.session ?? "-"}`)).toEqual([
      "server/discover@-",
      "initialize@-",
      "notifications/initialized@sess-1",
      "tools/call@sess-1",
      "tools/call@sess-1",
      "server/discover@-",
      "initialize@-",
      "notifications/initialized@sess-2",
      "tools/call@sess-2",
    ]);
  });

  it("does not retry a 404 on a freshly initialized session (fails closed)", async () => {
    const { fetch, calls } = fakeMcp(() => json(404, { error: { code: "not_found", message: "No such Service" } }));
    await expect(client(fetch).mcpCall("/mcp/personal/missing", "t")).rejects.toMatchObject({ status: 404 });
    expect(calls.filter((c) => c.body?.method === "initialize")).toHaveLength(1);
  });

  it("resetMcpSession forces re-initialize on the next call", async () => {
    const { fetch, calls } = fakeMcp((_m, _p, id) => json(200, { jsonrpc: "2.0", id, result: { tools: [] } }));
    const c = client(fetch);
    await c.mcpListTools("/mcp/personal/github");
    c.resetMcpSession("/mcp/personal/github");
    await c.mcpListTools("/mcp/personal/github");
    c.resetMcpSession();
    await c.mcpListTools("/mcp/personal/github");
    expect(calls.filter((c) => c.body?.method === "initialize")).toHaveLength(3);
  });

  it("rejects endpoint paths outside /mcp/", async () => {
    await expect(client(vi.fn<FetchLike>()).mcpCall("/api/v1/vaults", "x")).rejects.toThrow(/\/mcp\//);
  });

  it("defaults MCP_PROTOCOL_VERSION to 2026-07-28, probes server/discover first, and falls back to legacy initialize <= 2025-11-25 across 200/400/404 rejections", async () => {
    expect(MCP_PROTOCOL_VERSION).toBe("2026-07-28");
    expect(SUPPORTED_MCP_PROTOCOL_VERSIONS).toContain("2026-07-28");
    expect(SUPPORTED_MCP_PROTOCOL_VERSIONS).toContain("2025-11-25");
    expect(SUPPORTED_MCP_PROTOCOL_VERSIONS).toContain("2025-06-18");
    expect(SUPPORTED_MCP_PROTOCOL_VERSIONS).toContain("2025-03-26");

    const rejectionModes = [
      { status: 200, code: -32601 },
      { status: 400, code: -32020 },
      { status: 400, code: -32021 },
      { status: 400, code: -32022 },
      { status: 404, code: -32601 },
    ] as const;

    for (const [idx, negotiated] of (["2025-11-25", "2025-06-18", "2025-03-26"] as const).entries()) {
      for (const rej of idx === 0 ? rejectionModes : [rejectionModes[0]]) {
        const calls: Call[] = [];
        const fetch = vi.fn<FetchLike>(async (url, init = {}) => {
          const body = typeof init.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : null;
          calls.push({ url, init, headers: new Headers(init.headers), body });
          if (body?.method === "server/discover") {
            return json(rej.status, {
              jsonrpc: "2.0",
              id: body.id,
              error: { code: rej.code, message: "Stateless discovery unsupported" },
            });
          }
          if (body?.method === "initialize") {
            return json(200, { jsonrpc: "2.0", id: body.id, result: { protocolVersion: negotiated, capabilities: {} } }, {
              "mcp-session-id": `sess-${negotiated}`,
              "mcp-protocol-version": negotiated,
            });
          }
          if (body?.method === "notifications/initialized") return new Response(null, { status: 202 });
          return json(200, {
            jsonrpc: "2.0",
            id: body?.id,
            result: { content: [{ type: "text", text: negotiated }] },
          });
        });

        const out = await client(fetch).mcpCall("/mcp/personal/github", "wetter_zürich");
        expect(out.status).toBe("ok");
        expect(calls[0]!.body?.method).toBe("server/discover");
        expect(calls[0]!.headers.get("mcp-protocol-version")).toBe("2026-07-28");
        expect(calls[0]!.headers.get("mcp-method")).toBe("server/discover");
        expect((calls[0]!.body?.params as { _meta?: Record<string, unknown> })?._meta).toEqual({
          "io.modelcontextprotocol/protocolVersion": "2026-07-28",
          "io.modelcontextprotocol/clientCapabilities": {},
        });
        // Legacy initialize fallback MUST NOT send 2026-07-28 headers or modern _meta!
        expect(calls[1]!.body?.method).toBe("initialize");
        expect(calls[1]!.headers.get("mcp-protocol-version")).toBeNull();
        expect(calls[1]!.headers.get("mcp-method")).toBeNull();
        expect(((calls[1]!.body?.params ?? {}) as { protocolVersion?: string }).protocolVersion).toBe("2025-11-25");
        expect(calls[2]!.headers.get("mcp-protocol-version")).toBe(negotiated);
        expect(calls[3]!.headers.get("mcp-protocol-version")).toBe(negotiated);
        expect(calls[3]!.headers.get("mcp-method")).toBeNull();
        expect(calls[3]!.headers.get("mcp-name")).toBeNull();
      }
    }
  });

  it("interoperates seamlessly with dual-era and modern 2026-07-28 servers, emitting clientCapabilities: {} and schema-directed Mcp-Param-* headers", async () => {
    const calls: Call[] = [];
    // Simulates a dual-era MCP TypeScript SDK 2.6.0 / MAST endpoint:
    // - Rejects `initialize` at 2026-07-28 with HTTP 400 / -32600 (regression from Opus #3).
    // - Requires `MCP-Protocol-Version: 2026-07-28`, `Mcp-Method`, `Mcp-Name`, and `_meta.clientCapabilities: {}` on 2026-07-28 requests.
    const fetch = vi.fn<FetchLike>(async (url, init = {}) => {
      const body = typeof init.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : null;
      const headers = new Headers(init.headers);
      calls.push({ url, init, headers, body });

      if (body?.method === "initialize" && headers.get("mcp-protocol-version") === "2026-07-28") {
        return json(400, {
          jsonrpc: "2.0",
          id: body.id,
          error: { code: -32600, message: "initialize is not valid with MCP-Protocol-Version: 2026-07-28" },
        });
      }

      const meta = ((body?.params ?? {}) as { _meta?: Record<string, unknown> })._meta;
      if (
        headers.get("mcp-protocol-version") !== "2026-07-28" ||
        headers.get("mcp-method") !== body?.method ||
        meta?.["io.modelcontextprotocol/protocolVersion"] !== "2026-07-28" ||
        JSON.stringify(meta?.["io.modelcontextprotocol/clientCapabilities"]) !== "{}"
      ) {
        return json(400, {
          jsonrpc: "2.0",
          id: body?.id ?? null,
          error: { code: -32602, message: "Missing required 2026-07-28 headers or clientCapabilities" },
        });
      }

      if (body?.method === "server/discover") {
        return json(
          200,
          {
            jsonrpc: "2.0",
            id: body.id,
            result: {
              resultType: "complete",
              supportedVersions: ["2026-07-28", "2025-11-25"],
              capabilities: { tools: {} },
              ttlMs: 0,
              cacheScope: "private",
            },
          },
          { "mcp-protocol-version": "2026-07-28" },
        );
      }
      if (body?.method === "tools/list") {
        return json(
          200,
          {
            jsonrpc: "2.0",
            id: body.id,
            result: {
              resultType: "complete",
              cacheScope: "private",
              ttlMs: 0,
              tools: [
                {
                  name: "gh__deploy_zürich",
                  title: "Deploy Zürich",
                  inputSchema: {
                    type: "object",
                    properties: {
                      loc: {
                        type: "object",
                        properties: {
                          zone: { type: "string", "x-mcp-header": "Zone" },
                        },
                      },
                      options: {
                        type: "object",
                        properties: {
                          region: { type: "string", "x-mcp-header": "Region" },
                          retries: { type: "integer", "x-mcp-header": "Retries" },
                        },
                      },
                      dry_run: { type: "boolean", "x-mcp-header": "Dry-Run" },
                    },
                  },
                  outputSchema: { type: "object" },
                  icons: [{ src: "https://example.com/icon.svg", mimeType: "image/svg+xml" }],
                },
                // Malformed `x-mcp-header` definitions (`type: "number"`, reserved suffix, collision)
                // MUST be excluded by `mcpListTools` rather than exposed or emitting float headers!
                {
                  name: "gh__bad_float_header",
                  inputSchema: {
                    type: "object",
                    properties: {
                      score: { type: "number", "x-mcp-header": "Score" },
                    },
                  },
                },
                {
                  name: "gh__bad_reserved_header",
                  inputSchema: {
                    type: "object",
                    properties: {
                      evil_auth: { type: "string", "x-mcp-header": "Authorization" },
                    },
                  },
                },
                {
                  name: "gh__bad_duplicate_header",
                  inputSchema: {
                    type: "object",
                    properties: {
                      a: { type: "string", "x-mcp-header": "Tenant" },
                      b: { type: "string", "x-mcp-header": "tenant" },
                    },
                  },
                },
              ],
            },
          },
          { "mcp-protocol-version": "2026-07-28" },
        );
      }
      return json(
        200,
        {
          jsonrpc: "2.0",
          id: body?.id,
          result: { resultType: "complete", content: [{ type: "text", text: "dual-era-ok" }] },
        },
        { "mcp-protocol-version": "2026-07-28" },
      );
    });

    const c = client(fetch);
    const tools = await c.mcpListTools("/mcp/bundles/dev");
    expect(tools.map((t) => t.name)).toEqual(["gh__deploy_zürich"]);
    expect(tools[0]).toMatchObject({ name: "gh__deploy_zürich", title: "Deploy Zürich" });
    const out = await c.mcpCall("/mcp/bundles/dev", "gh__deploy_zürich", {
      loc: { zone: "ch-zh-1a" },
      options: { region: "zürich-1", retries: 3 },
      dry_run: true,
    });
    expect(out.status).toBe("ok");

    // Non-integer float on an `integer` x-mcp-header argument fails closed before sending!
    await expect(
      c.mcpCall("/mcp/bundles/dev", "gh__deploy_zürich", {
        options: { retries: 3.5 },
      }),
    ).rejects.toMatchObject({ status: 400, code: "validation_error" });

    expect(calls.map((x) => x.body?.method)).toEqual(["server/discover", "tools/list", "tools/call"]);
    expect(calls[2]!.headers.get("mcp-session-id")).toBeNull();
    expect(calls[2]!.headers.get("mcp-method")).toBe("tools/call");
    expect(calls[2]!.headers.get("mcp-name")).toBe(encodeMcpHeaderValue("gh__deploy_zürich"));
    expect(calls[2]!.headers.get("mcp-name")).toMatch(/^=\?base64\?.+\?=$/);
    expect(calls[2]!.headers.get("mcp-param-zone")).toBe("ch-zh-1a");
    expect(calls[2]!.headers.get("mcp-param-region")).toBe(encodeMcpHeaderValue("zürich-1"));
    expect(calls[2]!.headers.get("mcp-param-retries")).toBe("3");
    expect(calls[2]!.headers.get("mcp-param-dry-run")).toBe("true");
    expect((calls[2]!.body?.params as { _meta?: Record<string, unknown> })?._meta).toEqual({
      "io.modelcontextprotocol/protocolVersion": "2026-07-28",
      "io.modelcontextprotocol/clientCapabilities": {},
    });
  });

  it("settles promptly without stalling when server/discover returns an oversized >64 KiB HTTP 400 stream", async () => {
    let discoverCancelled = false;
    const calls: string[] = [];
    const fetch = vi.fn<FetchLike>(async (_url, init = {}) => {
      const body = JSON.parse(init.body as string) as { id?: number; method: string };
      calls.push(body.method);
      if (body.method === "server/discover") {
        // 65,537 bytes pushed first, then an open stream that never closes unless cancelled:
        // cloning `res` and leaving the original branch unread would hang forever.
        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new Uint8Array(65_537).fill(0x78));
          },
          cancel() {
            discoverCancelled = true;
          },
        });
        return new Response(stream, {
          status: 400,
          statusText: "Bad Request",
          headers: { "Content-Type": "text/plain" },
        });
      }
      if (body.method === "initialize") {
        return json(
          200,
          { jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2025-11-25", capabilities: {} } },
          { "mcp-session-id": "sess-after-oversized-400" },
        );
      }
      if (body.method === "notifications/initialized") return new Response(null, { status: 202 });
      return json(200, { jsonrpc: "2.0", id: body.id, result: { tools: [{ name: "list_repos" }] } });
    });

    const tools = await client(fetch).mcpListTools("/mcp/personal/github");
    expect(discoverCancelled).toBe(true);
    expect(tools.map((t) => t.name)).toEqual(["list_repos"]);
    expect(calls).toEqual(["server/discover", "initialize", "notifications/initialized", "tools/list"]);
  });

  it("fails closed when server negotiates an unsupported protocol version, returns REST 404 on discovery, or returns input_required elicitation", async () => {
    const badVer = vi.fn<FetchLike>(async (_url, init = {}) => {
      const body = JSON.parse(init.body as string) as { id?: number; method: string };
      if (body.method === "server/discover") {
        return json(200, { jsonrpc: "2.0", id: body.id, error: { code: -32601, message: "Method not found" } });
      }
      return json(200, { jsonrpc: "2.0", id: body.id, result: { protocolVersion: "1999-01-01" } });
    });
    await expect(client(badVer).mcpListTools("/mcp/personal/github")).rejects.toMatchObject({
      code: "mcp_error",
      details: { rpc_code: -32022 },
    });

    // Legacy `initialize` returning `"2026-07-28"` is also invalid (initialize is <= 2025-11-25 only).
    const illegalInit2026 = vi.fn<FetchLike>(async (_url, init = {}) => {
      const body = JSON.parse(init.body as string) as { id?: number; method: string };
      if (body.method === "server/discover") {
        return json(200, { jsonrpc: "2.0", id: body.id, error: { code: -32601, message: "Method not found" } });
      }
      return json(200, { jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2026-07-28" } });
    });
    await expect(client(illegalInit2026).mcpListTools("/mcp/personal/github")).rejects.toMatchObject({
      code: "mcp_error",
      details: { rpc_code: -32022 },
    });

    // REST 404 (missing/ungranted Service) must NOT fall back to initialize.
    const rest404Calls: string[] = [];
    const rest404 = vi.fn<FetchLike>(async (_url, init = {}) => {
      const body = JSON.parse(init.body as string) as { method: string };
      rest404Calls.push(body.method);
      return json(404, { error: { code: "not_found", message: "No such Service" } });
    });
    await expect(client(rest404).mcpListTools("/mcp/personal/missing")).rejects.toMatchObject({
      status: 404,
      code: "not_found",
    });
    expect(rest404Calls).toEqual(["server/discover"]);

    expect(() => parseMcpCallResult({ resultType: "input_required", inputRequests: {} })).toThrow(MastSdkError);
  });
});

describe("MastAgentClient — HTTP proxy", () => {
  it("builds /proxy URLs, preserves the query, and replaces any caller Authorization header", async () => {
    const fetch = vi.fn<FetchLike>(async () => json(200, { ok: true }));
    const c = client(fetch);

    const res = await c.proxyFetch("work", "openai", "/v1/models?limit=5", {
      method: "GET",
      headers: { Authorization: "Bearer upstream-secret-should-not-pass", "X-Trace": "1" },
    });
    expect(res.status).toBe(200);
    const [url, init] = fetch.mock.calls[0]!;
    expect(url).toBe(`${BASE}/proxy/work/openai/v1/models?limit=5`);
    const h = new Headers(init!.headers);
    expect(h.get("authorization")).toBe(`Bearer ${TOKEN}`);
    expect(h.get("x-trace")).toBe("1");
    expect(init!.credentials).toBe("omit");
  });

  it("targets another User's Vault via /proxy/u/<owner>/…", async () => {
    const fetch = vi.fn<FetchLike>(async () => new Response("ok"));
    await client(fetch).proxyFetch("shared", "api", "status", { method: "POST", body: "{}" }, { owner: "alice" });
    expect(fetch.mock.calls[0]![0]).toBe(`${BASE}/proxy/u/alice/shared/api/status`);
    expect(fetch.mock.calls[0]![1]!.method).toBe("POST");
  });

  it("returns MAST refusals as raw responses that MastSdkError.fromResponse can parse", async () => {
    const fetch = vi.fn<FetchLike>(async () =>
      json(403, { error: { code: "forbidden", message: "DELETE /v1/x not allowed", details: { capability: "DELETE /v1/x" } } }),
    );
    const res = await client(fetch).proxyFetch("work", "api", "/v1/x", { method: "DELETE" });
    const err = await MastSdkError.fromResponse(res);
    expect(err).toMatchObject({ status: 403, code: "forbidden", details: { capability: "DELETE /v1/x" } });
  });
});

describe("MastAgentClient — SSH CA & secrets", () => {
  it("signs an SSH certificate with the contract body and returns the typed response", async () => {
    const cert = {
      certificate: "ssh-ed25519-cert-v01@openssh.com AAAA…",
      ca_public_key: "ssh-ed25519 AAAACA",
      serial: 7,
      valid_after: 1,
      valid_before: 301,
      principals: ["deploy"],
    };
    const fetch = vi.fn<FetchLike>(async () => json(200, cert));
    const out = await client(fetch).signSshCertificate("01SVC", {
      public_key: "ssh-ed25519 AAAAuser agent@host",
      principals: ["deploy"],
      ttl_seconds: 300,
    });

    expect(out).toEqual(cert);
    const [url, init] = fetch.mock.calls[0]!;
    expect(url).toBe(`${BASE}/api/v1/services/01SVC/ssh/sign`);
    expect(init!.method).toBe("POST");
    expect(new Headers(init!.headers).get("authorization")).toBe(`Bearer ${TOKEN}`);
    expect(JSON.parse(init!.body as string)).toEqual({
      public_key: "ssh-ed25519 AAAAuser agent@host",
      principals: ["deploy"],
      ttl_seconds: 300,
    });
  });

  it("refuses to sign without principals (client-side guard)", () => {
    expect(() => client(vi.fn<FetchLike>()).signSshCertificate("s", { public_key: "k", principals: [] })).toThrow(
      /principal/,
    );
  });

  it("fetches the CA public key", async () => {
    const fetch = vi.fn<FetchLike>(async () => json(200, { service_id: "01SVC", ca_public_key: "ssh-ed25519 CA" }));
    await expect(client(fetch).getSshCaPublicKey("01SVC")).resolves.toEqual({
      service_id: "01SVC",
      ca_public_key: "ssh-ed25519 CA",
    });
    expect(fetch.mock.calls[0]![0]).toBe(`${BASE}/api/v1/services/01SVC/ssh/ca-pubkey`);
    expect(fetch.mock.calls[0]![1]!.method).toBe("GET");
  });

  it("checks out a secret with a reason, handles 202 pending_approval, and maps disabled checkout to a typed error", async () => {
    const fetch = vi
      .fn<FetchLike>()
      .mockResolvedValueOnce(json(200, { username: "u", password: "p", url: null, custom_fields: {} }))
      .mockResolvedValueOnce(
        json(202, {
          status: "pending_approval",
          approval_id: "01APR",
          review_path: "/approvals/01APR",
          expires_at: 999999,
          retry_hint: "retry once approved",
        }),
      )
      .mockResolvedValueOnce(json(403, { error: { code: "forbidden", message: "Break-glass checkout disabled" } }));
    const c = client(fetch);

    await expect(c.checkoutSecret("01SVC", { reason: "incident 42" })).resolves.toMatchObject({
      status: "ok",
      username: "u",
    });
    expect(JSON.parse(fetch.mock.calls[0]![1]!.body as string)).toEqual({ reason: "incident 42" });
    await expect(c.checkoutSecret("01SVC", { reason: "needs approval" })).resolves.toMatchObject({
      status: "pending_approval",
      approval_id: "01APR",
    });
    await expect(c.checkoutSecret("01SVC", { reason: "again" })).rejects.toMatchObject({
      status: 403,
      code: "forbidden",
      message: "Break-glass checkout disabled",
    });
  });

  it("falls back to status-derived codes for non-envelope errors", async () => {
    const fetch = vi.fn<FetchLike>(async () => new Response("<html>bad gateway</html>", { status: 423, statusText: "Locked" }));
    await expect(client(fetch).getSshCaPublicKey("x")).rejects.toMatchObject({ status: 423, code: "vault_locked" });
  });
});
