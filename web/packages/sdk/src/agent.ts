import { MastSdkError } from "./errors.js";
import { enc, normalizeBaseUrl, readJson, resolveFetch, type FetchLike, type HttpOptions } from "./http.js";
import {
  deriveMcpParamHeaders,
  encodeMcpHeaderValue,
  extractRpcResponse,
  hasValidMcpHeaderSchema,
  parseMcpCallResult,
  type McpCallOutcome,
  type McpDiscoverResult,
  type McpTool,
} from "./mcp.js";
import type {
  SecretCheckoutOutcome,
  SecretCheckoutPending,
  SecretCheckoutRequest,
  SecretCheckoutResponse,
  SshCaPublicKeyResponse,
  SshSignRequest,
  SshSignResponse,
} from "./types.js";

export const MCP_PROTOCOL_VERSION = "2026-07-28";
export const LATEST_HANDSHAKE_PROTOCOL_VERSION = "2025-11-25";
export const SUPPORTED_MCP_PROTOCOL_VERSIONS = [
  "2026-07-28",
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
] as const;
export const SUPPORTED_HANDSHAKE_PROTOCOL_VERSIONS = [
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
] as const;
export type McpProtocolVersion = (typeof SUPPORTED_MCP_PROTOCOL_VERSIONS)[number];
export type McpHandshakeProtocolVersion = (typeof SUPPORTED_HANDSHAKE_PROTOCOL_VERSIONS)[number];

const SESSION_HEADER = "mcp-session-id";
const META_PROTOCOL_VERSION_KEY = "io.modelcontextprotocol/protocolVersion";
const META_CLIENT_CAPABILITIES_KEY = "io.modelcontextprotocol/clientCapabilities";
const MAX_ERROR_PROBE_BYTES = 64 * 1024;

type NegotiatedSession = {
  session: string | null;
  protocolVersion: McpProtocolVersion;
  /** True when the server uses MCP 2026-07-28 stateless discovery (`server/discover`) with no session handshake. */
  statelessModern: boolean;
};

function isSupportedHandshakeVersion(v: unknown): v is McpHandshakeProtocolVersion {
  return typeof v === "string" && (SUPPORTED_HANDSHAKE_PROTOCOL_VERSIONS as readonly string[]).includes(v);
}

function isDiscoveryUnsupportedError(e: unknown): boolean {
  if (!(e instanceof MastSdkError)) return false;
  if (e.code === "mcp_error") {
    const code = Number(e.details.rpc_code);
    return code === -32601 || code === -32600 || code === -32020 || code === -32021 || code === -32022;
  }
  return e.status === 400;
}

async function readBoundedText(
  res: Response,
  maxBytes: number,
): Promise<{ text: string; truncated: false } | { text: null; truncated: true }> {
  if (!res.body) {
    const text = await res.text();
    return new TextEncoder().encode(text).byteLength <= maxBytes
      ? { text, truncated: false }
      : { text: null, truncated: true };
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          return { text: null, truncated: true };
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { text: new TextDecoder().decode(merged), truncated: false };
}

export type McpCallOptions = {
  /** Optional tool `inputSchema` override for `2026-07-28` `x-mcp-header` -> `Mcp-Param-*` derivation when `mcpListTools` was not called first. */
  inputSchema?: Record<string, unknown>;
};

export type MastAgentClientOptions = HttpOptions & {
  /** Opaque Agent token (`mast_ag_…`). Sent only as `Authorization: Bearer`. */
  token: string;
  /** `clientInfo` reported in MCP `initialize`. */
  clientInfo?: { name: string; version: string };
};

export type ProxyFetchOptions = {
  /** Target another User's Vault via `/proxy/u/<owner>/…` (requires an opt-in cross-User Grant). */
  owner?: string;
};

/**
 * Agent-plane client: MCP gateway (`/mcp/<vault>/<service>` and `/mcp/bundles/<slug>`),
 * outbound HTTP proxy, SSH CA signing, and break-glass secret checkout.
 *
 * Never sends cookies (`credentials: "omit"`) and never forwards a caller-supplied
 * `Authorization` header — only the configured Agent token.
 */
export class MastAgentClient {
  readonly baseUrl: string;
  readonly #token: string;
  readonly #fetch: FetchLike;
  readonly #clientInfo: { name: string; version: string };
  readonly #sessions = new Map<string, Promise<NegotiatedSession>>();
  readonly #toolSchemas = new Map<string, Map<string, Record<string, unknown>>>();
  #nextId = 1;

  constructor(opts: MastAgentClientOptions) {
    if (!opts.token || !opts.token.trim()) throw new Error("MastAgentClient requires a non-empty Agent token");
    this.baseUrl = normalizeBaseUrl(opts.baseUrl);
    this.#token = opts.token.trim();
    this.#fetch = resolveFetch(opts.fetch);
    this.#clientInfo = opts.clientInfo ?? { name: "@mast/sdk", version: "1.0.1" };
  }

  /** Redacted: never reveal the token through logging/inspection. */
  toJSON(): Record<string, unknown> {
    return { baseUrl: this.baseUrl, token: "[redacted]" };
  }

  #headers(extra?: HeadersInit): Headers {
    const h = new Headers(extra);
    h.delete("authorization");
    h.delete("cookie");
    h.set("Authorization", `Bearer ${this.#token}`);
    return h;
  }

  async #send(path: string, init: RequestInit = {}): Promise<Response> {
    return this.#fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers: this.#headers(init.headers),
      credentials: "omit",
    });
  }

  async #json<R>(method: "GET" | "POST", path: string, body?: unknown): Promise<R> {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const res = await this.#send(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return readJson<R>(res);
  }

  // ---- MCP -----------------------------------------------------------------

  static #endpoint(endpointPath: string): string {
    const p = endpointPath.startsWith("/") ? endpointPath : `/${endpointPath}`;
    if (!/^\/mcp\//.test(p)) throw new Error(`MCP endpoint path must start with /mcp/: ${endpointPath}`);
    return p.replace(/\/+$/, "");
  }

  async #rpcPost(
    endpoint: string,
    payload: Record<string, unknown>,
    state: { session: string | null; protocolVersion: McpProtocolVersion | null },
    targetName?: string,
    paramHeaders?: Record<string, string>,
  ): Promise<Response> {
    const headers: Record<string, string> = {
      Accept: "application/json, text/event-stream",
      "Content-Type": "application/json",
    };
    if (state.protocolVersion) headers["MCP-Protocol-Version"] = state.protocolVersion;
    if (state.protocolVersion === "2026-07-28" && typeof payload.method === "string") {
      headers["Mcp-Method"] = payload.method;
      if (targetName !== undefined) headers["Mcp-Name"] = encodeMcpHeaderValue(targetName);
      if (paramHeaders) {
        for (const [k, v] of Object.entries(paramHeaders)) headers[k] = v;
      }
    }
    if (state.session) headers[SESSION_HEADER] = state.session;
    return this.#send(endpoint, { method: "POST", headers, body: JSON.stringify(payload) });
  }

  async #rpc(
    endpoint: string,
    method: string,
    params: Record<string, unknown> | undefined,
    state: { session: string | null; protocolVersion: McpProtocolVersion | null; statelessModern: boolean },
    targetName?: string,
    paramHeaders?: Record<string, string>,
  ) {
    const id = this.#nextId++;
    const wireParams =
      state.statelessModern && state.protocolVersion === "2026-07-28"
        ? {
            ...params,
            _meta: {
              ...(params?._meta && typeof params._meta === "object" ? (params._meta as Record<string, unknown>) : {}),
              [META_PROTOCOL_VERSION_KEY]: state.protocolVersion,
              [META_CLIENT_CAPABILITIES_KEY]: {},
            },
          }
        : params;
    const res = await this.#rpcPost(
      endpoint,
      { jsonrpc: "2.0", id, method, ...(wireParams ? { params: wireParams } : {}) },
      state,
      targetName,
      paramHeaders,
    );
    if (!res.ok) {
      // Read the non-2xx body ONCE with a 64 KiB cap (never `res.clone()`, which stalls Node's
      // fetch stream if the cloned reader cancels past 64 KiB while the original branch stays unread).
      const bounded = await readBoundedText(res, MAX_ERROR_PROBE_BYTES);
      if (
        !bounded.truncated &&
        (res.status === 400 || res.status === 404) &&
        (method === "server/discover" || method === "initialize")
      ) {
        try {
          extractRpcResponse(bounded.text, res.headers.get("content-type"), id, res.status);
        } catch (rpcErr) {
          if (rpcErr instanceof MastSdkError && rpcErr.code === "mcp_error") throw rpcErr;
        }
      }
      throw MastSdkError.fromText(res.status, res.statusText, bounded.text);
    }
    const rpc = extractRpcResponse(await res.text(), res.headers.get("content-type"), id, res.status);
    return { rpc, res };
  }

  /** Query `server/discover` (MCP `2026-07-28`) for supported versions and server capabilities. */
  async mcpDiscover(endpointPath: string): Promise<McpDiscoverResult> {
    const endpoint = MastAgentClient.#endpoint(endpointPath);
    const { rpc } = await this.#rpc(endpoint, "server/discover", undefined, {
      session: null,
      protocolVersion: MCP_PROTOCOL_VERSION,
      statelessModern: true,
    });
    const result = rpc.result as McpDiscoverResult | undefined;
    if (!result || typeof result !== "object" || !Array.isArray(result.supportedVersions)) {
      throw new MastSdkError(200, "invalid_response", "server/discover result lacks supportedVersions");
    }
    return result;
  }

  /**
   * Lazily negotiate protocol version once per endpoint: probes MCP `2026-07-28` stateless
   * `server/discover` first, falling back cleanly to legacy `initialize` (`<= 2025-11-25`) when
   * `server/discover` is unsupported so modern-only, dual-era, and legacy-only servers all work.
   */
  #session(endpoint: string): Promise<NegotiatedSession> {
    let s = this.#sessions.get(endpoint);
    if (!s) {
      s = (async (): Promise<NegotiatedSession> => {
        let initTarget: McpHandshakeProtocolVersion = LATEST_HANDSHAKE_PROTOCOL_VERSION;
        let discovered: McpDiscoverResult | null = null;
        try {
          discovered = await this.mcpDiscover(endpoint);
        } catch (err) {
          if (!isDiscoveryUnsupportedError(err)) throw err;
        }
        if (discovered) {
          const match = SUPPORTED_MCP_PROTOCOL_VERSIONS.find((v) => discovered.supportedVersions.includes(v));
          if (!match) {
            throw new MastSdkError(
              200,
              "mcp_error",
              "MCP server advertised no mutually supported protocol version",
              { rpc_code: -32022, supported: discovered.supportedVersions },
            );
          }
          if (match === "2026-07-28") {
            return { session: null, protocolVersion: "2026-07-28", statelessModern: true };
          }
          initTarget = match;
        }

        const { rpc, res } = await this.#rpc(
          endpoint,
          "initialize",
          { protocolVersion: initTarget, capabilities: {}, clientInfo: this.#clientInfo },
          { session: null, protocolVersion: null, statelessModern: false },
        );
        const initResult = (rpc.result ?? {}) as { protocolVersion?: unknown };
        const headerVersion = res.headers.get("mcp-protocol-version");
        const rawVersion = initResult.protocolVersion ?? headerVersion ?? initTarget;
        if (!isSupportedHandshakeVersion(rawVersion)) {
          throw new MastSdkError(
            200,
            "mcp_error",
            `Unsupported MCP protocol version: ${String(rawVersion)}`,
            { rpc_code: -32022, requested: initTarget, negotiated: rawVersion },
          );
        }
        const session = res.headers.get(SESSION_HEADER);
        const ack = await this.#rpcPost(
          endpoint,
          { jsonrpc: "2.0", method: "notifications/initialized" },
          { session, protocolVersion: rawVersion },
        );
        if (!ack.ok) throw await MastSdkError.fromResponse(ack);
        return { session, protocolVersion: rawVersion, statelessModern: false };
      })();
      s.catch(() => this.#sessions.delete(endpoint));
      this.#sessions.set(endpoint, s);
    }
    return s;
  }

  /**
   * Forget cached MCP session(s) so the next call re-runs negotiation. Pass an endpoint
   * path to reset one endpoint, or omit it to reset all of them.
   */
  resetMcpSession(endpointPath?: string): void {
    if (endpointPath === undefined) {
      this.#sessions.clear();
      this.#toolSchemas.clear();
    } else {
      const endpoint = MastAgentClient.#endpoint(endpointPath);
      this.#sessions.delete(endpoint);
      this.#toolSchemas.delete(endpoint);
    }
  }

  /**
   * Run `fn` with the endpoint's negotiated MCP session. When a *cached* stateful session is
   * rejected with `404`/`400` (server restarted or session expired), invalidate it and retry
   * once with a freshly initialized session instead of failing forever.
   */
  async #withSession<R>(endpoint: string, fn: (state: NegotiatedSession) => Promise<R>): Promise<R> {
    const cached = this.#sessions.has(endpoint);
    const pending = this.#session(endpoint);
    const state = await pending;
    try {
      return await fn(state);
    } catch (e) {
      const stale = e instanceof MastSdkError && (e.status === 404 || e.status === 400);
      if (!cached || !stale || state.session === null) throw e;
      if (this.#sessions.get(endpoint) === pending) this.#sessions.delete(endpoint);
      return fn(await this.#session(endpoint));
    }
  }

  /** List tools visible to this Agent (already filtered by policy; bundles return `<prefix>__<tool>`). */
  async mcpListTools(endpointPath: string): Promise<McpTool[]> {
    const endpoint = MastAgentClient.#endpoint(endpointPath);
    return this.#withSession(endpoint, async (state) => {
      const tools: McpTool[] = [];
      let cursor: string | undefined;
      do {
        const { rpc } = await this.#rpc(endpoint, "tools/list", cursor ? { cursor } : undefined, state);
        const r = rpc.result as { tools?: McpTool[]; nextCursor?: string } | undefined;
        if (!r || !Array.isArray(r.tools)) throw new MastSdkError(200, "invalid_response", "tools/list result lacks tools");
        for (const tool of r.tools) {
          const schema =
            tool.inputSchema && typeof tool.inputSchema === "object" && !Array.isArray(tool.inputSchema)
              ? tool.inputSchema
              : undefined;
          if (tool.inputSchema !== undefined && schema === undefined) continue;
          if (!hasValidMcpHeaderSchema(schema)) continue;
          tools.push(tool);
        }
        cursor = typeof r.nextCursor === "string" && r.nextCursor ? r.nextCursor : undefined;
      } while (cursor);
      const schemaMap = new Map<string, Record<string, unknown>>();
      for (const tool of tools) {
        if (tool.inputSchema && typeof tool.inputSchema === "object" && !Array.isArray(tool.inputSchema)) {
          schemaMap.set(tool.name, tool.inputSchema);
        }
      }
      this.#toolSchemas.set(endpoint, schemaMap);
      return tools;
    });
  }

  /**
   * Call a tool. Resolves to a typed outcome: `ok`, `pending_approval`, `policy_denied`,
   * `rate_limited`, or `tool_error`. Use `unwrapMcpOutcome` to throw on refusals instead.
   */
  async mcpCall(
    endpointPath: string,
    toolName: string,
    args: Record<string, unknown> = {},
    opts?: McpCallOptions,
  ): Promise<McpCallOutcome> {
    const endpoint = MastAgentClient.#endpoint(endpointPath);
    return this.#withSession(endpoint, async (state) => {
      const schema = opts?.inputSchema ?? this.#toolSchemas.get(endpoint)?.get(toolName);
      const paramHeaders = state.protocolVersion === "2026-07-28" ? deriveMcpParamHeaders(schema, args) : undefined;
      const { rpc } = await this.#rpc(
        endpoint,
        "tools/call",
        { name: toolName, arguments: args },
        state,
        toolName,
        paramHeaders,
      );
      return parseMcpCallResult(rpc.result);
    });
  }

  // ---- HTTP proxy ----------------------------------------------------------

  /**
   * Call an `http_upstream` Service through `/proxy/<vault>/<service>/<path>`. MAST injects the
   * stored credential and enforces `"<METHOD> <canonical_path>"` policy. Returns the raw Response;
   * use `MastSdkError.fromResponse` on MAST refusals (`401`/`403`).
   */
  async proxyFetch(
    vaultSlug: string,
    serviceSlug: string,
    path: string,
    init: RequestInit = {},
    opts: ProxyFetchOptions = {},
  ): Promise<Response> {
    if (!vaultSlug || !serviceSlug) throw new Error("proxyFetch requires vault and service slugs");
    const owner = opts.owner ? `/u/${enc(opts.owner)}` : "";
    const rest = path.replace(/^\/+/, "");
    return this.#send(`/proxy${owner}/${enc(vaultSlug)}/${enc(serviceSlug)}/${rest}`, init);
  }

  // ---- SSH CA & generic secrets -------------------------------------------

  /** Mint a short-lived OpenSSH user certificate (policy capability `ssh:sign`). */
  signSshCertificate(serviceId: string, req: SshSignRequest): Promise<SshSignResponse> {
    if (!req.public_key?.trim()) throw new Error("signSshCertificate requires public_key");
    if (!Array.isArray(req.principals) || req.principals.length === 0) {
      throw new Error("signSshCertificate requires at least one principal");
    }
    return this.#json<SshSignResponse>("POST", `/api/v1/services/${enc(serviceId)}/ssh/sign`, req);
  }

  getSshCaPublicKey(serviceId: string): Promise<SshCaPublicKeyResponse> {
    return this.#json<SshCaPublicKeyResponse>("GET", `/api/v1/services/${enc(serviceId)}/ssh/ca-pubkey`);
  }

  /**
   * Break-glass raw secret checkout (disabled unless the item opted in and policy allows/approves).
   * Resolves with `status: "ok"` on `200`, or `status: "pending_approval"` on `202` when a JIT
   * approval ticket was created.
   */
  async checkoutSecret(serviceId: string, req: SecretCheckoutRequest): Promise<SecretCheckoutOutcome> {
    if (!req.reason?.trim()) throw new Error("checkoutSecret requires a non-empty reason");
    const res = await this.#send(`/api/v1/services/${enc(serviceId)}/secret/checkout`, {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify(req),
    });
    if (res.status === 202) {
      const pending = (await readJson<SecretCheckoutPending>(res));
      return { ...pending, status: "pending_approval" };
    }
    const secret = await readJson<SecretCheckoutResponse>(res);
    return { status: "ok", ...secret };
  }
}
