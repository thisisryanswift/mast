import { MastSdkError } from "./errors.js";
import { enc, normalizeBaseUrl, readJson, resolveFetch, type FetchLike, type HttpOptions } from "./http.js";
import {
  encodeMcpHeaderValue,
  extractRpcResponse,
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
export const SUPPORTED_MCP_PROTOCOL_VERSIONS = [
  "2026-07-28",
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
] as const;
export type McpProtocolVersion = (typeof SUPPORTED_MCP_PROTOCOL_VERSIONS)[number];

const SESSION_HEADER = "mcp-session-id";
const META_PROTOCOL_VERSION_KEY = "io.modelcontextprotocol/protocolVersion";

type NegotiatedSession = {
  session: string | null;
  protocolVersion: McpProtocolVersion;
  /** True when the server uses MCP 2026-07-28 stateless discovery (`server/discover`) with no session handshake. */
  statelessModern: boolean;
};

function isSupportedProtocolVersion(v: unknown): v is McpProtocolVersion {
  return typeof v === "string" && (SUPPORTED_MCP_PROTOCOL_VERSIONS as readonly string[]).includes(v);
}

function isStatelessHandshakeRejection(e: unknown): boolean {
  if (!(e instanceof MastSdkError)) return false;
  const code = e.details.rpc_code;
  return code === -32022 || code === -32601;
}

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
    state: { session: string | null; protocolVersion: McpProtocolVersion },
    targetName?: string,
  ): Promise<Response> {
    const headers: Record<string, string> = {
      Accept: "application/json, text/event-stream",
      "Content-Type": "application/json",
      "MCP-Protocol-Version": state.protocolVersion,
    };
    if (state.protocolVersion === "2026-07-28" && typeof payload.method === "string") {
      headers["Mcp-Method"] = payload.method;
      if (targetName !== undefined) headers["Mcp-Name"] = encodeMcpHeaderValue(targetName);
    }
    if (state.session) headers[SESSION_HEADER] = state.session;
    return this.#send(endpoint, { method: "POST", headers, body: JSON.stringify(payload) });
  }

  async #rpc(
    endpoint: string,
    method: string,
    params: Record<string, unknown> | undefined,
    state: NegotiatedSession,
    targetName?: string,
  ) {
    const id = this.#nextId++;
    const wireParams =
      state.statelessModern && state.protocolVersion === "2026-07-28"
        ? {
            ...params,
            _meta: {
              ...(params?._meta && typeof params._meta === "object" ? (params._meta as Record<string, unknown>) : {}),
              [META_PROTOCOL_VERSION_KEY]: state.protocolVersion,
            },
          }
        : params;
    const res = await this.#rpcPost(
      endpoint,
      { jsonrpc: "2.0", id, method, ...(wireParams ? { params: wireParams } : {}) },
      state,
      targetName,
    );
    if (!res.ok) {
      // A pure stateless 2026-07-28 server may reject `initialize` with HTTP 400 + JSON-RPC -32022/-32601.
      if (res.status === 400 && method === "initialize") {
        const text = await res.clone().text();
        try {
          extractRpcResponse(text, res.headers.get("content-type"), id);
        } catch (rpcErr) {
          if (rpcErr instanceof MastSdkError && rpcErr.code === "mcp_error") throw rpcErr;
        }
      }
      throw await MastSdkError.fromResponse(res);
    }
    const rpc = extractRpcResponse(await res.text(), res.headers.get("content-type"), id);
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
   * Lazily negotiate protocol version once per endpoint: supports dual-era `initialize`
   * (`2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`) and pure stateless `2026-07-28`
   * servers (`server/discover`).
   */
  #session(endpoint: string): Promise<NegotiatedSession> {
    let s = this.#sessions.get(endpoint);
    if (!s) {
      s = (async (): Promise<NegotiatedSession> => {
        let initOut: { rpc: ReturnType<typeof extractRpcResponse>; res: Response } | null = null;
        try {
          initOut = await this.#rpc(
            endpoint,
            "initialize",
            { protocolVersion: MCP_PROTOCOL_VERSION, capabilities: {}, clientInfo: this.#clientInfo },
            { session: null, protocolVersion: MCP_PROTOCOL_VERSION, statelessModern: false },
          );
        } catch (err) {
          if (!isStatelessHandshakeRejection(err)) throw err;
        }
        if (initOut) {
          const { rpc, res } = initOut;
          const initResult = (rpc.result ?? {}) as { protocolVersion?: unknown };
          const headerVersion = res.headers.get("mcp-protocol-version");
          const rawVersion = initResult.protocolVersion ?? headerVersion ?? MCP_PROTOCOL_VERSION;
          if (!isSupportedProtocolVersion(rawVersion)) {
            throw new MastSdkError(
              200,
              "mcp_error",
              `Unsupported MCP protocol version: ${String(rawVersion)}`,
              { rpc_code: -32022, requested: MCP_PROTOCOL_VERSION, negotiated: rawVersion },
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
        }
        const discovered = await this.mcpDiscover(endpoint);
        const match = SUPPORTED_MCP_PROTOCOL_VERSIONS.find((v) => discovered.supportedVersions.includes(v));
        if (!match) {
          throw new MastSdkError(
            200,
            "mcp_error",
            "MCP server advertised no mutually supported protocol version",
            { rpc_code: -32022, supported: discovered.supportedVersions },
          );
        }
        return { session: null, protocolVersion: match, statelessModern: match === "2026-07-28" };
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
    if (endpointPath === undefined) this.#sessions.clear();
    else this.#sessions.delete(MastAgentClient.#endpoint(endpointPath));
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
        tools.push(...r.tools);
        cursor = typeof r.nextCursor === "string" && r.nextCursor ? r.nextCursor : undefined;
      } while (cursor);
      return tools;
    });
  }

  /**
   * Call a tool. Resolves to a typed outcome: `ok`, `pending_approval`, `policy_denied`,
   * `rate_limited`, or `tool_error`. Use `unwrapMcpOutcome` to throw on refusals instead.
   */
  async mcpCall(endpointPath: string, toolName: string, args: Record<string, unknown> = {}): Promise<McpCallOutcome> {
    const endpoint = MastAgentClient.#endpoint(endpointPath);
    return this.#withSession(endpoint, async (state) => {
      const { rpc } = await this.#rpc(endpoint, "tools/call", { name: toolName, arguments: args }, state, toolName);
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
