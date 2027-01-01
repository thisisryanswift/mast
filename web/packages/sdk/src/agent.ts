import { MastSdkError } from "./errors.js";
import { enc, normalizeBaseUrl, readJson, resolveFetch, type FetchLike, type HttpOptions } from "./http.js";
import { extractRpcResponse, parseMcpCallResult, type McpCallOutcome, type McpTool } from "./mcp.js";
import type {
  SecretCheckoutOutcome,
  SecretCheckoutPending,
  SecretCheckoutRequest,
  SecretCheckoutResponse,
  SshCaPublicKeyResponse,
  SshSignRequest,
  SshSignResponse,
} from "./types.js";

export const MCP_PROTOCOL_VERSION = "2025-06-18";
const SESSION_HEADER = "mcp-session-id";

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
  readonly #sessions = new Map<string, Promise<string | null>>();
  #nextId = 1;

  constructor(opts: MastAgentClientOptions) {
    if (!opts.token || !opts.token.trim()) throw new Error("MastAgentClient requires a non-empty Agent token");
    this.baseUrl = normalizeBaseUrl(opts.baseUrl);
    this.#token = opts.token.trim();
    this.#fetch = resolveFetch(opts.fetch);
    this.#clientInfo = opts.clientInfo ?? { name: "@mast/sdk", version: "1.0.0" };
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

  async #rpcPost(endpoint: string, payload: Record<string, unknown>, session: string | null): Promise<Response> {
    const headers: Record<string, string> = {
      Accept: "application/json, text/event-stream",
      "Content-Type": "application/json",
      "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
    };
    if (session) headers[SESSION_HEADER] = session;
    return this.#send(endpoint, { method: "POST", headers, body: JSON.stringify(payload) });
  }

  async #rpc(endpoint: string, method: string, params: Record<string, unknown> | undefined, session: string | null) {
    const id = this.#nextId++;
    const res = await this.#rpcPost(endpoint, { jsonrpc: "2.0", id, method, ...(params ? { params } : {}) }, session);
    if (!res.ok) throw await MastSdkError.fromResponse(res);
    const rpc = extractRpcResponse(await res.text(), res.headers.get("content-type"), id);
    return { rpc, res };
  }

  /** Lazily perform `initialize` + `notifications/initialized` once per endpoint. */
  #session(endpoint: string): Promise<string | null> {
    let s = this.#sessions.get(endpoint);
    if (!s) {
      s = (async () => {
        const { res } = await this.#rpc(
          endpoint,
          "initialize",
          { protocolVersion: MCP_PROTOCOL_VERSION, capabilities: {}, clientInfo: this.#clientInfo },
          null,
        );
        const session = res.headers.get(SESSION_HEADER);
        const ack = await this.#rpcPost(endpoint, { jsonrpc: "2.0", method: "notifications/initialized" }, session);
        if (!ack.ok) throw await MastSdkError.fromResponse(ack);
        return session;
      })();
      s.catch(() => this.#sessions.delete(endpoint));
      this.#sessions.set(endpoint, s);
    }
    return s;
  }

  /**
   * Forget cached MCP session(s) so the next call re-runs `initialize`. Pass an endpoint
   * path to reset one endpoint, or omit it to reset all of them.
   */
  resetMcpSession(endpointPath?: string): void {
    if (endpointPath === undefined) this.#sessions.clear();
    else this.#sessions.delete(MastAgentClient.#endpoint(endpointPath));
  }

  /**
   * Run `fn` with the endpoint's MCP session. When a *cached* session is rejected with
   * `404`/`400` (server restarted or session expired), invalidate it and retry once with a
   * freshly initialized session instead of failing forever.
   */
  async #withSession<R>(endpoint: string, fn: (session: string | null) => Promise<R>): Promise<R> {
    const cached = this.#sessions.has(endpoint);
    const pending = this.#session(endpoint);
    const session = await pending;
    try {
      return await fn(session);
    } catch (e) {
      const stale = e instanceof MastSdkError && (e.status === 404 || e.status === 400);
      if (!cached || !stale || session === null) throw e;
      if (this.#sessions.get(endpoint) === pending) this.#sessions.delete(endpoint);
      return fn(await this.#session(endpoint));
    }
  }

  /** List tools visible to this Agent (already filtered by policy; bundles return `<prefix>__<tool>`). */
  async mcpListTools(endpointPath: string): Promise<McpTool[]> {
    const endpoint = MastAgentClient.#endpoint(endpointPath);
    return this.#withSession(endpoint, async (session) => {
      const tools: McpTool[] = [];
      let cursor: string | undefined;
      do {
        const { rpc } = await this.#rpc(endpoint, "tools/list", cursor ? { cursor } : undefined, session);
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
    return this.#withSession(endpoint, async (session) => {
      const { rpc } = await this.#rpc(endpoint, "tools/call", { name: toolName, arguments: args }, session);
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
