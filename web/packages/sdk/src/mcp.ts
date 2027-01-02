import { MastApprovalPendingError, MastPolicyDeniedError, MastSdkError } from "./errors.js";

export type McpContent =
  | { type: "text"; text: string }
  | { type: "image" | "audio"; data: string; mimeType: string }
  | { type: string; [k: string]: unknown };

export type McpToolResult = {
  content: McpContent[];
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
  [k: string]: unknown;
};

export type McpToolIcon = {
  src: string;
  mimeType?: string;
  sizes?: string[];
  theme?: "light" | "dark";
};

export type McpToolAnnotations = {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
};

export type McpTool = {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  icons?: McpToolIcon[];
  annotations?: McpToolAnnotations;
  [k: string]: unknown;
};

export type McpDiscoverResult = {
  supportedVersions: string[];
  capabilities: Record<string, unknown>;
  instructions?: string;
  ttlMs?: number;
  cacheScope?: "public" | "private";
  _meta?: {
    "io.modelcontextprotocol/serverInfo"?: { name: string; version: string; [k: string]: unknown };
    [k: string]: unknown;
  };
};

const BASE64_PREFIX = "=?base64?";
const BASE64_SUFFIX = "?=";

function utf8ToBase64(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/**
 * Encode a tool/prompt name, resource URI, or `Mcp-Param-*` value for MCP `2026-07-28` HTTP headers.
 * Plain printable ASCII without leading/trailing whitespace is sent directly; non-ASCII, control
 * characters, surrounding whitespace, and literal `=?base64?…?=` values use `=?base64?<utf8>?=`.
 */
export function encodeMcpHeaderValue(value: string): string {
  const needsBase64 =
    value.length === 0 ||
    value.trim() !== value ||
    (value.startsWith(BASE64_PREFIX) && value.endsWith(BASE64_SUFFIX)) ||
    !/^[\x20-\x7e]+$/.test(value);
  return needsBase64 ? `${BASE64_PREFIX}${utf8ToBase64(value)}${BASE64_SUFFIX}` : value;
}

const TCHAR_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}$/;
const RESERVED_PARAM_SUFFIXES = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "host",
  "connection",
  "transfer-encoding",
  "content-length",
  "content-type",
  "content-encoding",
  "accept",
  "accept-encoding",
  "upgrade",
  "te",
  "trailer",
  "keep-alive",
  "expect",
]);

/** Validate an `x-mcp-header` suffix (`<Name>` in `Mcp-Param-<Name>`). */
export function isSafeMcpParamSuffix(suffix: string): boolean {
  if (!TCHAR_RE.test(suffix)) return false;
  const lower = suffix.toLowerCase();
  return !lower.startsWith("mcp-") && !RESERVED_PARAM_SUFFIXES.has(lower);
}

export type McpHeaderPrimitive = "string" | "boolean" | "integer";

export type McpHeaderBinding = {
  lowerSuffix: string;
  headerName: string;
  path: string[];
  kind: McpHeaderPrimitive;
  nullable: boolean;
};

const MAX_SCHEMA_DEPTH = 32;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function parseHeaderPrimitiveType(typeVal: unknown): { kind: McpHeaderPrimitive; nullable: boolean } | null {
  const parseOne = (s: unknown): McpHeaderPrimitive | null =>
    s === "string" || s === "boolean" || s === "integer" ? s : null;
  if (typeof typeVal === "string") {
    const kind = parseOne(typeVal);
    return kind ? { kind, nullable: false } : null;
  }
  if (Array.isArray(typeVal) && typeVal.length > 0) {
    let nullable = false;
    let found: McpHeaderPrimitive | null = null;
    for (const item of typeVal) {
      if (item === "null") {
        nullable = true;
        continue;
      }
      const prim = parseOne(item);
      if (!prim) return null;
      if (found !== null && found !== prim) return null;
      found = prim;
    }
    return found ? { kind: found, nullable } : null;
  }
  return null;
}

function schemaAllowsObjectProperties(typeVal: unknown): boolean {
  if (typeVal === undefined) return true;
  if (typeof typeVal === "string") return typeVal === "object";
  if (Array.isArray(typeVal)) return typeVal.includes("object");
  return false;
}

function containsAnyXMcpHeader(node: unknown, depth: number): boolean {
  if (depth > MAX_SCHEMA_DEPTH) throw new Error("x-mcp-header schema exceeds maximum nesting depth");
  if (Array.isArray(node)) return node.some((c) => containsAnyXMcpHeader(c, depth + 1));
  if (!isPlainObject(node)) return false;
  if ("x-mcp-header" in node) return true;
  return Object.values(node).some((c) => containsAnyXMcpHeader(c, depth + 1));
}

function collectHeaderBindings(
  node: Record<string, unknown>,
  path: string[],
  depth: number,
  seen: Set<string>,
  out: McpHeaderBinding[],
): void {
  if (depth > MAX_SCHEMA_DEPTH) throw new Error("x-mcp-header schema exceeds maximum nesting depth");
  for (const arrayKey of ["items", "prefixItems"]) {
    if (arrayKey in node && containsAnyXMcpHeader(node[arrayKey], depth + 1)) {
      throw new Error("x-mcp-header cannot appear inside array items");
    }
  }
  const rawProps = node.properties;
  if (!isPlainObject(rawProps)) return;
  for (const [propName, propSchema] of Object.entries(rawProps)) {
    if (!isPlainObject(propSchema)) continue;
    const childPath = [...path, propName];
    if ("x-mcp-header" in propSchema) {
      const suffix = propSchema["x-mcp-header"];
      if (typeof suffix !== "string" || !isSafeMcpParamSuffix(suffix)) {
        throw new Error("Invalid or reserved x-mcp-header name");
      }
      if ("properties" in propSchema || "items" in propSchema || "prefixItems" in propSchema) {
        throw new Error("x-mcp-header must annotate a primitive leaf property");
      }
      const parsedType = parseHeaderPrimitiveType(propSchema.type);
      if (!parsedType) {
        throw new Error("x-mcp-header requires string, boolean, or integer type");
      }
      const lower = suffix.toLowerCase();
      if (seen.has(lower)) {
        throw new Error("Duplicate x-mcp-header name in tool inputSchema");
      }
      seen.add(lower);
      out.push({
        lowerSuffix: lower,
        headerName: `Mcp-Param-${suffix}`,
        path: childPath,
        kind: parsedType.kind,
        nullable: parsedType.nullable,
      });
      continue;
    }
    for (const arrayKey of ["items", "prefixItems"]) {
      if (arrayKey in propSchema && containsAnyXMcpHeader(propSchema[arrayKey], depth + 1)) {
        throw new Error("x-mcp-header cannot appear inside array items");
      }
    }
    if ("properties" in propSchema) {
      if (!schemaAllowsObjectProperties(propSchema.type)) {
        if (containsAnyXMcpHeader(propSchema, depth + 1)) {
          throw new Error("Nested x-mcp-header requires an object container property");
        }
        continue;
      }
      collectHeaderBindings(propSchema, childPath, depth + 1, seen, out);
    }
  }
}

/**
 * Recursively parse and validate all `x-mcp-header` bindings in a tool `inputSchema`.
 * Returns `null` when the schema contains a malformed `x-mcp-header` definition (`type: "number"`,
 * non-primitive type, invalid/reserved header suffix, or case-insensitive collision).
 */
export function parseMcpHeaderBindings(
  inputSchema: Record<string, unknown> | undefined,
): McpHeaderBinding[] | null {
  if (!inputSchema) return [];
  if (!isPlainObject(inputSchema) || "x-mcp-header" in inputSchema) return null;
  try {
    const seen = new Set<string>();
    const bindings: McpHeaderBinding[] = [];
    collectHeaderBindings(inputSchema, [], 0, seen, bindings);
    bindings.sort((a, b) => (a.lowerSuffix < b.lowerSuffix ? -1 : a.lowerSuffix > b.lowerSuffix ? 1 : 0));
    return bindings;
  } catch {
    return null;
  }
}

/** Whether a tool `inputSchema` has only valid `x-mcp-header` definitions (or none). */
export function hasValidMcpHeaderSchema(inputSchema: Record<string, unknown> | undefined): boolean {
  return parseMcpHeaderBindings(inputSchema) !== null;
}

/**
 * Derive outbound `Mcp-Param-<Name>` headers from a tool's `inputSchema` (`x-mcp-header`
 * property annotations, including nested object paths) and `tools/call` arguments.
 * Only `string`, `boolean`, and safe `integer` primitives are permitted.
 */
export function deriveMcpParamHeaders(
  inputSchema: Record<string, unknown> | undefined,
  args: Record<string, unknown>,
): Record<string, string> {
  const bindings = parseMcpHeaderBindings(inputSchema);
  if (!bindings || bindings.length === 0) return {};
  const headers: Record<string, string> = {};
  for (const binding of bindings) {
    let cur: unknown = args;
    let present = true;
    for (let i = 0; i < binding.path.length; i++) {
      if (!isPlainObject(cur) || !(binding.path[i]! in cur)) {
        present = false;
        break;
      }
      const next = cur[binding.path[i]!];
      if (i + 1 < binding.path.length) {
        if (next === null || next === undefined) {
          present = false;
          break;
        }
        if (!isPlainObject(next)) {
          throw new MastSdkError(400, "validation_error", `Invalid nested object argument for ${binding.headerName}`);
        }
        cur = next;
      } else {
        cur = next;
      }
    }
    if (!present || cur === undefined || (cur === null && binding.nullable)) continue;
    if (binding.kind === "string") {
      if (typeof cur !== "string") {
        throw new MastSdkError(400, "validation_error", `Expected string argument for ${binding.headerName}`);
      }
      headers[binding.headerName] = encodeMcpHeaderValue(cur);
    } else if (binding.kind === "boolean") {
      if (typeof cur !== "boolean") {
        throw new MastSdkError(400, "validation_error", `Expected boolean argument for ${binding.headerName}`);
      }
      headers[binding.headerName] = cur ? "true" : "false";
    } else {
      if (typeof cur !== "number" || !Number.isSafeInteger(cur)) {
        throw new MastSdkError(400, "validation_error", `Expected safe integer argument for ${binding.headerName}`);
      }
      headers[binding.headerName] = encodeMcpHeaderValue(String(Object.is(cur, -0) ? 0 : cur));
    }
  }
  return headers;
}

/**
 * Outcome of `tools/call` through MAST. Refusals are *results* (JSON-RPC success with
 * `isError: true` and `structuredContent.mast_error`) so agents see them as tool output.
 */
export type McpCallOutcome =
  | { status: "ok"; result: McpToolResult }
  | {
      status: "pending_approval";
      approvalId: string;
      reviewPath: string | null;
      expiresAt: number | null;
      retryHint: string | null;
      result: McpToolResult;
    }
  | { status: "policy_denied"; reason: string; cooldownUntil: number | null; result: McpToolResult }
  | { status: "rate_limited"; reason: string; result: McpToolResult }
  /** The upstream tool itself reported an error (no MAST refusal). */
  | { status: "tool_error"; result: McpToolResult };

const str = (v: unknown): string | null => (typeof v === "string" ? v : null);
const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);

/** Classify a `tools/call` result into a typed MAST outcome. */
export function parseMcpCallResult(raw: unknown): McpCallOutcome {
  if (!raw || typeof raw !== "object") {
    throw new MastSdkError(200, "invalid_response", "MCP tools/call result is not an object");
  }
  const result = raw as McpToolResult & { resultType?: unknown };
  // Fail closed on MCP 2026-07-28 Multi Round-Trip Request (`input_required`) elicitation so an
  // incomplete elicitation challenge is never mistaken for a completed tool execution.
  if (result.resultType !== undefined && result.resultType !== "complete") {
    throw new MastSdkError(
      200,
      "mcp_error",
      `Unsupported MCP tools/call resultType: ${String(result.resultType)}`,
    );
  }
  if (!Array.isArray(result.content)) result.content = [];
  if (!result.isError) return { status: "ok", result };

  const sc = result.structuredContent ?? {};
  switch (sc.mast_error) {
    case "pending_approval": {
      const approvalId = str(sc.approval_id);
      if (!approvalId) throw new MastSdkError(200, "invalid_response", "pending_approval outcome lacks approval_id");
      return {
        status: "pending_approval",
        approvalId,
        reviewPath: str(sc.review_path),
        expiresAt: num(sc.expires_at),
        retryHint: str(sc.retry_hint),
        result,
      };
    }
    case "policy_denied":
      return { status: "policy_denied", reason: str(sc.reason) ?? "Policy denied", cooldownUntil: num(sc.cooldown_until), result };
    case "rate_limited":
      return { status: "rate_limited", reason: str(sc.reason) ?? "Rate limited", result };
    default:
      return { status: "tool_error", result };
  }
}

/** Return the tool result for `ok`/`tool_error`, otherwise throw a typed refusal error. */
export function unwrapMcpOutcome(o: McpCallOutcome): McpToolResult {
  switch (o.status) {
    case "ok":
    case "tool_error":
      return o.result;
    case "pending_approval":
      throw new MastApprovalPendingError(o);
    case "policy_denied":
      throw new MastPolicyDeniedError(o.reason, o.cooldownUntil);
    case "rate_limited":
      throw new MastPolicyDeniedError(o.reason, null, "rate_limited");
  }
}

type JsonRpcResponse = {
  jsonrpc: "2.0";
  id: number | string | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
};

/** Extract the JSON-RPC response with `id` from a JSON or `text/event-stream` body. */
export function extractRpcResponse(
  body: string,
  contentType: string | null,
  id: number,
  httpStatus = 200,
): JsonRpcResponse {
  const candidates: unknown[] = [];
  if (contentType?.includes("text/event-stream")) {
    for (const event of body.split(/\r?\n\r?\n/)) {
      const data = event
        .split(/\r?\n/)
        .filter((l) => l.startsWith("data:"))
        .map((l) => l.slice(5).replace(/^ /, ""))
        .join("\n");
      if (!data) continue;
      try {
        candidates.push(JSON.parse(data));
      } catch {
        /* ignore non-JSON events */
      }
    }
  } else {
    try {
      const parsed: unknown = JSON.parse(body);
      if (Array.isArray(parsed)) candidates.push(...parsed);
      else candidates.push(parsed);
    } catch {
      throw new MastSdkError(httpStatus, "invalid_response", "MCP endpoint returned a non-JSON response");
    }
  }
  const match = candidates.find(
    (c): c is JsonRpcResponse => !!c && typeof c === "object" && (c as JsonRpcResponse).id === id,
  );
  if (!match) throw new MastSdkError(httpStatus, "invalid_response", `No JSON-RPC response for request ${id}`);
  if (match.error) {
    throw new MastSdkError(httpStatus, "mcp_error", match.error.message || "MCP error", {
      rpc_code: match.error.code,
      ...(match.error.data !== undefined ? { data: match.error.data } : {}),
    });
  }
  return match;
}
