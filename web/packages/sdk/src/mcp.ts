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

export type McpTool = {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  [k: string]: unknown;
};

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
  const result = raw as McpToolResult;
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
export function extractRpcResponse(body: string, contentType: string | null, id: number): JsonRpcResponse {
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
      throw new MastSdkError(200, "invalid_response", "MCP endpoint returned a non-JSON response");
    }
  }
  const match = candidates.find(
    (c): c is JsonRpcResponse => !!c && typeof c === "object" && (c as JsonRpcResponse).id === id,
  );
  if (!match) throw new MastSdkError(200, "invalid_response", `No JSON-RPC response for request ${id}`);
  if (match.error) {
    throw new MastSdkError(200, "mcp_error", match.error.message || "MCP error", {
      rpc_code: match.error.code,
      ...(match.error.data !== undefined ? { data: match.error.data } : {}),
    });
  }
  return match;
}
