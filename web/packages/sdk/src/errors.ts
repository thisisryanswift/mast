import type { ErrorCode } from "./types.js";

/** The server's error codes (docs/api-contract.md §Conventions) and those the SDK adds. */
export type MastErrorCode =
  | ErrorCode
  /** SDK-side: upstream answered a JSON-RPC `error` object. */
  | "mcp_error"
  /** SDK-side: the response could not be parsed as the expected shape. */
  | "invalid_response"
  /** SDK-side: an MCP call was held for a JIT Approval Request (see `MastApprovalPendingError`). */
  | "pending_approval"
  /** SDK-side: an MCP call was refused by policy (see `MastPolicyDeniedError`). */
  | "policy_denied";

export type ErrorEnvelope = {
  error: { code: string; message: string; details?: Record<string, unknown> };
};

const FALLBACK_CODES: Record<number, ErrorCode> = {
  400: "validation_error",
  401: "unauthorized",
  403: "forbidden",
  404: "not_found",
  409: "conflict",
  422: "validation_error",
  423: "vault_locked",
  429: "rate_limited",
};

/** What a non-2xx response says went wrong. */
export type ErrorResponse = {
  status: number;
  code: ErrorCode;
  message: string;
  details: Record<string, unknown>;
};

/** Reads the `{ error }` envelope of a non-2xx response, or derives the error from its status. */
export async function readErrorResponse(res: Response): Promise<ErrorResponse> {
  let body: unknown = null;
  try {
    body = await res.json();
  } catch {
    /* non-JSON body */
  }
  const error = isEnvelope(body) ? body.error : null;
  return {
    status: res.status,
    code: error ? (error.code as ErrorCode) : (FALLBACK_CODES[res.status] ?? "internal_error"),
    message: error?.message || res.statusText || `Request failed (${res.status})`,
    details: error?.details ?? {},
  };
}

/**
 * Typed error raised by every SDK call. Messages come from the server's error
 * envelope, which by contract never contains secret values.
 */
export class MastSdkError extends Error {
  readonly status: number;
  readonly code: MastErrorCode;
  readonly details: Record<string, unknown>;

  constructor(status: number, code: MastErrorCode, message: string, details: Record<string, unknown> = {}) {
    super(message);
    this.name = "MastSdkError";
    this.status = status;
    this.code = code;
    this.details = details;
  }

  /** Build an error from a non-2xx response carrying (or lacking) the `{ error }` envelope. */
  static async fromResponse(res: Response): Promise<MastSdkError> {
    const e = await readErrorResponse(res);
    return new MastSdkError(e.status, e.code, e.message, e.details);
  }
}

/** Thrown by `unwrapMcpOutcome` when a call is waiting on a human JIT approval. */
export class MastApprovalPendingError extends MastSdkError {
  readonly approvalId: string;
  readonly reviewPath: string | null;
  readonly expiresAt: number | null;
  readonly retryHint: string | null;

  constructor(o: { approvalId: string; reviewPath: string | null; expiresAt: number | null; retryHint: string | null }) {
    super(200, "pending_approval", `Approval pending (${o.approvalId}); retry after a human approves it`, {
      approval_id: o.approvalId,
    });
    this.name = "MastApprovalPendingError";
    this.approvalId = o.approvalId;
    this.reviewPath = o.reviewPath;
    this.expiresAt = o.expiresAt;
    this.retryHint = o.retryHint;
  }
}

/** Thrown by `unwrapMcpOutcome` when policy (or a human) refused the call. */
export class MastPolicyDeniedError extends MastSdkError {
  readonly reason: string;
  readonly cooldownUntil: number | null;

  constructor(reason: string, cooldownUntil: number | null, code: "policy_denied" | "rate_limited" = "policy_denied") {
    super(code === "rate_limited" ? 429 : 403, code, reason);
    this.name = "MastPolicyDeniedError";
    this.reason = reason;
    this.cooldownUntil = cooldownUntil;
  }
}

function isEnvelope(v: unknown): v is ErrorEnvelope {
  if (!v || typeof v !== "object") return false;
  const e = (v as { error?: unknown }).error;
  return !!e && typeof e === "object" && typeof (e as { code?: unknown }).code === "string";
}
