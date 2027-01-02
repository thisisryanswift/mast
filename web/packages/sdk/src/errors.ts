import type { ErrorCode } from "./types.js";

/**
 * The codes of `MastSdkError`: the server's and those the SDK adds.
 *
 * The server may send others, which `MastSdkError.code` then has at run time: today
 * `upstream_auth_failed`, `service_disabled`, and `egress_forbidden`. They are not listed because
 * code that handles every member, such as a `Record<MastErrorCode, string>`, would stop compiling.
 * Give such code a default, and compare with `MastSdkError.responseCode`, which is typed as any string.
 */
export type MastErrorCode =
  | Exclude<ErrorCode, "upstream_auth_failed" | "service_disabled" | "egress_forbidden">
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

/** Every `ErrorCode`, to recognize them at run time. */
const SERVER_CODES: Record<ErrorCode, true> = {
  unauthorized: true,
  forbidden: true,
  service_disabled: true,
  egress_forbidden: true,
  step_up_required: true,
  vault_locked: true,
  not_found: true,
  conflict: true,
  validation_error: true,
  rate_limited: true,
  upstream_auth_failed: true,
  internal_error: true,
};

function isErrorCode(code: string): code is ErrorCode {
  return Object.hasOwn(SERVER_CODES, code);
}

/** What a non-2xx response says went wrong. */
export type ErrorResponse = {
  status: number;
  /** The envelope's code if it is an `ErrorCode`, else the one that fits the status. */
  code: ErrorCode;
  /**
   * The envelope's code as sent, including `upstream_auth_failed`, `service_disabled`
   * (proxy, JIT, or upstream OAuth start), and `egress_forbidden`.
   * Absent if the response had no valid envelope.
   */
  responseCode?: string;
  message: string;
  details: Record<string, unknown>;
};

export function parseErrorEnvelopeText(
  status: number,
  statusText: string,
  text: string | null,
): ErrorResponse {
  let body: unknown = null;
  if (text !== null) {
    try {
      body = JSON.parse(text);
    } catch {
      /* non-JSON body */
    }
  }
  const error = isEnvelope(body) ? body.error : null;
  return {
    status,
    code: error && isErrorCode(error.code) ? error.code : (FALLBACK_CODES[status] ?? "internal_error"),
    ...(error ? { responseCode: error.code } : {}),
    message: error?.message || statusText || `Request failed (${status})`,
    details: error?.details ?? {},
  };
}

/**
 * Reads the `{ error }` envelope of a non-2xx response. An envelope with any malformed field is
 * ignored as a whole, and the error derived from the status.
 */
export async function readErrorResponse(res: Response): Promise<ErrorResponse> {
  let text: string | null = null;
  try {
    text = await res.text();
  } catch {
    /* unreadable body */
  }
  return parseErrorEnvelopeText(res.status, res.statusText, text);
}

/**
 * Typed error raised by every SDK call. Messages come from the server's error
 * envelope, which by contract never contains secret values.
 */
export class MastSdkError extends Error {
  readonly status: number;
  /**
   * The server's code as sent, or one that fits the status if the response had no valid envelope.
   * It can be a code that `MastErrorCode` does not list; see there.
   */
  readonly code: MastErrorCode;
  readonly details: Record<string, unknown>;
  /** The server's code as sent, typed as what it is. Absent if it sent no valid envelope. */
  readonly responseCode?: string;

  constructor(
    status: number,
    code: MastErrorCode,
    message: string,
    details: Record<string, unknown> = {},
    responseCode?: string,
  ) {
    super(message);
    this.name = "MastSdkError";
    this.status = status;
    this.code = code;
    this.details = details;
    if (responseCode !== undefined) this.responseCode = responseCode;
  }

  /** Build an error from a non-2xx response carrying (or lacking) the `{ error }` envelope. */
  static async fromResponse(res: Response): Promise<MastSdkError> {
    const e = await readErrorResponse(res);
    // Not checked against `MastErrorCode`, on purpose: callers look handlers up by any server code.
    const code = (e.responseCode ?? e.code) as MastErrorCode;
    return new MastSdkError(e.status, code, e.message, e.details, e.responseCode);
  }

  /** Build an error from pre-read bounded text (or `null` when truncated/unreadable). */
  static fromText(status: number, statusText: string, text: string | null): MastSdkError {
    const e = parseErrorEnvelopeText(status, statusText, text);
    const code = (e.responseCode ?? e.code) as MastErrorCode;
    return new MastSdkError(e.status, code, e.message, e.details, e.responseCode);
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

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** `details` may be left out, as the proxy does. */
function isEnvelope(v: unknown): v is ErrorEnvelope {
  if (!isRecord(v) || !isRecord(v.error)) return false;
  const { code, message, details } = v.error;
  return (
    typeof code === "string" &&
    code.length > 0 &&
    typeof message === "string" &&
    (details === undefined || isRecord(details))
  );
}
