import { AnomalyCounts } from "@/lib/argsInspect";
import { jsonTexts, parseJsonNode, type JsonNode } from "@/lib/jsonNode";
import type { ApprovalMode, ApprovalRequestDto } from "@/lib/types";

const MODE_RANK: Record<ApprovalMode, number> = { any: 0, once: 1, once_passkey: 2 };
function stricterMode(a?: ApprovalMode, b?: ApprovalMode): ApprovalMode {
  const ma = a ?? "any";
  const mb = b ?? "any";
  return MODE_RANK[ma] >= MODE_RANK[mb] ? ma : mb;
}

/** What can be shown of a request's arguments. Only `exact` ones can be approved. */
export type ArgsState =
  | {
      status: "exact";
      /** The text the call hash covers. */
      json: string;
      node: JsonNode;
      warnings: string[];
      /** Whether everything warned about also occurs in ordinary text. */
      onlyCommon: boolean;
    }
  /** Stored, but left out of this response. */
  | { status: "omitted" }
  /** Not stored, or not anymore. */
  | { status: "missing" }
  /** They do not match the call hash. */
  | { status: "integrity" }
  /** The response has them in a form that cannot be shown reliably. */
  | { status: "invalid" };

export function readArgs(approval: ApprovalRequestDto): ArgsState {
  if (approval.integrity_error) return { status: "integrity" };
  if (!approval.full_args_available) return { status: "missing" };
  const json: unknown = approval.call_args_canonical_json;
  if (json === null || json === undefined) {
    // `call_args` alone went through a parser that rounds numbers, so it proves nothing.
    return { status: approval.call_args ? "invalid" : "omitted" };
  }
  if (typeof json !== "string") return { status: "invalid" };
  try {
    const node = parseJsonNode(json);
    const counts = new AnomalyCounts().add(approval.capability, true);
    for (const text of jsonTexts(node)) counts.add(text);
    const found = counts.summary();
    const server = approval.args_warnings?.summary ?? [];
    return {
      status: "exact",
      json,
      node,
      warnings: [...new Set([...server, ...found])],
      onlyCommon: counts.onlyCommon && server.every((warning) => found.includes(warning)),
    };
  } catch {
    // Invalid JSON, or nested too deeply for this browser.
    return { status: "invalid" };
  }
}

/** What was loaded for one request, and the listed form of it that was current at that time. */
export type Loaded = { approval: ApprovalRequestDto; basis: ApprovalRequestDto };

/** Everything in a listed request that an older answer about it must not override. */
export function listedState(a: ApprovalRequestDto): string {
  return JSON.stringify([
    a.id,
    a.call_hash_hex,
    a.approval_mode ?? "any",
    a.status,
    a.vault_locked,
    a.vault_lock_policy,
    a.full_args_available,
    a.integrity_error,
    a.expires_at,
  ]);
}

/**
 * One request out of its listed form and what was loaded for it. Of two answers from different
 * times, the newer one tells its state, but a decision is never undone by an older one. The exact
 * call only comes from what was loaded, and only if both still agree that it is there.
 *
 * `null` if they are not about the same call.
 */
export function reconcile(listed: ApprovalRequestDto, loaded: Loaded): ApprovalRequestDto | null {
  const detail = loaded.approval;
  if (detail.id !== listed.id || detail.call_hash_hex !== listed.call_hash_hex) return null;
  const [newer, older] = loaded.basis === listed ? [detail, listed] : [listed, detail];
  const decided = [newer, older].find((r) => r.status !== "pending");
  const state = decided
    ? { status: decided.status, decision_scope: decided.decision_scope, decided_at: decided.decided_at }
    : {};
  // At about the same time, either may be the newer one: then a lock counts, whoever saw it.
  const { vault_locked, vault_lock_policy } =
    loaded.basis === listed && older.vault_locked && !newer.vault_locked ? older : newer;
  const listedOmittedDetailExact =
    readArgs(listed).status === "omitted" && readArgs(detail).status === "exact";
  const approval_mode =
    listedOmittedDetailExact &&
    (loaded.basis === listed || (listed.approval_mode ?? "any") === (loaded.basis.approval_mode ?? "any"))
      ? (detail.approval_mode ?? "any")
      : stricterMode(newer.approval_mode, older.approval_mode);
  const merged = {
    ...newer,
    ...state,
    approval_mode,
    vault_locked,
    vault_lock_policy,
    expires_at: Math.min(newer.expires_at, older.expires_at),
  };
  // Listed forms do not check the stored call, so only a missing one says anything.
  if (!listed.full_args_available && !listed.integrity_error && loaded.basis !== listed) return withoutArgs(merged);
  return {
    ...merged,
    capability: detail.capability,
    call_args: detail.call_args,
    call_args_canonical_json: detail.call_args_canonical_json,
    full_args_available: detail.full_args_available,
    integrity_error: detail.integrity_error || newer.integrity_error,
    args_warnings: detail.args_warnings,
  };
}

/** The request as it is from `expires_at` on: nothing may show or keep its exact arguments. */
export function withoutArgs(approval: ApprovalRequestDto): ApprovalRequestDto {
  return {
    ...approval,
    // A resource's URI is an argument, too.
    capability: approval.safe_capability,
    call_args: null,
    call_args_canonical_json: null,
    full_args_available: false,
    args_warnings: null,
  };
}

/** How many entries of one list or object are rendered at a time. */
export const PAGE_SIZE = 100;
/** Bounds what is rendered at first, over all arguments together. */
const INITIAL_BUDGET = 2_000;

/**
 * The lists and objects that start out open, and the flagged texts that start out unfolded: all of
 * them, in document order, until the page would become too large to stay responsive.
 */
export function planInitialView(root: JsonNode): Set<JsonNode> {
  const open = new Set<JsonNode>();
  let budget = INITIAL_BUDGET;
  const visit = (node: JsonNode) => {
    budget -= 1;
    if (budget <= 0) return;
    if (node.type === "string") {
      const found = new AnomalyCounts().add(node.value);
      if (!found.any) return;
      open.add(node);
      budget -= Math.min(found.total, INITIAL_BUDGET / 2);
    } else if (node.type === "array") {
      open.add(node);
      node.items.slice(0, PAGE_SIZE).forEach(visit);
    } else if (node.type === "object") {
      open.add(node);
      for (const [, value] of node.entries.slice(0, PAGE_SIZE)) visit(value);
    }
  };
  visit(root);
  return open;
}
