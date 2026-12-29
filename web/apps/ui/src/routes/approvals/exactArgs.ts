import { AnomalyCounts } from "@/lib/argsInspect";
import { jsonTexts, parseJsonNode, type JsonNode } from "@/lib/jsonNode";
import type { ApprovalRequestDto } from "@/lib/types";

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

/** The request as it is from `expires_at` on: nothing may show or keep its exact arguments. */
export function withoutArgs(approval: ApprovalRequestDto): ApprovalRequestDto {
  return {
    ...approval,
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
