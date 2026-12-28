/**
 * Compile-time checks, run by `tsc`. Every `@ts-expect-error` marks a request the server
 * refuses, and fails the typecheck if the types start to accept it.
 */
import type {
  CreateGrantRequest,
  DiscoveredToolDto,
  PatchGrantRequest,
  PolicyPreviewRequest,
  PolicyRuleInput,
  PutGrantRulesRequest,
  ServicePresetsResponse,
} from "./types.js";

const rule = { capability: "x", effect: "deny" } as const;
const target = { agent_id: "a", service_id: "s" };

export const creates: CreateGrantRequest[] = [
  { ...target, rules: [rule, { ...rule, constraints: { forbidden_keys: ["y"] } }, { ...rule, constraints_json: "{}" }] },
  // @ts-expect-error a new Grant has no rule to copy constraints from
  { ...target, rules: [{ ...rule, constraints_from: "r1" }] },
];

export const rules: PolicyRuleInput[] = [
  { ...rule, constraints_from: "r1" },
  // @ts-expect-error constraints are given or copied, not both
  { ...rule, constraints_from: "r1", constraints: {} },
  // @ts-expect-error one representation at a time
  { ...rule, constraints: {}, constraints_json: "{}" },
];

const copy = { ...rule, constraints_from: "r1" } as const;
const reviewed = { expected_grant_revision: "g", expected_service_revision: "s" };

export const puts: PutGrantRulesRequest[] = [
  { rules: [rule] },
  { rules: [copy], expected_grant_revision: "g" },
  { rules: [copy], expected_rule_ids: ["r1"] },
  { rules: [], require_active: true },
  { rules: [copy], restore: true, ...reviewed },
  // @ts-expect-error a copy refers to one state of the Grant, so it has to say which
  { rules: [copy] },
  // @ts-expect-error the Service's revision does not say which either
  { rules: [copy], expected_service_revision: "s" },
  // @ts-expect-error restoring is bound to what was reviewed
  { rules: [], restore: true },
  // @ts-expect-error including the Service the rules will apply to
  { rules: [], restore: true, expected_grant_revision: "g" },
  // @ts-expect-error a Grant to restore is not active
  { rules: [], restore: true, require_active: true, ...reviewed },
];

export const patches: PatchGrantRequest[] = [
  { revoked: true },
  { revoked: false, ...reviewed },
  // @ts-expect-error restoring is bound to what was reviewed
  { revoked: false },
  // @ts-expect-error including the Service the rules will apply to
  { revoked: false, expected_grant_revision: "g" },
];

// One by one: in a mixed array literal the compiler merges the element types first.
export const newPreview: PolicyPreviewRequest = { rules: [rule] };
export const grantPreview: PolicyPreviewRequest = { grant_id: "g1", rules: [copy] };
// @ts-expect-error without a Grant there is nothing to copy from
export const orphanPreview: PolicyPreviewRequest = { rules: [copy] };

export function readPresets(presets: ServicePresetsResponse): string[] {
  if (presets.service_kind === "http_upstream") {
    const none: 0 = presets.tools.length;
    const effects: "allow"[] = presets.read_only.map((r) => r.effect);
    return [String(none), ...effects];
  }
  // @ts-expect-error the server refuses presets for other kinds of Service
  const never: boolean = presets.service_kind === "ssh_target";
  // @ts-expect-error only HTTP Services have fixed rules
  void presets.read_only;
  return [String(never), ...presets.tools.map((t) => t.category)];
}

export function readSchema(tool: DiscoveredToolDto): unknown {
  // @ts-expect-error the upstream's schema must be checked before use
  return tool.input_schema.type;
}
