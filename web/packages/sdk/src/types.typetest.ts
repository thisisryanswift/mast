/**
 * Compile-time checks, run by `tsc`. Every `@ts-expect-error` marks a request the server
 * refuses, and fails the typecheck if the types start to accept it.
 */
import type {
  CreateGrantRequest,
  DiscoveredToolDto,
  PatchGrantRequest,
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

export const puts: PutGrantRulesRequest[] = [
  { rules: [], restore: true, expected_grant_revision: "g" },
  { rules: [], require_active: true },
  // @ts-expect-error restoring is bound to the revoked state that was reviewed
  { rules: [], restore: true },
  // @ts-expect-error a Grant to restore is not active
  { rules: [], restore: true, require_active: true, expected_grant_revision: "g" },
];

export const patches: PatchGrantRequest[] = [
  { revoked: true },
  { revoked: false, expected_grant_revision: "g" },
  // @ts-expect-error restoring is bound to the revoked state that was reviewed
  { revoked: false },
];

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
