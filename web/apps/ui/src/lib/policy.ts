import type { DiscoveredToolDto, PolicyEffect, PolicyRuleDto, PolicyRuleInput } from "./types";

/**
 * One editable row. A discovered tool has a row for every Policy Rule saved for exactly that
 * tool (one row when it has none), and every other saved rule is its own custom row, so
 * loading and saving a Grant never merges or drops a rule.
 */
export type RuleRow = {
  /** Unique and stable across edits. Never a capability: several rules may share one. */
  key: string;
  kind: "tool" | "custom";
  /** Display text: the raw tool name, or the pattern of a custom row. */
  label: string;
  /** Wire capability, sent verbatim. A tool named `*` has the pattern `\*`. */
  pattern: string;
  /** `null` saves no rule: other matching rules or `unknown_tool_action` decide. */
  effect: PolicyEffect | null;
  constraintsText: string;
  /** Saved rule whose constraints are kept byte for byte. Cleared once the text is edited. */
  constraintsFrom?: string;
  /** Kept as loaded, including 0. Absent on new rules, which get the server default. */
  priority?: number;
  /** Set when the tool has several saved rules, which only make sense together. */
  part?: { index: number; count: number };
  description?: string | null;
};

export const EFFECTS: readonly PolicyEffect[] = ["allow", "ask", "deny"] as const;

const CONSTRAINT_KEYS = ["arg_equals", "arg_prefix", "arg_allowed_values", "forbidden_keys"];

const savedFields = (r: PolicyRuleDto) => {
  const constrained = Object.keys(r.constraints).length > 0;
  return {
    pattern: r.capability,
    effect: r.effect,
    constraintsText: constrained ? JSON.stringify(r.constraints, null, 2) : "",
    constraintsFrom: constrained ? r.id : undefined,
    priority: r.priority,
  };
};

/**
 * Merge a Service's discovered tools with a Grant's saved rules. A rule belongs to a tool
 * only if it is that tool's exact escaped capability; a raw `*` stays a custom glob even if
 * a tool is named `*`.
 */
export function buildRuleRows(tools: DiscoveredToolDto[], rules: PolicyRuleDto[]): RuleRow[] {
  const unclaimed = new Map<string, PolicyRuleDto[]>();
  for (const r of rules) unclaimed.set(r.capability, [...(unclaimed.get(r.capability) ?? []), r]);
  const claimed = new Set<string>();
  const rows: RuleRow[] = [];
  for (const t of tools) {
    if (claimed.has(t.capability)) continue;
    claimed.add(t.capability);
    const saved = unclaimed.get(t.capability) ?? [];
    const base = { kind: "tool" as const, label: t.name, description: t.description };
    if (saved.length === 0) {
      rows.push({ ...base, key: `tool:${t.name}`, pattern: t.capability, effect: null, constraintsText: "" });
    } else if (saved.length === 1) {
      rows.push({ ...base, key: `tool:${t.name}`, ...savedFields(saved[0]!) });
    } else {
      saved.forEach((r, i) =>
        rows.push({ ...base, key: `rule:${r.id}`, ...savedFields(r), part: { index: i + 1, count: saved.length } }),
      );
    }
  }
  for (const r of rules) {
    if (!claimed.has(r.capability)) {
      rows.push({ key: `rule:${r.id}`, kind: "custom", label: r.capability, ...savedFields(r) });
    }
  }
  return rows;
}

/** Name of a row for assistive technology; distinguishes several rules for one tool. */
export function rowName(r: RuleRow): string {
  return r.part ? `${r.label} (rule ${r.part.index} of ${r.part.count})` : r.label;
}

/** Set (or clear, by selecting the active effect again) a row's effect. */
export function toggleEffect(rows: RuleRow[], key: string, effect: PolicyEffect): RuleRow[] {
  return rows.map((r) => (r.key === key ? { ...r, effect: r.effect === effect ? null : effect } : r));
}

export function setConstraints(rows: RuleRow[], key: string, constraintsText: string): RuleRow[] {
  return rows.map((r) => (r.key === key ? { ...r, constraintsText, constraintsFrom: undefined } : r));
}

/** Bulk edits touch only plain tool rows: never globs, constrained rules or multi-rule tools. */
export function isBulkEditable(r: RuleRow): boolean {
  return r.kind === "tool" && !r.part && !r.constraintsText.trim();
}

/** Apply one effect to every row bulk edits may touch. */
export function setAllEffects(rows: RuleRow[], effect: PolicyEffect | null): RuleRow[] {
  return rows.map((r) => (isBulkEditable(r) ? { ...r, effect } : r));
}

export function addCustomRow(rows: RuleRow[], capability: string, effect: PolicyEffect = "ask"): RuleRow[] {
  const pattern = capability.trim();
  if (!pattern || rows.some((r) => r.pattern === pattern)) return rows;
  return [...rows, { key: `custom:${pattern}`, kind: "custom", label: pattern, pattern, effect, constraintsText: "" }];
}

export function removeRow(rows: RuleRow[], key: string): RuleRow[] {
  return rows.filter((r) => r.key !== key);
}

export class RuleValidationError extends Error {
  constructor(readonly rowKey: string, message: string) {
    super(message);
  }
}

function parseConstraints(r: RuleRow): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(r.constraintsText);
  } catch {
    throw new RuleValidationError(r.key, `Constraints for “${rowName(r)}” are not valid JSON.`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new RuleValidationError(r.key, `Constraints for “${rowName(r)}” must be a JSON object.`);
  }
  const unknown = Object.keys(parsed).find((k) => !CONSTRAINT_KEYS.includes(k));
  if (unknown !== undefined) {
    throw new RuleValidationError(
      r.key,
      `Constraints for “${rowName(r)}” use “${unknown}”. Supported keys: ${CONSTRAINT_KEYS.join(", ")}.`,
    );
  }
  return parsed as Record<string, unknown>;
}

/** Serialize rows with an explicit effect into PolicyRuleInput[]; validates constraint JSON. */
export function rowsToRuleInputs(rows: RuleRow[]): PolicyRuleInput[] {
  const out: PolicyRuleInput[] = [];
  for (const r of rows) {
    if (!r.effect) continue;
    const rule: PolicyRuleInput = { capability: r.pattern, effect: r.effect };
    if (r.constraintsText.trim()) {
      const constraints = parseConstraints(r);
      // JSON.parse rounds large integers, so unedited constraints go by reference.
      if (r.constraintsFrom) rule.constraints_from = r.constraintsFrom;
      else rule.constraints = constraints;
    }
    if (r.priority !== undefined) rule.priority = r.priority;
    out.push(rule);
  }
  return out;
}

export function effectCounts(rows: RuleRow[]): Record<PolicyEffect | "inherit", number> {
  const c = { allow: 0, ask: 0, deny: 0, inherit: 0 };
  for (const r of rows) c[r.effect ?? "inherit"]++;
  return c;
}
