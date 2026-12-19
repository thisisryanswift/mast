import type { DiscoveredToolDto, PolicyEffect, PolicyRuleDto, PolicyRuleInput } from "./types";

/** One editable row: a discovered tool or a custom capability glob. `effect: null` = inherit unknown_tool_action. */
export type RuleRow = {
  capability: string;
  effect: PolicyEffect | null;
  constraintsText: string;
  priority: number;
  discovered: boolean;
  description?: string | null;
};

export const EFFECTS: readonly PolicyEffect[] = ["allow", "ask", "deny"] as const;

/** Merge a Service's discovered tools with a Grant's existing rules into editor rows. */
export function buildRuleRows(tools: DiscoveredToolDto[], rules: PolicyRuleDto[]): RuleRow[] {
  const byCap = new Map(rules.map((r) => [r.capability, r]));
  const rows: RuleRow[] = tools.map((t) => {
    const r = byCap.get(t.name);
    byCap.delete(t.name);
    return {
      capability: t.name,
      effect: r?.effect ?? null,
      constraintsText: r && Object.keys(r.constraints).length ? JSON.stringify(r.constraints, null, 2) : "",
      priority: r?.priority ?? 0,
      discovered: true,
      description: t.description,
    };
  });
  for (const r of byCap.values()) {
    rows.push({
      capability: r.capability,
      effect: r.effect,
      constraintsText: Object.keys(r.constraints).length ? JSON.stringify(r.constraints, null, 2) : "",
      priority: r.priority,
      discovered: false,
    });
  }
  return rows;
}

/** Set (or clear, by selecting the active effect again) a row's effect. */
export function toggleEffect(rows: RuleRow[], capability: string, effect: PolicyEffect): RuleRow[] {
  return rows.map((r) =>
    r.capability === capability ? { ...r, effect: r.effect === effect ? null : effect } : r,
  );
}

/** Apply one effect to every row (bulk action). */
export function setAllEffects(rows: RuleRow[], effect: PolicyEffect | null): RuleRow[] {
  return rows.map((r) => ({ ...r, effect }));
}

export function addCustomRow(rows: RuleRow[], capability: string, effect: PolicyEffect = "ask"): RuleRow[] {
  const cap = capability.trim();
  if (!cap || rows.some((r) => r.capability === cap)) return rows;
  return [...rows, { capability: cap, effect, constraintsText: "", priority: 0, discovered: false }];
}

export function removeRow(rows: RuleRow[], capability: string): RuleRow[] {
  return rows.filter((r) => r.capability !== capability);
}

export class RuleValidationError extends Error {
  constructor(readonly capability: string, message: string) {
    super(message);
  }
}

/** Serialize rows with an explicit effect into PolicyRuleInput[]; validates constraint JSON. */
export function rowsToRuleInputs(rows: RuleRow[]): PolicyRuleInput[] {
  const out: PolicyRuleInput[] = [];
  for (const r of rows) {
    if (!r.effect) continue;
    const rule: PolicyRuleInput = { capability: r.capability, effect: r.effect };
    const txt = r.constraintsText.trim();
    if (txt) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(txt);
      } catch {
        throw new RuleValidationError(r.capability, `Constraints for “${r.capability}” are not valid JSON.`);
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new RuleValidationError(r.capability, `Constraints for “${r.capability}” must be a JSON object.`);
      }
      rule.constraints = parsed as Record<string, unknown>;
    }
    if (r.priority) rule.priority = r.priority;
    out.push(rule);
  }
  return out;
}

export function effectCounts(rows: RuleRow[]): Record<PolicyEffect | "inherit", number> {
  const c = { allow: 0, ask: 0, deny: 0, inherit: 0 };
  for (const r of rows) c[r.effect ?? "inherit"]++;
  return c;
}
