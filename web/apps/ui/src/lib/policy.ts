import type {
  DiscoveredToolDto,
  GrantPreset,
  PolicyEffect,
  PolicyRuleDto,
  PolicyRuleInput,
  ServicePresetsResponse,
  ToolPresetDto,
} from "./types";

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

/** Upstream names are untrusted: show control, bidi and invisible characters as escapes. */
export function printable(name: string): string {
  return name.replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`);
}

/** Name of a row for assistive technology; distinguishes several rules for one tool. */
export function rowName(r: RuleRow): string {
  const name = printable(r.label);
  return r.part ? `${name} (rule ${r.part.index} of ${r.part.count})` : name;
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

/** Apply one effect to the rows in `keys`, skipping any that bulk edits may not touch. */
export function setEffects(rows: RuleRow[], keys: ReadonlySet<string>, effect: PolicyEffect | null): RuleRow[] {
  return rows.map((r) => (keys.has(r.key) && isBulkEditable(r) ? { ...r, effect } : r));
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

/** What the server says about a row's tool, by wire capability. Custom rows have none. */
export type ToolInfo = ReadonlyMap<string, ToolPresetDto>;

export function toolInfo(presets: ServicePresetsResponse | undefined): ToolInfo {
  return new Map((presets?.tools ?? []).map((t) => [t.capability, t]));
}

export function infoOf(info: ToolInfo, row: RuleRow): ToolPresetDto | undefined {
  return row.kind === "tool" ? info.get(row.pattern) : undefined;
}

/** The saved glob that decides this tool, as opposed to the tool's own rule. */
export function decidingGlob(row: RuleRow, tool: ToolPresetDto | undefined) {
  return tool?.decided_by && tool.decided_by.capability !== row.pattern ? tool.decided_by : null;
}

/** A callable tool with neither its own rule in the draft nor a saved glob matching it. */
export function isUncovered(row: RuleRow, tool: ToolPresetDto | undefined): boolean {
  return (
    row.kind === "tool" && !row.effect && !decidingGlob(row, tool) && !tool?.flags.includes("reserved_namespace")
  );
}

export function needsReview(tool: ToolPresetDto | undefined): boolean {
  return !!tool && (tool.category === "destructive" || tool.flags.length > 0);
}

/**
 * Give the preset's effect to tools without a rule. Coverage is the server's: only tools no
 * saved rule matches are filled, because an exact Allow beside an `ask` glob would win over it.
 */
export function fillUncovered(rows: RuleRow[], info: ToolInfo, preset: GrantPreset): RuleRow[] {
  return rows.map((r) => {
    const tool = infoOf(info, r);
    const effect = tool?.effects[preset];
    return !effect || r.effect || !isBulkEditable(r) || tool.decided_by ? r : { ...r, effect };
  });
}

/** Whether a pattern can match more than one capability, going by its unescaped characters. */
export function isGlob(pattern: string): boolean {
  return /[*?[\]{}!]/.test(pattern.replace(/\\./g, ""));
}

/** Turn every tool that merely inherits `unknown_tool_action` into an explicit Deny. */
export function denyRemaining(rows: RuleRow[], info: ToolInfo): RuleRow[] {
  return rows.map((r) => {
    const tool = infoOf(info, r);
    return tool?.supported && isBulkEditable(r) && isUncovered(r, tool) ? { ...r, effect: "deny" } : r;
  });
}

/** Replace every discovered tool's rules with the preset's. Custom rows stay as they are. */
export function replaceWithPreset(rows: RuleRow[], presets: ServicePresetsResponse, preset: GrantPreset): RuleRow[] {
  const info = toolInfo(presets);
  const replaced = new Set<string>();
  let out: RuleRow[] = [];
  for (const r of rows) {
    const tool = infoOf(info, r);
    if (!tool) {
      out.push(r);
    } else if (!replaced.has(r.pattern)) {
      replaced.add(r.pattern);
      out.push({
        key: `tool:${r.label}`,
        kind: "tool",
        label: r.label,
        pattern: r.pattern,
        description: r.description,
        effect: tool.effects[preset],
        constraintsText: "",
      });
    }
  }
  // HTTP Services have fixed patterns instead of tools.
  for (const rule of (preset === "read_only" && presets.read_only) || []) {
    const plain = out.find((r) => r.pattern === rule.capability && !r.constraintsText.trim());
    if (plain) out = out.map((r) => (r === plain ? { ...r, effect: rule.effect } : r));
    else out = addCustomRow(out, rule.capability, rule.effect);
  }
  return out;
}

const savedRule = (r: RuleRow) => (r.effect ? `${r.effect}${r.constraintsText.trim() ? " (constrained)" : ""}` : null);

export type RuleChange = { label: string; before: string; after: string | null };

/** Rules that `after` removes or changes. Newly added rules are not listed. */
export function lostRules(before: RuleRow[], after: RuleRow[]): RuleChange[] {
  const group = (rows: RuleRow[]) => {
    const m = new Map<string, { label: string; rules: string[] }>();
    for (const r of rows) {
      const rule = savedRule(r);
      if (!rule) continue;
      const entry = m.get(r.pattern) ?? { label: r.label, rules: [] };
      entry.rules.push(rule);
      m.set(r.pattern, entry);
    }
    return m;
  };
  const now = group(after);
  return [...group(before)].flatMap(([pattern, { label, rules }]) => {
    const [was, is] = [rules.join(" + "), now.get(pattern)?.rules.join(" + ") ?? null];
    return was === is ? [] : [{ label, before: was, after: is }];
  });
}

/** Identifies what saving `rows` would write, to tell a changed draft from an untouched one. */
export function rowsSignature(rows: RuleRow[], kind?: RuleRow["kind"]): string {
  return JSON.stringify(
    rows
      .filter((r) => r.effect && (!kind || r.kind === kind))
      .map((r) => [r.pattern, r.effect, r.constraintsText.trim(), r.priority ?? null]),
  );
}

export type RuleFilter = {
  text: string;
  show: "all" | "uncovered" | "destructive" | "flagged";
  effect: PolicyEffect | "inherit" | "any";
};

export const NO_FILTER: RuleFilter = { text: "", show: "all", effect: "any" };

export function matchesFilter(row: RuleRow, tool: ToolPresetDto | undefined, f: RuleFilter): boolean {
  const text = f.text.trim().toLowerCase();
  if (text && !`${row.label}\n${row.description ?? ""}`.toLowerCase().includes(text)) return false;
  if (f.effect !== "any" && (row.effect ?? "inherit") !== f.effect) return false;
  if (f.show === "uncovered") return isUncovered(row, tool);
  if (f.show === "destructive") return tool?.category === "destructive";
  if (f.show === "flagged") return !!tool?.flags.length;
  return true;
}
