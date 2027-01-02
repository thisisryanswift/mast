import type {
  ApprovalMode,
  DiscoveredToolDto,
  GrantPreset,
  NewPolicyRuleInput,
  PolicyEffect,
  PolicyPreviewResponse,
  PolicyRuleDto,
  PolicyRuleInput,
  RuleRef,
  ServicePresetsResponse,
  ToolAccess,
  ToolPresetDto,
  ToolReviewFlag,
  UnknownToolAction,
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
  /** Per-rule approval restriction when `effect === "ask"` (`"any"` if omitted). */
  approvalMode?: ApprovalMode;
  /** JSON text throughout: parsing it would round large integers. */
  constraintsText: string;
  /** The saved rule's constraints. Kept by reference while the text still says the same. */
  saved?: { id: string; json: string };
  /** Kept as loaded, including 0. Absent on new rules, which get the server default. */
  priority?: number;
  /** Set when the tool has several saved rules, which only make sense together. */
  part?: { index: number; count: number };
  description?: string | null;
};

export const EFFECTS: readonly PolicyEffect[] = ["allow", "ask", "deny"] as const;

const CONSTRAINT_KEYS = ["arg_equals", "arg_prefix", "arg_allowed_values", "forbidden_keys"];

const jsonTokens = (text: string) => text.match(/"(?:\\.|[^"\\])*"|[{}[\],:]|[^\s{}[\],:"]+|"/g) ?? [];

/** JSON text without formatting. Works on the text, so numbers keep every digit. */
export function minifyJson(text: string): string {
  return jsonTokens(text).join("");
}

/** Indents JSON text without parsing it. */
export function prettyJson(text: string): string {
  const tokens = jsonTokens(text);
  let depth = 0;
  let out = "";
  const line = () => `\n${"  ".repeat(depth)}`;
  tokens.forEach((t, i) => {
    if (t === "{" || t === "[") {
      depth++;
      out += tokens[i + 1] === "}" || tokens[i + 1] === "]" ? t : t + line();
    } else if (t === "}" || t === "]") {
      depth--;
      out += tokens[i - 1] === "{" || tokens[i - 1] === "[" ? t : line() + t;
    } else if (t === ",") out += t + line();
    else out += t === ":" ? ": " : t;
  });
  return out;
}

const savedFields = (r: PolicyRuleDto) => {
  const constrained = minifyJson(r.constraints_json) !== "{}";
  const approvalMode =
    r.effect === "ask" && r.approval_mode && r.approval_mode !== "any" ? r.approval_mode : undefined;
  return {
    pattern: r.capability,
    effect: r.effect,
    ...(approvalMode ? { approvalMode } : {}),
    constraintsText: constrained ? prettyJson(r.constraints_json) : "",
    saved: constrained ? { id: r.id, json: r.constraints_json } : undefined,
    priority: r.priority,
  };
};

const keepsSavedConstraints = (r: RuleRow) =>
  !!r.saved && minifyJson(r.constraintsText) === minifyJson(r.saved.json);

/**
 * Merge a Service's discovered tools with a Grant's saved rules. A rule belongs to a tool
 * only if it is that tool's exact escaped capability; a raw `*` stays a custom glob even if
 * a tool is named `*`. Tools MAST never calls get no row, and rules for their name stay
 * custom, because they are really about the MCP prompt or resource of that name.
 */
export function buildRuleRows(tools: DiscoveredToolDto[], rules: PolicyRuleDto[]): RuleRow[] {
  const byCapability = new Map<string, PolicyRuleDto[]>();
  for (const r of rules) byCapability.set(r.capability, [...(byCapability.get(r.capability) ?? []), r]);
  const claimed = new Set<string>();
  const rows: RuleRow[] = [];
  for (const t of tools) {
    if (!t.callable || claimed.has(t.capability)) continue;
    claimed.add(t.capability);
    const saved = byCapability.get(t.capability) ?? [];
    const base = { kind: "tool" as const, label: t.name, description: t.description };
    if (saved.length === 0) {
      rows.push({ ...base, key: `tool:${t.name}`, pattern: t.capability, effect: null, constraintsText: "" });
    } else if (saved.length === 1) {
      rows.push({ ...base, key: `tool:${t.name}`, ...savedFields(saved[0]!) });
    } else {
      saved.forEach((r, i) => {
        rows.push({ ...base, key: `rule:${r.id}`, ...savedFields(r), part: { index: i + 1, count: saved.length } });
      });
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
  return rows.map((r) => {
    if (r.key !== key) return r;
    const next = r.effect === effect ? null : effect;
    return { ...r, effect: next, approvalMode: next === "ask" ? r.approvalMode : undefined };
  });
}

export function setApprovalMode(rows: RuleRow[], key: string, mode: ApprovalMode): RuleRow[] {
  return rows.map((r) =>
    r.key === key && r.effect === "ask"
      ? { ...r, approvalMode: mode === "any" ? undefined : mode }
      : r,
  );
}

export function setConstraints(rows: RuleRow[], key: string, constraintsText: string): RuleRow[] {
  return rows.map((r) => (r.key === key ? { ...r, constraintsText } : r));
}

/** Bulk edits touch only plain tool rows: never globs, constrained rules or multi-rule tools. */
export function isBulkEditable(r: RuleRow): boolean {
  return r.kind === "tool" && !r.part && !r.constraintsText.trim();
}

/** Apply one effect to the rows in `keys`, skipping any that bulk edits may not touch. */
export function setEffects(rows: RuleRow[], keys: ReadonlySet<string>, effect: PolicyEffect | null): RuleRow[] {
  return rows.map((r) =>
    keys.has(r.key) && isBulkEditable(r)
      ? { ...r, effect, approvalMode: effect === "ask" ? r.approvalMode : undefined }
      : r,
  );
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

/** Catches mistakes early. The parsed value is only looked at, never sent. */
function checkConstraints(r: RuleRow): void {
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
}

/** Serialize rows with an explicit effect into PolicyRuleInput[]; validates constraint JSON. */
export function rowsToRuleInputs(rows: RuleRow[]): PolicyRuleInput[] {
  const out: PolicyRuleInput[] = [];
  for (const r of rows) {
    if (!r.effect) continue;
    const approvalMode =
      r.effect === "ask" && r.approvalMode && r.approvalMode !== "any" ? r.approvalMode : undefined;
    const rule = {
      capability: r.pattern,
      effect: r.effect,
      ...(approvalMode ? { approval_mode: approvalMode } : {}),
      ...(r.priority === undefined ? {} : { priority: r.priority }),
    };
    if (!r.constraintsText.trim()) {
      out.push(rule);
      continue;
    }
    checkConstraints(r);
    out.push(
      keepsSavedConstraints(r)
        ? { ...rule, constraints_from: r.saved!.id }
        : { ...rule, constraints_json: r.constraintsText },
    );
  }
  return out;
}

/** Rules for a new Grant, which has none whose constraints could be kept. */
export function asNewRules(rules: PolicyRuleInput[]): NewPolicyRuleInput[] {
  return rules.map((r) => {
    if (r.constraints_from !== undefined) throw new Error("A new Grant cannot keep constraints of a saved rule");
    return r;
  });
}

export function effectCounts(rows: RuleRow[]): Record<PolicyEffect | "inherit", number> {
  const c = { allow: 0, ask: 0, deny: 0, inherit: 0 };
  for (const r of rows) c[r.effect ?? "inherit"]++;
  return c;
}

/** Classification of discovered tools, by wire capability. Custom rows have none. */
export type ToolInfo = ReadonlyMap<string, ToolPresetDto>;

export function toolInfo(presets: ServicePresetsResponse | undefined): ToolInfo {
  return new Map((presets?.tools ?? []).map((t) => [t.capability, t]));
}

export function infoOf(info: ToolInfo, row: RuleRow): ToolPresetDto | undefined {
  return row.kind === "tool" ? info.get(row.pattern) : undefined;
}

export function needsReview(tool: ToolPresetDto | undefined): boolean {
  return !!tool && (tool.category === "destructive" || tool.flags.length > 0);
}

/** Identifies what saving `rows` would write, to tell a changed draft from an untouched one. */
export function rowsSignature(rows: RuleRow[]): string {
  return JSON.stringify(
    rows
      .filter((r) => r.effect)
      .map((r) => [
        r.pattern,
        r.effect,
        r.effect === "ask" ? (r.approvalMode ?? "any") : "any",
        keepsSavedConstraints(r) ? { saved: r.saved!.id } : minifyJson(r.constraintsText),
        r.priority ?? null,
      ]),
  );
}

/** `ToolAccess` with its rules looked up. */
export type ToolView = Omit<ToolAccess, "decided_by" | "conditional"> & {
  decided_by: RuleRef | null;
  conditional: RuleRef[];
};

function toolView(access: ToolAccess, rules: RuleRef[]): ToolView {
  const rule = (i: number): RuleRef => {
    const { capability, effect, approval_mode, priority, conditional, pattern } = rules[i]!;
    return {
      capability,
      effect,
      ...(approval_mode && approval_mode !== "any" ? { approval_mode } : {}),
      priority,
      conditional,
      pattern,
    };
  };
  return {
    ...access,
    decided_by: access.decided_by === null ? null : rule(access.decided_by),
    conditional: access.conditional.map(rule),
  };
}

/**
 * The server's evaluation of a draft. It holds for a tool as long as nothing that can affect
 * that tool has changed: its own rules, any custom rule, or the fallback.
 */
export type Evaluation = {
  result: PolicyPreviewResponse;
  unknown: UnknownToolAction;
  custom: string;
  own: ReadonlyMap<string, string>;
  access: ReadonlyMap<string, ToolView>;
  /** Raw tool names by capability. */
  names: ReadonlyMap<string, string>;
};

const customSignature = (rows: RuleRow[]) => rowsSignature(rows.filter((r) => r.kind === "custom"));

function ownSignatures(rows: RuleRow[]): Map<string, string> {
  const own = new Map<string, string>();
  for (const r of rows) {
    if (r.kind === "tool") own.set(r.pattern, (own.get(r.pattern) ?? "") + rowsSignature([r]));
  }
  return own;
}

/** `previous` lends its objects where nothing changed, so memoized rows stay as they are. */
export function evaluationOf(
  rows: RuleRow[],
  unknown: UnknownToolAction,
  result: PolicyPreviewResponse,
  previous?: Evaluation | null,
): Evaluation {
  const access = new Map<string, ToolView>();
  for (const { capability, after } of result.tools) {
    const view = toolView(after, result.rules);
    const old = previous?.access.get(capability);
    access.set(capability, old && JSON.stringify(old) === JSON.stringify(view) ? old : view);
  }
  const names = new Map(result.tools.map((t) => [t.capability, t.name]));
  return { result, unknown, custom: customSignature(rows), own: ownSignatures(rows), access, names };
}

/** What the draft does with each tool, leaving out tools `evaluation` no longer describes. */
export function currentAccess(
  rows: RuleRow[],
  unknown: UnknownToolAction,
  evaluation: Evaluation | null,
): ReadonlyMap<string, ToolView> {
  if (!evaluation || evaluation.unknown !== unknown || evaluation.custom !== customSignature(rows)) return new Map();
  const own = ownSignatures(rows);
  const unchanged = (pattern: string) => own.get(pattern) === evaluation.own.get(pattern);
  // An escaped Deny also blocks its own spelling: the rule `\*` for the tool `*` covers a tool
  // literally named `\*` too.
  return new Map(
    [...evaluation.access].filter(([c]) => unchanged(c) && unchanged(evaluation.names.get(c) ?? c)),
  );
}

export function isUncovered(access: ToolView | undefined): boolean {
  return !!access && !access.covered && !access.refused;
}

/**
 * Give the preset's effect to tools the evaluated draft leaves without any matching rule. An
 * exact Allow beside an `ask` glob would win over it, so covered tools are left alone.
 */
export function fillUncovered(
  rows: RuleRow[],
  info: ToolInfo,
  access: ReadonlyMap<string, ToolView>,
  preset: GrantPreset,
): RuleRow[] {
  return rows.map((r) => {
    const effect = infoOf(info, r)?.effects[preset];
    return effect && !r.effect && isBulkEditable(r) && isUncovered(access.get(r.pattern)) ? { ...r, effect } : r;
  });
}

/** Turn every tool that merely inherits `unknown_tool_action` into an explicit Deny. */
export function denyRemaining(
  rows: RuleRow[],
  info: ToolInfo,
  access: ReadonlyMap<string, ToolView>,
): RuleRow[] {
  return rows.map((r) =>
    infoOf(info, r)?.supported && !r.effect && isBulkEditable(r) && isUncovered(access.get(r.pattern))
      ? { ...r, effect: "deny" }
      : r,
  );
}

/**
 * The draft a preset stands for. On MCP Services it replaces the rules of every tool it can
 * name and keeps everything else. An HTTP preset is a complete policy: keeping other rules
 * would leave writes allowed under a preset called Read-Only.
 */
export function replaceWithPreset(rows: RuleRow[], presets: ServicePresetsResponse, preset: GrantPreset): RuleRow[] {
  if (presets.service_kind === "http_upstream") {
    return presets.read_only.reduce<RuleRow[]>((out, r) => addCustomRow(out, r.capability, r.effect), []);
  }
  const info = toolInfo(presets);
  const replaced = new Set<string>();
  const out: RuleRow[] = [];
  for (const r of rows) {
    const tool = infoOf(info, r);
    if (!tool?.supported) {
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
  return out;
}

const savedRule = (r: RuleRow) => {
  if (!r.effect) return null;
  const mode = r.effect === "ask" && r.approvalMode && r.approvalMode !== "any" ? `:${r.approvalMode}` : "";
  return `${r.effect}${mode}${r.constraintsText.trim() ? " (constrained)" : ""}`;
};

export type RuleChange = { label: string; before: string; after: string | null };

/** Rules that `after` removes or changes. Newly added rules are not listed. */
export function lostRules(before: RuleRow[], after: RuleRow[]): RuleChange[] {
  const group = (rows: RuleRow[]) => {
    const m = new Map<string, { label: string; rules: string[]; signature: string }>();
    for (const r of rows) {
      const rule = savedRule(r);
      if (!rule) continue;
      const entry = m.get(r.pattern) ?? { label: r.label, rules: [], signature: "" };
      entry.rules.push(rule);
      entry.signature += rowsSignature([{ ...r, priority: undefined }]);
      m.set(r.pattern, entry);
    }
    return m;
  };
  const now = group(after);
  return [...group(before)].flatMap(([pattern, { label, rules, signature }]) => {
    const next = now.get(pattern);
    return next?.signature === signature
      ? []
      : [{ label, before: rules.join(" + "), after: next?.rules.join(" + ") ?? null }];
  });
}

/** Most pressing reason first. Many upstreams leave every write unspecified, so that is last. */
export const FLAG_ORDER: readonly ToolReviewFlag[] = [
  "annotation_conflict",
  "sensitive_name",
  "unsupported_name",
  "reserved_namespace",
  "destructive_unspecified",
];

const urgency = (tool: ToolPresetDto | undefined) =>
  Math.min(FLAG_ORDER.length, ...(tool?.flags ?? []).map((f) => FLAG_ORDER.indexOf(f)));

export type RuleFilter = {
  text: string;
  show: "all" | "uncovered" | "destructive" | "flagged";
  /** Narrows `flagged`. */
  reason: ToolReviewFlag | "any";
  effect: PolicyEffect | "inherit" | "any";
};

export const NO_FILTER: RuleFilter = { text: "", show: "all", reason: "any", effect: "any" };

function matchesFilter(
  row: RuleRow,
  tool: ToolPresetDto | undefined,
  access: ToolView | undefined,
  f: RuleFilter,
): boolean {
  const text = f.text.trim().toLowerCase();
  if (text && !`${row.label}\n${row.description ?? ""}`.toLowerCase().includes(text)) return false;
  if (f.effect !== "any" && (row.effect ?? "inherit") !== f.effect) return false;
  if (f.show === "uncovered") return row.kind === "tool" && isUncovered(access);
  if (f.show === "destructive") return tool?.category === "destructive";
  if (f.show === "flagged") return f.reason === "any" ? !!tool?.flags.length : !!tool?.flags.includes(f.reason);
  return true;
}

/** Keys of the rows a filter shows, in display order, or `null` if it shows everything. */
export function filterRows(
  rows: RuleRow[],
  info: ToolInfo,
  access: ReadonlyMap<string, ToolView>,
  f: RuleFilter,
): string[] | null {
  if (f.show === "all" && f.effect === "any" && !f.text.trim()) return null;
  const shown = rows.filter((r) => matchesFilter(r, infoOf(info, r), access.get(r.pattern), f));
  if (f.show === "flagged") shown.sort((a, b) => urgency(infoOf(info, a)) - urgency(infoOf(info, b)));
  return shown.map((r) => r.key);
}

/** Tools, not rows: one tool with three rules counts once. */
export function countTools(
  rows: RuleRow[],
  info: ToolInfo,
  matches: (tool: ToolPresetDto) => boolean,
): number {
  const tools = rows.map((r) => infoOf(info, r)).filter((t) => t !== undefined);
  return new Set(tools.filter(matches).map((t) => t.capability)).size;
}
