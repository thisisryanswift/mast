import { describe, expect, it } from "vitest";
import {
  NO_FILTER,
  addCustomRow,
  buildRuleRows,
  countTools,
  currentAccess,
  denyRemaining,
  effectCounts,
  evaluationOf,
  fillUncovered,
  filterRows,
  lostRules,
  minifyJson,
  prettyJson,
  removeRow,
  replaceWithPreset,
  RuleValidationError,
  rowsSignature,
  rowsToRuleInputs,
  setConstraints,
  setEffects,
  toggleEffect,
  toolInfo,
  type RuleRow,
} from "./policy";
import { fakePreview, grantDto, presetsFor, presetTool, ruleDto } from "@/test/utils";
import type { DiscoveredToolDto, HttpServicePresets, PolicyEffect, PolicyRuleDto, ToolPresetDto } from "./types";

const tool = (name: string, capability = name): DiscoveredToolDto => ({
  name,
  capability,
  callable: !/^(prompt|resource):/.test(name),
  description: null,
});
const tools = [tool("list_repos"), tool("delete_repo")];
let nextId = 0;
const rule = (capability: string, effect: PolicyEffect, over: Partial<PolicyRuleDto> = {}) =>
  ruleDto(`r${++nextId}`, capability, effect, over);
const when = (json: string) => ({ constraints_json: json, constraints: JSON.parse(json) as Record<string, unknown> });

describe("policy rule editor logic", () => {
  it("merges discovered tools with existing rules; unknown rules become custom rows", () => {
    const rows = buildRuleRows(tools, [
      rule("delete_repo", "deny"),
      rule("repo.*", "ask", when('{"arg_equals":{"owner":"acme"}}')),
    ]);
    expect(rows.map((r) => [r.label, r.effect, r.kind])).toEqual([
      ["list_repos", null, "tool"],
      ["delete_repo", "deny", "tool"],
      ["repo.*", "ask", "custom"],
    ]);
    expect(JSON.parse(rows[2]!.constraintsText)).toEqual({ arg_equals: { owner: "acme" } });
  });

  it("round-trips every rule unchanged, including duplicates, constraints and priority 0", () => {
    const denied = rule("delete_repo", "deny", { ...when('{"arg_equals":{"to":"ext"}}'), priority: 5 });
    const rows = buildRuleRows(tools, [
      denied,
      rule("delete_repo", "allow", { priority: 0 }),
      rule("gone_tool", "ask", { priority: 0 }),
      rule("*", "ask"),
      rule("*", "deny", { priority: 0 }),
    ]);
    expect(new Set(rows.map((r) => r.key)).size).toBe(rows.length);
    expect(rowsToRuleInputs(rows)).toEqual([
      { capability: "delete_repo", effect: "deny", constraints_from: denied.id, priority: 5 },
      { capability: "delete_repo", effect: "allow", priority: 0 },
      { capability: "gone_tool", effect: "ask", priority: 0 },
      { capability: "*", effect: "ask", priority: 100 },
      { capability: "*", effect: "deny", priority: 0 },
    ]);
    // Editing one of several rules for a capability leaves its sibling alone.
    const edited = toggleEffect(rows, rows[2]!.key, "ask");
    expect(edited.map((r) => r.effect)).toEqual([null, "deny", "ask", "ask", "ask", "deny"]);
  });

  it("keeps a tool literally named * apart from the wildcard *", () => {
    const star = [tool("*", "\\*")];
    const allowed = toggleEffect(buildRuleRows(star, []), "tool:*", "allow");
    expect(rowsToRuleInputs(allowed)).toEqual([{ capability: "\\*", effect: "allow" }]);

    const rows = buildRuleRows(star, [rule("*", "deny"), rule("\\*", "allow")]);
    expect(rows.map((r) => [r.kind, r.label, r.pattern, r.effect])).toEqual([
      ["tool", "*", "\\*", "allow"],
      ["custom", "*", "*", "deny"],
    ]);
  });

  it("bulk edits only plain tool rows", () => {
    const rows = buildRuleRows(
      [...tools, tool("send"), tool("pay")],
      [
        rule("secret_*", "deny"),
        rule("send", "deny", when('{"forbidden_keys":["bcc"]}')),
        rule("pay", "deny"),
        rule("pay", "ask"),
      ],
    );
    const allowed = setEffects(rows, new Set(rows.map((r) => r.key)), "allow");
    expect(allowed.map((r) => [r.label, r.effect])).toEqual([
      ["list_repos", "allow"],
      ["delete_repo", "allow"],
      ["send", "deny"],
      ["pay", "deny"],
      ["pay", "ask"],
      ["secret_*", "deny"],
    ]);
  });

  it("toggles between allow / ask / deny, and clicking the active effect clears it", () => {
    let rows = buildRuleRows(tools, []);
    for (const effect of ["allow", "ask", "deny"] as const) {
      rows = toggleEffect(rows, "tool:list_repos", effect);
      expect(rows[0]!.effect).toBe(effect);
    }
    rows = toggleEffect(rows, "tool:list_repos", "deny");
    expect(rows.map((r) => r.effect)).toEqual([null, null]);
  });

  it("serializes only explicit rules, and edited constraints by value", () => {
    let rows = buildRuleRows(tools, [rule("send", "ask", when('{"forbidden_keys":["bcc"]}'))]);
    rows = toggleEffect(rows, "tool:delete_repo", "deny");
    rows = addCustomRow(rows, "  issues.* ", "ask");
    rows = addCustomRow(rows, "issues.*"); // duplicate ignored
    rows = setConstraints(rows, "custom:issues.*", '{"arg_equals":{"repo":"acme/x"}}');
    rows = setConstraints(rows, rows[2]!.key, '{"forbidden_keys":["cc"]}');

    expect(effectCounts(rows)).toEqual({ allow: 0, ask: 2, deny: 1, inherit: 1 });
    expect(rowsToRuleInputs(rows)).toEqual([
      { capability: "delete_repo", effect: "deny" },
      { capability: "send", effect: "ask", constraints_json: '{"forbidden_keys":["cc"]}', priority: 100 },
      { capability: "issues.*", effect: "ask", constraints_json: '{"arg_equals":{"repo":"acme/x"}}' },
    ]);
    expect(removeRow(rows, "custom:issues.*")).toHaveLength(3);
  });

  it("rejects constraint JSON the policy engine would not understand", () => {
    const base = toggleEffect(buildRuleRows(tools, []), "tool:list_repos", "allow");
    const save = (text: string) => () => rowsToRuleInputs(setConstraints(base, "tool:list_repos", text));
    expect(save("{nope")).toThrow(RuleValidationError);
    expect(save("[1]")).toThrow(/JSON object/);
    expect(save('{"path":{"prefix":"/x"}}')).toThrow(/“path”.*arg_prefix/);
  });
});

describe("constraints keep every digit", () => {
  const big = '{"arg_equals":{"id":9007199254740993,"note":"a , b"}}';
  const saved = { ...when(big), constraints_json: big };
  const rows = buildRuleRows([tool("send")], [rule("send", "deny", saved), rule("send", "allow")]);
  const edit = (text: string) => setConstraints(rows, rows[0]!.key, text);

  it("formats JSON text without parsing it", () => {
    expect(rows[0]!.constraintsText).toContain("9007199254740993");
    expect(minifyJson(prettyJson(big))).toBe(big);
    expect(prettyJson('{"a":[],"b":{}}')).toBe('{\n  "a": [],\n  "b": {}\n}');
  });

  it("keeps the saved constraints by reference through whitespace-only edits", () => {
    for (const text of [`${rows[0]!.constraintsText} `, big]) {
      expect(rowsToRuleInputs(edit(text))[0]).toMatchObject({ constraints_from: rows[0]!.saved!.id });
      expect(rowsSignature(edit(text))).toBe(rowsSignature(rows));
    }
    // A space inside a string is an edit.
    expect(rowsSignature(edit(big.replace("a , b", "a ,  b")))).not.toBe(rowsSignature(rows));
  });

  it("sends an edited Deny as text, with its sibling Allow untouched", () => {
    const edited = big.replace("a , b", "c");
    expect(rowsToRuleInputs(edit(edited))).toEqual([
      { capability: "send", effect: "deny", constraints_json: edited, priority: 100 },
      { capability: "send", effect: "allow", priority: 100 },
    ]);
    // One digit makes a different rule, though both parse to the same JavaScript number.
    expect(rowsSignature(edit(big.replace("993", "992")))).not.toBe(rowsSignature(rows));
  });
});

describe("reserved tool names", () => {
  it("get no row, and never claim the prompt's or resource's own rules", () => {
    const catalog = [tool("get_a"), tool("prompt:x"), tool("resource:y")];
    const rows = buildRuleRows(catalog, [rule("prompt:x", "deny"), rule("prompt:*", "allow")]);
    expect(rows.map((r) => [r.kind, r.pattern])).toEqual([
      ["tool", "get_a"],
      ["custom", "prompt:x"],
      ["custom", "prompt:*"],
    ]);
    const presets = presetsFor(
      presetTool("get_a", "read"),
      presetTool("prompt:x", "unknown", { callable: false, supported: false, flags: ["reserved_namespace"] }),
    );
    const next = replaceWithPreset(rows, presets, "read_only");
    expect(rowsToRuleInputs(next).map((r) => `${r.capability}=${r.effect}`)).toEqual([
      "get_a=allow",
      "prompt:x=deny",
      "prompt:*=allow",
    ]);
  });
});

describe("Grant Presets on draft rows", () => {
  const catalog = [tool("get_a"), tool("send"), tool("drop_db"), tool("*", "\\*"), tool("bad ", "bad ")];
  const presets = presetsFor(
    presetTool("get_a", "read"),
    presetTool("send", "write"),
    presetTool("drop_db", "destructive"),
    presetTool("*", "unknown", { capability: "\\*" }),
    presetTool("bad ", "read", { supported: false, flags: ["unsupported_name"] }),
  );
  const info = toolInfo(presets);
  const effects = (rows: RuleRow[]) => rows.map((r) => [r.pattern, r.effect]);
  const evaluate = (rows: RuleRow[], unknown: "deny" | "ask" = "deny") =>
    evaluationOf(rows, unknown, fakePreview(catalog, grantDto(), unknown, rowsToRuleInputs(rows)));
  const accessOf = (rows: RuleRow[]) => currentAccess(rows, "deny", evaluate(rows));

  it("fills only tools the evaluated draft leaves uncovered", () => {
    const underGlob = buildRuleRows(catalog, [rule("*", "ask")]);
    expect(fillUncovered(underGlob, info, accessOf(underGlob), "read_ask")).toEqual(underGlob);

    const some = buildRuleRows(catalog, [rule("s*", "allow"), rule("get_a", "deny")]);
    expect(effects(fillUncovered(some, info, accessOf(some), "read_ask"))).toEqual([
      ["get_a", "deny"],
      ["send", null],
      ["drop_db", "deny"],
      ["\\*", "ask"],
      ["bad ", null],
      ["s*", "allow"],
    ]);
    // `send` is allowed by a glob, so it is not one of the remaining tools.
    expect(effects(denyRemaining(some, info, accessOf(some))).slice(0, 4)).toEqual([
      ["get_a", "deny"],
      ["send", null],
      ["drop_db", "deny"],
      ["\\*", "deny"],
    ]);
  });

  it("forgets what it knew as soon as an edit could change it", () => {
    const rows = buildRuleRows(catalog, [rule("*", "ask"), rule("get_*", "allow", when('{"arg_equals":{"n":1}}'))]);
    const evaluation = evaluate(rows);
    const known = (next: RuleRow[], unknown: "deny" | "ask" = "deny") =>
      [...currentAccess(next, unknown, evaluation).keys()];
    expect(known(rows)).toHaveLength(5);
    // A rule for one tool says nothing about the others.
    expect(known(toggleEffect(rows, "tool:send", "allow"))).toEqual(["get_a", "drop_db", "\\*", "bad "]);
    // A glob, its constraints and the fallback may affect any tool.
    const glob = rows.find((r) => r.pattern === "get_*")!;
    expect(known(toggleEffect(rows, glob.key, "deny"))).toEqual([]);
    expect(known(setConstraints(rows, glob.key, '{"arg_equals":{"n":2}}'))).toEqual([]);
    expect(known(removeRow(rows, glob.key))).toEqual([]);
    expect(known(rows, "ask")).toEqual([]);
    expect(currentAccess(rows, "deny", null).size).toBe(0);
  });

  it("forgets a tool whose name is spelled like another tool's escaped Deny", () => {
    // The Deny `\\*` for the tool `*` also blocks a tool literally named `\\*`.
    const twins = [tool("*", "\\*"), tool("\\*", "\\\\\\*"), tool("get_a")];
    const rows = buildRuleRows(twins, [rule("\\*", "deny")]);
    const evaluation = evaluationOf(rows, "deny", fakePreview(twins, grantDto(), "deny", rowsToRuleInputs(rows)));
    const cleared = toggleEffect(rows, "tool:*", "deny");
    expect([...currentAccess(cleared, "deny", evaluation).keys()]).toEqual(["get_a"]);
  });

  it("looks rules up in the table of the evaluation they came from", () => {
    const rows = buildRuleRows(catalog, [rule("*", "ask")]);
    const first = evaluate(rows);
    const more = addCustomRow(rows, "zzz_*", "deny");
    const second = evaluationOf(more, "deny", fakePreview(catalog, grantDto(), "deny", rowsToRuleInputs(more)), first);
    expect(second.access.get("get_a")!.decided_by).toMatchObject({ capability: "*", effect: "ask" });
    // Nothing changed for the tool, so its row need not render again.
    expect(second.access.get("get_a")).toBe(first.access.get("get_a"));
  });

  it("replaces the rules of supported tools only, and lists what is lost", () => {
    const rows = buildRuleRows(catalog, [
      rule("send", "deny"),
      rule("send", "allow", when('{"forbidden_keys":["bcc"]}')),
      rule("get_a", "allow"),
      rule("bad ", "deny"),
      rule("secret_*", "deny", { priority: 0 }),
    ]);
    const next = replaceWithPreset(rows, presets, "read_ask");
    expect(rowsToRuleInputs(next)).toEqual([
      { capability: "get_a", effect: "allow" },
      { capability: "send", effect: "ask" },
      { capability: "drop_db", effect: "deny" },
      { capability: "\\*", effect: "ask" },
      { capability: "bad ", effect: "deny", priority: 100 },
      { capability: "secret_*", effect: "deny", priority: 0 },
    ]);
    expect(lostRules(rows, next)).toEqual([{ label: "send", before: "deny + allow (constrained)", after: "ask" }]);
  });

  it("notices when only a constraint's value changes", () => {
    const rows = buildRuleRows([], [rule("x_*", "deny", when('{"arg_equals":{"n":1}}'))]);
    const next = setConstraints(rows, rows[0]!.key, '{"arg_equals":{"n":2}}');
    expect(lostRules(rows, next)).toHaveLength(1);
  });

  it("makes HTTP Read-Only the whole policy, whatever was there", () => {
    const http: HttpServicePresets = {
      service_kind: "http_upstream",
      service_revision: "s1",
      tools_synced_at: null,
      has_annotations: false,
      supported_presets: ["read_only"],
      unknown_tool_action: "deny",
      tools: [],
      read_only: [
        { capability: "GET /**", effect: "allow" },
        { capability: "HEAD /**", effect: "allow" },
      ],
    };
    const rows = buildRuleRows([], [
      rule("POST /**", "allow"),
      rule("GET /**", "deny", when('{"arg_equals":{"n":1}}')),
    ]);
    const next = replaceWithPreset(rows, http, "read_only");
    expect(rowsToRuleInputs(next)).toEqual(http.read_only);
    expect(lostRules(rows, next)).toEqual([
      { label: "POST /**", before: "allow", after: null },
      { label: "GET /**", before: "deny (constrained)", after: "allow" },
    ]);
  });

  it("shows pressing flags first, narrows by reason, and counts tools instead of rows", () => {
    const flagged = (name: string, ...flags: ToolPresetDto["flags"]) => presetTool(name, "write", { flags });
    const list = [
      flagged("w1", "destructive_unspecified"),
      flagged("w2", "destructive_unspecified"),
      flagged("odd", "unsupported_name"),
      flagged("secret", "destructive_unspecified", "sensitive_name"),
      flagged("liar", "annotation_conflict"),
      presetTool("plain", "read"),
    ];
    const known = toolInfo(presetsFor(...list));
    const rows = buildRuleRows(list, [rule("liar", "ask"), rule("liar", "deny")]);
    const show = (f: Partial<typeof NO_FILTER>) =>
      filterRows(rows, known, new Map(), { ...NO_FILTER, show: "flagged", ...f })!.map(
        (k) => rows.find((r) => r.key === k)!.label,
      );
    expect(show({})).toEqual(["liar", "liar", "secret", "odd", "w1", "w2"]);
    expect(show({ reason: "destructive_unspecified" })).toEqual(["secret", "w1", "w2"]);
    expect(countTools(rows, known, (t) => t.flags.length > 0)).toBe(5);
    expect(filterRows(rows, known, new Map(), NO_FILTER)).toBeNull();
  });
});
