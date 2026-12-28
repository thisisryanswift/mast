import { describe, expect, it } from "vitest";
import {
  addCustomRow,
  buildRuleRows,
  denyRemaining,
  effectCounts,
  fillUncovered,
  isGlob,
  lostRules,
  removeRow,
  RuleValidationError,
  rowsToRuleInputs,
  replaceWithPreset,
  setEffects,
  setConstraints,
  toggleEffect,
  toolInfo,
} from "./policy";
import { presetsFor, presetTool } from "@/test/utils";
import type { DiscoveredToolDto, PolicyEffect, PolicyRuleDto } from "./types";

const tool = (name: string, capability = name): DiscoveredToolDto => ({ name, capability, description: null });
const tools = [tool("list_repos"), tool("delete_repo")];
let nextId = 0;
const rule = (capability: string, effect: PolicyEffect, over: Partial<PolicyRuleDto> = {}): PolicyRuleDto => ({
  id: `r${++nextId}`,
  capability,
  effect,
  constraints: {},
  priority: 100,
  ...over,
});

describe("policy rule editor logic", () => {
  it("merges discovered tools with existing rules; unknown rules become custom rows", () => {
    const rows = buildRuleRows(tools, [
      rule("delete_repo", "deny"),
      rule("repo.*", "ask", { constraints: { arg_equals: { owner: "acme" } } }),
    ]);
    expect(rows.map((r) => [r.label, r.effect, r.kind])).toEqual([
      ["list_repos", null, "tool"],
      ["delete_repo", "deny", "tool"],
      ["repo.*", "ask", "custom"],
    ]);
    expect(JSON.parse(rows[2]!.constraintsText)).toEqual({ arg_equals: { owner: "acme" } });
  });

  it("round-trips every rule unchanged, including duplicates, constraints and priority 0", () => {
    const constraints = { arg_equals: { to: "ext" } };
    const denied = rule("delete_repo", "deny", { constraints, priority: 5 });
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
        rule("send", "deny", { constraints: { forbidden_keys: ["bcc"] } }),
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
    let rows = buildRuleRows(tools, [rule("send", "ask", { constraints: { forbidden_keys: ["bcc"] } })]);
    rows = toggleEffect(rows, "tool:delete_repo", "deny");
    rows = addCustomRow(rows, "  issues.* ", "ask");
    rows = addCustomRow(rows, "issues.*"); // duplicate ignored
    rows = setConstraints(rows, "custom:issues.*", '{"arg_equals":{"repo":"acme/x"}}');
    rows = setConstraints(rows, rows[2]!.key, '{"forbidden_keys":["cc"]}');

    expect(effectCounts(rows)).toEqual({ allow: 0, ask: 2, deny: 1, inherit: 1 });
    expect(rowsToRuleInputs(rows)).toEqual([
      { capability: "delete_repo", effect: "deny" },
      { capability: "send", effect: "ask", constraints: { forbidden_keys: ["cc"] }, priority: 100 },
      { capability: "issues.*", effect: "ask", constraints: { arg_equals: { repo: "acme/x" } } },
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

describe("Grant Presets on draft rows", () => {
  const catalog = [tool("get_a"), tool("send"), tool("drop_db"), tool("*", "\\*"), tool("bad ", "bad ")];
  const presets = (decided: Record<string, { capability: string; effect: PolicyEffect }> = {}) =>
    presetsFor(
      presetTool("get_a", "read", { decided_by: decided.get_a ?? null }),
      presetTool("send", "write", { decided_by: decided.send ?? null }),
      presetTool("drop_db", "destructive", { decided_by: decided.drop_db ?? null }),
      presetTool("*", "unknown", { capability: "\\*", decided_by: decided["*"] ?? null }),
      presetTool("bad ", "read", { supported: false, flags: ["unsupported_name"] }),
    );
  const effects = (rows: ReturnType<typeof buildRuleRows>) => rows.map((r) => [r.pattern, r.effect]);

  it("fills only tools the server reports uncovered, so an ask glob is never loosened", () => {
    const glob = { capability: "*", effect: "ask" as const };
    const rows = buildRuleRows(catalog, [rule("*", "ask")]);
    const covered = toolInfo(presets({ get_a: glob, send: glob, drop_db: glob, "*": glob }));
    expect(fillUncovered(rows, covered, "read_ask")).toEqual(rows);
    // Clearing a tool's own rule does not make it uncovered: a glob may lie beneath.
    const own = toolInfo(presets({ get_a: { capability: "get_a", effect: "deny" } }));
    const cleared = toggleEffect(buildRuleRows(catalog, [rule("get_a", "deny")]), "tool:get_a", "deny");
    expect(effects(fillUncovered(cleared, own, "read_ask"))[0]).toEqual(["get_a", null]);

    const partly = toolInfo(presets({ send: { capability: "s*", effect: "allow" } }));
    const some = buildRuleRows(catalog, [rule("s*", "allow"), rule("get_a", "deny")]);
    expect(effects(fillUncovered(some, partly, "read_ask"))).toEqual([
      ["get_a", "deny"],
      ["send", null],
      ["drop_db", "deny"],
      ["\\*", "ask"],
      ["bad ", null],
      ["s*", "allow"],
    ]);
    // `send` is allowed by a glob, so it is not one of the remaining tools.
    expect(effects(denyRemaining(some, partly)).slice(0, 5)).toEqual([
      ["get_a", "deny"],
      ["send", null],
      ["drop_db", "deny"],
      ["\\*", "deny"],
      ["bad ", null],
    ]);
  });

  it("replaces tool rules but not custom rules, and lists what is lost", () => {
    const rows = buildRuleRows(catalog, [
      rule("send", "deny"),
      rule("send", "allow", { constraints: { forbidden_keys: ["bcc"] } }),
      rule("get_a", "allow"),
      rule("secret_*", "deny", { priority: 0 }),
    ]);
    const next = replaceWithPreset(rows, presets(), "read_ask");
    expect(rowsToRuleInputs(next)).toEqual([
      { capability: "get_a", effect: "allow" },
      { capability: "send", effect: "ask" },
      { capability: "drop_db", effect: "deny" },
      { capability: "\\*", effect: "ask" },
      { capability: "secret_*", effect: "deny", priority: 0 },
    ]);
    expect(lostRules(rows, next)).toEqual([{ label: "send", before: "deny + allow (constrained)", after: "ask" }]);
  });

  it("adds the HTTP read-only patterns without duplicating them", () => {
    const http = presetsFor();
    http.read_only = [
      { capability: "GET /**", effect: "allow" },
      { capability: "HEAD /**", effect: "allow" },
    ];
    const rows = buildRuleRows([], [rule("GET /**", "deny"), rule("POST /x", "deny")]);
    const next = replaceWithPreset(rows, http, "read_only");
    expect(effects(next)).toEqual([
      ["GET /**", "allow"],
      ["POST /x", "deny"],
      ["HEAD /**", "allow"],
    ]);
    expect(lostRules(rows, next)).toEqual([{ label: "GET /**", before: "deny", after: "allow" }]);
  });

  it("tells patterns from escaped names", () => {
    expect(["*", "get_?", "{a,b}", "\\\\*"].every(isGlob)).toBe(true);
    expect(["\\*", "get_x", "\\[x\\]", "\\\\"].some(isGlob)).toBe(false);
  });
});
