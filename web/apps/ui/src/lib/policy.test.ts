import { describe, expect, it } from "vitest";
import { addCustomRow, buildRuleRows, effectCounts, rowsToRuleInputs, toggleEffect, RuleValidationError } from "./policy";

const tools = [
  { name: "list_repos", description: null },
  { name: "delete_repo", description: null },
];

describe("policy rule editor logic", () => {
  it("merges discovered tools with existing rules; unknown rules become custom rows", () => {
    const rows = buildRuleRows(tools, [
      { id: "r1", capability: "delete_repo", effect: "deny", constraints: {}, priority: 0 },
      { id: "r2", capability: "repo.*", effect: "ask", constraints: { owner: "acme" }, priority: 5 },
    ]);
    expect(rows.map((r) => [r.capability, r.effect, r.discovered])).toEqual([
      ["list_repos", null, true],
      ["delete_repo", "deny", true],
      ["repo.*", "ask", false],
    ]);
    expect(JSON.parse(rows[2]!.constraintsText)).toEqual({ owner: "acme" });
  });

  it("toggles between allow / ask / deny, and clicking the active effect clears it", () => {
    let rows = buildRuleRows(tools, []);
    rows = toggleEffect(rows, "list_repos", "allow");
    expect(rows[0]!.effect).toBe("allow");
    rows = toggleEffect(rows, "list_repos", "ask");
    expect(rows[0]!.effect).toBe("ask");
    rows = toggleEffect(rows, "list_repos", "deny");
    expect(rows[0]!.effect).toBe("deny");
    rows = toggleEffect(rows, "list_repos", "deny");
    expect(rows[0]!.effect).toBeNull();
    expect(rows[1]!.effect).toBeNull();
  });

  it("serializes only explicit rules and parses constraint JSON", () => {
    let rows = buildRuleRows(tools, []);
    rows = toggleEffect(rows, "delete_repo", "deny");
    rows = addCustomRow(rows, "  issues.* ", "ask");
    rows = addCustomRow(rows, "issues.*"); // duplicate ignored
    rows = rows.map((r) => (r.capability === "issues.*" ? { ...r, constraintsText: '{"repo":"acme/x"}' } : r));

    expect(effectCounts(rows)).toEqual({ allow: 0, ask: 1, deny: 1, inherit: 1 });
    expect(rowsToRuleInputs(rows)).toEqual([
      { capability: "delete_repo", effect: "deny" },
      { capability: "issues.*", effect: "ask", constraints: { repo: "acme/x" } },
    ]);
  });

  it("rejects invalid or non-object constraint JSON", () => {
    const base = toggleEffect(buildRuleRows(tools, []), "list_repos", "allow");
    const bad = base.map((r, i) => (i === 0 ? { ...r, constraintsText: "{nope" } : r));
    expect(() => rowsToRuleInputs(bad)).toThrow(RuleValidationError);
    const arr = base.map((r, i) => (i === 0 ? { ...r, constraintsText: "[1]" } : r));
    expect(() => rowsToRuleInputs(arr)).toThrow(/JSON object/);
  });
});
