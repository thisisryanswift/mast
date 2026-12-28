//! Works out what `mast grant set` would save, and what it would mean, without writing.

use std::collections::HashSet;

use mast_core::{Grant, PolicyEffect, PolicyRule, UnknownToolAction};
use mast_policy::{
    PolicyDecision, PolicyInput, capability_matches, evaluate_policy, is_glob,
    is_reserved_tool_name, printable_name,
};
use serde_json::{Value, json};

/// The API values a plan is computed from.
pub struct PlanInput<'a> {
    /// `read_only`, `read_ask` or `ask_all`.
    pub preset: Option<&'a str>,
    /// Keep the Grant's rules and only add to them.
    pub new_only: bool,
    /// `GET /services/:id/presets`, or just `{ "tools": discovered_tools }` without a preset.
    pub catalog: &'a Value,
    pub existing: Option<&'a Value>,
    /// Parsed `--rule` options.
    pub overrides: &'a [Value],
    pub unknown: Option<&'a str>,
}

#[derive(Debug)]
pub struct Plan {
    /// Wire `PolicyRuleInput`s.
    pub rules: Vec<Value>,
    /// `None` leaves the Grant's current value alone.
    pub unknown: Option<String>,
    effective_unknown: String,
    tools: Vec<PlannedTool>,
    added: Vec<String>,
    /// Existing rules the plan drops or changes, printable.
    pub removed: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug)]
struct PlannedTool {
    name: String,
    /// What the policy engine decides for a call without arguments.
    effect: &'static str,
    has_rule: bool,
    /// Classification from the preset endpoint; `Null` without one.
    info: Value,
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map_or(&[], Vec::as_slice)
}

fn describe(rule: &Value) -> String {
    let constrained = rule.get("constraints_from").is_some()
        || rule["constraints"]
            .as_object()
            .is_some_and(|c| !c.is_empty());
    format!(
        "{}={}{}",
        printable_name(text(rule, "capability")),
        text(rule, "effect"),
        if constrained {
            " (with constraints)"
        } else {
            ""
        }
    )
}

pub fn plan(input: &PlanInput<'_>) -> Result<Plan, String> {
    let tools = list(input.catalog, "tools");
    let existing_rules = input.existing.map_or(&[][..], |grant| list(grant, "rules"));
    for rule in input.overrides {
        let capability = text(rule, "capability");
        // `--rule 'get_*=allow'` next to a tool literally named `get_*` could mean either.
        if let Some(tool) = tools
            .iter()
            .find(|t| t["name"] == capability && t["capability"] != capability)
        {
            return Err(format!(
                "--rule '{0}' is both a pattern and the exact name of a tool this Service offers; \
                 write '{1}' for that tool alone, or a pattern spelled differently",
                printable_name(capability),
                printable_name(text(tool, "capability")),
            ));
        }
    }

    let mut rules: Vec<Value> = Vec::new();
    if input.new_only {
        for rule in existing_rules {
            let mut kept = json!({
                "capability": rule["capability"],
                "effect": rule["effect"],
                "priority": rule["priority"],
            });
            if rule["constraints"]
                .as_object()
                .is_some_and(|c| !c.is_empty())
            {
                kept["constraints_from"] = rule["id"].clone();
            }
            rules.push(kept);
        }
    }
    let kept = rules.len();
    if let Some(preset) = input.preset {
        rules.extend(
            tools
                .iter()
                .filter(|tool| !input.new_only || tool["decided_by"].is_null())
                .filter(|tool| tool["effects"][preset].is_string())
                .map(|tool| {
                    json!({"capability": tool["capability"], "effect": tool["effects"][preset]})
                }),
        );
        // `http_upstream` presets are fixed patterns instead of tools.
        for rule in list(input.catalog, preset) {
            if !rules.iter().any(|r| r["capability"] == rule["capability"]) {
                rules.push(rule.clone());
            }
        }
        if rules.len() == kept && !input.new_only {
            return Err(
                "this Service has no cached tools a preset could cover; sync tools first \
                 (add --sync)"
                    .into(),
            );
        }
    }
    let mut overridden = HashSet::new();
    for rule in input.overrides {
        let capability = text(rule, "capability");
        if input.preset.is_none() {
            rules.push(rule.clone());
            continue;
        }
        if !overridden.insert(capability) {
            return Err(format!(
                "--rule for '{}' given more than once",
                printable_name(capability)
            ));
        }
        let mut same = rules.iter_mut().filter(|r| r["capability"] == capability);
        match (same.next(), same.next()) {
            (None, _) => rules.push(rule.clone()),
            (Some(only), None) if only.get("constraints_from").is_none() => {
                only["effect"] = rule["effect"].clone();
            }
            _ => {
                return Err(format!(
                    "'{}' already has several rules or constraints on this Grant; edit it in the \
                     web UI, or run without --new-only to replace all rules",
                    printable_name(capability)
                ));
            }
        }
    }

    let current_unknown = input
        .existing
        .map(|grant| text(grant, "unknown_tool_action"));
    let unknown = match (input.unknown, current_unknown) {
        (Some(chosen), _) => Some(chosen.to_owned()),
        (None, Some(_)) if input.new_only => None,
        (None, _) => Some("deny".to_owned()),
    };
    let effective_unknown = unknown
        .clone()
        .or(current_unknown.map(str::to_owned))
        .unwrap_or_else(|| "deny".into());

    let evaluator = Evaluator::new(&rules, existing_rules, &effective_unknown)?;
    let tools: Vec<_> = tools
        .iter()
        .map(|tool| {
            let name = text(tool, "name");
            let (effect, winner) = evaluator.decide(name);
            PlannedTool {
                name: name.to_owned(),
                effect,
                has_rule: winner.is_some(),
                info: tool.clone(),
            }
        })
        .collect();
    let mut warnings = Vec::new();
    for rule in input.overrides {
        warn_about_override(rule, &tools, &evaluator, &mut warnings);
    }
    if effective_unknown == "ask" && input.preset.is_some() {
        warnings.push(
            "unknown_tool_action is ask: tools without a rule, including ones the upstream adds \
             later, can be requested"
                .into(),
        );
    }
    for rule in rules.iter().filter(|rule| rule["effect"] == "allow") {
        if !tools.is_empty() && is_glob(text(rule, "capability")) {
            warnings.push(format!(
                "{} also allows matching tools the upstream adds later",
                describe(rule)
            ));
        }
    }

    // Constraints are compared by reference for kept rules, which never differ.
    let key = |rule: &Value| {
        (
            text(rule, "capability").to_owned(),
            text(rule, "effect").to_owned(),
        )
    };
    let mut remaining: Vec<_> = rules.iter().collect();
    let mut removed = Vec::new();
    for old in existing_rules {
        let same_constraints = |new: &Value| {
            new["constraints_from"] == old["id"]
                || (new.get("constraints_from").is_none()
                    && new.get("constraints").unwrap_or(&json!({})) == &old["constraints"])
        };
        match remaining
            .iter()
            .position(|new| key(new) == key(old) && same_constraints(new))
        {
            Some(index) => {
                remaining.remove(index);
            }
            None => removed.push(describe(old)),
        }
    }
    let added = remaining.into_iter().map(describe).collect();
    Ok(Plan {
        rules,
        unknown,
        effective_unknown,
        tools,
        added,
        removed,
        warnings,
    })
}

/// Says so when a `--rule` does not do what it says for a tool, or matches nothing.
fn warn_about_override(
    rule: &Value,
    tools: &[PlannedTool],
    evaluator: &Evaluator,
    warnings: &mut Vec<String>,
) {
    let (capability, wanted) = (text(rule, "capability"), text(rule, "effect"));
    let matching: Vec<_> = tools
        .iter()
        .filter(|tool| capability_matches(capability, &tool.name))
        .collect();
    if matching.is_empty() && !tools.is_empty() && !is_reserved_tool_name(capability) {
        warnings.push(format!(
            "--rule {} matches no discovered tool",
            describe(rule)
        ));
    }
    let shadowed: Vec<_> = matching.iter().filter(|t| t.effect != wanted).collect();
    if let Some(first) = shadowed.first() {
        let winner = evaluator.decide(&first.name).1.unwrap_or_default();
        warnings.push(format!(
            "--rule {} has no effect on {} tool(s), e.g. {}: {winner} wins (Deny beats Allow beats \
             Ask, however specific)",
            describe(rule),
            shadowed.len(),
            printable_name(&first.name),
        ));
    }
}

/// The real policy engine over the planned rules.
struct Evaluator {
    grant: Grant,
    rules: Vec<PolicyRule>,
}

impl Evaluator {
    fn new(rules: &[Value], existing: &[Value], unknown: &str) -> Result<Self, String> {
        let grant = Grant {
            id: "plan".into(),
            agent_id: "plan".into(),
            service_id: "plan".into(),
            granted_by_user_id: "plan".into(),
            unknown_tool_action: UnknownToolAction::parse(unknown)
                .ok_or("--unknown must be deny or ask")?,
            max_pending_approvals: 1,
            deny_cooldown_seconds: 0,
            expires_at: None,
            revoked_at: None,
            created_at: 0,
            updated_at: 0,
        };
        let rules = rules
            .iter()
            .enumerate()
            .map(|(index, rule)| {
                let constraints = existing
                    .iter()
                    .find(|old| !old["id"].is_null() && old["id"] == rule["constraints_from"])
                    .map_or(&rule["constraints"], |old| &old["constraints"]);
                Ok(PolicyRule {
                    id: index.to_string().into(),
                    grant_id: grant.id.clone(),
                    capability: text(rule, "capability").to_owned(),
                    effect: PolicyEffect::parse(text(rule, "effect"))
                        .ok_or("unknown effect in Policy Rule")?,
                    constraints_json: if constraints.is_null() {
                        "{}".into()
                    } else {
                        constraints.to_string()
                    },
                    priority: rule["priority"].as_i64().unwrap_or(100),
                    created_at: 0,
                    updated_at: 0,
                })
            })
            .collect::<Result<_, String>>()?;
        Ok(Self { grant, rules })
    }

    /// The effect on a call to `tool` without arguments, and the rule that decided it.
    fn decide(&self, tool: &str) -> (&'static str, Option<String>) {
        let decision = evaluate_policy(PolicyInput {
            grant: Some(&self.grant),
            rules: &self.rules,
            active_lease: None,
            capability: tool,
            args: &json!({}),
            now_ms: 0,
        });
        let (effect, id) = match decision {
            PolicyDecision::Allow {
                matched_rule_id, ..
            } => ("allow", matched_rule_id),
            PolicyDecision::Ask {
                matched_rule_id, ..
            } => ("ask", matched_rule_id),
            PolicyDecision::Deny {
                matched_rule_id, ..
            } => ("deny", matched_rule_id),
        };
        let winner = id.and_then(|id| self.rules.iter().find(|rule| rule.id == id));
        (
            effect,
            winner.map(|rule| {
                format!(
                    "{}={}",
                    printable_name(&rule.capability),
                    rule.effect.as_str()
                )
            }),
        )
    }
}

impl Plan {
    /// Machine-readable `--dry-run --json` output.
    pub fn to_json(&self) -> Value {
        json!({
            "dry_run": true,
            "unknown_tool_action": self.effective_unknown,
            "rules": self.rules,
            "added": self.added,
            "removed": self.removed,
            "warnings": self.warnings,
            "tools": self.tools.iter().map(|tool| json!({
                "name": tool.name,
                "effect": tool.effect,
                "has_rule": tool.has_rule,
                "category": tool.info["category"],
                "source": tool.info["source"],
                "flags": tool.info["flags"],
            })).collect::<Vec<_>>(),
        })
    }

    /// The `--dry-run` checklist. Every upstream-supplied name is escaped.
    pub fn render(&self, target: &str) -> String {
        let mut out = format!(
            "{target}\nunknown_tool_action: {}\n",
            self.effective_unknown
        );
        let mut section = |title: &str, lines: Vec<String>| {
            if !lines.is_empty() {
                out.push_str(&format!("\n{title} ({})\n", lines.len()));
                for line in lines {
                    out.push_str(&format!("  {line}\n"));
                }
            }
        };
        // The preset hid these because of their name alone, so they need the closest look.
        let guessed = |tool: &PlannedTool| {
            tool.effect == "deny"
                && tool.info["category"] == "destructive"
                && tool.info["source"] == "heuristic"
        };
        type Pick<'a> = &'a dyn Fn(&PlannedTool) -> bool;
        let groups: [(&str, Pick<'_>); 5] = [
            ("ALLOW", &|t| t.has_rule && t.effect == "allow"),
            ("ASK", &|t| t.has_rule && t.effect == "ask"),
            ("DENY", &|t| t.has_rule && t.effect == "deny" && !guessed(t)),
            (
                "DENY, judged destructive by name only: please review",
                &|t| t.has_rule && guessed(t),
            ),
            ("NO RULE, follows unknown_tool_action", &|t| !t.has_rule),
        ];
        for (title, pick) in groups {
            section(
                title,
                self.tools
                    .iter()
                    .filter(|tool| pick(tool))
                    .map(PlannedTool::line)
                    .collect(),
            );
        }
        section("RULES ADDED", self.added.clone());
        section("RULES REMOVED", self.removed.clone());
        section("WARNINGS", self.warnings.clone());
        out.push_str("\nDry run: nothing was saved.");
        out
    }
}

impl PlannedTool {
    fn line(&self) -> String {
        let mut notes: Vec<String> = ["category", "source"]
            .into_iter()
            .map(|key| text(&self.info, key))
            .chain(
                list(&self.info, "flags")
                    .iter()
                    .filter_map(|flag| flag.as_str()),
            )
            .filter(|note| !note.is_empty())
            .map(str::to_owned)
            .collect();
        notes.dedup();
        let name = printable_name(&self.name);
        if notes.is_empty() {
            name
        } else {
            format!("{name}  [{}]", notes.join(", "))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog() -> Value {
        let tool = |name: &str, capability: &str, ask: Value, decided_by: Value| {
            json!({"name": name, "capability": capability, "decided_by": decided_by,
                   "effects": {"read_ask": ask}, "flags": []})
        };
        let glob = json!({"capability": "get_*", "effect": "ask"});
        json!({"tools": [
            tool("get_a", "get_a", json!("allow"), glob),
            tool("send", "send", json!("ask"), Value::Null),
            tool("*", "\\*", json!("ask"), Value::Null),
            tool("bad\u{1b}[2K ", "bad\u{1b}[2K ", Value::Null, Value::Null),
        ]})
    }

    fn existing() -> Value {
        json!({"unknown_tool_action": "ask", "rules": [
            {"id": "r1", "capability": "get_*", "effect": "ask", "constraints": {}, "priority": 0},
            {"id": "r2", "capability": "pay", "effect": "deny", "priority": 7,
             "constraints": {"arg_equals": {"n": 9007199254740993_u64}}},
        ]})
    }

    fn rule(capability: &str, effect: &str) -> Value {
        json!({"capability": capability, "effect": effect})
    }

    fn run(new_only: bool, existing: Option<&Value>, overrides: &[Value]) -> Result<Plan, String> {
        plan(&PlanInput {
            preset: Some("read_ask"),
            new_only,
            catalog: &catalog(),
            existing,
            overrides,
            unknown: None,
        })
    }

    #[test]
    fn new_only_keeps_every_rule_and_fills_only_uncovered_tools() {
        let grant = existing();
        let plan = run(true, Some(&grant), &[]).unwrap();
        assert_eq!(
            plan.rules,
            [
                json!({"capability": "get_*", "effect": "ask", "priority": 0}),
                json!({"capability": "pay", "effect": "deny", "priority": 7,
                       "constraints_from": "r2"}),
                rule("send", "ask"),
                rule("\\*", "ask"),
            ]
        );
        assert_eq!(plan.unknown, None, "the current fallback is kept");
        assert_eq!(plan.removed, [""; 0]);
        assert_eq!(plan.added, ["send=ask", "\\*=ask"]);
        // `get_a` was not loosened to Allow under the User's own ask pattern.
        assert_eq!(plan.tools[0].effect, "ask");
        assert!(plan.warnings[0].contains("unknown_tool_action is ask"));
    }

    #[test]
    fn replacing_reports_what_is_lost_and_resets_the_fallback() {
        let grant = existing();
        let plan = run(false, Some(&grant), &[rule("send", "deny")]).unwrap();
        assert_eq!(plan.unknown.as_deref(), Some("deny"));
        assert_eq!(plan.rules[1], rule("send", "deny"), "replaced in place");
        assert_eq!(plan.rules.len(), 3);
        assert_eq!(plan.removed, ["get_*=ask", "pay=deny (with constraints)"]);
        let rendered = plan.render("bot -> v/s");
        assert!(rendered.contains("RULES REMOVED (2)"), "{rendered}");
        assert!(rendered.contains("bad\\u{1b}[2K "), "{rendered}");
        assert!(!rendered.contains('\u{1b}'));
    }

    #[test]
    fn overrides_that_do_not_do_what_they_say_are_reported() {
        let warnings = |overrides: &[Value]| run(false, None, overrides).unwrap().warnings;
        assert_eq!(warnings(&[rule("send", "allow")]), [""; 0]);
        let shadowed = warnings(&[rule("se*", "allow"), rule("send", "deny")]);
        assert!(shadowed[0].contains("send=deny wins"), "{shadowed:?}");
        let looser = warnings(&[rule("get_?", "ask")]);
        assert!(looser[0].contains("get_a=allow wins"), "{looser:?}");
        assert!(warnings(&[rule("snd", "deny")])[0].contains("no discovered tool"));
        assert_eq!(warnings(&[rule("prompt:x", "allow")]), [""; 0]);
        assert!(warnings(&[rule("se*", "allow")])[0].contains("adds later"));

        let ambiguous = run(false, None, &[rule("*", "allow")]).unwrap_err();
        assert!(ambiguous.contains("'\\*'"), "{ambiguous}");
        assert!(run(false, None, &[rule("\\*", "allow")]).is_ok());
        assert!(run(false, None, &[rule("x", "allow"), rule("x", "deny")]).is_err());
        // Rewriting a constrained rule would silently drop its constraints.
        assert!(run(true, Some(&existing()), &[rule("pay", "allow")]).is_err());
    }
}
