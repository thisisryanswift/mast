//! Works out what `mast grant set` would save, and what it would change, without writing.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, Write};

use mast_core::{
    ApprovalMode, PolicyEffect, PolicyRule, ServiceKind, UnknownToolAction, grant_plan_digest,
};
use mast_policy::{
    Change, Limits, PolicyDiff, PolicyView, RuleChange, RuleIndex, RuleRef, ToolAccess,
    capability_matches, compare_policies, is_reserved_tool_name, printable_name,
};
use serde_json::{Value, json};

/// The API values a plan is computed from.
pub struct PlanInput<'a> {
    pub agent_id: &'a str,
    /// `ServiceDto`.
    pub service: &'a Value,
    /// `GrantPreset` wire name (`read_only`, `read_ask`, `ask_all`, `github`, `slack`,
    /// `google_workspace`, or `todoist`).
    pub preset: Option<&'a str>,
    /// Keep the Grant's rules and only add to them.
    pub new_only: bool,
    /// `GET /services/:id/presets`, needed with a preset. Otherwise the `ServiceDto`'s own
    /// tools and revision are used.
    pub catalog: Option<&'a Value>,
    /// `GrantDto`.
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
    /// The Grant was revoked when this was planned, and saving restores it.
    pub restore: bool,
    pub service_revision: String,
    /// Identifies the target, the reviewed catalog and Grant, and the resulting policy.
    pub digest: String,
    pub warnings: Vec<String>,
    diff: PolicyDiff,
    replaces: bool,
    /// Classification by tool name, from the preset endpoint.
    info: HashMap<String, Value>,
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map_or(&[], Vec::as_slice)
}

/// `priority` is left out at its default, which almost every rule has.
fn describe(rule: &RuleRef) -> String {
    let mut out = match (rule.effect, rule.approval_mode) {
        (PolicyEffect::Ask, mode) if mode != ApprovalMode::Any => {
            format!(
                "{}={}:{}",
                printable_name(&rule.capability),
                rule.effect.as_str(),
                mode.as_str()
            )
        }
        _ => format!(
            "{}={}",
            printable_name(&rule.capability),
            rule.effect.as_str()
        ),
    };
    if rule.conditional {
        out.push_str(" (with constraints)");
    }
    if rule.priority != DEFAULT_PRIORITY {
        out.push_str(&format!(" (priority {})", rule.priority));
    }
    out
}

const DEFAULT_PRIORITY: i64 = 100;

/// A rule as saved, from its DTO.
fn saved_rule(rule: &Value) -> Result<PolicyRule, String> {
    policy_rule(rule, text(rule, "constraints_json"))
}

fn policy_rule(rule: &Value, constraints: &str) -> Result<PolicyRule, String> {
    let effect = PolicyEffect::parse(text(rule, "effect")).ok_or("unknown Policy Rule effect")?;
    let approval_mode = match rule.get("approval_mode").and_then(Value::as_str) {
        None | Some("") => ApprovalMode::Any,
        Some(raw) => ApprovalMode::parse(raw).ok_or("unknown Policy Rule approval_mode")?,
    };
    if effect != PolicyEffect::Ask && approval_mode != ApprovalMode::Any {
        return Err("approval_mode other than any is only valid on ask Policy Rules".into());
    }
    Ok(PolicyRule {
        id: text(rule, "id").into(),
        grant_id: "plan".into(),
        capability: text(rule, "capability").to_owned(),
        effect,
        approval_mode,
        constraints_json: constraints.to_owned(),
        priority: rule["priority"].as_i64().unwrap_or(DEFAULT_PRIORITY),
        created_at: 0,
        updated_at: 0,
    })
}

fn unknown_action(raw: &str) -> Result<UnknownToolAction, String> {
    UnknownToolAction::parse(raw).ok_or_else(|| "--unknown must be deny or ask".to_owned())
}

pub fn plan(input: &PlanInput<'_>) -> Result<Plan, String> {
    let kind =
        ServiceKind::parse(text(input.service, "service_kind")).ok_or("unknown kind of Service")?;
    let source = input.catalog.unwrap_or(input.service);
    let tools = match input.catalog {
        Some(catalog) => list(catalog, "tools"),
        None => list(input.service, "discovered_tools"),
    };
    let saved: Vec<_> = input
        .existing
        .map_or(&[][..], |grant| list(grant, "rules"))
        .iter()
        .map(saved_rule)
        .collect::<Result<_, _>>()?;
    let saved_unknown = input
        .existing
        .map(|grant| unknown_action(text(grant, "unknown_tool_action")))
        .transpose()?;
    refuse_ambiguous_overrides(input.overrides, tools)?;

    let rules = draft(input, kind, tools, &saved)?;
    let unknown = match input.unknown {
        Some(chosen) => Some(chosen.to_owned()),
        None if input.new_only => None,
        None => Some("deny".to_owned()),
    };
    let fallback = match &unknown {
        Some(raw) => unknown_action(raw)?,
        None => saved_unknown.unwrap_or(UnknownToolAction::Deny),
    };
    let planned: Vec<_> = rules
        .iter()
        .map(|rule| {
            let kept = saved
                .iter()
                .find(|s| rule["constraints_from"] == s.id.as_str());
            policy_rule(rule, kept.map_or("{}", |s| &s.constraints_json))
        })
        .collect::<Result<_, _>>()?;
    let before = saved_unknown.map(|unknown| PolicyView {
        unknown,
        rules: &saved,
    });
    let after = PolicyView {
        unknown: fallback,
        rules: &planned,
    };
    let names = tools.iter().map(|tool| text(tool, "name"));
    // This runs on the User's own machine, so it may take longer than the server allows.
    let limits = Limits {
        work: 100_000_000,
        response_bytes: 256 * 1024 * 1024,
    };
    let diff = compare_policies(kind, before, after, names, limits).map_err(|e| e.to_string())?;

    let mut warnings = Vec::new();
    for rule in input.overrides {
        warn_about_override(rule, &diff, &mut warnings);
    }
    if fallback == UnknownToolAction::Ask {
        warnings.push(if kind == ServiceKind::HttpUpstream {
            "unknown_tool_action is ask, but HTTP Services have no approvals: such calls are \
             refused"
                .into()
        } else {
            "unknown_tool_action is ask: tools without a rule, including ones the upstream adds \
             later, can be requested"
                .into()
        });
    }
    for entry in &diff.rules {
        let allows = entry.rule.effect == PolicyEffect::Allow && entry.rule.pattern;
        if kind == ServiceKind::McpRemote && allows && entry.change != RuleChange::Removed {
            warnings.push(format!(
                "{} also allows matching tools the upstream adds later",
                describe(&entry.rule)
            ));
        }
    }
    let restore = input
        .existing
        .is_some_and(|grant| !grant["revoked_at"].is_null());
    if restore {
        warnings.push("this Grant is revoked; saving restores it".into());
    }
    if input
        .existing
        .is_some_and(|grant| grant["status"] == "expired")
    {
        warnings.push("this Grant has expired; saving does not make it active".into());
    }
    let service_revision = text(source, "service_revision").to_owned();
    let digest = grant_plan_digest(&json!([
        input.agent_id,
        input.service["id"],
        service_revision,
        input.existing.map(|grant| &grant["grant_revision"]),
        fallback.as_str(),
        restore,
        input.new_only,
        rules,
    ]));
    Ok(Plan {
        rules,
        unknown,
        restore,
        service_revision,
        digest,
        warnings,
        diff,
        replaces: input.existing.is_some(),
        info: tools
            .iter()
            .map(|tool| (text(tool, "name").to_owned(), tool.clone()))
            .collect(),
    })
}

/// `--rule 'get_*=allow'` next to a tool literally named `get_*` could mean either.
fn refuse_ambiguous_overrides(overrides: &[Value], tools: &[Value]) -> Result<(), String> {
    for rule in overrides {
        let capability = text(rule, "capability");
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
    Ok(())
}

fn draft(
    input: &PlanInput<'_>,
    kind: ServiceKind,
    tools: &[Value],
    saved: &[PolicyRule],
) -> Result<Vec<Value>, String> {
    let mut rules: Vec<Value> = Vec::new();
    if input.new_only {
        if kind != ServiceKind::McpRemote {
            return Err(HTTP_NEW_ONLY.into());
        }
        for rule in saved {
            let mut kept = json!({
                "capability": rule.capability,
                "effect": rule.effect.as_str(),
                "priority": rule.priority,
            });
            if rule.approval_mode != ApprovalMode::Any {
                kept["approval_mode"] = json!(rule.approval_mode.as_str());
            }
            if rule.constraints_json != "{}" {
                kept["constraints_from"] = json!(rule.id);
            }
            rules.push(kept);
        }
    }
    if let Some(preset) = input.preset {
        let index = RuleIndex::new(saved);
        let suggested = rules.len();
        for tool in tools {
            let effect = &tool["effects"][preset];
            let covered = input.new_only && index.covers(text(tool, "name"));
            if effect.is_string() && !covered {
                rules.push(json!({ "capability": tool["capability"], "effect": effect }));
            }
        }
        // `http_upstream` presets are fixed patterns instead of tools.
        rules.extend(
            list(input.catalog.unwrap_or(&Value::Null), preset)
                .iter()
                .cloned(),
        );
        if rules.len() == suggested && !input.new_only {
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
                if let Some(obj) = only.as_object_mut() {
                    if let Some(mode) = rule.get("approval_mode") {
                        obj.insert("approval_mode".into(), mode.clone());
                    } else {
                        obj.remove("approval_mode");
                    }
                }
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
    Ok(rules)
}

/// An HTTP Service has paths rather than a list of tools, so nothing can say which of them no
/// rule covers, and `GET /**=allow` would override an existing `ask`.
pub const HTTP_NEW_ONLY: &str = "--new-only works only for mcp_remote Services, whose tools are \
     known. Review a full replacement instead: --preset read-only --dry-run";

/// Says so when a `--rule` does not do what it says for a tool, or matches nothing.
fn warn_about_override(rule: &Value, diff: &PolicyDiff, warnings: &mut Vec<String>) {
    let (capability, wanted) = (text(rule, "capability"), text(rule, "effect"));
    let shown = format!("{}={wanted}", printable_name(capability));
    let matching: Vec<_> = diff
        .tools
        .iter()
        .filter(|tool| !tool.after.refused && capability_matches(capability, &tool.name))
        .collect();
    if matching.is_empty() && !diff.tools.is_empty() && !is_reserved_tool_name(capability) {
        warnings.push(format!("--rule {shown} matches no discovered tool"));
    }
    let shadowed: Vec<_> = matching
        .iter()
        .filter(|tool| tool.after.effect.as_str() != wanted)
        .collect();
    if let Some(first) = shadowed.first()
        && let Some(winner) = first.after.decided_by
    {
        warnings.push(format!(
            "--rule {shown} has no effect on {} tool(s), e.g. {}: {} wins (Deny beats Allow beats \
             Ask, however specific)",
            shadowed.len(),
            printable_name(&first.name),
            describe(&diff.rules[winner].rule),
        ));
    }
}

impl Plan {
    /// Why a User has to accept this plan, empty if it only tightens or adds approvals.
    pub fn needs_acceptance(&self) -> Vec<&'static str> {
        let mut reasons = Vec::new();
        let new_allow = self.diff.rules.iter().any(|entry| {
            entry.change == RuleChange::Added
                && entry.loosens
                && entry.rule.effect == PolicyEffect::Allow
        });
        if new_allow
            || !self.diff.newly_allowed.is_empty()
            || !self.diff.possibly_newly_allowed.is_empty()
        {
            reasons.push("allows calls without approval that are not allowed now");
        }
        if self.with_change(RuleChange::Removed).next().is_some() {
            reasons.push("removes or changes existing rules");
        }
        if self.restore {
            reasons.push("restores a revoked Grant");
        }
        reasons
    }

    /// Machine-readable `--dry-run --json` output.
    pub fn to_json(&self) -> Value {
        let mut out = json!({
            "dry_run": true,
            "plan_digest": self.digest,
            "needs_acceptance": self.needs_acceptance(),
            "restores_revoked_grant": self.restore,
            "revokes_active_leases": self.revokes_leases(),
            "unknown_tool_action": self.diff.fallback_after.as_str(),
            "rules": self.rules,
            "warnings": self.warnings,
            "changes": self.diff,
        });
        for tool in out["changes"]["tools"].as_array_mut().into_iter().flatten() {
            let info = &self.info[tool["name"].as_str().unwrap_or_default()];
            for key in ["category", "source", "flags"] {
                tool[key] = info[key].clone();
            }
        }
        out
    }

    fn with_change(&self, change: RuleChange) -> impl Iterator<Item = &RuleRef> {
        let entries = self.diff.rules.iter();
        entries.filter(move |e| e.change == change).map(|e| &e.rule)
    }

    /// Whether saving writes anything to a Grant that already exists. Rules count as changed
    /// by the same measure the server uses, so even a new priority does.
    fn revokes_leases(&self) -> bool {
        let rules_change = self.diff.rules.iter().any(|e| e.change != RuleChange::Kept);
        self.replaces
            && (self.restore
                || rules_change
                || self.diff.fallback_before != Some(self.diff.fallback_after))
    }

    /// The checklist and everything that changes. Upstream-supplied names are escaped.
    pub fn render(&self, target: &str) -> String {
        let fallback = self.diff.fallback_after.as_str();
        let mut out = format!("{target}\nunknown_tool_action: ");
        match self.diff.fallback_before {
            Some(before) if before != self.diff.fallback_after => {
                out.push_str(&format!("{} -> {fallback}\n", before.as_str()));
            }
            _ => out.push_str(&format!("{fallback}\n")),
        }
        let mut section = |title: &str, lines: Vec<String>| {
            if !lines.is_empty() {
                out.push_str(&format!("\n{title} ({})\n", lines.len()));
                for line in lines {
                    out.push_str(&format!("  {line}\n"));
                }
            }
        };
        let guessed = |name: &str| {
            let info = &self.info[name];
            info["category"] == "destructive" && info["source"] == "heuristic"
        };
        let fixed = |access: &ToolAccess, effect| {
            access.covered && access.conditional_count == 0 && access.effect == effect
        };
        type Pick<'a> = &'a dyn Fn(&str, &ToolAccess) -> bool;
        let groups: [(&str, Pick<'_>); 7] = [
            ("ALLOW", &|_, a| fixed(a, PolicyEffect::Allow)),
            ("ASK", &|_, a| fixed(a, PolicyEffect::Ask)),
            ("DENY", &|name, a| {
                fixed(a, PolicyEffect::Deny) && !guessed(name)
            }),
            // The preset hid these because of their name alone, so they need the closest look.
            (
                "DENY, judged destructive by name only: please review",
                &|name, a| fixed(a, PolicyEffect::Deny) && guessed(name),
            ),
            ("DEPENDS ON THE ARGUMENTS", &|_, a| a.conditional_count > 0),
            ("NO RULE, follows unknown_tool_action", &|_, a| {
                !a.covered && !a.refused
            }),
            ("NEVER CALLED, reserved name", &|_, a| a.refused),
        ];
        for (title, pick) in groups {
            let lines = self
                .diff
                .tools
                .iter()
                .filter(|tool| pick(&tool.name, &tool.after))
                .map(|tool| self.tool_line(&tool.name, &tool.after))
                .collect();
            section(title, lines);
        }
        if self.replaces {
            let changed = self.diff.tools.iter().filter(|t| t.change != Change::Same);
            let changed = changed.filter_map(|tool| {
                let (from, to) = (outcomes(tool.before.as_ref()?), outcomes(&tool.after));
                let name = printable_name(&tool.name);
                // Only the conditions moved, so the outcomes read the same.
                let note = match tool.change {
                    _ if from != to => "",
                    Change::Tighter => ", for fewer calls",
                    _ => ", for different arguments",
                };
                Some(format!("{name}: {from} -> {to}{note}"))
            });
            section("EFFECTIVE CHANGES", changed.collect());
        }
        section(
            "RULES ADDED",
            self.with_change(RuleChange::Added).map(describe).collect(),
        );
        section(
            "RULES REMOVED",
            self.with_change(RuleChange::Removed)
                .map(describe)
                .collect(),
        );
        let kept = self.with_change(RuleChange::Kept);
        section(
            "PATTERNS KEPT",
            kept.filter(|rule| rule.pattern).map(describe).collect(),
        );
        section("WARNINGS", self.warnings.clone());
        if self.revokes_leases() {
            out.push_str("\nSaving revokes every active Lease on this Grant.\n");
        }
        out.push_str(&format!("\nPlan digest: {}", self.digest));
        out
    }

    fn tool_line(&self, name: &str, access: &ToolAccess) -> String {
        let info = &self.info[name];
        let mut notes: Vec<String> = [text(info, "category"), text(info, "source")]
            .into_iter()
            .chain(list(info, "flags").iter().filter_map(Value::as_str))
            .filter(|note| !note.is_empty())
            .map(str::to_owned)
            .collect();
        if access.conditional_count > 0 {
            notes.insert(0, outcomes(access));
        }
        let name = printable_name(name);
        if notes.is_empty() {
            name
        } else {
            format!("{name}  [{}]", notes.join(", "))
        }
    }
}

/// `allow`, or for example `deny, or allow for some arguments`.
fn outcomes(access: &ToolAccess) -> String {
    let others: Vec<_> = access
        .possible
        .iter()
        .filter(|effect| **effect != access.effect)
        .map(|effect| effect.as_str())
        .collect();
    if others.is_empty() {
        access.effect.as_str().to_owned()
    } else {
        format!(
            "{}, or {} for some arguments",
            access.effect.as_str(),
            others.join(" or ")
        )
    }
}

/// Asks on a terminal. Anything but an explicit yes, including end of input, declines.
pub fn ask_to_apply(input: &mut impl BufRead, output: &mut impl Write) -> std::io::Result<bool> {
    write!(output, "Apply this plan? [y/N] ")?;
    output.flush()?;
    let mut answer = String::new();
    input.read_line(&mut answer)?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service(kind: &str) -> Value {
        let tool = |name: &str, capability: &str, ask: Value| {
            json!({"name": name, "capability": capability, "effects": {"read_ask": ask},
                   "category": "read", "source": "annotation", "flags": []})
        };
        json!({"id": "svc", "service_kind": kind, "service_revision": "s1", "tools": [
            tool("get_a", "get_a", json!("allow")),
            tool("send", "send", json!("ask")),
            tool("*", "\\*", json!("ask")),
            tool("bad\u{1b}[2K ", "bad\u{1b}[2K ", Value::Null),
        ]})
    }

    fn saved(id: &str, capability: &str, effect: &str, constraints: &str) -> Value {
        json!({"id": id, "capability": capability, "effect": effect, "priority": 7,
               "constraints_json": constraints})
    }

    fn grant(rules: Value) -> Value {
        json!({"grant_revision": "g1", "status": "active", "revoked_at": null,
               "unknown_tool_action": "ask", "rules": rules})
    }

    fn existing() -> Value {
        grant(json!([
            saved("r1", "get_*", "ask", "{}"),
            saved(
                "r2",
                "pay",
                "deny",
                r#"{"arg_equals":{"n":9007199254740993}}"#
            ),
        ]))
    }

    fn rule(capability: &str, effect: &str) -> Value {
        json!({"capability": capability, "effect": effect})
    }

    fn run_on(
        service: &Value,
        new_only: bool,
        existing: Option<&Value>,
        overrides: &[Value],
    ) -> Result<Plan, String> {
        plan(&PlanInput {
            agent_id: "agent",
            service,
            preset: Some("read_ask"),
            new_only,
            catalog: Some(service),
            existing,
            overrides,
            unknown: None,
        })
    }

    fn run(new_only: bool, existing: Option<&Value>, overrides: &[Value]) -> Result<Plan, String> {
        run_on(&service("mcp_remote"), new_only, existing, overrides)
    }

    #[test]
    fn new_only_keeps_every_rule_and_fills_only_uncovered_tools() {
        let grant = existing();
        let plan = run(true, Some(&grant), &[]).unwrap();
        assert_eq!(
            plan.rules,
            [
                json!({"capability": "get_*", "effect": "ask", "priority": 7}),
                json!({"capability": "pay", "effect": "deny", "priority": 7,
                       "constraints_from": "r2"}),
                rule("send", "ask"),
                rule("\\*", "ask"),
            ]
        );
        assert_eq!(plan.unknown, None, "the current fallback is kept");
        // `get_a` was not loosened to Allow under the User's own ask pattern.
        assert!(plan.diff.newly_allowed.is_empty());
        assert_eq!(plan.needs_acceptance(), [""; 0]);
        assert!(plan.warnings[0].contains("unknown_tool_action is ask"));
    }

    #[test]
    fn new_only_is_refused_for_http_whatever_the_existing_ask_covers() {
        let http = service("http_upstream");
        for pattern in ["GET /private/**", "GET /**", "**"] {
            let grant = grant(json!([saved("r1", pattern, "ask", "{}")]));
            let error = run_on(&http, true, Some(&grant), &[]).unwrap_err();
            assert!(error.contains("full replacement"), "{error}");
        }
    }

    #[test]
    fn replacing_shows_what_is_lost_and_what_becomes_autonomous() {
        let grant = existing();
        let plan = run(false, Some(&grant), &[rule("send", "deny")]).unwrap();
        assert_eq!(plan.unknown.as_deref(), Some("deny"));
        assert_eq!(plan.rules[1], rule("send", "deny"), "replaced in place");
        assert_eq!(plan.needs_acceptance().len(), 2);
        let rendered = plan.render("bot -> v/s");
        for expected in [
            "unknown_tool_action: ask -> deny",
            "EFFECTIVE CHANGES",
            "get_a: ask -> allow",
            "RULES REMOVED (2)",
            "pay=deny (with constraints) (priority 7)",
            "revokes every active Lease",
            "bad\\u{1b}[2K ",
            &plan.digest,
        ] {
            assert!(rendered.contains(expected), "{expected}: {rendered}");
        }
        assert!(!rendered.contains('\u{1b}'));
    }

    #[test]
    fn conditional_rules_are_not_shown_as_missing_or_unconditional() {
        let only_three = r#"{"arg_equals":{"id":3}}"#;
        let grant = grant(json!([
            saved("r1", "get_a", "allow", only_three),
            saved("r2", "send", "allow", "{}"),
            saved("r3", "send", "deny", only_three),
        ]));
        let rendered = run(true, Some(&grant), &[]).unwrap().render("t");
        assert!(
            rendered.contains("DEPENDS ON THE ARGUMENTS (2)"),
            "{rendered}"
        );
        assert!(
            rendered.contains("get_a  [ask, or allow for some arguments"),
            "{rendered}"
        );
        assert!(
            rendered.contains("send  [allow, or deny for some arguments"),
            "{rendered}"
        );
        assert!(!rendered.contains("\nALLOW"), "{rendered}");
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

    #[test]
    fn a_new_priority_alone_is_a_change_the_server_saves() {
        // `saved` rules have priority 7; a `--rule` gets the default.
        let same = grant(json!([saved("r1", "send", "allow", "{}")]));
        let service = service("mcp_remote");
        let manual = |existing: &Value| {
            plan(&PlanInput {
                agent_id: "agent",
                service: &service,
                preset: None,
                new_only: false,
                catalog: Some(&service),
                existing: Some(existing),
                overrides: &[rule("send", "allow")],
                unknown: Some("ask"),
            })
            .unwrap()
        };
        let reprioritized = manual(&same);
        assert!(!reprioritized.diff.loosens);
        assert_eq!(reprioritized.to_json()["revokes_active_leases"], true);
        assert_eq!(
            reprioritized.needs_acceptance(),
            ["removes or changes existing rules"]
        );
        let rendered = reprioritized.render("t");
        assert!(
            rendered.contains("RULES REMOVED (1)\n  send=allow (priority 7)"),
            "{rendered}"
        );
        assert!(
            rendered.contains("revokes every active Lease"),
            "{rendered}"
        );

        let mut unchanged = same;
        unchanged["rules"][0]["priority"] = json!(100);
        let plan = manual(&unchanged);
        assert_eq!(plan.to_json()["revokes_active_leases"], false);
        assert!(!plan.render("t").contains("Lease"));
    }

    #[test]
    fn the_digest_changes_with_anything_that_was_reviewed() {
        let digest = |service: &Value, grant: &Value, overrides: &[Value]| {
            run_on(service, false, Some(grant), overrides)
                .unwrap()
                .digest
        };
        let (svc, base) = (service("mcp_remote"), existing());
        let reviewed = digest(&svc, &base, &[]);
        assert_eq!(digest(&svc, &base, &[]), reviewed);
        let mut other_service = svc.clone();
        other_service["service_revision"] = json!("s2");
        let mut other_grant = base.clone();
        other_grant["grant_revision"] = json!("g2");
        let mut revoked = base.clone();
        revoked["revoked_at"] = json!(1);
        for changed in [
            digest(&other_service, &base, &[]),
            digest(&svc, &other_grant, &[]),
            digest(&svc, &revoked, &[]),
            digest(&svc, &base, &[rule("send", "deny")]),
            run(false, None, &[]).unwrap().digest,
        ] {
            assert_ne!(changed, reviewed);
        }
        let restoring = run(false, Some(&revoked), &[]).unwrap();
        assert!(restoring.restore && restoring.needs_acceptance().len() == 3);
        assert!(restoring.render("t").contains("saving restores it"));
    }

    #[test]
    fn only_an_explicit_yes_applies_a_plan() {
        for (answer, expected) in [
            ("y\n", true),
            ("yes\n", true),
            ("\n", false),
            ("n\n", false),
            ("", false),
        ] {
            let mut prompt = Vec::new();
            assert_eq!(
                ask_to_apply(&mut answer.as_bytes(), &mut prompt).unwrap(),
                expected
            );
            assert!(String::from_utf8(prompt).unwrap().contains("[y/N]"));
        }
    }
}
