//! What a rule set permits, tool by tool, and how one rule set differs from another. Used to
//! review a policy before saving it. Calls are decided by [`crate::evaluate_policy`]; the
//! tests hold the two to the same answers.

use std::collections::HashMap;

use mast_core::{Grant, GrantStatus, PolicyEffect, PolicyRule, ServiceKind, UnknownToolAction};
use serde::Serialize;

use crate::evaluator::{
    constraints_match, escape_capability, escaped_literal, is_glob, is_unconditional, precedence,
    rule_covers,
};
use crate::presets::is_reserved_tool_name;

/// A Policy Rule as shown to a User.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleRef {
    pub capability: String,
    pub effect: PolicyEffect,
    /// Whether the rule applies only to some arguments.
    pub conditional: bool,
}

impl From<&PolicyRule> for RuleRef {
    fn from(rule: &PolicyRule) -> Self {
        Self {
            capability: rule.capability.clone(),
            effect: rule.effect,
            conditional: !is_unconditional(rule),
        }
    }
}

/// What a rule set does with one tool. Coverage and effect are separate questions: a covered
/// tool may still fall through to `unknown_tool_action` for some arguments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ToolAccess {
    /// Whether any rule addresses the tool, whatever its constraints.
    pub covered: bool,
    /// The outcome when no conditional rule matches the arguments.
    pub effect: PolicyEffect,
    /// The unconditional rule behind `effect`, or `None` if `unknown_tool_action` is.
    pub decided_by: Option<RuleRef>,
    /// Conditional rules that change the outcome for the arguments they match.
    pub conditional: Vec<RuleRef>,
    /// Every outcome some call may get, least permissive first.
    pub possible: Vec<PolicyEffect>,
    /// The outcome of a call without arguments, as an example.
    pub empty_args_effect: PolicyEffect,
    /// MAST never calls the tool, because its name belongs to prompts or resources.
    pub refused: bool,
}

impl ToolAccess {
    fn refused() -> Self {
        Self {
            covered: false,
            effect: PolicyEffect::Deny,
            decided_by: None,
            conditional: Vec::new(),
            possible: vec![PolicyEffect::Deny],
            empty_args_effect: PolicyEffect::Deny,
            refused: true,
        }
    }

    pub fn may_allow(&self) -> bool {
        self.possible.contains(&PolicyEffect::Allow)
    }

    fn bounds(&self) -> (u8, u8, u8) {
        let rank = |effect: Option<&PolicyEffect>| effect.map_or(0, |e| e.permissiveness());
        (
            rank(self.possible.first()),
            self.effect.permissiveness(),
            rank(self.possible.last()),
        )
    }
}

/// Rules prepared for looking up many tools. Presets write one literal rule per tool, so those
/// are indexed and only patterns are scanned.
pub struct PolicyIndex<'a> {
    unknown: UnknownToolAction,
    literals: HashMap<String, Vec<&'a PolicyRule>>,
    globs: Vec<&'a PolicyRule>,
    /// Escaped Denies, which also cover their own spelling.
    escaped_denies: Vec<&'a PolicyRule>,
}

impl<'a> PolicyIndex<'a> {
    pub fn new(unknown: UnknownToolAction, rules: &'a [PolicyRule]) -> Self {
        let mut literals: HashMap<_, Vec<_>> = HashMap::new();
        let (mut globs, mut escaped_denies) = (Vec::new(), Vec::new());
        for rule in rules {
            match escaped_literal(&rule.capability) {
                Some(literal)
                    if literal == rule.capability || rule.effect != PolicyEffect::Deny =>
                {
                    literals.entry(literal).or_default().push(rule);
                }
                Some(_) => escaped_denies.push(rule),
                None => globs.push(rule),
            }
        }
        Self {
            unknown,
            literals,
            globs,
            escaped_denies,
        }
    }

    fn covering(&self, tool: &str) -> Vec<&'a PolicyRule> {
        let literals = self.literals.get(tool).into_iter().flatten().copied();
        let globs = self.globs.iter().copied().filter(|rule| {
            rule.capability == tool || glob_match::glob_match(&rule.capability, tool)
        });
        let denies = self.escaped_denies.iter().copied();
        literals
            .chain(globs)
            .chain(denies.filter(|rule| rule_covers(rule, tool)))
            .collect()
    }

    /// Describes `tool` on a Grant with these rules, as if the Grant were active.
    pub fn access(&self, tool: &str) -> ToolAccess {
        if is_reserved_tool_name(tool) {
            return ToolAccess::refused();
        }
        self.capability_access(tool)
    }

    /// Like [`Self::access`] for any capability, including those of prompts and resources.
    pub fn capability_access(&self, capability: &str) -> ToolAccess {
        let covering = self.covering(capability);
        let fallback = match self.unknown {
            UnknownToolAction::Deny => PolicyEffect::Deny,
            UnknownToolAction::Ask => PolicyEffect::Ask,
        };
        let winner = covering
            .iter()
            .copied()
            .filter(|rule| is_unconditional(rule))
            .min_by_key(|rule| precedence(rule));
        let effect = winner.map_or(fallback, |rule| rule.effect);
        // Only a rule of a stronger effect than the unconditional winner can change anything.
        let mut conditional: Vec<_> = covering
            .iter()
            .copied()
            .filter(|rule| !is_unconditional(rule) && !never_matches(rule))
            .filter(|rule| winner.is_none_or(|w| precedence(rule).0 < precedence(w).0))
            .collect();
        conditional.sort_by_key(|rule| precedence(rule));
        let empty_args_effect = conditional
            .iter()
            .find(|rule| constraints_match(&rule.constraints_json, &serde_json::json!({})))
            .map_or(effect, |rule| rule.effect);
        let mut possible: Vec<_> = conditional
            .iter()
            .map(|rule| rule.effect)
            .chain([effect])
            .collect();
        possible.sort_by_key(|effect| effect.permissiveness());
        possible.dedup();
        ToolAccess {
            covered: !covering.is_empty(),
            effect,
            decided_by: winner.map(RuleRef::from),
            conditional: conditional.into_iter().map(RuleRef::from).collect(),
            possible,
            empty_args_effect,
            refused: false,
        }
    }
}

/// An Allow or Ask whose constraints cannot be read.
fn never_matches(rule: &PolicyRule) -> bool {
    crate::validate_constraints_json(&rule.constraints_json).is_err()
}

/// Settings and rules under comparison.
#[derive(Clone, Copy)]
pub struct PolicyView<'a> {
    pub unknown: UnknownToolAction,
    pub rules: &'a [PolicyRule],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Same,
    Looser,
    Tighter,
    /// Different conditions with the same range of outcomes.
    Changed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ToolChange {
    pub name: String,
    /// The Policy Rule capability matching only this tool.
    pub capability: String,
    /// `None` when there was no Grant, so every call was refused.
    pub before: Option<ToolAccess>,
    pub after: ToolAccess,
    pub change: Change,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleChange {
    #[serde(flatten)]
    pub rule: RuleRef,
    pub added: bool,
    /// May permit something the old policy did not. Conservative for patterns, which also
    /// reach prompts, resources, HTTP paths and tools the upstream adds later.
    pub loosens: bool,
}

/// How a policy differs from the one it replaces.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PolicyDiff {
    pub tools: Vec<ToolChange>,
    pub rules: Vec<RuleChange>,
    /// Patterns kept from the old policy, which still apply beside the new rules.
    pub retained_patterns: Vec<RuleRef>,
    pub fallback_before: Option<UnknownToolAction>,
    pub fallback_after: UnknownToolAction,
    /// Tools some call of which now needs no approval.
    pub newly_allowed: Vec<String>,
    /// Whether anything above permits more than before. Saving needs explicit confirmation.
    pub loosens: bool,
}

/// Compares what two policies do on a Service offering `tools`.
pub fn compare_policies<'a>(
    kind: ServiceKind,
    before: Option<PolicyView<'_>>,
    after: PolicyView<'_>,
    tools: impl IntoIterator<Item = &'a str>,
) -> PolicyDiff {
    let old = before.map(|view| PolicyIndex::new(view.unknown, view.rules));
    let new = PolicyIndex::new(after.unknown, after.rules);
    let tools: Vec<_> = tools
        .into_iter()
        .map(|name| {
            let before = old.as_ref().map(|index| index.access(name));
            let after = new.access(name);
            ToolChange {
                name: name.to_owned(),
                capability: escape_capability(name),
                change: classify_change(before.as_ref(), &after),
                before,
                after,
            }
        })
        .collect();

    let old_rules = before.map_or(&[][..], |view| view.rules);
    let content = |rule: &PolicyRule| {
        let constraints = serde_json::from_str::<serde_json::Value>(&rule.constraints_json)
            .map_or_else(|_| rule.constraints_json.clone(), |v| v.to_string());
        (rule.capability.clone(), rule.effect.as_str(), constraints)
    };
    let mut remaining: HashMap<_, usize> = HashMap::new();
    for rule in old_rules {
        *remaining.entry(content(rule)).or_default() += 1;
    }
    let mut added = Vec::new();
    let mut retained_patterns = Vec::new();
    for rule in after.rules {
        match remaining.get_mut(&content(rule)) {
            Some(count) if *count > 0 => {
                *count -= 1;
                if is_glob(&rule.capability) {
                    retained_patterns.push(RuleRef::from(rule));
                }
            }
            _ => added.push(rule),
        }
    }
    let mut removed = Vec::new();
    for rule in old_rules {
        if let Some(count) = remaining.get_mut(&content(rule))
            && *count > 0
        {
            *count -= 1;
            removed.push(rule);
        }
    }
    // Ask is a refusal on HTTP Services, which have no approvals.
    let ask_permits = kind != ServiceKind::HttpUpstream;
    let loosens = |rule: &PolicyRule, added: bool| {
        if let Some(literal) = escaped_literal(&rule.capability)
            && is_unconditional(rule)
        {
            // Names one capability, so the exact answer is cheap.
            let before = old.as_ref().map(|index| index.capability_access(&literal));
            let after = new.capability_access(&literal);
            return is_looser(before.as_ref(), &after) && (ask_permits || after.may_allow());
        }
        match (added, rule.effect) {
            (true, PolicyEffect::Allow) | (false, PolicyEffect::Deny) => true,
            (true, PolicyEffect::Ask) => {
                ask_permits && before.is_none_or(|view| view.unknown == UnknownToolAction::Deny)
            }
            (true, PolicyEffect::Deny) | (false, _) => false,
        }
    };
    let mut rules: Vec<_> = removed
        .into_iter()
        .map(|rule| (rule, false))
        .chain(added.into_iter().map(|rule| (rule, true)))
        .map(|(rule, added)| RuleChange {
            rule: RuleRef::from(rule),
            added,
            loosens: loosens(rule, added),
        })
        .collect();
    rules.sort_by_key(|change| !change.loosens);

    let fallback_before = before.map(|view| view.unknown);
    let fallback_loosens = ask_permits
        && after.unknown == UnknownToolAction::Ask
        && fallback_before != Some(UnknownToolAction::Ask);
    let newly_allowed = tools
        .iter()
        .filter(|tool| {
            tool.after.may_allow() && !tool.before.as_ref().is_some_and(ToolAccess::may_allow)
        })
        .map(|tool| tool.name.clone())
        .collect();
    PolicyDiff {
        loosens: fallback_loosens
            || rules.iter().any(|rule| rule.loosens)
            || tools.iter().any(|tool| tool.change == Change::Looser),
        tools,
        rules,
        retained_patterns,
        fallback_before,
        fallback_after: after.unknown,
        newly_allowed,
    }
}

fn is_looser(before: Option<&ToolAccess>, after: &ToolAccess) -> bool {
    let (old, new) = (before.map_or((0, 0, 0), ToolAccess::bounds), after.bounds());
    new.0 > old.0 || new.1 > old.1 || new.2 > old.2
}

fn classify_change(before: Option<&ToolAccess>, after: &ToolAccess) -> Change {
    if is_looser(before, after) {
        return Change::Looser;
    }
    let old = before.map_or((0, 0, 0), ToolAccess::bounds);
    if after.bounds() != old {
        Change::Tighter
    } else if before.is_some_and(|b| b.conditional != after.conditional) {
        Change::Changed
    } else {
        Change::Same
    }
}

/// The tools no Policy Rule on the Grant addresses, so `unknown_tool_action` decides them. A
/// rule with constraints counts, because a User wrote it for that tool. Nothing is uncovered
/// on a revoked or expired Grant, where no rule applies anyway.
pub fn uncovered_tools<'a>(
    grant: &Grant,
    rules: &[PolicyRule],
    tools: impl IntoIterator<Item = &'a str>,
    now_ms: i64,
) -> Vec<&'a str> {
    if grant.status(now_ms) != GrantStatus::Active {
        return Vec::new();
    }
    let index = PolicyIndex::new(grant.unknown_tool_action, rules);
    tools
        .into_iter()
        .filter(|tool| index.covering(tool).is_empty())
        .collect()
}
