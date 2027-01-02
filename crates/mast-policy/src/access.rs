//! What a rule set permits, tool by tool, and how one rule set differs from another. Used to
//! review a policy before saving it. Calls are decided by [`crate::evaluate_policy`]; the
//! tests hold the two to the same answers.
//!
//! Constraints are parsed once per rule, results refer to one shared rule table, and both the
//! work and the size of the result are limited, because any Vault member may ask for one.

use std::collections::HashMap;

use mast_core::capability_pattern::escaped_literal;
use mast_core::{
    ApprovalMode, Grant, GrantStatus, PolicyEffect, PolicyRule, ServiceKind, UnknownToolAction,
};
use serde::Serialize;

use crate::evaluator::{Constraints, escape_capability, is_glob, precedence, rule_covers};
use crate::predicate::Predicate;
use crate::presets::is_reserved_tool_name;

/// Conditional rules named per tool. `conditional_count` has the full number.
const MAX_CONDITIONAL_SHOWN: usize = 3;

/// How much one evaluation may cost.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Pattern matches and condition comparisons.
    pub work: usize,
    /// Upper estimate of the result as JSON.
    pub response_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            work: 2_000_000,
            response_bytes: 8 * 1024 * 1024,
        }
    }
}

/// Nothing was evaluated, or not to the end, because it would exceed the [`Limits`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooExpensive;

impl std::fmt::Display for TooExpensive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "this policy and tool catalog are too large to evaluate together; use fewer patterns \
             or conditional rules",
        )
    }
}

impl std::error::Error for TooExpensive {}

impl Limits {
    fn spend(&mut self, work: usize) -> Result<(), TooExpensive> {
        self.work = self.work.checked_sub(work).ok_or(TooExpensive)?;
        Ok(())
    }

    /// Reserves room in the result. Call it before building what it is for.
    pub fn reserve(&mut self, bytes: usize) -> Result<(), TooExpensive> {
        self.response_bytes = self.response_bytes.checked_sub(bytes).ok_or(TooExpensive)?;
        Ok(())
    }
}

/// Length of `text` as a JSON string, at most.
pub fn json_text_len(text: &str) -> usize {
    2 + text
        .bytes()
        .map(|b| match b {
            b'"' | b'\\' => 2,
            0..0x20 => 6,
            _ => 1,
        })
        .sum::<usize>()
}

fn is_default_approval_mode(mode: &ApprovalMode) -> bool {
    *mode == ApprovalMode::Any
}

/// A Policy Rule as shown to a User. Constraint values are left out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleRef {
    pub capability: String,
    pub effect: PolicyEffect,
    #[serde(default, skip_serializing_if = "is_default_approval_mode")]
    pub approval_mode: ApprovalMode,
    pub priority: i64,
    /// Whether the rule applies only to some arguments.
    pub conditional: bool,
    /// Whether the capability can match more than one name.
    pub pattern: bool,
}

impl RuleRef {
    const JSON_LEN: usize = 200;
}

/// What a rule set does with one tool. Coverage and effect are separate questions: a covered
/// tool may still fall through to `unknown_tool_action` for some arguments. Rules are given as
/// positions in the rule table that comes with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ToolAccess {
    /// Whether any rule addresses the tool, whatever its constraints.
    pub covered: bool,
    /// The outcome when no conditional rule matches the arguments.
    pub effect: PolicyEffect,
    /// The unconditional rule behind `effect`, or `None` if `unknown_tool_action` is.
    pub decided_by: Option<usize>,
    /// The first few conditional rules that change the outcome for the arguments they match.
    /// Those that a stronger rule always overrides are left out.
    pub conditional: Vec<usize>,
    pub conditional_count: usize,
    /// Every outcome some call may get, least permissive first. An upper bound: several
    /// conditions together may rule one out.
    pub possible: Vec<PolicyEffect>,
    /// The outcome of a call without arguments, as an example.
    pub empty_args_effect: PolicyEffect,
    /// MAST never calls the tool, because its name belongs to prompts or resources.
    pub refused: bool,
}

impl ToolAccess {
    const JSON_LEN: usize = 260;

    fn refused() -> Self {
        Self {
            covered: false,
            effect: PolicyEffect::Deny,
            decided_by: None,
            conditional: Vec::new(),
            conditional_count: 0,
            possible: vec![PolicyEffect::Deny],
            empty_args_effect: PolicyEffect::Deny,
            refused: true,
        }
    }
}

/// Finds the rules covering a capability. Presets write one literal rule per tool, so those
/// (including both spellings of an escaped Deny) are indexed and only patterns are scanned.
pub struct RuleIndex<'a> {
    rules: &'a [PolicyRule],
    literals: HashMap<String, Vec<usize>>,
    globs: Vec<usize>,
}

impl<'a> RuleIndex<'a> {
    pub fn new(rules: &'a [PolicyRule]) -> Self {
        let mut index = Self {
            rules,
            literals: HashMap::new(),
            globs: Vec::new(),
        };
        for (i, rule) in rules.iter().enumerate() {
            match exact_capabilities(rule) {
                Some(capabilities) => {
                    for capability in capabilities {
                        index.literals.entry(capability).or_default().push(i);
                    }
                }
                None => index.globs.push(i),
            }
        }
        index
    }

    fn covering(&self, capability: &str) -> impl Iterator<Item = usize> {
        let literals = self.literals.get(capability).into_iter().flatten().copied();
        let globs = self.globs.iter().copied().filter(move |i| {
            let pattern = &self.rules[*i].capability;
            pattern == capability || glob_match::glob_match(pattern, capability)
        });
        literals.chain(globs)
    }

    /// Whether any rule addresses `capability`, whatever its constraints.
    pub fn covers(&self, capability: &str) -> bool {
        self.covering(capability).next().is_some()
    }

    /// Work of one lookup.
    fn cost(&self) -> usize {
        1 + self.globs.len()
    }
}

/// Position of an interned [`Predicate`]. Equal conditions share one.
type PredicateId = usize;
/// Accepts all arguments.
const ALWAYS: PredicateId = 0;

/// When a rule applies.
#[derive(Clone, Copy)]
enum When {
    Always,
    Never,
    If(PredicateId),
}

struct Compiled {
    when: When,
    matches_empty_args: bool,
}

/// Conditions of all rules under evaluation, and what is known about how they relate.
struct Conditions {
    predicates: Vec<Predicate>,
    ids: HashMap<Predicate, PredicateId>,
    implied: HashMap<(PredicateId, PredicateId), bool>,
    limits: Limits,
}

impl Conditions {
    fn new(limits: Limits) -> Self {
        Self {
            predicates: vec![Predicate::default()],
            ids: HashMap::from([(Predicate::default(), ALWAYS)]),
            implied: HashMap::new(),
            limits,
        }
    }

    fn compile(&mut self, rule: &PolicyRule) -> Compiled {
        let Ok(constraints) = Constraints::parse(&rule.constraints_json) else {
            // A malformed Deny always blocks; any other malformed rule never matches.
            let blocks = rule.effect == PolicyEffect::Deny;
            return Compiled {
                when: if blocks { When::Always } else { When::Never },
                matches_empty_args: blocks,
            };
        };
        let when = match Predicate::new(&constraints) {
            _ if constraints.is_empty() => When::Always,
            None => When::Never,
            Some(predicate) => When::If(self.intern(predicate)),
        };
        Compiled {
            when,
            matches_empty_args: constraints.matches(&serde_json::json!({})),
        }
    }

    fn intern(&mut self, predicate: Predicate) -> PredicateId {
        *self.ids.entry(predicate).or_insert_with_key(|predicate| {
            self.predicates.push(predicate.clone());
            self.predicates.len() - 1
        })
    }

    fn implies(&mut self, a: PredicateId, b: PredicateId) -> Result<bool, TooExpensive> {
        if a == b || b == ALWAYS {
            return Ok(true);
        }
        self.limits.spend(1)?;
        if let Some(known) = self.implied.get(&(a, b)) {
            return Ok(*known);
        }
        self.limits
            .spend(self.predicates[a].size() + self.predicates[b].size())?;
        let implies = self.predicates[a].implies(&self.predicates[b]);
        self.implied.insert((a, b), implies);
        Ok(implies)
    }

    fn implies_any(&mut self, a: PredicateId, any: &[PredicateId]) -> Result<bool, TooExpensive> {
        for b in any {
            if self.implies(a, *b)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// What a rule set does with one capability, reduced to the conditions that matter.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Outcome {
    effect: PolicyEffect,
    /// Sorted, without conditions that cannot change the outcome.
    conditions: Vec<(PolicyEffect, PredicateId)>,
}

impl Outcome {
    /// No Grant refuses everything.
    fn nothing() -> Self {
        Self {
            effect: PolicyEffect::Deny,
            conditions: Vec::new(),
        }
    }

    /// Conditions under which the outcome is at least `level`, unless a Deny also matches.
    fn admitting(&self, level: PolicyEffect) -> Vec<PredicateId> {
        let enough = |effect: PolicyEffect| effect.permissiveness() >= level.permissiveness();
        if enough(self.effect) {
            return vec![ALWAYS];
        }
        self.conditions
            .iter()
            .filter(|(effect, _)| enough(*effect))
            .map(|(_, id)| *id)
            .collect()
    }

    fn denying(&self) -> Vec<PredicateId> {
        self.conditions
            .iter()
            .filter(|(effect, _)| *effect == PolicyEffect::Deny)
            .map(|(_, id)| *id)
            .collect()
    }

    fn possible(&self) -> Vec<PolicyEffect> {
        let conditional = self.conditions.iter().map(|(effect, _)| *effect);
        let mut possible: Vec<_> = conditional.chain([self.effect]).collect();
        possible.sort_by_key(|effect| effect.permissiveness());
        possible.dedup();
        possible
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Verdict {
    No,
    /// Not ruled out.
    Maybe,
    Yes,
}

impl Conditions {
    /// Whether `after` gives some call at least `level` that `before` did not.
    fn admits(
        &mut self,
        before: &Outcome,
        after: &Outcome,
        level: PolicyEffect,
    ) -> Result<Verdict, TooExpensive> {
        let mut verdict = Verdict::No;
        let (old, new) = (before.admitting(level), after.admitting(level));
        let (old_denies, new_denies) = (before.denying(), after.denying());
        for id in new {
            if verdict == Verdict::Yes {
                break;
            }
            if self.implies_any(id, &new_denies)? {
                continue;
            }
            // Calls no earlier condition let through.
            if !self.implies_any(id, &old)? {
                self.limits.spend(new_denies.len() + old.len())?;
                let taken = new_denies.iter().chain(&old).map(|i| &self.predicates[*i]);
                let taken: Vec<_> = taken.collect();
                verdict = verdict.max(if self.predicates[id].escapes(&taken) {
                    Verdict::Yes
                } else {
                    Verdict::Maybe
                });
            }
            // Calls an earlier Deny stopped, if no Deny stops them now.
            for deny in &old_denies {
                let cost = self.predicates[id].size() + self.predicates[*deny].size();
                self.limits.spend(cost * (1 + new_denies.len()))?;
                let Some(both) = self.predicates[id].and(&self.predicates[*deny]) else {
                    continue;
                };
                let denies: Vec<_> = new_denies.iter().map(|i| &self.predicates[*i]).collect();
                if denies.iter().any(|deny| both.implies(deny)) {
                    continue;
                }
                verdict = verdict.max(if both.escapes(&denies) {
                    Verdict::Yes
                } else {
                    Verdict::Maybe
                });
            }
        }
        Ok(verdict)
    }
}

/// Settings and rules under comparison.
#[derive(Clone, Copy)]
pub struct PolicyView<'a> {
    pub unknown: UnknownToolAction,
    pub rules: &'a [PolicyRule],
}

/// One policy, ready to be asked about many capabilities.
struct Side<'a> {
    fallback: PolicyEffect,
    index: RuleIndex<'a>,
    compiled: Vec<Compiled>,
    /// Position of each rule in the shared rule table.
    table: Vec<usize>,
}

impl<'a> Side<'a> {
    fn new(view: PolicyView<'a>, table: Vec<usize>, conditions: &mut Conditions) -> Self {
        Self {
            fallback: match view.unknown {
                UnknownToolAction::Deny => PolicyEffect::Deny,
                UnknownToolAction::Ask => PolicyEffect::Ask,
            },
            index: RuleIndex::new(view.rules),
            compiled: view.rules.iter().map(|r| conditions.compile(r)).collect(),
            table,
        }
    }

    fn evaluate(
        &self,
        capability: &str,
        conditions: &mut Conditions,
    ) -> Result<(Outcome, ToolAccess), TooExpensive> {
        // Long names take longer to match.
        let cost = self.index.cost() * (1 + capability.len() / 256);
        conditions.limits.spend(cost)?;
        let mut covering: Vec<_> = self.index.covering(capability).collect();
        let rules = self.index.rules;
        covering.sort_by_key(|i| precedence(&rules[*i]));

        let always = |i: &&usize| matches!(self.compiled[**i].when, When::Always);
        let winner = covering.iter().find(always).copied();
        let effect = winner.map_or(self.fallback, |i| rules[i].effect);
        let empty_args_effect = covering
            .iter()
            .find(|i| self.compiled[**i].matches_empty_args)
            .map_or(self.fallback, |i| rules[*i].effect);

        // Strongest first, so whatever could override a rule has been looked at before it.
        let mut kept: Vec<(PolicyEffect, PredicateId, usize)> = Vec::new();
        for i in &covering {
            let When::If(id) = self.compiled[*i].when else {
                continue;
            };
            let strength = precedence(&rules[*i]).0;
            if winner.is_some_and(|w| strength >= precedence(&rules[w]).0) {
                break;
            }
            if winner.is_none()
                && rules[*i].effect == PolicyEffect::Ask
                && effect == PolicyEffect::Ask
            {
                break;
            }
            let ids: Vec<_> = kept.iter().map(|(_, id, _)| *id).collect();
            if !conditions.implies_any(id, &ids)? {
                kept.push((rules[*i].effect, id, *i));
            }
        }
        if effect == PolicyEffect::Deny && kept.iter().all(|(e, _, _)| *e == PolicyEffect::Deny) {
            // Exceptions to nothing.
            kept.clear();
        }
        let conditional = kept
            .iter()
            .take(MAX_CONDITIONAL_SHOWN)
            .map(|(_, _, i)| self.table[*i])
            .collect();
        let conditional_count = kept.len();
        let mut reduced: Vec<_> = kept.into_iter().map(|(e, id, _)| (e, id)).collect();
        reduced.sort_unstable_by_key(|(effect, id)| (effect.permissiveness(), *id));
        let outcome = Outcome {
            effect,
            conditions: reduced,
        };
        let access = ToolAccess {
            covered: !covering.is_empty(),
            effect,
            decided_by: winner.map(|i| self.table[i]),
            conditional,
            conditional_count,
            possible: outcome.possible(),
            empty_args_effect,
            refused: false,
        };
        Ok((outcome, access))
    }

    fn evaluate_tool(
        &self,
        name: &str,
        conditions: &mut Conditions,
    ) -> Result<(Outcome, ToolAccess), TooExpensive> {
        if is_reserved_tool_name(name) {
            return Ok((Outcome::nothing(), ToolAccess::refused()));
        }
        self.evaluate(name, conditions)
    }

    fn rule_ref(&self, i: usize, limits: &mut Limits) -> Result<RuleRef, TooExpensive> {
        let rule = &self.index.rules[i];
        limits.reserve(RuleRef::JSON_LEN + json_text_len(&rule.capability))?;
        Ok(RuleRef {
            capability: rule.capability.clone(),
            effect: rule.effect,
            approval_mode: rule.approval_mode,
            priority: rule.priority,
            conditional: !matches!(self.compiled[i].when, When::Always),
            pattern: is_glob(&rule.capability),
        })
    }
}

/// One policy's rule table and what it does with each tool, in order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PolicyAccess {
    pub rules: Vec<RuleRef>,
    pub tools: Vec<ToolAccess>,
}

impl PolicyAccess {
    /// Describes a policy as if its Grant were active. Uses up part of `limits`.
    pub fn describe<'a>(
        view: PolicyView<'_>,
        tools: impl IntoIterator<Item = &'a str>,
        limits: &mut Limits,
    ) -> Result<Self, TooExpensive> {
        let mut conditions = Conditions::new(*limits);
        let side = Side::new(view, (0..view.rules.len()).collect(), &mut conditions);
        let rules = (0..view.rules.len())
            .map(|i| side.rule_ref(i, &mut conditions.limits))
            .collect::<Result<_, _>>()?;
        let tools = tools
            .into_iter()
            .map(|name| {
                conditions.limits.reserve(ToolAccess::JSON_LEN)?;
                Ok(side.evaluate_tool(name, &mut conditions)?.1)
            })
            .collect::<Result<_, _>>()?;
        *limits = conditions.limits;
        Ok(Self { rules, tools })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Same,
    /// Some call gets more than before.
    Looser,
    /// No call gets more than before, and some may get less.
    Tighter,
    /// Conditions changed in a way that may give some call more. Treat it as looser.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleChange {
    Kept,
    Added,
    Removed,
}

/// A rule of either policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleEntry {
    #[serde(flatten)]
    pub rule: RuleRef,
    pub change: RuleChange,
    /// Adding or removing the rule may permit something the old policy did not. Conservative
    /// for patterns, which also reach prompts, resources, HTTP paths and tools the upstream
    /// adds later.
    pub loosens: bool,
}

/// How a policy differs from the one it replaces.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PolicyDiff {
    /// Every rule of either policy. Tools refer to them by position.
    pub rules: Vec<RuleEntry>,
    pub tools: Vec<ToolChange>,
    pub fallback_before: Option<UnknownToolAction>,
    pub fallback_after: UnknownToolAction,
    /// Tools some call of which needs no approval now and did before.
    pub newly_allowed: Vec<String>,
    /// Tools for which that could not be ruled out, because several conditions interact.
    pub possibly_newly_allowed: Vec<String>,
    /// Whether anything above may permit more than before. Saving needs explicit confirmation.
    pub loosens: bool,
}

/// The capabilities an exact rule addresses, or `None` for a pattern. An escaped Deny
/// addresses two: `prompt:\*` blocks both `prompt:*` and its own spelling.
fn exact_capabilities(rule: &PolicyRule) -> Option<Vec<String>> {
    let literal = escaped_literal(&rule.capability)?;
    let mut capabilities = vec![literal];
    if rule.effect == PolicyEffect::Deny && capabilities[0] != rule.capability {
        capabilities.push(rule.capability.clone());
    }
    Some(capabilities)
}

/// Permissiveness rank incorporating `ApprovalMode`:
/// `Deny (0) < Ask(OncePasskey) (1) < Ask(Once) (2) < Ask(Any) (3) < Allow (4)`.
fn rule_mode_rank(rule: &PolicyRule) -> u8 {
    match rule.effect {
        PolicyEffect::Deny => 0,
        PolicyEffect::Ask => match rule.approval_mode {
            ApprovalMode::OncePasskey => 1,
            ApprovalMode::Once => 2,
            ApprovalMode::Any => 3,
        },
        PolicyEffect::Allow => 4,
    }
}

fn fallback_mode_rank(unknown: UnknownToolAction) -> u8 {
    match unknown {
        UnknownToolAction::Deny => 0,
        UnknownToolAction::Ask => 3,
    }
}

/// Whether either side has a covering `Ask` rule with `approval_mode != ApprovalMode::Any`
/// (`once` or `once_passkey`). When false, `Conditions::admits` already captures every possible
/// difference because all `Ask` rules share `ApprovalMode::Any`.
fn has_strict_ask_mode(old: &Side<'_>, new: &Side<'_>, capability: &str) -> bool {
    old.index
        .covering(capability)
        .map(|i| &old.index.rules[i])
        .chain(new.index.covering(capability).map(|i| &new.index.rules[i]))
        .any(|r| r.effect == PolicyEffect::Ask && r.approval_mode != ApprovalMode::Any)
}

/// Inspects the `(unconditional_rank, conditional_rules)` of `side` for `capability` in
/// precedence order ahead of the first unconditional rule, ignoring unsatisfiable `When::Never` rules.
fn mode_profile<'a>(
    side: &'a Side<'a>,
    unknown: UnknownToolAction,
    capability: &str,
) -> (u8, Vec<(u8, &'a str)>) {
    let mut covering: Vec<_> = side.index.covering(capability).collect();
    covering.sort_by_key(|i| precedence(&side.index.rules[*i]));
    let mut unconditional_rank = fallback_mode_rank(unknown);
    let mut conditional = Vec::new();
    for i in covering {
        if matches!(side.compiled[i].when, When::Never) {
            continue;
        }
        let rule = &side.index.rules[i];
        let rank = rule_mode_rank(rule);
        if matches!(side.compiled[i].when, When::Always) {
            unconditional_rank = rank;
            break;
        }
        conditional.push((rank, rule.constraints_json.as_str()));
    }
    conditional.retain(|(rank, _)| *rank != unconditional_rank);
    (unconditional_rank, conditional)
}

/// Whether `new` relaxes an `Ask` rule's `approval_mode` compared to `old` on `capability`
/// (e.g. `once_passkey -> once/any`, including via a newly added higher-priority weaker `Ask` rule
/// or by removing/shadowing a stricter conditional `Ask` guard).
fn ask_mode_relaxed_on_capability(
    old: &Side<'_>,
    old_unknown: UnknownToolAction,
    new: &Side<'_>,
    new_unknown: UnknownToolAction,
    capability: &str,
) -> bool {
    if !has_strict_ask_mode(old, new, capability) {
        return false;
    }
    let (old_default, old_cond) = mode_profile(old, old_unknown, capability);
    let (new_default, new_cond) = mode_profile(new, new_unknown, capability);
    // `Allow` (4) and `Deny` (0) transitions are already handled by `admits_more`; here we look
    // strictly for Ask->Ask relaxations (ranks 1..=3) where `old` required `once` or `once_passkey`.
    if (1..=2).contains(&old_default) && (2..=3).contains(&new_default) && new_default > old_default
    {
        return true;
    }
    let looser_branch_added = (1..=2).contains(&old_default)
        && new_cond.iter().any(|(new_rank, new_json)| {
            (2..=3).contains(new_rank)
                && *new_rank > old_default
                && !old_cond
                    .iter()
                    .any(|(old_rank, old_json)| *old_json == *new_json && *old_rank >= *new_rank)
        });
    if looser_branch_added {
        return true;
    }
    old_cond.iter().any(|(old_rank, old_json)| {
        if !(1..=2).contains(old_rank) || *old_rank >= old_default || old_default > 3 {
            return false;
        }
        if new_default <= *old_rank && new_cond.iter().all(|(r, _)| *r <= *old_rank) {
            return false;
        }
        for (new_rank, new_json) in &new_cond {
            if *new_json == *old_json && *new_rank <= *old_rank {
                return false;
            }
            if *new_rank > *old_rank {
                return true;
            }
        }
        new_default > *old_rank && new_default <= 3
    })
}

/// Whether `new` tightens an `Ask` rule's `approval_mode` compared to `old` on `capability`
/// without loosening any conditional branch.
fn ask_mode_tightened_on_capability(
    old: &Side<'_>,
    old_unknown: UnknownToolAction,
    new: &Side<'_>,
    new_unknown: UnknownToolAction,
    capability: &str,
) -> bool {
    if !has_strict_ask_mode(old, new, capability)
        || ask_mode_relaxed_on_capability(old, old_unknown, new, new_unknown, capability)
    {
        return false;
    }
    let (old_default, _) = mode_profile(old, old_unknown, capability);
    let (new_default, new_cond) = mode_profile(new, new_unknown, capability);
    (1..=3).contains(&old_default)
        && (1..=3).contains(&new_default)
        && new_default < old_default
        && new_cond.iter().all(|(rank, _)| *rank <= new_default)
}

/// Compares what two policies do on a Service offering `tools`.
pub fn compare_policies<'a>(
    kind: ServiceKind,
    before: Option<PolicyView<'_>>,
    after: PolicyView<'_>,
    tools: impl IntoIterator<Item = &'a str>,
    limits: Limits,
) -> Result<PolicyDiff, TooExpensive> {
    let mut conditions = Conditions::new(limits);
    conditions.limits.reserve(512)?;
    let old_rules = before.map_or(&[][..], |view| view.rules);
    let old_unknown = before.map_or(UnknownToolAction::Deny, |view| view.unknown);

    // Pair up rules both policies contain, then lay out one table: new rules, removed rules.
    let mut unpaired: HashMap<_, Vec<usize>> = HashMap::new();
    for (i, rule) in old_rules.iter().enumerate().rev() {
        unpaired.entry(rule.content()).or_default().push(i);
    }
    let mut old_table = vec![usize::MAX; old_rules.len()];
    let mut layout = Vec::new();
    for (i, rule) in after.rules.iter().enumerate() {
        let pair = unpaired.get_mut(&rule.content()).and_then(Vec::pop);
        if let Some(old) = pair {
            old_table[old] = layout.len();
        }
        let change = pair.map_or(RuleChange::Added, |_| RuleChange::Kept);
        layout.push((change, i));
    }
    for (i, position) in old_table.iter_mut().enumerate() {
        if *position == usize::MAX {
            *position = layout.len();
            layout.push((RuleChange::Removed, i));
        }
    }
    let new = Side::new(after, (0..after.rules.len()).collect(), &mut conditions);
    let old = before.map(|view| Side::new(view, old_table, &mut conditions));

    // Ask is a refusal on HTTP Services, which have no approvals.
    let ask_permits = kind != ServiceKind::HttpUpstream;
    let admits_more = |conditions: &mut Conditions, old: &Outcome, new: &Outcome| {
        if old == new {
            return Ok((Verdict::No, Verdict::No));
        }
        let allow = conditions.admits(old, new, PolicyEffect::Allow)?;
        let ask = if ask_permits && allow != Verdict::Yes {
            conditions.admits(old, new, PolicyEffect::Ask)?
        } else {
            Verdict::No
        };
        Ok((allow, allow.max(ask)))
    };

    let mut rules = Vec::with_capacity(layout.len());
    for (change, i) in layout {
        let side = match change {
            RuleChange::Removed => old.as_ref().unwrap_or(&new),
            _ => &new,
        };
        let rule = &side.index.rules[i];
        let mut loosens = match (change, exact_capabilities(rule)) {
            (RuleChange::Kept, _) => false,
            // Names few enough capabilities to look at what happens to each.
            (_, Some(capabilities)) => {
                let mut loosens = false;
                for capability in capabilities {
                    let was = match &old {
                        Some(old) => old.evaluate(&capability, &mut conditions)?.0,
                        None => Outcome::nothing(),
                    };
                    let is = new.evaluate(&capability, &mut conditions)?.0;
                    loosens |= admits_more(&mut conditions, &was, &is)?.1 != Verdict::No;
                    if ask_permits
                        && !loosens
                        && let Some(old) = &old
                    {
                        loosens |= ask_mode_relaxed_on_capability(
                            old,
                            old_unknown,
                            &new,
                            after.unknown,
                            &capability,
                        );
                    }
                }
                loosens
            }
            (_, None) => match (change, rule.effect) {
                (RuleChange::Added, PolicyEffect::Allow)
                | (RuleChange::Removed, PolicyEffect::Deny) => true,
                (RuleChange::Added, PolicyEffect::Ask) => {
                    let opens_fallback =
                        before.is_none_or(|v| v.unknown == UnknownToolAction::Deny);
                    // A newly added pattern Ask rule also loosens if it can shadow an existing
                    // stricter Ask rule (`rule.priority < old_rule.priority` and weaker mode).
                    let shadows_stricter = old_rules.iter().any(|old_rule| {
                        old_rule.effect == PolicyEffect::Ask
                            && old_rule.approval_mode > rule.approval_mode
                            && rule.priority < old_rule.priority
                            && match exact_capabilities(old_rule) {
                                Some(caps) => caps.iter().any(|cap| rule_covers(rule, cap)),
                                // Two arbitrary globs may overlap on unseen tools/prompts/resources.
                                None => true,
                            }
                    });
                    ask_permits && (opens_fallback || shadows_stricter)
                }
                _ => false,
            },
        };
        if ask_permits
            && change == RuleChange::Removed
            && rule.effect == PolicyEffect::Ask
            && rule.approval_mode != ApprovalMode::Any
        {
            let mode_relaxed = match exact_capabilities(rule) {
                Some(capabilities) => {
                    if let Some(old) = &old {
                        capabilities.iter().any(|capability| {
                            ask_mode_relaxed_on_capability(
                                old,
                                old_unknown,
                                &new,
                                after.unknown,
                                capability,
                            )
                        })
                    } else {
                        false
                    }
                }
                None => !after.rules.iter().any(|after_rule| {
                    after_rule.capability == rule.capability
                        && after_rule.constraints_json == rule.constraints_json
                        && (after_rule.effect == PolicyEffect::Deny
                            || (after_rule.effect == PolicyEffect::Ask
                                && after_rule.approval_mode >= rule.approval_mode
                                && after_rule.priority <= rule.priority))
                }),
            };
            loosens |= mode_relaxed;
        }
        rules.push(RuleEntry {
            rule: side.rule_ref(i, &mut conditions.limits)?,
            change,
            loosens,
        });
    }

    let (mut newly_allowed, mut possibly_newly_allowed) = (Vec::new(), Vec::new());
    let mut changes = Vec::new();
    for name in tools {
        let capability = escape_capability(name);
        // The name appears once by itself, once escaped, and up to once in newly/possibly allowed.
        conditions.limits.reserve(
            120 + 2 * ToolAccess::JSON_LEN + 2 * json_text_len(name) + json_text_len(&capability),
        )?;
        let (was, before_access) = match &old {
            Some(old) => {
                let (outcome, access) = old.evaluate_tool(name, &mut conditions)?;
                (outcome, Some(access))
            }
            None => (Outcome::nothing(), None),
        };
        let (is, after_access) = new.evaluate_tool(name, &mut conditions)?;
        let (allow, any) = admits_more(&mut conditions, &was, &is)?;
        let mut change = match any {
            Verdict::Yes => Change::Looser,
            Verdict::Maybe => Change::Changed,
            Verdict::No if was == is => Change::Same,
            Verdict::No => match admits_more(&mut conditions, &is, &was)?.1 {
                Verdict::No => Change::Same,
                _ => Change::Tighter,
            },
        };
        if ask_permits
            && change == Change::Same
            && !is_reserved_tool_name(name)
            && let Some(old) = &old
        {
            if ask_mode_relaxed_on_capability(old, old_unknown, &new, after.unknown, name) {
                change = Change::Looser;
            } else if ask_mode_tightened_on_capability(old, old_unknown, &new, after.unknown, name)
            {
                change = Change::Tighter;
            }
        }
        match allow {
            Verdict::Yes => newly_allowed.push(name.to_owned()),
            Verdict::Maybe => possibly_newly_allowed.push(name.to_owned()),
            Verdict::No => {}
        }
        changes.push(ToolChange {
            name: name.to_owned(),
            capability,
            before: before_access,
            after: after_access,
            change,
        });
    }

    let fallback_before = before.map(|view| view.unknown);
    let fallback_loosens = ask_permits
        && after.unknown == UnknownToolAction::Ask
        && fallback_before != Some(UnknownToolAction::Ask);
    Ok(PolicyDiff {
        loosens: fallback_loosens
            || rules.iter().any(|rule| rule.loosens)
            || changes
                .iter()
                .any(|tool| matches!(tool.change, Change::Looser | Change::Changed)),
        rules,
        tools: changes,
        fallback_before,
        fallback_after: after.unknown,
        newly_allowed,
        possibly_newly_allowed,
    })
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
    let index = RuleIndex::new(rules);
    tools
        .into_iter()
        .filter(|tool| !index.covers(tool))
        .collect()
}
