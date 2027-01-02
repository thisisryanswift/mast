use std::cmp::Reverse;
use std::collections::BTreeMap;

use mast_core::capability_pattern::{GLOB_METACHARACTERS, escaped_literal};
use mast_core::{
    ApprovalMode, EphemeralLease, Grant, LeaseId, PolicyEffect, PolicyRule, PolicyRuleId,
    UnknownToolAction, compute_call_hash,
};
use serde::Deserialize;
use serde_json::Value;
use serde_json::value::RawValue;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow {
        reason: String,
        matched_rule_id: Option<PolicyRuleId>,
        lease_id: Option<LeaseId>,
    },
    Ask {
        reason: String,
        matched_rule_id: Option<PolicyRuleId>,
        approval_mode: ApprovalMode,
    },
    Deny {
        reason: String,
        matched_rule_id: Option<PolicyRuleId>,
    },
}

pub struct PolicyInput<'a> {
    pub grant: Option<&'a Grant>,
    pub rules: &'a [PolicyRule],
    pub active_lease: Option<&'a EphemeralLease>,
    pub capability: &'a str,
    pub args: &'a Value,
    pub now_ms: i64,
}

/// Evaluates a call. The caller must atomically consume any use-limited Lease before execution.
pub fn evaluate_policy(input: PolicyInput<'_>) -> PolicyDecision {
    evaluate(input, false)
}

pub(crate) fn evaluate(input: PolicyInput<'_>, for_listing: bool) -> PolicyDecision {
    let Some(grant) = input.grant.filter(|grant| {
        grant.revoked_at.is_none() && grant.expires_at.is_none_or(|expiry| expiry > input.now_ms)
    }) else {
        return PolicyDecision::Deny {
            reason: "No active Grant".into(),
            matched_rule_id: None,
        };
    };

    let matched = input
        .rules
        .iter()
        .filter(|rule| rule.grant_id == grant.id && rule_covers(rule, input.capability))
        .filter(|rule| match Constraints::parse(&rule.constraints_json) {
            // A malformed Deny still blocks its capability.
            Err(_) => rule.effect == PolicyEffect::Deny,
            Ok(constraints) if for_listing => {
                rule.effect != PolicyEffect::Deny || constraints.is_empty()
            }
            Ok(constraints) => constraints.matches(input.args),
        })
        .min_by_key(|rule| precedence(rule));

    // Explicit Deny ALWAYS wins, even over an active TTL or call-bound Lease (ADR 0003).
    if let Some(rule) = matched.filter(|rule| rule.effect == PolicyEffect::Deny) {
        return PolicyDecision::Deny {
            reason: "Matched Deny Policy Rule".into(),
            matched_rule_id: Some(rule.id.clone()),
        };
    }

    let matched_requires_exact_lease = matched.is_some_and(|rule| {
        rule.effect == PolicyEffect::Ask && !rule.approval_mode.allows_broader_scope()
    });

    if let Some(lease) = input.active_lease.filter(|lease| {
        lease.grant_id == grant.id
            && lease.capability == input.capability
            && lease.revoked_at.is_none()
            && lease.expires_at > input.now_ms
            && lease.remaining_uses.is_none_or(|uses| uses > 0)
            && (!matched_requires_exact_lease || lease.call_hash.is_some())
            && lease.call_hash.as_ref().is_none_or(|hash| {
                *hash
                    == compute_call_hash(
                        grant.agent_id.as_str(),
                        grant.service_id.as_str(),
                        input.capability,
                        input.args,
                    )
            })
    }) {
        return PolicyDecision::Allow {
            reason: "Active Lease".into(),
            matched_rule_id: None,
            lease_id: Some(lease.id.clone()),
        };
    }

    match matched {
        Some(rule) => {
            let matched_rule_id = Some(rule.id.clone());
            match rule.effect {
                PolicyEffect::Deny => PolicyDecision::Deny {
                    reason: "Matched Deny Policy Rule".into(),
                    matched_rule_id,
                },
                PolicyEffect::Allow => PolicyDecision::Allow {
                    reason: "Matched Allow Policy Rule".into(),
                    matched_rule_id,
                    lease_id: None,
                },
                PolicyEffect::Ask => PolicyDecision::Ask {
                    reason: "Matched Ask Policy Rule".into(),
                    matched_rule_id,
                    approval_mode: rule.approval_mode,
                },
            }
        }
        None => match grant.unknown_tool_action {
            UnknownToolAction::Deny => PolicyDecision::Deny {
                reason: "Unknown capability denied by Grant".into(),
                matched_rule_id: None,
            },
            UnknownToolAction::Ask => PolicyDecision::Ask {
                reason: "Unknown capability requires approval".into(),
                matched_rule_id: None,
                approval_mode: ApprovalMode::Any,
            },
        },
    }
}

/// Evaluates the effective [`ApprovalMode`] of `rules` for `(capability, args)` when the policy
/// currently resolves to `ask` (`ApprovalMode::Any` otherwise).
pub fn effective_ask_mode(
    grant: &Grant,
    rules: &[PolicyRule],
    capability: &str,
    args: &Value,
    now_ms: i64,
) -> ApprovalMode {
    match evaluate_policy(PolicyInput {
        grant: Some(grant),
        rules,
        active_lease: None,
        capability,
        args,
        now_ms,
    }) {
        PolicyDecision::Ask { approval_mode, .. } => approval_mode,
        _ => ApprovalMode::Any,
    }
}

/// Orders matching rules, winner first: Deny, then Allow, then Ask, whatever their priority or
/// how specific their pattern is. Priority breaks ties within one effect, and among equal-priority
/// Ask rules a stricter [`ApprovalMode`] wins (`once_passkey > once > any`).
pub(crate) fn precedence(rule: &PolicyRule) -> (u8, i64, Reverse<ApprovalMode>, &PolicyRuleId) {
    let effect = match rule.effect {
        PolicyEffect::Deny => 0,
        PolicyEffect::Allow => 1,
        PolicyEffect::Ask => 2,
    };
    (effect, rule.priority, Reverse(rule.approval_mode), &rule.id)
}

/// Whether `rule` addresses `capability`, before its constraints are considered.
pub(crate) fn rule_covers(rule: &PolicyRule, capability: &str) -> bool {
    capability_matches(&rule.capability, capability)
        // A Deny also blocks its own spelling, however it was escaped.
        || (rule.effect == PolicyEffect::Deny && rule.capability == capability)
}

/// Matches a Policy Rule capability: an exact name, an [`escape_capability`] literal, or
/// a glob.
pub fn capability_matches(pattern: &str, capability: &str) -> bool {
    match escaped_literal(pattern) {
        // Only the unescaped name: `\*` means the tool `*`, never a tool named `\*`.
        Some(literal) => literal == capability,
        None => pattern == capability || glob_match::glob_match(pattern, capability),
    }
}

/// Whether `pattern` can match capabilities other than one exact name.
pub fn is_glob(pattern: &str) -> bool {
    escaped_literal(pattern).is_none()
}

/// Escapes glob metacharacters so the resulting pattern matches only `capability` itself.
/// Use it when persisting an Agent-supplied capability as a Policy Rule.
pub fn escape_capability(capability: &str) -> String {
    let mut pattern = String::with_capacity(capability.len());
    for c in capability.chars() {
        if GLOB_METACHARACTERS.contains(&c) {
            pattern.push('\\');
        }
        pattern.push(c);
    }
    pattern
}

pub fn constraints_match(constraints_json: &str, args: &Value) -> bool {
    Constraints::parse(constraints_json).is_ok_and(|constraints| constraints.matches(args))
}

/// Checks that a Policy Rule's constraints are ones the evaluator understands. Anything else
/// would make an Allow or Ask rule never match and a Deny rule block unconditionally.
/// The error names the problem without echoing constraint values.
pub fn validate_constraints_json(constraints_json: &str) -> Result<(), String> {
    require_exact_numbers(constraints_json)?;
    Constraints::parse(constraints_json)
        .map(drop)
        .map_err(|error| {
            let message = error.to_string();
            if message.starts_with("unknown field") {
                // Names only the offending key and the supported ones.
                message
                    .split(" at line")
                    .next()
                    .unwrap_or_default()
                    .to_owned()
            } else {
                UNREADABLE_CONSTRAINTS.to_owned()
            }
        })
}

const UNREADABLE_CONSTRAINTS: &str = "expected an object with arg_equals, arg_prefix (string \
     values), arg_allowed_values (array values) and/or forbidden_keys (string array)";

/// Refuses numbers that parsing would round to a neighbour, which the rule would then match
/// instead. Has to look at the text, because a parsed value is already rounded.
fn require_exact_numbers(constraints_json: &str) -> Result<(), String> {
    type Fields = BTreeMap<String, Box<RawValue>>;
    let sections: Fields =
        serde_json::from_str(constraints_json).map_err(|_| UNREADABLE_CONSTRAINTS.to_owned())?;
    for (section, raw) in &sections {
        let fields = serde_json::from_str::<Fields>(raw.get()).unwrap_or_default();
        let inexact = |raw: &RawValue| number_tokens(raw.get()).any(|token| !is_exact(token));
        if let Some((field, _)) = fields.iter().find(|(_, raw)| inexact(raw)) {
            return Err(format!(
                "{section}.{} has a number that cannot be compared exactly: use an integer \
                 within 64 bits, or a decimal below 2^53, or match a string",
                crate::printable_name(field)
            ));
        }
    }
    Ok(())
}

/// The number literals of valid JSON text, skipping strings.
fn number_tokens(json: &str) -> impl Iterator<Item = &str> {
    let mut rest = json;
    std::iter::from_fn(move || {
        loop {
            let start = rest.find(|c: char| c == '"' || c == '-' || c.is_ascii_digit())?;
            rest = &rest[start..];
            if let Some(string) = rest.strip_prefix('"') {
                let mut escaped = false;
                let end = string.find(|c: char| {
                    let closes = c == '"' && !escaped;
                    escaped = c == '\\' && !escaped;
                    closes
                })?;
                rest = &string[end + 1..];
                continue;
            }
            let end = rest
                .find(|c: char| !(c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E')))
                .unwrap_or(rest.len());
            let (token, tail) = rest.split_at(end);
            rest = tail;
            return Some(token);
        }
    })
}

/// Integers are compared as 64-bit integers. Anything with a fraction or exponent becomes a
/// double, and from 2^53 on neighbouring integers share one. Integer `-0` is also rejected
/// because `serde_json` decodes it as float `-0.0`, silently changing its type.
fn is_exact(number: &str) -> bool {
    const FIRST_SHARED: f64 = 9_007_199_254_740_992.0;
    if number == "-0" {
        return false;
    }
    if number.contains(['.', 'e', 'E']) {
        number
            .parse::<f64>()
            .is_ok_and(|value| value.abs() < FIRST_SHARED)
    } else {
        number.parse::<i64>().is_ok() || number.parse::<u64>().is_ok()
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Constraints {
    pub(crate) arg_equals: BTreeMap<String, Value>,
    pub(crate) arg_prefix: BTreeMap<String, String>,
    pub(crate) arg_allowed_values: BTreeMap<String, Vec<Value>>,
    pub(crate) forbidden_keys: Vec<String>,
}

impl Constraints {
    pub(crate) fn parse(json: &str) -> Result<Self, serde_json::Error> {
        // Struct deserialization also accepts positional arrays, so require an object.
        if !json.trim_start().starts_with('{') {
            return Err(<serde_json::Error as serde::de::Error>::custom(
                "expected constraint object",
            ));
        }
        serde_json::from_str(json)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.arg_equals.is_empty()
            && self.arg_prefix.is_empty()
            && self.arg_allowed_values.is_empty()
            && self.forbidden_keys.is_empty()
    }

    pub(crate) fn matches(&self, args: &Value) -> bool {
        if self.is_empty() {
            return true;
        }
        let Some(args) = args.as_object() else {
            return false;
        };
        self.arg_equals
            .iter()
            .all(|(key, expected)| args.get(key) == Some(expected))
            && self.arg_prefix.iter().all(|(key, prefix)| {
                args.get(key)
                    .and_then(Value::as_str)
                    .is_some_and(|value| value.starts_with(prefix))
            })
            && self
                .arg_allowed_values
                .iter()
                .all(|(key, allowed)| args.get(key).is_some_and(|value| allowed.contains(value)))
            && self
                .forbidden_keys
                .iter()
                .all(|key| !args.contains_key(key))
    }
}
