use std::collections::BTreeSet;

use mast_core::{Grant, PolicyEffect, PolicyRule, ServiceKind, UnknownToolAction};
use serde_json::{Value, json};

use crate::{
    Change, Limits, PolicyAccess, PolicyDecision, PolicyDiff, PolicyInput, PolicyView, RuleChange,
    TooExpensive, ToolAccess, compare_policies, evaluate_policy, uncovered_tools,
};

const NOW: i64 = 100;

fn grant() -> Grant {
    Grant {
        id: "grant".into(),
        agent_id: "agent".into(),
        service_id: "service".into(),
        granted_by_user_id: "user".into(),
        unknown_tool_action: UnknownToolAction::Deny,
        max_pending_approvals: 3,
        deny_cooldown_seconds: 300,
        expires_at: None,
        revoked_at: None,
        created_at: 0,
        updated_at: 0,
    }
}

fn rule(capability: &str, effect: PolicyEffect) -> PolicyRule {
    PolicyRule {
        id: format!("{capability}/{}", effect.as_str()).into(),
        grant_id: "grant".into(),
        capability: capability.into(),
        effect,
        approval_mode: mast_core::ApprovalMode::Any,
        constraints_json: "{}".into(),
        priority: 100,
        created_at: 0,
        updated_at: 0,
    }
}

fn when(constraints: &str, rule: PolicyRule) -> PolicyRule {
    PolicyRule {
        constraints_json: constraints.into(),
        ..rule
    }
}

fn access_of(grant: &Grant, rules: &[PolicyRule], tool: &str) -> ToolAccess {
    let view = PolicyView {
        unknown: grant.unknown_tool_action,
        rules,
    };
    PolicyAccess::describe(view, [tool], &mut Limits::default())
        .unwrap()
        .tools
        .remove(0)
}

fn decide(rules: &[PolicyRule], capability: &str, args: &Value) -> PolicyEffect {
    match evaluate_policy(PolicyInput {
        grant: Some(&grant()),
        rules,
        active_lease: None,
        capability,
        args,
        now_ms: NOW,
    }) {
        PolicyDecision::Allow { .. } => PolicyEffect::Allow,
        PolicyDecision::Ask { .. } => PolicyEffect::Ask,
        PolicyDecision::Deny { .. } => PolicyEffect::Deny,
    }
}

fn diff(kind: ServiceKind, before: &[PolicyRule], after: &[PolicyRule]) -> PolicyDiff {
    let view = |rules| PolicyView {
        unknown: UnknownToolAction::Deny,
        rules,
    };
    // Only MCP Services have tools to compare.
    let tools = ["get_a", "get_b", "prompt:x"]
        .into_iter()
        .filter(|_| kind == ServiceKind::McpRemote);
    compare_policies(
        kind,
        Some(view(before)),
        view(after),
        tools,
        Limits::default(),
    )
    .unwrap()
}

#[test]
fn coverage_agrees_with_the_evaluator_for_every_kind_of_pattern() {
    use PolicyEffect::*;
    let tools = [
        "*",
        "\\*",
        "get_x",
        "get_y",
        "send",
        "org/delete",
        "[x]",
        "x",
        "new",
    ];
    let uncovered = |rules: &[PolicyRule]| uncovered_tools(&grant(), rules, tools, NOW);
    assert_eq!(uncovered(&[]), tools);
    let constrained = PolicyRule {
        constraints_json: r#"{"arg_equals":{"to":"ext"}}"#.into(),
        ..rule("send", Deny)
    };
    assert_eq!(
        uncovered(&[rule("\\*", Allow), rule("get_*", Ask), constrained]),
        ["\\*", "org/delete", "[x]", "x", "new"]
    );
    // `*` stops at `/`.
    assert_eq!(uncovered(&[rule("*", Ask)]), ["org/delete"]);
    // A Deny also blocks its own spelling.
    assert_eq!(
        uncovered(&[rule("\\*", Deny), rule("[x]", Deny)]),
        ["get_x", "get_y", "send", "org/delete", "new"]
    );

    let patterns = [
        "*",
        "\\*",
        "\\\\*",
        "**",
        "get_?",
        "[x]",
        "\\[x\\]",
        "send",
        "{get_x,new}",
    ];
    let ask = Grant {
        unknown_tool_action: UnknownToolAction::Ask,
        ..grant()
    };
    for pattern in patterns {
        for effect in [Allow, Ask, Deny] {
            let rules = [rule(pattern, effect)];
            let missing: BTreeSet<_> = uncovered(&rules).into_iter().collect();
            for tool in tools {
                let decision = evaluate_policy(PolicyInput {
                    grant: Some(&ask),
                    rules: &rules,
                    active_lease: None,
                    capability: tool,
                    args: &json!({}),
                    now_ms: NOW,
                });
                let matched = !matches!(
                    decision,
                    PolicyDecision::Ask {
                        matched_rule_id: None,
                        ..
                    }
                );
                assert_eq!(
                    matched,
                    !missing.contains(tool),
                    "{pattern} {effect:?} {tool}"
                );
                assert_eq!(matched, access_of(&ask, &rules, tool).covered);
            }
        }
    }
    for inactive in [
        Grant {
            revoked_at: Some(1),
            ..grant()
        },
        Grant {
            expires_at: Some(NOW),
            ..grant()
        },
    ] {
        assert!(uncovered_tools(&inactive, &[], tools, NOW).is_empty());
    }
}

#[test]
fn access_separates_coverage_from_what_may_happen() {
    use PolicyEffect::*;
    let only_three = || when(r#"{"arg_equals":{"id":3}}"#, rule("get_x", Allow));
    let not_forced = || when(r#"{"forbidden_keys":["force"]}"#, rule("get_x", Allow));
    let not_ext = || when(r#"{"arg_equals":{"to":"ext"}}"#, rule("get_x", Deny));
    let unreadable = || when("{", rule("get_x", Allow));
    type Case = (
        Vec<PolicyRule>,
        bool,
        PolicyEffect,
        Vec<PolicyEffect>,
        PolicyEffect,
    );
    let cases: Vec<Case> = vec![
        (vec![], false, Deny, vec![Deny], Deny),
        // Covered, though a call without arguments falls through to the fallback.
        (vec![only_three()], true, Deny, vec![Deny, Allow], Deny),
        (vec![not_forced()], true, Deny, vec![Deny, Allow], Allow),
        // A conditional Deny sometimes overrides the unconditional winner.
        (
            vec![rule("*", Allow), not_ext()],
            true,
            Allow,
            vec![Deny, Allow],
            Allow,
        ),
        // Conditions that can never win are not possibilities.
        (
            vec![rule("*", Deny), only_three()],
            true,
            Deny,
            vec![Deny],
            Deny,
        ),
        (
            vec![rule("*", Allow), rule("get_x", Ask)],
            true,
            Allow,
            vec![Allow],
            Allow,
        ),
        (vec![unreadable()], true, Deny, vec![Deny], Deny),
    ];
    for (rules, covered, effect, possible, empty) in cases {
        let access = access_of(&grant(), &rules, "get_x");
        let context = format!("{rules:?}");
        assert_eq!(access.covered, covered, "{context}");
        assert_eq!(access.effect, effect, "{context}");
        assert_eq!(access.possible, possible, "{context}");
        assert_eq!(access.empty_args_effect, empty, "{context}");
        // The real evaluator agrees, and never leaves the possible set.
        for args in [
            json!({}),
            json!({"id": 3}),
            json!({"to": "ext", "force": true}),
        ] {
            let decided = decide(&rules, "get_x", &args);
            assert!(access.possible.contains(&decided), "{context} {args}");
            if args == json!({}) {
                assert_eq!(decided, empty, "{context}");
            }
        }
    }
    let refused = access_of(&grant(), &[rule("**", Allow)], "prompt:x");
    assert!(refused.refused && refused.possible == [Deny]);
}

#[test]
fn comparing_policies_finds_every_loosening() {
    use PolicyEffect::*;
    let mcp = ServiceKind::McpRemote;
    let change =
        |diff: &PolicyDiff, tool: &str| diff.tools.iter().find(|t| t.name == tool).unwrap().change;

    // A preset Allow beside an Ask glob removes the approval.
    let bypass = diff(
        mcp,
        &[rule("*", Ask)],
        &[rule("*", Ask), rule("get_a", Allow)],
    );
    assert!(bypass.loosens);
    assert_eq!(bypass.newly_allowed, ["get_a"]);
    assert_eq!(bypass.rules[0].change, RuleChange::Kept);
    assert!(bypass.rules[0].rule.pattern && !bypass.rules[1].rule.pattern);
    let decided_by = bypass.tools[0].after.decided_by.unwrap();
    assert_eq!(bypass.rules[decided_by].rule.capability, "get_a");
    assert_eq!(change(&bypass, "get_a"), Change::Looser);
    assert_eq!(change(&bypass, "get_b"), Change::Same);

    // Clearing a Deny uncovers the Allow glob beneath it.
    let uncovered = diff(
        mcp,
        &[rule("*", Allow), rule("get_b", Deny)],
        &[rule("*", Allow)],
    );
    assert_eq!(uncovered.newly_allowed, ["get_b"]);
    let removed = &uncovered.rules[1];
    assert!(removed.loosens && removed.change == RuleChange::Removed);
    let decided_by = uncovered.tools[1].before.as_ref().unwrap().decided_by;
    assert_eq!(decided_by, Some(1), "both policies refer to one table");

    // So does dropping a prompt's Deny, though no tool changes.
    let prompt = diff(
        mcp,
        &[rule("prompt:*", Allow), rule("prompt:x", Deny)],
        &[rule("prompt:*", Allow)],
    );
    assert!(prompt.loosens && prompt.newly_allowed.is_empty());

    // Moving a condition, on a glob or a literal, may permit other arguments.
    let to = |id: u8, r| when(&format!(r#"{{"arg_equals":{{"id":{id}}}}}"#), r);
    for (capability, effect) in [("get_*", Allow), ("get_*", Deny), ("get_a", Allow)] {
        let moved = diff(
            mcp,
            &[rule("*", Ask), to(1, rule(capability, effect))],
            &[rule("*", Ask), to(2, rule(capability, effect))],
        );
        assert!(moved.loosens, "{capability} {effect:?}");
    }

    // Tightening and no-ops need no confirmation.
    for (before, after) in [
        (
            vec![rule("*", Allow)],
            vec![rule("*", Allow), rule("get_a", Deny)],
        ),
        (
            vec![rule("*", Allow)],
            vec![rule("*", Allow), rule("get_a", Allow)],
        ),
        (
            vec![rule("*", Allow)],
            vec![rule("*", Allow), rule("get_a", Ask)],
        ),
        (vec![rule("get_a", Allow)], vec![rule("get_a", Ask)]),
        (vec![rule("get_a", Ask)], vec![]),
        (vec![rule("*", Ask)], vec![rule("*", Ask)]),
    ] {
        assert!(!diff(mcp, &before, &after).loosens, "{before:?} {after:?}");
    }

    // Ask permits something on MCP but is a refusal on HTTP.
    let ask = |kind| diff(kind, &[], &[rule("GET /**", Ask), rule("get_a", Ask)]).loosens;
    assert!(ask(mcp) && !ask(ServiceKind::HttpUpstream));
    let http = diff(
        ServiceKind::HttpUpstream,
        &[rule("GET /private/**", Ask)],
        &[rule("GET /private/**", Ask), rule("GET /**", Allow)],
    );
    assert!(http.loosens);

    let ask_view = PolicyView {
        unknown: UnknownToolAction::Ask,
        rules: &[],
    };
    let fallback = compare_policies(mcp, None, ask_view, ["get_a"], Limits::default()).unwrap();
    assert!(fallback.loosens && fallback.newly_allowed.is_empty());
}

#[test]
fn removing_an_escaped_deny_exposes_both_names_it_protects() {
    use PolicyEffect::*;
    let kept = [rule("prompt:*", Allow), rule("prompt:?", Deny)];
    let escaped = rule("prompt:\\*", Deny);
    let before = [kept.to_vec(), vec![escaped]].concat();
    // The decoded name stays denied by `?`; the rule's own spelling does not.
    let none = json!({});
    assert_eq!(decide(&kept, "prompt:*", &none), Deny);
    assert_eq!(decide(&before, "prompt:\\*", &none), Deny);
    assert_eq!(decide(&kept, "prompt:\\*", &none), Allow);
    let removed = diff(ServiceKind::McpRemote, &before, &kept);
    assert!(removed.loosens && removed.rules[2].loosens);
    // The mirror image: only the decoded name is exposed.
    let other = [rule("prompt:*", Allow), rule("prompt:\\\\\\*", Deny)];
    let before = [other.to_vec(), vec![rule("prompt:\\*", Deny)]].concat();
    assert_eq!(decide(&other, "prompt:*", &none), Allow);
    assert!(diff(ServiceKind::McpRemote, &before, &other).loosens);
}

#[test]
fn conditional_changes_are_neither_hidden_nor_overstated() {
    use PolicyEffect::*;
    let id = |id: u8, effect| {
        when(
            &format!(r#"{{"arg_equals":{{"id":{id}}}}}"#),
            rule("get_a", effect),
        )
    };
    let ids = |effect| {
        when(
            r#"{"arg_allowed_values":{"id":[2,1]}}"#,
            rule("get_a", effect),
        )
    };
    let to = |effect| when(r#"{"arg_equals":{"to":"x"}}"#, rule("get_a", effect));
    let change = |before: &[PolicyRule], after: &[PolicyRule]| {
        let diff = diff(ServiceKind::McpRemote, before, after);
        let sure = !diff.newly_allowed.is_empty();
        let maybe = !diff.possibly_newly_allowed.is_empty();
        assert!(!(sure && maybe));
        (diff.tools[0].change, sure, maybe)
    };
    for (before, after, expected) in [
        // Different arguments, same range of outcomes.
        (
            vec![id(1, Allow)],
            vec![id(2, Allow)],
            (Change::Looser, true, false),
        ),
        // An identical Deny made the Allow worthless, so removing it is the first Allow.
        (
            vec![id(1, Allow), id(1, Deny)],
            vec![id(1, Allow)],
            (Change::Looser, true, false),
        ),
        (
            vec![id(1, Allow), ids(Deny)],
            vec![id(1, Allow)],
            (Change::Looser, true, false),
        ),
        // Narrowing. Splitting a condition in two is never reported as unchanged for certain.
        (
            vec![ids(Allow)],
            vec![id(1, Allow)],
            (Change::Tighter, false, false),
        ),
        (
            vec![id(1, Allow), id(2, Allow)],
            vec![ids(Allow)],
            (Change::Changed, false, true),
        ),
        (
            vec![ids(Allow)],
            vec![id(1, Allow), id(2, Allow)],
            (Change::Tighter, false, false),
        ),
        // A Deny that never mattered, and one that did for some calls.
        (
            vec![id(1, Allow), id(2, Deny)],
            vec![id(1, Allow)],
            (Change::Same, false, false),
        ),
        (
            vec![id(1, Allow), to(Deny)],
            vec![id(1, Allow)],
            (Change::Looser, true, false),
        ),
        (
            vec![rule("get_a", Allow), to(Deny)],
            vec![rule("get_a", Allow)],
            (Change::Looser, true, false),
        ),
        (
            vec![rule("get_a", Allow)],
            vec![rule("get_a", Allow), to(Deny)],
            (Change::Tighter, false, false),
        ),
        (
            vec![id(1, Ask)],
            vec![id(1, Allow)],
            (Change::Looser, true, false),
        ),
    ] {
        let context = format!("{before:?} {after:?}");
        assert_eq!(change(&before, &after), expected, "{context}");
    }
    // An Allow that a Deny always overrides is not a possible outcome.
    let access = access_of(&grant(), &[id(1, Allow), id(1, Deny)], "get_a");
    assert_eq!((access.possible, access.conditional_count), (vec![Deny], 0));
    // Public results never carry the values themselves.
    let secret = when(r#"{"arg_equals":{"id":"hunter2"}}"#, rule("get_a", Allow));
    let public = serde_json::to_string(&diff(ServiceKind::McpRemote, &[], &[secret])).unwrap();
    assert!(!public.contains("hunter2"), "{public}");
}

/// Every verdict, checked against the evaluator over all arguments that could matter.
#[test]
fn comparisons_agree_with_evaluating_every_call() {
    use PolicyEffect::*;
    // Keys and values the constraints mention, plus values nobody does.
    let values = [
        None,
        Some(json!(1)),
        Some(json!(2)),
        Some(json!(3)),
        Some(json!("x")),
        Some(json!("xy")),
        Some(json!("xz")),
        Some(json!("xyz")),
        Some(json!("q")),
    ];
    let mut calls = Vec::new();
    for a in &values {
        for b in &values {
            let mut args = serde_json::Map::new();
            for (key, value) in [("a", a), ("b", b)] {
                if let Some(value) = value {
                    args.insert(key.into(), value.clone());
                }
            }
            calls.push(Value::Object(args));
        }
    }
    // A fixed sequence, so a failure can be reproduced.
    let mut state = 7_u64;
    let mut pick = |n: usize| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) as usize % n
    };
    let atoms = [
        r#""arg_equals":{"a":1}"#,
        r#""arg_equals":{"b":"x"}"#,
        r#""arg_equals":{"a":1,"b":2}"#,
        r#""arg_allowed_values":{"a":[1,2]}"#,
        r#""arg_allowed_values":{"a":[2,"xy"],"b":["x",1]}"#,
        r#""arg_allowed_values":{"a":[]}"#,
        r#""arg_prefix":{"a":"x"}"#,
        r#""arg_prefix":{"a":"xy","b":""}"#,
        r#""forbidden_keys":["a"]"#,
        r#""forbidden_keys":["a","b"]"#,
        "",
    ];
    let (mut sure, mut unsure) = (0, 0);
    for _ in 0..1200 {
        let mut policy = || -> Vec<PolicyRule> {
            (0..pick(4))
                .map(|i| {
                    let mut parts = vec![atoms[pick(atoms.len())], atoms[pick(atoms.len())]];
                    parts.retain(|part| !part.is_empty());
                    let section = |part: &str| part.split(':').next().unwrap().to_owned();
                    if parts.len() == 2 && section(parts[0]) == section(parts[1]) {
                        parts.pop();
                    }
                    PolicyRule {
                        id: i.to_string().into(),
                        ..when(
                            &format!("{{{}}}", parts.join(",")),
                            rule("get_a", [Allow, Ask, Deny][pick(3)]),
                        )
                    }
                })
                .collect()
        };
        let (before, after) = (policy(), policy());
        let result = diff(ServiceKind::McpRemote, &before, &after);
        let context = format!("{before:?}\n{after:?}");
        let outcomes: Vec<_> = calls
            .iter()
            .map(|args| {
                (
                    decide(&before, "get_a", args),
                    decide(&after, "get_a", args),
                )
            })
            .collect();
        let gains = outcomes
            .iter()
            .any(|(b, a)| a.permissiveness() > b.permissiveness());
        let loses = outcomes
            .iter()
            .any(|(b, a)| a.permissiveness() < b.permissiveness());
        let newly = outcomes.iter().any(|(b, a)| *a == Allow && *b != Allow);
        match result.tools[0].change {
            Change::Same => assert!(!gains && !loses, "{context}"),
            Change::Tighter => assert!(!gains, "{context}"),
            Change::Looser => assert!(gains, "{context}"),
            Change::Changed => unsure += 1,
        }
        match (
            result.newly_allowed.len(),
            result.possibly_newly_allowed.len(),
        ) {
            (0, 0) => assert!(!newly, "{context}"),
            (1, 0) => {
                assert!(newly, "{context}");
                sure += 1;
            }
            _ => {}
        }
        if gains {
            assert!(result.loosens, "{context}");
        }
        for (rules, access) in [
            (&before, result.tools[0].before.as_ref()),
            (&after, Some(&result.tools[0].after)),
        ] {
            let access = access.unwrap();
            assert_eq!(
                access.empty_args_effect,
                decide(rules, "get_a", &json!({})),
                "{context}"
            );
            for args in &calls {
                assert!(
                    access.possible.contains(&decide(rules, "get_a", args)),
                    "{context}"
                );
            }
        }
    }
    // The answer is almost always definite, or it would be no use.
    assert!(sure > 150 && unsure < 120, "{sure} {unsure}");
}

#[test]
fn evaluation_stops_at_its_limits_instead_of_growing() {
    use PolicyEffect::*;
    let conditional = |i: usize| {
        let constraints = format!(r#"{{"arg_equals":{{"id":{i}}}}}"#);
        when(
            &constraints,
            rule(&format!("tool_{}*", "?".repeat(i % 3)), Allow),
        )
    };
    let names: Vec<_> = (0..160).map(|i| format!("tool_{i:04}")).collect();
    let compare = |rules: &[PolicyRule], limits| {
        let view = |rules| PolicyView {
            unknown: UnknownToolAction::Deny,
            rules,
        };
        let names = names.iter().map(String::as_str);
        compare_policies(
            ServiceKind::McpRemote,
            Some(view(rules)),
            view(rules),
            names,
            limits,
        )
    };

    // Forty conditions on each of 160 tools: each tool names three, not forty.
    let rules: Vec<_> = (0..40).map(conditional).collect();
    let limits = Limits::default();
    let diff = compare(&rules, limits).unwrap();
    assert!(
        diff.tools
            .iter()
            .all(|t| t.after.conditional.len() == 3 && t.after.conditional_count == 40)
    );
    let bytes = serde_json::to_vec(&diff).unwrap().len();
    assert!(bytes < 160 * 700 + 40 * 300, "{bytes}");

    // The estimate it is held to is never below the real size.
    let exact = Limits {
        response_bytes: bytes,
        ..limits
    };
    assert_eq!(compare(&rules, exact), Err(TooExpensive));
    let tight = Limits {
        response_bytes: 20_000,
        ..limits
    };
    assert_eq!(compare(&rules, tight), Err(TooExpensive));
    let tight = Limits {
        work: 1000,
        ..limits
    };
    assert_eq!(compare(&rules, tight), Err(TooExpensive));
    let view = PolicyView {
        unknown: UnknownToolAction::Deny,
        rules: &rules,
    };
    let names = || names.iter().map(String::as_str);
    let mut limits = Limits {
        work: 1000,
        ..limits
    };
    assert_eq!(
        PolicyAccess::describe(view, names(), &mut limits),
        Err(TooExpensive)
    );
    let hostile = "\u{1b}\"\\é".repeat(50);
    let written = serde_json::to_string(&hostile).unwrap().len();
    assert!(crate::json_text_len(&hostile) >= written);

    // The largest catalog and policy the API accepts, all patterns, are refused outright.
    let many: Vec<_> = (0..2000).map(conditional).collect();
    assert_eq!(compare(&many, Limits::default()), Err(TooExpensive));
    // The same number of exact rules, which is what presets write, is fine.
    let exact: Vec<_> = (0..2000)
        .map(|i| rule(&format!("tool_{i:04}"), Ask))
        .collect();
    assert!(compare(&exact, Limits::default()).is_ok());

    // Escaped literal Denies are indexed under both spellings so 2,000 of them stay well
    // within the default work budget (F4) and still block both decoded and literal names.
    let escaped_names: Vec<_> = (0..2000).map(|i| format!("delete_{i}[*]")).collect();
    let escaped_rules: Vec<_> = escaped_names
        .iter()
        .map(|name| rule(&crate::escape_capability(name), Deny))
        .collect();
    let escaped_diff = compare_policies(
        ServiceKind::McpRemote,
        None,
        PolicyView {
            unknown: UnknownToolAction::Deny,
            rules: &escaped_rules,
        },
        escaped_names.iter().map(String::as_str),
        Limits::default(),
    )
    .expect("2,000 escaped literal Denies should stay within default work budget");
    assert_eq!(escaped_diff.tools.len(), 2000);
    assert!(
        escaped_diff
            .tools
            .iter()
            .all(|t| t.after.covered && t.after.effect == Deny)
    );
    let literal_view = PolicyView {
        unknown: UnknownToolAction::Deny,
        rules: &escaped_rules[..1],
    };
    let mut lim = Limits::default();
    let both =
        PolicyAccess::describe(literal_view, ["delete_0[*]", r"delete_0\[\*\]"], &mut lim).unwrap();
    assert!(both.tools.iter().all(|t| t.covered && t.effect == Deny));
}

#[test]
fn signed_zero_predicates_match_evaluator_equality() {
    use PolicyEffect::*;

    let check = |before: &[PolicyRule], after: &[PolicyRule]| {
        let d = compare_policies(
            ServiceKind::McpRemote,
            Some(PolicyView {
                unknown: UnknownToolAction::Deny,
                rules: before,
            }),
            PolicyView {
                unknown: UnknownToolAction::Deny,
                rules: after,
            },
            ["get_a"],
            Limits::default(),
        )
        .unwrap();
        (d.tools[0].change, d.loosens, d.newly_allowed)
    };

    // Removing Deny(-0.0) beside Allow(0.0) opens {"id": 0.0} (and -0.0) -> Looser + newly_allowed.
    let allow_pos = when(r#"{"arg_equals":{"id":0.0}}"#, rule("get_a", Allow));
    let deny_neg = when(r#"{"arg_equals":{"id":-0.0}}"#, rule("get_a", Deny));
    assert_eq!(
        check(
            &[allow_pos.clone(), deny_neg.clone()],
            std::slice::from_ref(&allow_pos),
        ),
        (Change::Looser, true, vec!["get_a".to_owned()])
    );
    // Reverse direction tightens.
    assert_eq!(
        check(
            std::slice::from_ref(&allow_pos),
            &[allow_pos.clone(), deny_neg.clone()],
        ),
        (Change::Tighter, false, vec![])
    );

    // Nested array, nested object, and arg_allowed_values all canonicalize -0.0 == 0.0.
    for (allow_c, deny_c) in [
        (
            r#"{"arg_equals":{"id":[0.0]}}"#,
            r#"{"arg_equals":{"id":[-0.0]}}"#,
        ),
        (
            r#"{"arg_equals":{"id":{"x":0.0}}}"#,
            r#"{"arg_equals":{"id":{"x":-0.0}}}"#,
        ),
        (
            r#"{"arg_allowed_values":{"id":[0.0]}}"#,
            r#"{"arg_allowed_values":{"id":[-0.0,1.0]}}"#,
        ),
    ] {
        let a = when(allow_c, rule("get_a", Allow));
        let d = when(deny_c, rule("get_a", Deny));
        assert_eq!(
            check(&[a.clone(), d], &[a]),
            (Change::Looser, true, vec!["get_a".to_owned()]),
            "{allow_c} vs {deny_c}"
        );
    }

    // Integer 0 and float 0.0 stay distinct (matching serde_json::Value equality).
    let deny_int = when(r#"{"arg_equals":{"id":0}}"#, rule("get_a", Deny));
    assert_eq!(
        check(&[allow_pos.clone(), deny_int], &[allow_pos]),
        (Change::Same, false, vec![])
    );
}

#[test]
fn relaxing_approval_mode_loosens_policy_while_tightening_does_not() {
    use mast_core::ApprovalMode::{Any, Once, OncePasskey};
    let with_mode = |mode| PolicyRule {
        approval_mode: mode,
        ..rule("get_a", PolicyEffect::Ask)
    };
    let any = with_mode(Any);
    let once = with_mode(Once);
    let passkey = with_mode(OncePasskey);

    // Tightening any -> once -> once_passkey never loosens.
    for (before, after) in [(&any, &once), (&once, &passkey), (&any, &passkey)] {
        let d = diff(
            ServiceKind::McpRemote,
            std::slice::from_ref(before),
            std::slice::from_ref(after),
        );
        assert!(!d.loosens, "{before:?} -> {after:?} must not loosen");
    }

    // Relaxing once_passkey -> once -> any loosens because Leases/promotion or non-Passkey
    // approvals become permitted.
    for (before, after) in [(&passkey, &once), (&once, &any), (&passkey, &any)] {
        let d = diff(
            ServiceKind::McpRemote,
            std::slice::from_ref(before),
            std::slice::from_ref(after),
        );
        assert!(d.loosens, "{before:?} -> {after:?} must flag loosening");
        assert!(
            d.rules
                .iter()
                .any(|r| r.change == RuleChange::Removed && r.loosens),
            "removed stricter rule must report loosens = true"
        );
    }

    // Adding a higher-priority weaker Ask rule while keeping the priority-100 `once_passkey` rule
    // shadows the stricter rule and MUST flag `loosens = true` (Astra S2).
    let kept_strict = PolicyRule {
        id: "strict-100".into(),
        approval_mode: OncePasskey,
        priority: 100,
        ..rule("get_a", PolicyEffect::Ask)
    };
    for weaker in [
        PolicyRule {
            id: "shadow-exact-any".into(),
            approval_mode: Any,
            priority: 10,
            ..rule("get_a", PolicyEffect::Ask)
        },
        PolicyRule {
            id: "shadow-exact-once".into(),
            approval_mode: Once,
            priority: 10,
            ..rule("get_a", PolicyEffect::Ask)
        },
        when(
            r#"{"arg_equals":{"zone":"staging"}}"#,
            PolicyRule {
                id: "shadow-cond-any".into(),
                approval_mode: Any,
                priority: 10,
                ..rule("get_a", PolicyEffect::Ask)
            },
        ),
        PolicyRule {
            id: "shadow-glob-any".into(),
            approval_mode: Any,
            priority: 10,
            ..rule("get_*", PolicyEffect::Ask)
        },
    ] {
        let after = [kept_strict.clone(), weaker.clone()];
        let d = diff(
            ServiceKind::McpRemote,
            std::slice::from_ref(&kept_strict),
            &after,
        );
        assert!(
            d.loosens,
            "higher-priority weaker rule {weaker:?} shadowing {kept_strict:?} must loosen"
        );
        assert_eq!(d.tools[0].change, Change::Looser);
    }

    // Removing or shadowing a stricter conditional Ask guard above an unconditional `any` rule
    // also loosens.
    let mixed_before = [
        PolicyRule {
            id: "default-any".into(),
            approval_mode: Any,
            priority: 100,
            ..rule("get_a", PolicyEffect::Ask)
        },
        when(
            r#"{"arg_equals":{"zone":"prod"}}"#,
            PolicyRule {
                id: "prod-passkey".into(),
                approval_mode: OncePasskey,
                priority: 10,
                ..rule("get_a", PolicyEffect::Ask)
            },
        ),
    ];
    let dropped_guard = diff(ServiceKind::McpRemote, &mixed_before, &mixed_before[..1]);
    assert!(dropped_guard.loosens);

    // Adding a LOWER-priority weaker rule beneath `kept_strict` (never reached) or a HIGHER-priority
    // STRICTER rule above an `any` rule does NOT loosen.
    let unreachable_weaker = [
        kept_strict.clone(),
        PolicyRule {
            id: "below-200".into(),
            approval_mode: Any,
            priority: 200,
            ..rule("get_a", PolicyEffect::Ask)
        },
    ];
    assert!(
        !diff(
            ServiceKind::McpRemote,
            std::slice::from_ref(&kept_strict),
            &unreachable_weaker,
        )
        .loosens
    );

    let compare_single = |tool: &str, before: &[PolicyRule], after: &[PolicyRule]| {
        compare_policies(
            ServiceKind::McpRemote,
            Some(PolicyView {
                unknown: UnknownToolAction::Deny,
                rules: before,
            }),
            PolicyView {
                unknown: UnknownToolAction::Deny,
                rules: after,
            },
            [tool],
            Limits::default(),
        )
        .unwrap()
    };

    // Case A (default-deny in-place relaxation): fallback `Deny`, conditional `export`
    // `ask`/`once_passkey` (`zone=prod`) relaxed to `ask`/`any` with the same condition ->
    // `loosens == true`, tool `Change::Looser` (and reverse direction is `Tighter`, not looser).
    let export_prod_passkey = when(
        r#"{"arg_equals":{"zone":"prod"}}"#,
        PolicyRule {
            id: "export-prod-pk".into(),
            approval_mode: OncePasskey,
            priority: 100,
            ..rule("export", PolicyEffect::Ask)
        },
    );
    let export_prod_any = when(
        r#"{"arg_equals":{"zone":"prod"}}"#,
        PolicyRule {
            id: "export-prod-any".into(),
            approval_mode: Any,
            priority: 100,
            ..rule("export", PolicyEffect::Ask)
        },
    );
    let case_a = compare_single(
        "export",
        std::slice::from_ref(&export_prod_passkey),
        std::slice::from_ref(&export_prod_any),
    );
    assert!(case_a.loosens);
    assert_eq!(case_a.tools[0].change, Change::Looser);

    let case_a_reverse = compare_single(
        "export",
        std::slice::from_ref(&export_prod_any),
        std::slice::from_ref(&export_prod_passkey),
    );
    assert!(!case_a_reverse.loosens);
    assert_eq!(case_a_reverse.tools[0].change, Change::Tighter);

    // Case B (default-deny + higher-priority conditional shadow): fallback `Deny`, `export`
    // `ask`/`once_passkey` (priority 100, `zone=prod`) + added `export` `ask`/`any`
    // (priority 10, `zone=prod`) -> `loosens == true`, tool `Change::Looser`.
    let case_b_after = [
        export_prod_passkey.clone(),
        when(
            r#"{"arg_equals":{"zone":"prod"}}"#,
            PolicyRule {
                id: "export-prod-shadow".into(),
                approval_mode: Any,
                priority: 10,
                ..rule("export", PolicyEffect::Ask)
            },
        ),
    ];
    let case_b = compare_single(
        "export",
        std::slice::from_ref(&export_prod_passkey),
        &case_b_after,
    );
    assert!(case_b.loosens);
    assert_eq!(case_b.tools[0].change, Change::Looser);

    // Case B2 (default-any + higher-priority conditional shadow): `get_a` `ask`/`any` (priority 100)
    // + `get_a` `ask`/`once_passkey` (priority 10, `zone=prod`) + added `get_a` `ask`/`any`
    // (priority 5, `zone=prod`) -> `loosens == true`, tool `Change::Looser`.
    let case_b2_after = [
        mixed_before[0].clone(),
        mixed_before[1].clone(),
        when(
            r#"{"arg_equals":{"zone":"prod"}}"#,
            PolicyRule {
                id: "prod-shadow-5".into(),
                approval_mode: Any,
                priority: 5,
                ..rule("get_a", PolicyEffect::Ask)
            },
        ),
    ];
    let case_b2 = compare_single("get_a", &mixed_before, &case_b2_after);
    assert!(case_b2.loosens);
    assert_eq!(case_b2.tools[0].change, Change::Looser);

    // Case C (identical mixed policy must NOT false-alarm): `allow` (`zone=staging`) +
    // `once_passkey` (`zone=prod`) + unconditional `any` compared to itself ->
    // `loosens == false`, tool `Change::Same`.
    let case_c_policy = [
        when(
            r#"{"arg_equals":{"zone":"staging"}}"#,
            PolicyRule {
                id: "staging-allow".into(),
                priority: 5,
                ..rule("get_a", PolicyEffect::Allow)
            },
        ),
        mixed_before[1].clone(),
        mixed_before[0].clone(),
    ];
    let case_c = compare_single("get_a", &case_c_policy, &case_c_policy);
    assert!(!case_c.loosens);
    assert_eq!(case_c.tools[0].change, Change::Same);
}
