use std::collections::BTreeSet;

use mast_core::{Grant, PolicyEffect, PolicyRule, ServiceKind, UnknownToolAction};
use serde_json::json;

use crate::{
    Change, PolicyDecision, PolicyDiff, PolicyIndex, PolicyInput, PolicyView, ToolAccess,
    compare_policies, evaluate_policy, uncovered_tools,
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
    PolicyIndex::new(grant.unknown_tool_action, rules).access(tool)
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
    compare_policies(kind, Some(view(before)), view(after), tools)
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
            let decided = match evaluate_policy(PolicyInput {
                grant: Some(&grant()),
                rules: &rules,
                active_lease: None,
                capability: "get_x",
                args: &args,
                now_ms: NOW,
            }) {
                PolicyDecision::Allow { .. } => Allow,
                PolicyDecision::Ask { .. } => Ask,
                PolicyDecision::Deny { .. } => Deny,
            };
            assert!(access.possible.contains(&decided), "{context} {args}");
            if args == json!({}) {
                assert_eq!(decided, empty, "{context}");
            }
        }
    }
    let refused = access_of(&grant(), &[rule("**", Allow)], "prompt:x");
    assert!(refused.refused && !refused.may_allow());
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
    assert_eq!(bypass.retained_patterns[0].capability, "*");
    assert_eq!(change(&bypass, "get_a"), Change::Looser);
    assert_eq!(change(&bypass, "get_b"), Change::Same);

    // Clearing a Deny uncovers the Allow glob beneath it.
    let uncovered = diff(
        mcp,
        &[rule("*", Allow), rule("get_b", Deny)],
        &[rule("*", Allow)],
    );
    assert_eq!(uncovered.newly_allowed, ["get_b"]);
    assert!(uncovered.rules[0].loosens && !uncovered.rules[0].added);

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
    let fallback = compare_policies(mcp, None, ask_view, ["get_a"]);
    assert!(fallback.loosens && fallback.newly_allowed.is_empty());
}
