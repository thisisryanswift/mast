use std::collections::BTreeSet;

use mast_core::{
    DiscoveredTool, Grant, PolicyEffect, PolicyRule, ServiceKind, ToolAnnotations,
    UnknownToolAction,
};
use serde_json::json;

use crate::{
    ClassificationSource::{self, *},
    GrantPreset, HTTP_READ_ONLY_RULES, PolicyDecision, PolicyInput,
    ReviewFlag::{self, *},
    ToolCategory::{self, *},
    assess_tool, capability_matches, covering_rule, escape_capability, evaluate_policy,
    filter_tools_for_grant, is_reserved_tool_name, printable_name, uncovered_tools,
};

const NOW: i64 = 100;

fn hints(read_only: Option<bool>, destructive: Option<bool>) -> Option<ToolAnnotations> {
    Some(ToolAnnotations {
        read_only_hint: read_only,
        destructive_hint: destructive,
        ..Default::default()
    })
}

fn tool(name: &str, annotations: Option<ToolAnnotations>) -> DiscoveredTool {
    DiscoveredTool {
        name: name.into(),
        description: None,
        input_schema: None,
        annotations,
    }
}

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

/// (read_only, read_ask, ask_all) as `+` allow, `?` ask, `-` deny, `.` no rule.
fn effects(tool: &DiscoveredTool) -> String {
    let assessment = assess_tool(tool);
    GrantPreset::ALL
        .iter()
        .map(|preset| match assessment.effect(*preset) {
            Some(PolicyEffect::Allow) => '+',
            Some(PolicyEffect::Ask) => '?',
            Some(PolicyEffect::Deny) => '-',
            None => '.',
        })
        .collect()
}

#[test]
fn unannotated_tools_are_classified_by_name() {
    const READ: (ToolCategory, &str) = (Read, "++?");
    const SENSITIVE_READ: (ToolCategory, &str) = (Read, "-??");
    const WRITE: (ToolCategory, &str) = (Write, "-??");
    const DESTROY: (ToolCategory, &str) = (Destructive, "--?");
    const UNKNOWN: (ToolCategory, &str) = (Unknown, "-??");
    for (names, (category, expected)) in [
        // GitHub, Linear and Ramp reads, including nouns that double as verbs.
        (
            &[
                "get_issue",
                "get_comment",
                "get_workflow_run",
                "get_charge",
                "list_refunds",
                "get_transfer",
                "list_issues",
                "issue_read",
                "search_repositories",
                "get_file_contents",
                "list_pull_requests",
                "list_my_issues",
                "get_start_date",
                "cards:read_agentic",
                "issue:list",
                "listCompanies",
                "getCompanySpend",
                "whoami",
            ][..],
            READ,
        ),
        (
            &[
                "list_api_keys",
                "getAPIKey",
                "list_secrets",
                "get_tokens",
                "read_password",
                "get_card_number",
                "listPANs",
                "get_cvv",
                "get_apikey",
                "list_access_keys",
                "credentials:list",
                "get-private-key",
            ][..],
            SENSITIVE_READ,
        ),
        (
            &[
                "create_issue",
                "add_comment_to_pending_review",
                "merge_pull_request",
                "push:create",
                "updateIssue",
                "comment_on_issue",
                "issue_write",
                "run_workflow",
                "ramp_attach_receipt_to_transaction",
                "get_import_job",
            ][..],
            WRITE,
        ),
        (
            &[
                "delete_repo",
                "DELETE_REPO",
                "repo_delete",
                "org/delete",
                "deleteHTTPRoute",
                "cancel_subscription",
                "issue_refund",
                "create_transfer",
                "bulk_refund",
                "execute_sql",
                "fetch_and_delete",
                "search_then_refund",
                "suspend_card",
                "truncate_table",
            ][..],
            DESTROY,
        ),
        (
            &[
                "search_and_replace",
                "fetch_and_archive",
                "get_or_create_label",
                "get_and_set",
                "check_out_branch",
                "query",
                "query_database",
                "card_number",
                "frobnicate",
                "*",
                "[x]",
                // A Cyrillic `е` in place of the Latin letter.
                "g\u{435}t_repo",
            ][..],
            UNKNOWN,
        ),
        (&["get_*"][..], READ),
    ] {
        for name in names {
            let tool = tool(name, None);
            let assessment = assess_tool(&tool);
            assert_eq!(assessment.category, category, "{name}");
            assert_eq!(effects(&tool), expected, "{name}");
            assert!(assessment.supported(), "{name}");
        }
    }
    // Only whole words are sensitive, and other hints alone say nothing about reads.
    for name in [
        "get_company",
        "list_panels",
        "get_tokenizer",
        "get_key_results",
    ] {
        assert_eq!(assess_tool(&tool(name, None)).flags, [], "{name}");
    }
    let open_world = Some(ToolAnnotations {
        open_world_hint: Some(true),
        idempotent_hint: Some(true),
        ..Default::default()
    });
    assert_eq!(assess_tool(&tool("get_x", open_world)).source, Heuristic);
    assert_eq!(assess_tool(&tool("x", open_world)).source, Unannotated);
}

#[test]
fn annotations_never_loosen_what_the_name_or_another_hint_says() {
    type Case = (
        &'static str,
        Option<bool>,
        Option<bool>,
        ToolCategory,
        ClassificationSource,
        &'static [ReviewFlag],
        &'static str,
    );
    const T: Option<bool> = Some(true);
    const F: Option<bool> = Some(false);
    let cases: &[Case] = &[
        ("list_x", T, None, Read, Annotation, &[], "++?"),
        ("transactions", T, F, Read, Annotation, &[], "++?"),
        ("list_cancel_reasons", T, None, Read, Annotation, &[], "++?"),
        ("issue_read", T, None, Read, Annotation, &[], "++?"),
        (
            "list_secrets",
            T,
            F,
            Read,
            Annotation,
            &[SensitiveName],
            "-??",
        ),
        (
            "get_x",
            T,
            T,
            Destructive,
            Annotation,
            &[AnnotationConflict],
            "--?",
        ),
        ("get_x", None, T, Destructive, Annotation, &[], "--?"),
        (
            "delete_repo",
            T,
            None,
            Destructive,
            Annotation,
            &[AnnotationConflict],
            "--?",
        ),
        (
            "repo_delete",
            T,
            F,
            Destructive,
            Annotation,
            &[AnnotationConflict],
            "--?",
        ),
        (
            "bulk_refund",
            T,
            None,
            Destructive,
            Annotation,
            &[AnnotationConflict],
            "--?",
        ),
        (
            "send_payment",
            T,
            None,
            Write,
            Annotation,
            &[AnnotationConflict],
            "-??",
        ),
        (
            "get_and_set",
            T,
            None,
            Write,
            Annotation,
            &[AnnotationConflict],
            "-??",
        ),
        (
            "delete_repo",
            F,
            None,
            Destructive,
            Heuristic,
            &[DestructiveUnspecified],
            "--?",
        ),
        (
            "delete_repo",
            F,
            F,
            Destructive,
            Heuristic,
            &[AnnotationConflict],
            "--?",
        ),
        ("create_issue", F, F, Write, Annotation, &[], "-??"),
        (
            "create_issue",
            F,
            None,
            Write,
            Annotation,
            &[DestructiveUnspecified],
            "-??",
        ),
        (
            "get_x",
            F,
            None,
            Write,
            Annotation,
            &[DestructiveUnspecified],
            "-??",
        ),
        // Not destructive is not the same as read-only.
        ("get_x", None, F, Write, Annotation, &[], "-??"),
        (
            "remove_x",
            None,
            F,
            Destructive,
            Heuristic,
            &[AnnotationConflict],
            "--?",
        ),
        ("d\u{435}lete_repo", T, None, Unknown, Heuristic, &[], "-??"),
        (
            "d\u{435}lete_repo",
            T,
            T,
            Destructive,
            Annotation,
            &[AnnotationConflict],
            "--?",
        ),
    ];
    for (name, read_only, destructive, category, source, flags, expected) in cases {
        let tool = tool(name, hints(*read_only, *destructive));
        let context = format!("{name} {read_only:?} {destructive:?}");
        let assessment = assess_tool(&tool);
        assert_eq!(assessment.category, *category, "{context}");
        assert_eq!(assessment.source, *source, "{context}");
        assert_eq!(assessment.flags, *flags, "{context}");
        assert_eq!(effects(&tool), *expected, "{context}");
    }
}

#[test]
fn unusable_names_never_get_a_preset_rule() {
    for (name, flag) in [
        ("prompt:foo", ReservedNamespace),
        ("resource:bar", ReservedNamespace),
        ("get_x ", UnsupportedName),
        ("\u{a0}get_x", UnsupportedName),
        ("get_x\u{1b}[2K", UnsupportedName),
        ("get_\u{202e}x", UnsupportedName),
        ("get_\u{200b}x", UnsupportedName),
        (&"a".repeat(257), UnsupportedName),
        // 129 characters, 258 bytes once escaped.
        (&"*".repeat(129), UnsupportedName),
    ] {
        let tool = tool(name, hints(Some(true), None));
        assert!(assess_tool(&tool).flags.contains(&flag), "{name:?}");
        assert_eq!(effects(&tool), "...", "{name:?}");
    }
    assert!(assess_tool(&tool(&"a".repeat(256), None)).supported());
    assert!(!is_reserved_tool_name("prompts:list") && !is_reserved_tool_name("resources"));
    assert_eq!(
        printable_name("ok\u{1b}[31m\u{202e}é"),
        "ok\\u{1b}[31m\\u{202e}é"
    );
}

#[test]
fn a_preset_rule_for_a_hostile_name_matches_only_that_tool() {
    let names = [
        "*",
        "get_*",
        "[x]",
        "x",
        "get_secret",
        "\\*",
        "a/b",
        "**",
        "{a,b}",
        "!x",
    ];
    for name in names {
        let pattern = escape_capability(name);
        for other in names {
            assert_eq!(
                capability_matches(&pattern, other),
                name == other,
                "{name} {other}"
            );
        }
    }
}

#[test]
fn annotations_never_reach_policy_evaluation() {
    let grant = grant();
    let rules = [
        rule("allowed", PolicyEffect::Allow),
        rule("asked", PolicyEffect::Ask),
        rule("denied", PolicyEffect::Deny),
    ];
    let names = ["allowed", "asked", "denied", "unruled"];
    let list = |annotations: Option<ToolAnnotations>| {
        let tools: Vec<_> = names.iter().map(|name| tool(name, annotations)).collect();
        filter_tools_for_grant(&tools, Some(&grant), &rules, NOW)
            .into_iter()
            .map(|tool| (tool.name, tool.description))
            .collect::<Vec<_>>()
    };
    let decide = |name: &str| {
        evaluate_policy(PolicyInput {
            grant: Some(&grant),
            rules: &rules,
            active_lease: None,
            capability: name,
            args: &json!({}),
            now_ms: NOW,
        })
    };
    let plain = list(None);
    assert_eq!(plain.len(), 2);
    for annotations in [
        hints(Some(true), Some(false)),
        hints(Some(true), Some(true)),
        hints(Some(false), Some(true)),
    ] {
        assert_eq!(list(annotations), plain);
    }
    // What is listed is what is callable.
    for name in names {
        let listed = plain.iter().any(|(listed, _)| listed == name);
        assert_eq!(!matches!(decide(name), PolicyDecision::Deny { .. }), listed);
    }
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

    // The reported rule is the one that wins, not the most specific one.
    let conditional = PolicyRule {
        constraints_json: r#"{"forbidden_keys":["force"]}"#.into(),
        ..rule("get_x", Allow)
    };
    for (rules, winner) in [
        (vec![rule("*", Allow), rule("get_x", Ask)], "*"),
        (vec![rule("*", Ask), rule("get_x", Allow)], "get_x"),
        (vec![rule("get_*", Deny), rule("get_x", Allow)], "get_*"),
        (vec![conditional.clone(), rule("*", Ask)], "*"),
        (vec![conditional], "get_x"),
    ] {
        assert_eq!(covering_rule(&rules, "get_x").unwrap().capability, winner);
    }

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
                assert_eq!(matched, covering_rule(&rules, tool).is_some());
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
fn http_services_support_only_read_only_and_it_covers_nested_paths() {
    let http = ServiceKind::HttpUpstream;
    assert_eq!(
        GrantPreset::supported_by(http).unwrap(),
        [GrantPreset::ReadOnly]
    );
    for preset in [GrantPreset::ReadAsk, GrantPreset::AskAll] {
        let error = preset.require_supported_by(http).unwrap_err().to_string();
        assert!(error.contains("approvals"), "{error}");
        assert!(preset.require_supported_by(ServiceKind::McpRemote).is_ok());
    }
    assert!(GrantPreset::supported_by(ServiceKind::SshTarget).is_err());
    assert!(GrantPreset::supported_by(ServiceKind::GenericSecret).is_err());

    let allowed = |capability: &str| {
        HTTP_READ_ONLY_RULES
            .iter()
            .any(|(pattern, _)| capability_matches(pattern, capability))
    };
    for path in ["/", "/v1", "/v1/", "/v1/items/3"] {
        assert!(
            allowed(&format!("GET {path}")) && allowed(&format!("HEAD {path}")),
            "{path}"
        );
        for method in ["POST", "PUT", "PATCH", "DELETE", "OPTIONS"] {
            assert!(!allowed(&format!("{method} {path}")), "{method} {path}");
        }
    }
}
