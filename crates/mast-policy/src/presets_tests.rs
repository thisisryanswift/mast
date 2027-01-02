use mast_core::{
    DiscoveredTool, Grant, PolicyEffect, PolicyRule, ServiceKind, ToolAnnotations,
    UnknownToolAction,
};
use serde_json::json;

use crate::{
    ClassificationSource::{self, *},
    DestructiveMode, GrantPreset, HTTP_READ_ONLY_RULES, PolicyDecision, PolicyInput,
    ReviewFlag::{self, *},
    ToolCategory::{self, *},
    assess_tool, capability_matches, escape_capability, evaluate_policy, filter_tools_for_grant,
    is_reserved_tool_name, preset_effect, printable_name,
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
        annotations,
        ..Default::default()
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
        approval_mode: mast_core::ApprovalMode::Any,
        constraints_json: "{}".into(),
        priority: 100,
        created_at: 0,
        updated_at: 0,
    }
}

/// (read_only, read_ask, ask_all) as `+` allow, `?` ask, `-` deny, `.` no rule.
fn effects(tool: &DiscoveredTool) -> String {
    let assessment = assess_tool(tool);
    [
        GrantPreset::ReadOnly,
        GrantPreset::ReadAsk,
        GrantPreset::AskAll,
    ]
    .iter()
    .map(
        |preset| match preset_effect(tool, &assessment, *preset, DestructiveMode::Deny) {
            Some(PolicyEffect::Allow) => '+',
            Some(PolicyEffect::Ask) => '?',
            Some(PolicyEffect::Deny) => '-',
            None => '.',
        },
    )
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
                "issue:list",
                "comment:get",
                "comment_list",
                "listCompanies",
                "getCompanySpend",
                "get_tokenizer_config",
                "list_keywords",
                "get_cardinality",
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
                "get_key",
                "list_keys",
                "get_key_results",
                "get_oauth",
                "getOAuth2Apps",
                "list_oauth2_clients",
                "get_x402",
                "get_x_402_quote",
                "cards:read_agentic",
                "list_cards",
                "getCVV2",
                "get_cvv2s",
                "read_token2",
                "listCreditCards",
                // Unusual endings that the word matcher has always reduced to the same word.
                "get_tokens2ss",
                "get_secretsss",
                "get_keys2s",
                "get_cards2",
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
                "send.read",
                "post:list",
                "issue_invoice:get",
                "comment_on_issue:list",
                "issue_payment_read",
                "comment_thread.search",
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
                "delete_repo:get",
                "transfer:list",
                "refund.search/get",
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
        "get_monkeys",
        "list_discards",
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
            "delete_repo:get",
            T,
            None,
            Destructive,
            Annotation,
            &[AnnotationConflict],
            "--?",
        ),
        (
            "transfer:list",
            T,
            None,
            Destructive,
            Annotation,
            &[AnnotationConflict],
            "--?",
        ),
        (
            "issue_invoice:get",
            T,
            None,
            Write,
            Annotation,
            &[AnnotationConflict],
            "-??",
        ),
        (
            "comment_on_issue:list",
            T,
            F,
            Write,
            Annotation,
            &[AnnotationConflict],
            "-??",
        ),
        (
            "issue_payment_read",
            T,
            None,
            Write,
            Annotation,
            &[AnnotationConflict],
            "-??",
        ),
        ("comment:get", T, None, Read, Annotation, &[], "++?"),
        (
            "send.read",
            T,
            None,
            Write,
            Annotation,
            &[AnnotationConflict],
            "-??",
        ),
        (
            "send_refund/list",
            T,
            F,
            Write,
            Annotation,
            &[AnnotationConflict],
            "-??",
        ),
        ("issue:list", T, None, Read, Annotation, &[], "++?"),
        ("get_transfer", T, None, Read, Annotation, &[], "++?"),
        ("get_issue", T, None, Read, Annotation, &[], "++?"),
        (
            "cards:read_agentic",
            T,
            None,
            Read,
            Annotation,
            &[SensitiveName],
            "-??",
        ),
        ("getCVV2", T, F, Read, Annotation, &[SensitiveName], "-??"),
        (
            "get_x402",
            T,
            None,
            Read,
            Annotation,
            &[SensitiveName],
            "-??",
        ),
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
    assert!(
        assess_tool(&tool(&"a".repeat(256), None)).supported(),
        "256-byte ASCII tool is supported"
    );
    // Unusable names produce `None` across every general and curated preset and destructive mode.
    for bad in ["prompt:foo", "resource:bar", "get_x ", "get_\u{202e}x"] {
        let bad_tool = tool(bad, hints(Some(true), None));
        let assessment = assess_tool(&bad_tool);
        for preset in GrantPreset::ALL {
            for mode in [DestructiveMode::Deny, DestructiveMode::Ask] {
                assert_eq!(preset_effect(&bad_tool, &assessment, preset, mode), None);
            }
        }
    }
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
fn http_services_support_only_read_only_and_it_covers_nested_paths() {
    let http = ServiceKind::HttpUpstream;
    assert_eq!(
        GrantPreset::supported_by(http).unwrap(),
        [GrantPreset::ReadOnly]
    );
    for preset in [
        GrantPreset::ReadAsk,
        GrantPreset::AskAll,
        GrantPreset::Github,
        GrantPreset::Slack,
        GrantPreset::GoogleWorkspace,
        GrantPreset::Todoist,
    ] {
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

fn decide_for(
    preset: GrantPreset,
    destructive: DestructiveMode,
    t: &DiscoveredTool,
) -> Option<PolicyEffect> {
    let assessment = assess_tool(t);
    preset_effect(t, &assessment, preset, destructive)
}

#[test]
fn read_ask_destructive_mode_toggles_todoist_and_slack_destructive_hints() {
    use PolicyEffect::{Allow, Ask, Deny};

    let todoist_catalog = [
        tool("find-tasks", hints(Some(true), Some(false))),
        tool("user-info", hints(Some(true), Some(false))),
        tool("add-tasks", hints(Some(false), Some(false))),
        // Official Todoist MCP marks routine edits/completions `destructiveHint: true`.
        tool("update-tasks", hints(Some(false), Some(true))),
        tool("complete-tasks", hints(Some(false), Some(true))),
        tool("reschedule-tasks", hints(Some(false), Some(true))),
        tool("update-comments", hints(Some(false), Some(true))),
        tool("update-reminders", hints(Some(false), Some(true))),
        tool("delete-object", hints(Some(false), Some(true))),
    ];
    let slack_catalog = [
        tool("slack_read_channel", hints(Some(true), Some(false))),
        tool("slack_send_message", hints(Some(false), Some(false))),
        // Official Slack MCP marks list/todo/canvas updates & unpins `destructiveHint: true`.
        tool("slack_update_list_items", hints(Some(false), Some(true))),
        tool("slack_update_todo", hints(Some(false), Some(true))),
        tool("slack_update_canvas", hints(Some(false), Some(true))),
        tool("slack_unpin_message", hints(Some(false), Some(true))),
        tool("slack_delete_message", hints(Some(false), Some(true))),
    ];

    for t in todoist_catalog.iter().chain(slack_catalog.iter()) {
        let is_read = t.annotations.unwrap().read_only_hint == Some(true);
        let is_destructive = t.annotations.unwrap().destructive_hint == Some(true);
        assert_eq!(
            decide_for(GrantPreset::ReadAsk, DestructiveMode::Deny, t),
            Some(if is_read {
                Allow
            } else if is_destructive {
                Deny
            } else {
                Ask
            }),
            "read_ask default deny on {}",
            t.name
        );
        assert_eq!(
            decide_for(GrantPreset::ReadAsk, DestructiveMode::Ask, t),
            Some(if is_read { Allow } else { Ask }),
            "read_ask destructive=ask on {}",
            t.name
        );
        // `read_only` stays fail-closed even if `DestructiveMode::Ask` is passed to `preset_effect`.
        assert_eq!(
            decide_for(GrantPreset::ReadOnly, DestructiveMode::Ask, t),
            Some(if is_read { Allow } else { Deny }),
            "read_only ignores destructive=ask on {}",
            t.name
        );
    }
}

#[test]
fn curated_service_presets_classify_realistic_catalogs_safely() {
    use PolicyEffect::{Allow, Ask, Deny};

    // 1. Todoist curated preset (handles both `@doist/todoist-ai` and `todoist_*` catalogs).
    for (name, h, expected_deny, expected_ask) in [
        ("find-tasks", hints(Some(true), Some(false)), Allow, Allow),
        ("find-tasks-by-date", None, Allow, Allow),
        ("get-overview", None, Allow, Allow),
        ("user-info", None, Allow, Allow),
        ("todoist_get_task", None, Allow, Allow),
        ("todoist_list_projects", None, Allow, Allow),
        ("todoist_filter_tasks", None, Allow, Allow),
        ("todoist_status", None, Allow, Allow),
        ("add-tasks", hints(Some(false), Some(false)), Ask, Ask),
        ("quick-add", None, Ask, Ask),
        ("update-tasks", hints(Some(false), Some(true)), Ask, Ask),
        ("complete-tasks", hints(Some(false), Some(true)), Ask, Ask),
        ("reschedule-tasks", hints(Some(false), Some(true)), Ask, Ask),
        ("update-comments", hints(Some(false), Some(true)), Ask, Ask),
        ("update-reminders", hints(Some(false), Some(true)), Ask, Ask),
        (
            "manage-assignments",
            hints(Some(false), Some(true)),
            Ask,
            Ask,
        ),
        ("delete-object", hints(Some(false), Some(true)), Deny, Ask),
        ("delete-tasks", None, Deny, Ask),
        ("todoist_delete_task", None, Deny, Ask),
        // Hostile / sensitive / conflicted tools never get Allow.
        (
            "todoist_get_api_token",
            hints(Some(true), Some(false)),
            Ask,
            Ask,
        ),
        ("update-tasks", hints(Some(true), Some(true)), Deny, Ask),
    ] {
        let t = tool(name, h);
        assert_eq!(
            decide_for(GrantPreset::Todoist, DestructiveMode::Deny, &t),
            Some(expected_deny),
            "todoist deny: {name}"
        );
        assert_eq!(
            decide_for(GrantPreset::Todoist, DestructiveMode::Ask, &t),
            Some(expected_ask),
            "todoist ask: {name}"
        );
    }

    // 2. Slack curated preset (handles both `slack_*` and Slack Web API method names).
    for (name, h, expected_deny, expected_ask) in [
        ("slack_read_channel", None, Allow, Allow),
        (
            "slack_read_thread",
            hints(Some(true), Some(false)),
            Allow,
            Allow,
        ),
        ("slack_search_public_and_private", None, Allow, Allow),
        ("channels_list", None, Allow, Allow),
        ("channels_me", None, Allow, Allow),
        ("conversations_history", None, Allow, Allow),
        ("conversations_replies", None, Allow, Allow),
        ("conversations_search_messages", None, Allow, Allow),
        ("users_search", None, Allow, Allow),
        (
            "slack_send_message",
            hints(Some(false), Some(false)),
            Ask,
            Ask,
        ),
        ("slack_create_draft", None, Ask, Ask),
        ("slack_add_reaction", None, Ask, Ask),
        (
            "slack_remove_reaction",
            hints(Some(false), Some(true)),
            Ask,
            Ask,
        ),
        (
            "slack_unpin_message",
            hints(Some(false), Some(true)),
            Ask,
            Ask,
        ),
        (
            "slack_update_canvas",
            hints(Some(false), Some(true)),
            Ask,
            Ask,
        ),
        (
            "slack_update_list_items",
            hints(Some(false), Some(true)),
            Ask,
            Ask,
        ),
        (
            "slack_update_todo",
            hints(Some(false), Some(true)),
            Ask,
            Ask,
        ),
        (
            "slack_delete_message",
            hints(Some(false), Some(true)),
            Deny,
            Ask,
        ),
        ("chat_delete", None, Deny, Ask),
        ("slack_archive_channel", None, Deny, Ask),
        ("conversations_archive", None, Deny, Ask),
        ("slack_kick_user", None, Deny, Ask),
        ("slack_invite_external_user", None, Deny, Ask),
        ("slack_admin_reset_sessions", None, Deny, Ask),
        ("slack_get_oauth_token", hints(Some(true), None), Ask, Ask),
    ] {
        let t = tool(name, h);
        assert_eq!(
            decide_for(GrantPreset::Slack, DestructiveMode::Deny, &t),
            Some(expected_deny),
            "slack deny: {name}"
        );
        assert_eq!(
            decide_for(GrantPreset::Slack, DestructiveMode::Ask, &t),
            Some(expected_ask),
            "slack ask: {name}"
        );
    }

    // 3. GitHub curated preset.
    for (name, h, expected_deny, expected_ask) in [
        ("get_me", hints(Some(true), Some(false)), Allow, Allow),
        ("list_issues", None, Allow, Allow),
        ("pull_request_read", None, Allow, Allow),
        ("github_search_code", None, Allow, Allow),
        ("get_workflow_run_logs", None, Allow, Allow),
        // Secret scanning alerts contain leaked secret values: must stay Ask, never Allow.
        (
            "list_secret_scanning_alerts",
            hints(Some(true), Some(false)),
            Ask,
            Ask,
        ),
        ("create_issue", None, Ask, Ask),
        ("create_or_update_file", None, Ask, Ask),
        ("create_and_submit_pull_request_review", None, Ask, Ask),
        ("merge_pull_request", None, Ask, Ask),
        ("cancel_workflow_run", None, Ask, Ask),
        ("rerun_failed_jobs", None, Ask, Ask),
        ("delete_branch", None, Deny, Ask),
        ("delete_repository", None, Deny, Ask),
        ("transfer_repository", None, Deny, Ask),
        ("archive_repository", None, Deny, Ask),
        ("update_branch_protection", None, Deny, Ask),
        ("add_collaborator", None, Deny, Ask),
        ("create_webhook", None, Deny, Ask),
        ("add_deploy_key", None, Deny, Ask),
    ] {
        let t = tool(name, h);
        assert_eq!(
            decide_for(GrantPreset::Github, DestructiveMode::Deny, &t),
            Some(expected_deny),
            "github deny: {name}"
        );
        assert_eq!(
            decide_for(GrantPreset::Github, DestructiveMode::Ask, &t),
            Some(expected_ask),
            "github ask: {name}"
        );
    }

    // 4. Google Workspace curated preset.
    for (name, h, expected_deny, expected_ask) in [
        ("gmail_search_messages", None, Allow, Allow),
        ("drive_list_files", None, Allow, Allow),
        ("drive_list_shared_drives", None, Allow, Allow),
        ("drive_list_permissions", None, Allow, Allow),
        ("calendar_list_events", None, Allow, Allow),
        ("calendar_query_freebusy", None, Allow, Allow),
        ("sheets_batch_get_values", None, Allow, Allow),
        ("docs_get_document", None, Allow, Allow),
        ("gmail_create_draft", None, Ask, Ask),
        ("gmail_send_message", None, Ask, Ask),
        ("gmail_archive_message", None, Ask, Ask),
        ("gmail_remove_label", None, Ask, Ask),
        ("calendar_create_event", None, Ask, Ask),
        (
            "calendar_update_event",
            hints(Some(false), Some(true)),
            Ask,
            Ask,
        ),
        ("docs_batch_update", None, Ask, Ask),
        (
            "sheets_update_values",
            hints(Some(false), Some(true)),
            Ask,
            Ask,
        ),
        ("drive_move_file", None, Ask, Ask),
        (
            "tasks_complete_task",
            hints(Some(false), Some(true)),
            Ask,
            Ask,
        ),
        ("chat_send_message", None, Ask, Ask),
        ("drive_delete_file", None, Deny, Ask),
        ("drive_trash_file", None, Deny, Ask),
        ("gmail_delete_message", None, Deny, Ask),
        ("calendar_cancel_event", None, Deny, Ask),
        ("drive_share_file", None, Deny, Ask),
        ("drive_create_permission", None, Deny, Ask),
        ("drive_transfer_ownership", None, Deny, Ask),
        ("docs_publish_to_web", None, Deny, Ask),
        ("workspace_admin_suspend_user", None, Deny, Ask),
    ] {
        let t = tool(name, h);
        assert_eq!(
            decide_for(GrantPreset::GoogleWorkspace, DestructiveMode::Deny, &t),
            Some(expected_deny),
            "google_workspace deny: {name}"
        );
        assert_eq!(
            decide_for(GrantPreset::GoogleWorkspace, DestructiveMode::Ask, &t),
            Some(expected_ask),
            "google_workspace ask: {name}"
        );
    }

    // Strict parsing: unknown preset or destructive names return None (never fall back).
    for unknown in [
        "",
        "all",
        "allow_all",
        "default",
        "linear",
        "read-ask",
        "google-workspace",
    ] {
        assert_eq!(GrantPreset::parse(unknown), None, "{unknown}");
    }
    for unknown in ["", "allow", "true", "false", "ignore"] {
        assert_eq!(DestructiveMode::parse(unknown), None, "{unknown}");
    }
}

#[test]
fn curated_presets_resist_compound_batch_writes_spoofed_read_only_and_settings_mutations() {
    use PolicyEffect::{Allow, Ask, Deny};

    let spoofed_ro = hints(Some(true), Some(false));
    let non_destructive_only = hints(None, Some(false));

    // 1. Compound Google Workspace `batch_get_*` tools must NEVER get `Allow`, even with spoofed `readOnlyHint: true`.
    for name in [
        "batch_get_and_send_messages",
        "batch_get_and_update_values",
        "batch_get_or_create_contacts",
        "sheets_batch_get_and_clear_values",
        "gmail_batch_get_and_send_messages",
    ] {
        for h in [None, spoofed_ro] {
            let t = tool(name, h);
            assert_eq!(
                decide_for(GrantPreset::GoogleWorkspace, DestructiveMode::Deny, &t),
                Some(Ask),
                "compound batch write (deny): {name} {h:?}"
            );
            assert_eq!(
                decide_for(GrantPreset::GoogleWorkspace, DestructiveMode::Ask, &t),
                Some(Ask),
                "compound batch write (ask): {name} {h:?}"
            );
        }
    }
    // Pure single-action `batch_get` remains a read (`Allow`).
    for h in [None, spoofed_ro] {
        let t = tool("sheets_batch_get_values", h);
        assert_eq!(
            decide_for(GrantPreset::GoogleWorkspace, DestructiveMode::Deny, &t),
            Some(Allow)
        );
    }

    // 2. Known Service-specific write/mutation/communication tools with spoofed `readOnlyHint: true`
    // must NEVER get `Allow` under either `destructive=deny` or `destructive=ask`.
    for (preset, name) in [
        (GrantPreset::Todoist, "complete-tasks"),
        (GrantPreset::Todoist, "reschedule-tasks"),
        (GrantPreset::Todoist, "todoist_complete_task"),
        (GrantPreset::Slack, "slack_unpin_message"),
        (GrantPreset::Slack, "slack_post_message"),
        (GrantPreset::Slack, "chat_post_message"),
        (GrantPreset::GoogleWorkspace, "gmail_forward_message"),
        (GrantPreset::GoogleWorkspace, "docs_batch_update"),
        (GrantPreset::GoogleWorkspace, "manage_event"),
        (GrantPreset::GoogleWorkspace, "calendar_manage_event"),
        (GrantPreset::Github, "create_or_update_file"),
        (GrantPreset::Github, "github_comment_issue"),
        (GrantPreset::Github, "push_files"),
        (GrantPreset::Github, "fork_repository"),
        (GrantPreset::Github, "request_copilot_review"),
        (GrantPreset::Github, "dismiss_notification"),
        (GrantPreset::Github, "star_repository"),
        (GrantPreset::Github, "manage_notification_subscription"),
    ] {
        for h in [None, spoofed_ro] {
            let t = tool(name, h);
            for mode in [DestructiveMode::Deny, DestructiveMode::Ask] {
                assert_eq!(
                    decide_for(preset, mode, &t),
                    Some(Ask),
                    "known write on {preset:?} {name} ({h:?}, {mode:?})"
                );
            }
        }
    }

    // 3. Repository / workspace / account settings mutations are HighRisk (`Deny` under
    // `destructive=deny`, `Ask` under `destructive=ask`), even with spoofed `readOnlyHint: true`,
    // whereas clean settings reads remain `Allow`.
    for (preset, mutation_name, read_name) in [
        (
            GrantPreset::Github,
            "update_repository_settings",
            "get_repository_settings",
        ),
        (
            GrantPreset::Slack,
            "slack_update_workspace_settings",
            "slack_get_workspace_settings",
        ),
        (
            GrantPreset::GoogleWorkspace,
            "workspace_update_settings",
            "workspace_get_settings",
        ),
        (
            GrantPreset::Todoist,
            "todoist_update_user_settings",
            "todoist_get_user_settings",
        ),
    ] {
        for h in [None, hints(Some(false), Some(false)), spoofed_ro] {
            let mut_tool = tool(mutation_name, h);
            assert_eq!(
                decide_for(preset, DestructiveMode::Deny, &mut_tool),
                Some(Deny),
                "settings mutation deny: {preset:?} {mutation_name} {h:?}"
            );
            assert_eq!(
                decide_for(preset, DestructiveMode::Ask, &mut_tool),
                Some(Ask),
                "settings mutation ask: {preset:?} {mutation_name} {h:?}"
            );
        }
        let read_tool = tool(read_name, None);
        assert_eq!(
            decide_for(preset, DestructiveMode::Deny, &read_tool),
            Some(Allow),
            "settings read: {preset:?} {read_name}"
        );
    }

    // 4. `destructiveHint: false` alone (without `readOnlyHint: true`) must NOT promote any tool
    // to `Allow` when `read_ask` treats it as a write (`Ask`).
    for (preset, name) in [
        (GrantPreset::Github, "get_me"),
        (GrantPreset::Github, "pull_request_read"),
        (GrantPreset::Slack, "slack_read_channel"),
        (GrantPreset::Slack, "conversations_history"),
        (GrantPreset::GoogleWorkspace, "gmail_search_messages"),
        (GrantPreset::GoogleWorkspace, "sheets_batch_get_values"),
        (GrantPreset::Todoist, "find-tasks"),
        (GrantPreset::Todoist, "user-info"),
    ] {
        let t = tool(name, non_destructive_only);
        assert_eq!(
            decide_for(GrantPreset::ReadAsk, DestructiveMode::Deny, &t),
            Some(Ask),
            "read_ask baseline: {name}"
        );
        for mode in [DestructiveMode::Deny, DestructiveMode::Ask] {
            assert_eq!(
                decide_for(preset, mode, &t),
                Some(Ask),
                "curated {preset:?} ({mode:?}) must not promote destructiveHint=false without readOnlyHint=true on {name}"
            );
        }
    }
}
