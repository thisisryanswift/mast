use super::*;
use mast_core::{
    AuditRedactionMode, DiscoveredTool, EphemeralLease, Grant, PolicyEffect, PolicyRule,
    UnknownToolAction,
};
use serde_json::{Value, json};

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

fn rule(id: &str, effect: PolicyEffect) -> PolicyRule {
    PolicyRule {
        id: id.into(),
        grant_id: "grant".into(),
        capability: id.into(),
        effect,
        constraints_json: "{}".into(),
        priority: 100,
        created_at: 0,
        updated_at: 0,
    }
}

fn decide(
    grant: Option<&Grant>,
    rules: &[PolicyRule],
    lease: Option<&EphemeralLease>,
    args: &Value,
) -> PolicyDecision {
    evaluate_policy(PolicyInput {
        grant,
        rules,
        active_lease: lease,
        capability: "list_read",
        args,
        now_ms: NOW,
    })
}

#[test]
fn rule_effect_precedence_is_independent_of_order() {
    use PolicyEffect::*;
    let allow = PolicyRule {
        capability: "*".into(),
        ..rule("allow", Allow)
    };
    let ask = PolicyRule {
        capability: "list_*".into(),
        ..rule("ask", Ask)
    };
    let deny = PolicyRule {
        capability: "*_read".into(),
        ..rule("deny", Deny)
    };
    let grant = grant();
    for rules in [
        vec![allow.clone(), ask.clone(), deny.clone()],
        vec![deny.clone(), ask.clone(), allow.clone()],
        vec![allow.clone(), deny.clone()],
        vec![ask.clone(), deny],
    ] {
        assert!(
            matches!(decide(Some(&grant), &rules, None, &json!({})), PolicyDecision::Deny { matched_rule_id: Some(id), .. } if id.as_str() == "deny")
        );
    }
    for rules in [vec![allow.clone(), ask.clone()], vec![ask.clone(), allow]] {
        assert!(
            matches!(decide(Some(&grant), &rules, None, &json!({})), PolicyDecision::Allow { matched_rule_id: Some(id), lease_id: None, .. } if id.as_str() == "allow")
        );
    }
    assert!(
        matches!(decide(Some(&grant), &[ask], None, &json!({})), PolicyDecision::Ask { matched_rule_id: Some(id), .. } if id.as_str() == "ask")
    );
}

#[test]
fn inactive_grants_deny_and_unknown_tools_follow_the_grant() {
    let mut grant = grant();
    let allow = rule("list_read", PolicyEffect::Allow);
    let args = json!({});
    assert!(matches!(
        decide(Some(&grant), &[], None, &args),
        PolicyDecision::Deny {
            matched_rule_id: None,
            ..
        }
    ));
    grant.unknown_tool_action = UnknownToolAction::Ask;
    assert!(matches!(
        decide(Some(&grant), &[], None, &args),
        PolicyDecision::Ask {
            matched_rule_id: None,
            ..
        }
    ));
    let expired = Grant {
        expires_at: Some(NOW),
        ..grant.clone()
    };
    let revoked = Grant {
        revoked_at: Some(1),
        ..grant.clone()
    };
    for inactive in [None, Some(&expired), Some(&revoked)] {
        assert!(matches!(
            decide(inactive, std::slice::from_ref(&allow), None, &args),
            PolicyDecision::Deny {
                matched_rule_id: None,
                ..
            }
        ));
    }
    let foreign = PolicyRule {
        grant_id: "other".into(),
        ..allow
    };
    assert!(matches!(
        decide(Some(&grant), &[foreign], None, &args),
        PolicyDecision::Ask {
            matched_rule_id: None,
            ..
        }
    ));
}

#[test]
fn rules_of_equal_effect_use_priority_then_id_and_malformed_denies_block() {
    let grant = grant();
    let args = json!({});
    let preferred = PolicyRule {
        capability: "*".into(),
        priority: 1,
        ..rule("preferred", PolicyEffect::Allow)
    };
    let tied = PolicyRule {
        id: "tied".into(),
        ..preferred.clone()
    };
    let lower_priority = PolicyRule {
        id: "first".into(),
        priority: 2,
        ..preferred.clone()
    };
    let rules = [lower_priority, tied, preferred];
    assert!(matches!(
        decide(Some(&grant), &rules, None, &args),
        PolicyDecision::Allow { matched_rule_id: Some(id), .. } if id.as_str() == "preferred"
    ));

    let deny = PolicyRule {
        constraints_json: "{".into(),
        ..rule("list_read", PolicyEffect::Deny)
    };
    let rules = [deny, rules[2].clone()];
    assert!(matches!(
        decide(Some(&grant), &rules, None, &args),
        PolicyDecision::Deny { matched_rule_id: Some(id), .. } if id.as_str() == "list_read"
    ));
}

#[test]
fn only_active_matching_leases_override_policy() {
    let grant = grant();
    let ask = [rule("list_read", PolicyEffect::Ask)];
    let args = json!({"page": 1});
    let lease = EphemeralLease {
        id: "lease".into(),
        approval_request_id: "request".into(),
        grant_id: grant.id.clone(),
        capability: "list_read".into(),
        call_hash: None,
        remaining_uses: None,
        expires_at: NOW + 1,
        revoked_at: None,
        created_at: 0,
    };
    let exact = EphemeralLease {
        remaining_uses: Some(1),
        call_hash: Some(compute_call_hash("agent", "service", "list_read", &args)),
        ..lease.clone()
    };
    for active in [&lease, &exact] {
        assert!(
            matches!(decide(Some(&grant), &ask, Some(active), &args), PolicyDecision::Allow { matched_rule_id: None, lease_id: Some(id), .. } if id.as_str() == "lease")
        );
        assert!(matches!(
            decide(None, &ask, Some(active), &args),
            PolicyDecision::Deny {
                matched_rule_id: None,
                ..
            }
        ));
    }
    for inactive in [
        EphemeralLease {
            expires_at: NOW,
            ..lease.clone()
        },
        EphemeralLease {
            remaining_uses: Some(0),
            ..lease.clone()
        },
        EphemeralLease {
            revoked_at: Some(1),
            ..lease.clone()
        },
        EphemeralLease {
            capability: "different".into(),
            ..lease.clone()
        },
        EphemeralLease {
            grant_id: "other".into(),
            ..lease
        },
    ] {
        assert!(matches!(
            decide(Some(&grant), &ask, Some(&inactive), &args),
            PolicyDecision::Ask {
                matched_rule_id: Some(_),
                ..
            }
        ));
    }
    assert!(matches!(
        decide(Some(&grant), &ask, Some(&exact), &json!({"page": 2})),
        PolicyDecision::Ask {
            matched_rule_id: Some(_),
            ..
        }
    ));
}

#[test]
fn argument_constraints_are_conjunctive_and_reject_invalid_shapes() {
    let policies = r#"{"arg_equals":{"published":true},"arg_prefix":{"path":"/docs/"},"arg_allowed_values":{"page":[1,2,null]},"forbidden_keys":["override"]}"#;
    assert!(constraints_match("{}", &Value::Null));
    assert!(constraints_match(
        policies,
        &json!({"published":true,"path":"/docs/start","page":null})
    ));
    for args in [
        json!({"published":false,"path":"/docs/start","page":1}),
        json!({"published":true,"path":"/other","page":1}),
        json!({"published":true,"path":"/docs/start","page":3}),
        json!({"published":true,"path":"/docs/start"}),
        json!({"published":true,"path":"/docs/start","page":1,"override":null}),
        json!(["/docs/start"]),
    ] {
        assert!(!constraints_match(policies, &args));
    }
    let args = json!({});
    for invalid in [
        "{",
        "null",
        "[]",
        r#"{"unknown":{}}"#,
        r#"{"arg_prefix":{"path":1}}"#,
        r#"{"arg_equals":null}"#,
        r#"{"arg_allowed_values":{"page":1}}"#,
        r#"{"forbidden_keys":[false]}"#,
    ] {
        assert!(!constraints_match(invalid, &args));
        let allow = PolicyRule {
            constraints_json: invalid.into(),
            ..rule("list_read", PolicyEffect::Allow)
        };
        assert!(matches!(
            decide(Some(&grant()), &[allow], None, &args),
            PolicyDecision::Deny {
                matched_rule_id: None,
                ..
            }
        ));
    }
    assert!(capability_matches("list_read", "list_read"));
    assert!(!capability_matches("list_*", "delete_read"));
}

#[test]
fn tools_list_preserves_visible_tools_and_applies_unconditional_denies() {
    use PolicyEffect::*;
    let annotation = "[Requires human approval via MAST]";
    let tools: Vec<_> = [
        "allow",
        "ask",
        "annotated",
        "unspecified_description",
        "deny",
        "unknown",
        "malformed",
    ]
    .into_iter()
    .map(|name| DiscoveredTool {
        name: name.into(),
        description: match name {
            "annotated" => Some(format!("example {annotation}")),
            "unspecified_description" => None,
            _ => Some("example".into()),
        },
        input_schema: Some(json!({"type":"object"})),
        annotations: None,
    })
    .collect();
    let rules = [
        PolicyRule {
            constraints_json: r#"{"arg_equals":{"page":1}}"#.into(),
            ..rule("allow", Allow)
        },
        PolicyRule {
            constraints_json: r#"{"forbidden_keys":["page"]}"#.into(),
            ..rule("allow", Deny)
        },
        PolicyRule {
            constraints_json: r#"{"arg_prefix":{"path":"/docs"}}"#.into(),
            ..rule("ask", Ask)
        },
        rule("annotated", Ask),
        rule("unspecified_description", Ask),
        rule("deny", Allow),
        rule("deny", Deny),
        PolicyRule {
            constraints_json: "{".into(),
            ..rule("malformed", Allow)
        },
    ];
    let grant = grant();
    let visible = filter_tools_for_grant(&tools, Some(&grant), &rules, NOW);
    assert_eq!(visible.len(), 4);
    assert_eq!(visible[0], tools[0]);
    assert_eq!(
        visible[1].description,
        Some(format!("example {annotation}"))
    );
    assert_eq!(visible[2], tools[2]);
    assert_eq!(visible[3].description.as_deref(), Some(annotation));
    assert!(filter_tools_for_grant(&tools, None, &rules, NOW).is_empty());
    let expired = Grant {
        expires_at: Some(NOW),
        ..grant
    };
    assert!(filter_tools_for_grant(&tools, Some(&expired), &rules, NOW).is_empty());
}

#[test]
fn summaries_show_flags_and_counts_and_only_describe_the_rest() {
    let args = json!({
        "zone": "example.com", "dryRun": true, "page": 2, "method": "POST", "cc": null,
        "body": "hi", "to": ["a@example.com", "b@example.com"], "options": {"x": 1},
        "Subject": "One word", "amount": 5, "limit": 5_000_000, "offset": -0.0,
        "password": "hunter2", "accessToken": true, "text": "Bearer fake-token",
        "unheard_of": 1,
    });
    assert_eq!(
        scrub_arguments(&args, AuditRedactionMode::TruncatedScrubbed),
        json!({
            "zone": "example.com", "dryRun": true, "page": 2, "method": "POST", "cc": null,
            "body": "[string: 2 chars]", "to": "[array: 2 items]", "options": "[object: 1 key]",
            "Subject": "[string: 8 chars]", "amount": "[number]", "limit": "[number]",
            "offset": "[number]", "password": "[REDACTED]", "accessToken": "[REDACTED]",
            "text": "[REDACTED]", "[other fields]": 1,
        })
    );
    assert_eq!(
        scrub_arguments(
            &json!({"zone": "example.com", "page": 1, "body": ["b"], "mine": 1}),
            AuditRedactionMode::KeysOnly
        ),
        json!({
            "zone": "[REDACTED]", "page": "[REDACTED]", "body": "[REDACTED]",
            "[other fields]": 1,
        })
    );
    assert_eq!(
        scrub_arguments(&json!(["a", "b"]), AuditRedactionMode::TruncatedScrubbed),
        json!("[array: 2 items]")
    );
}

/// Every name a summary knows, as it is written there.
fn known_fields() -> Vec<String> {
    let source = include_str!("scrubber.rs");
    let lists = &source[source.find("const COUNT_FIELDS").unwrap()..];
    let lists = &lists[..lists.find("enum Field").unwrap()];
    let names = lists.split('"').skip(1).step_by(2);
    names.chain(["method", "zone"]).map(str::to_owned).collect()
}

#[test]
fn no_known_field_shows_words_tokens_or_large_numbers() {
    let fields = known_fields();
    assert!(fields.len() > 150);
    for field in &fields {
        for value in [
            json!("example-next-page"),
            json!("Sample_Title"),
            json!("confidential"),
            json!("Quarterly.Report"),
            json!("a1b2c3d4e5f6"),
            json!("/reports/plan.txt"),
            json!("ghp_example"),
            json!(9_007_199_254_740_993_u64),
            json!(0.125),
            json!(["confidential"]),
            json!({"confidential": 1}),
        ] {
            let summary = scrub_arguments(
                &json!({ (field.as_str()): value }),
                AuditRedactionMode::TruncatedScrubbed,
            );
            let shown = summary[field.as_str()]
                .as_str()
                .unwrap_or_else(|| panic!("{summary}"));
            assert!(
                shown == "[REDACTED]"
                    || shown == "[number]"
                    || shown.starts_with("[string: ")
                    || shown.starts_with("[array: ")
                    || shown.starts_with("[object: "),
                "{field}: {summary}"
            );
        }
    }
    for zone in [
        "localhost",
        "Example.com",
        "a b.com",
        "example.com?q=1",
        "sk-abc.com",
        "-a.com",
    ] {
        let summary = scrub_arguments(
            &json!({ "zone": zone }),
            AuditRedactionMode::TruncatedScrubbed,
        );
        assert_ne!(summary["zone"], zone);
    }
}

#[test]
fn summaries_are_bounded_whatever_the_arguments_are() {
    let object = |fields: Vec<(String, Value)>| Value::Object(fields.into_iter().collect());
    let known = known_fields()
        .into_iter()
        .map(|key| (key, json!("x")))
        .collect();
    let unknown = (0..5_000)
        .map(|i| (format!("sentinel{i}"), json!(1)))
        .collect();
    // Many spellings of one known name.
    let spellings = (0..256_u32)
        .map(|bits| {
            let key = "metadata".chars().enumerate().map(|(i, c)| {
                if bits >> i & 1 == 1 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            });
            (key.collect(), json!(true))
        })
        .collect();
    for args in [
        object(known),
        object(unknown),
        object(spellings),
        json!({ "the sentinel is in this key": 1 }),
        json!({ "id": { "sentinel": 1 }, "parts": vec!["sentinel"; 50] }),
    ] {
        for mode in [
            AuditRedactionMode::TruncatedScrubbed,
            AuditRedactionMode::KeysOnly,
        ] {
            let summary = scrub_arguments(&args, mode).to_string();
            assert!(!summary.contains("sentinel"), "{summary}");
            assert!(summary.len() <= 1_000, "{summary}");
        }
    }
}

#[test]
fn capabilities_are_kept_without_document_names_credentials_or_free_text() {
    let longest = "x".repeat(128);
    for name in [
        "mast_list_zones",
        "task-runner",
        "highs_and_lows",
        "send_mail",
        "prompt:review",
        "dns__list.zones-v2",
        "a/b:c",
        &longest,
    ] {
        assert_eq!(safe_capability(name), name);
    }
    for (capability, safe) in [
        ("a\u{202e}b\nc", "[unusual name: 5 chars]"),
        ("envoy\u{e9}", "[unusual name: 6 chars]"),
        ("the plan for monday", "[unusual name: 19 chars]"),
        ("prompt:two words", "prompt:[unusual name: 9 chars]"),
        ("Bearer abc", "[REDACTED]"),
        ("call-ghp_example", "[REDACTED]"),
        ("prompt:sk-example", "prompt:[REDACTED]"),
        ("mast_act_example", "[REDACTED]"),
        ("prompt:mast_act_example", "prompt:[REDACTED]"),
        ("run_mast_ag_example", "[REDACTED]"),
        ("mast_inv_example", "[REDACTED]"),
        ("mast-pq1-sec-example", "[REDACTED]"),
        ("my_ghs_example", "[REDACTED]"),
        (
            "resource:https://user:pw@example.com:8443/secret?token=abc",
            "resource:https://example.com:8443/[redacted]",
        ),
        (
            "resource:https://example.com?q=1",
            "resource:https://example.com/[redacted]",
        ),
        ("resource:file:///home/plan.txt", "resource:file:[redacted]"),
        (
            "resource:notes://my-secret-plan",
            "resource:notes:[redacted]",
        ),
        ("resource:https://my secret/x", "resource:https:[redacted]"),
        ("resource:my secret", "resource:[redacted]"),
        ("resource:my secret: x", "resource:[redacted]"),
    ] {
        assert_eq!(safe_capability(capability), safe);
        // Stored rows are checked again when they are read.
        assert_eq!(rescrub_capability(capability), safe);
        assert_eq!(rescrub_capability(safe), safe);
    }
    assert_eq!(
        safe_capability(&"x".repeat(129)),
        "[unusual name: 129 chars]"
    );
}

#[test]
fn a_resource_only_shows_a_valid_host_of_ordinary_length() {
    for host in [
        "localhost",
        "127.0.0.1:8080",
        "[::1]:8443",
        "a-b.example.com",
        "EXAMPLE.com",
    ] {
        assert_eq!(
            safe_capability(&format!("resource:https://{host}/path")),
            format!("resource:https://{host}/[redacted]")
        );
    }
    let label = |n: usize| "a".repeat(n);
    let many = vec!["a"; 60].join(".");
    for host in [
        &label(4_096),
        &label(64),
        &many,
        &format!("{}.com:{}", label(50), label(4_096)),
        "example.com:123456",
        "example.com:x",
        "-a.com",
        "a..com",
        "a.com.",
        "a_b.com",
        "[::1",
        "[secret]",
        "sk-example.com",
        "",
    ] {
        let safe = safe_capability(&format!("resource:https://{host}/path"));
        assert_eq!(safe, "resource:https:[redacted]", "{host}");
    }
    let scheme = format!("resource:{}://a", label(4_096));
    assert_eq!(safe_capability(&scheme), "resource:[redacted]");
}

#[test]
fn stored_summaries_are_reduced_to_what_would_be_stored_today() {
    // As older rules kept it.
    assert_eq!(
        rescrub_summary(&json!({
            "uri": "https://example.com/private/report.pdf?token=abc",
            "body": "short", "page": 2, "note": "[string: 5 chars] and more",
            "password": "[string: 5 chars]", "mine": "x", "to": ["a@example.com"],
        })),
        json!({
            "uri": "[string: 48 chars]", "body": "[string: 5 chars]", "page": 2,
            "note": "[string: 26 chars]", "password": "[REDACTED]", "to": "[array: 1 item]",
            "[other fields]": 1,
        })
    );
    assert_eq!(rescrub_summary(&json!("some text")), "[string: 9 chars]");
    // Today's stay as they are.
    let known: serde_json::Map<_, _> = known_fields()
        .into_iter()
        .map(|key| (key, json!("x")))
        .collect();
    for args in [
        json!({
            "zone": "example.com", "page": 3, "dry_run": true, "body": "a", "cc": null,
            "to": [1], "options": {}, "amount": 0.5, "token": "x", "what": 1, "ever": 2,
        }),
        Value::Object(known),
        json!([1, 2]),
        json!({}),
    ] {
        for mode in [
            AuditRedactionMode::TruncatedScrubbed,
            AuditRedactionMode::KeysOnly,
        ] {
            let summary = scrub_arguments(&args, mode);
            assert_eq!(rescrub_summary(&summary), summary);
        }
    }
}

#[test]
fn credentials_of_mast_itself_are_redacted_in_values() {
    for prefix in mast_core::CREDENTIAL_PREFIXES {
        let summary = scrub_arguments(
            &json!({ "name": format!("{prefix}example"), "body": format!("use {prefix}example") }),
            AuditRedactionMode::TruncatedScrubbed,
        );
        assert_eq!(
            summary,
            json!({ "name": "[REDACTED]", "body": "[REDACTED]" })
        );
    }
}

#[test]
fn reexported_call_hash_binds_arguments_independent_of_key_order() {
    let hash = |args: &str| {
        compute_call_hash(
            "agent",
            "service",
            "list_read",
            &serde_json::from_str(args).unwrap(),
        )
    };
    assert_eq!(hash(r#"{"b":2,"a":1}"#), hash(r#"{"a":1,"b":2}"#));
    assert_ne!(hash(r#"{"a":1,"b":2}"#), hash(r#"{"a":1,"b":3}"#));
}

#[test]
fn explicit_deny_beats_active_ttl_and_call_bound_leases() {
    let g = grant();
    let args = json!({"zone": "prod"});
    let ttl_lease = EphemeralLease {
        id: "lease-ttl".into(),
        approval_request_id: "apr-1".into(),
        grant_id: g.id.clone(),
        capability: "create_dns_record".into(),
        call_hash: None,
        remaining_uses: None,
        expires_at: NOW + 60_000,
        revoked_at: None,
        created_at: 0,
    };
    let exact_lease = EphemeralLease {
        id: "lease-exact".into(),
        call_hash: Some(compute_call_hash(
            g.agent_id.as_str(),
            g.service_id.as_str(),
            "create_dns_record",
            &args,
        )),
        remaining_uses: Some(1),
        ..ttl_lease.clone()
    };
    let constrained_deny = PolicyRule {
        capability: "create_dns_record".into(),
        constraints_json: r#"{"arg_equals":{"zone":"prod"}}"#.into(),
        priority: 10,
        ..rule("deny-prod", PolicyEffect::Deny)
    };

    // Constrained deny blocks prod even with an active TTL or call-bound lease.
    assert!(matches!(
        evaluate_policy(PolicyInput {
            grant: Some(&g),
            rules: std::slice::from_ref(&constrained_deny),
            active_lease: Some(&ttl_lease),
            capability: "create_dns_record",
            args: &args,
            now_ms: NOW,
        }),
        PolicyDecision::Deny { matched_rule_id: Some(id), .. } if id.as_str() == "deny-prod"
    ));
    assert!(matches!(
        evaluate_policy(PolicyInput {
            grant: Some(&g),
            rules: std::slice::from_ref(&constrained_deny),
            active_lease: Some(&exact_lease),
            capability: "create_dns_record",
            args: &args,
            now_ms: NOW,
        }),
        PolicyDecision::Deny { matched_rule_id: Some(id), .. } if id.as_str() == "deny-prod"
    ));

    // Non-matching zone still benefits from the active TTL lease.
    assert!(matches!(
        evaluate_policy(PolicyInput {
            grant: Some(&g),
            rules: std::slice::from_ref(&constrained_deny),
            active_lease: Some(&ttl_lease),
            capability: "create_dns_record",
            args: &json!({"zone": "staging"}),
            now_ms: NOW,
        }),
        PolicyDecision::Allow {
            lease_id: Some(_),
            ..
        }
    ));
}

/// A promoted `*` is stored as `\*`. A tool really named `\*` is a different capability.
#[test]
fn escaped_literals_match_exactly_one_capability() {
    for name in ["*", "a?b", "[x]", "{a,b}", "!not", r"back\slash", r"\*"] {
        let pattern = escape_capability(name);
        assert!(capability_matches(&pattern, name), "{pattern} vs {name}");
        assert!(!capability_matches(&pattern, &pattern), "{pattern}");
        assert!(!capability_matches(&pattern, "anything"), "{pattern}");
    }
}

/// Reading an escaped pattern strictly must not weaken a Deny rule that was typed as the
/// literal name of a tool containing backslashes.
#[test]
fn deny_rules_still_match_their_own_spelling() {
    let grant = Grant {
        unknown_tool_action: UnknownToolAction::Ask,
        ..grant()
    };
    let rules = [rule(r"danger\*", PolicyEffect::Deny)];
    for capability in ["danger*", r"danger\*"] {
        let decision = evaluate_policy(PolicyInput {
            grant: Some(&grant),
            rules: &rules,
            active_lease: None,
            capability,
            args: &json!({}),
            now_ms: NOW,
        });
        assert!(
            matches!(
                decision,
                PolicyDecision::Deny {
                    matched_rule_id: Some(_),
                    ..
                }
            ),
            "{capability}"
        );
    }
}

#[test]
fn constraint_validation_accepts_exactly_what_the_evaluator_understands() {
    for valid in [
        "{}",
        r#"{"arg_prefix":{"path":"/repos/acme/"}}"#,
        r#"{"arg_equals":{"n":1},"arg_allowed_values":{"k":[1,"a"]},"forbidden_keys":["x"]}"#,
    ] {
        assert_eq!(validate_constraints_json(valid), Ok(()), "{valid}");
    }
    let typo = validate_constraints_json(r#"{"path":{"prefix":"hunter2"}}"#).unwrap_err();
    assert!(
        typo.contains("`path`") && typo.contains("arg_prefix"),
        "{typo}"
    );
    for invalid in [
        "",
        "[]",
        "null",
        r#"{"arg_prefix":{"path":["hunter2"]}}"#,
        r#"{"arg_equals":"hunter2"}"#,
        r#"{"forbidden_keys":"hunter2"}"#,
    ] {
        let error = validate_constraints_json(invalid).unwrap_err();
        assert!(!error.contains("hunter2"), "{error}");
    }
    assert!(!typo.contains("hunter2"));
}

#[test]
fn constraints_may_not_hold_numbers_that_would_be_rounded() {
    for exact in [
        r#"{"arg_equals":{"id":9007199254740993}}"#,
        r#"{"arg_equals":{"id":18446744073709551615,"n":-9223372036854775808}}"#,
        r#"{"arg_equals":{"id":"9007199254740993.0 \"99999999999999999999","a\"b":1.5}}"#,
        r#"{"arg_equals":{"id":-0.1,"n":9007199254740991.0,"m":1e3}}"#,
        r#"{"arg_prefix":{"id":"1e999"}}"#,
    ] {
        assert_eq!(validate_constraints_json(exact), Ok(()), "{exact}");
    }
    for number in [
        "99999999999999999999",
        "-9223372036854775809",
        "9007199254740993e0",
        "9007199254740993.0",
        "-9007199254740993.0",
        "9007199254740992.5",
        "18446744073709551617e0",
        "0.9007199254740993E16",
        "1e400",
    ] {
        for (json, field) in [
            (
                format!(r#"{{"arg_equals":{{"ok":1,"id":{number}}}}}"#),
                "arg_equals.id",
            ),
            (
                format!(r#"{{"arg_equals":{{"id":{{"deep":["\\",{number}]}}}}}}"#),
                "arg_equals.id",
            ),
            (
                format!(r#"{{"arg_allowed_values":{{"n":[1,{number}]}}}}"#),
                "arg_allowed_values.n",
            ),
        ] {
            let error = validate_constraints_json(&json).unwrap_err();
            assert!(error.starts_with(field), "{json}: {error}");
            assert!(!error.contains(number), "{error}");
        }
    }
}
