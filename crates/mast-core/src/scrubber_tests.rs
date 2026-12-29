use serde_json::{Value, json};

use crate::scrubber::*;
use crate::{AuditRedactionMode, CREDENTIAL_PREFIXES};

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
fn rule_patterns_are_kept_unless_they_could_name_something_private() {
    for pattern in [
        "*",
        "list_*",
        "{get,list}_zones",
        "prompt:*",
        "resource:*",
        "GET /**",
        "ssh:sign",
        "secret:checkout",
        "dns/list",
    ] {
        assert_eq!(safe_rule_capability(pattern), pattern);
    }
    for (pattern, safe) in [
        // One exact name reads the same as in the Audit Events of its calls.
        ("\\*", "[unusual name: 1 char]"),
        ("the plan", "[unusual name: 8 chars]"),
        ("run_mast_ag_example", "[REDACTED]"),
        (
            "resource:https://example.com/a\\[b\\]\\?token=x",
            "resource:https://example.com/[redacted]",
        ),
        (
            "resource:https://example.com/private/**",
            "resource:https://example.com/[redacted]",
        ),
        (
            "resource:https://*.example.com/private",
            "resource:https:[redacted]",
        ),
        ("resource:file:///private/*", "resource:file:[redacted]"),
        ("resource:*private*", "resource:[redacted]"),
        // Matches resources, too, without the usual prefix.
        ("*://example.com/private", "[unusual name: 23 chars]"),
        ("resourc?:file:///private", "[unusual name: 24 chars]"),
        ("prompt:my plan*", "prompt:[unusual name: 8 chars]"),
        ("*ghp_example", "[REDACTED]"),
        ("private\\*name*", "[unusual name: 14 chars]"),
        ("GET /v1/private", "GET /[redacted]"),
        ("DELETE /v1/private/*", "DELETE /[redacted]"),
    ] {
        assert_eq!(safe_rule_capability(pattern), safe);
    }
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
    for prefix in CREDENTIAL_PREFIXES {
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

/// The caller chooses the names of arguments, so also the one that stands for all others.
#[test]
fn a_caller_cannot_set_the_number_of_other_fields() {
    for mode in [
        AuditRedactionMode::TruncatedScrubbed,
        AuditRedactionMode::KeysOnly,
    ] {
        for (args, count) in [
            (json!({ "[other fields]": 42 }), 1),
            (json!({ "[other fields]": 0 }), 1),
            (json!({ "[other fields]": "x", "unheard_of": 7 }), 2),
        ] {
            let summary = scrub_arguments(&args, mode);
            assert_eq!(summary, json!({ "[other fields]": count }));
            // Only what is stored already has such a count.
            assert_eq!(rescrub_summary(&summary), summary);
        }
    }
    assert_eq!(
        rescrub_summary(&json!({ "[other fields]": 42, "unheard_of": 1 })),
        json!({ "[other fields]": 43 })
    );
}

/// Alerts offer `Approve Once` only if the summary shows the whole call, so a field that becomes
/// well known changes what can be approved from a phone.
#[test]
fn fields_of_ssh_requests_are_not_well_known_in_other_calls() {
    assert_eq!(
        scrub_arguments(
            &json!({ "ttl_seconds": 300, "principals": ["deploy"] }),
            AuditRedactionMode::TruncatedScrubbed
        ),
        json!({ "[other fields]": 2 })
    );
}

#[test]
fn texts_for_people_are_kept_unless_they_carry_a_url_or_a_credential() {
    for text in [
        "Work Laptop",
        "YubiKey 5C",
        "Claude Code",
        "Desktop <App> 2.0",
        "Alice\u{2019}s task-runner",
        "CI/CD (arm64)",
        "Node.js/Express",
        "alice@example.com on her phone",
        "Home: alice@example.com",
        "Is this mine? Yes = keep",
        "Token ring",
        "",
    ] {
        assert_eq!(safe_text(text), text);
    }
    for text in [
        "https://user:pass@example.test/cb",
        "https://example.test/cb?access_token=example-value",
        "My app (HTTPS://example.test)",
        "https:example.test/cb",
        "https%3A%2F%2Fexample.test%2Fcb",
        "postgres://db.example.test/x",
        "user:pass@example.test",
        "hooks.example.test/services/T0/B0/XYZ",
        "example.test/cb?code=example-value",
        "cb?state=1&code=example-value",
        "accessToken=example-value",
        "password: example-value",
        "client_secret = example-value",
        "Bearer example-value",
        "ghp_example",
    ] {
        assert_eq!(safe_text(text), "[REDACTED]", "{text}");
    }
}

#[test]
fn a_name_that_is_a_url_only_shows_its_origin() {
    for (name, safe) in [
        (
            "https://hooks.example.test/secret/path",
            "https://hooks.example.test/[redacted]",
        ),
        (
            "HTTPS://user:pw@hooks.example.test:8443/x?y=z",
            "HTTPS://hooks.example.test:8443/[redacted]",
        ),
        (
            "prompt:https://hooks.example.test/secret",
            "prompt:https://hooks.example.test/[redacted]",
        ),
        ("https://", "[unusual name: 8 chars]"),
        ("https:/x/secret", "[unusual name: 15 chars]"),
        ("notes://private/plan", "[unusual name: 20 chars]"),
        ("open notes://private", "[unusual name: 20 chars]"),
    ] {
        assert_eq!(safe_capability(name), safe);
        // As a rule for this one name is spelled.
        assert_eq!(safe_rule_capability(&name.replace('?', "\\?")), safe);
        // Approval Requests store this form, and it is checked again when read.
        assert_eq!(rescrub_capability(name), safe);
        assert_eq!(rescrub_capability(safe), safe);
    }
    for name in ["dns/list", "mcp:ping", "a/b:c", "http_get", "prompt:https"] {
        assert_eq!(safe_capability(name), name);
        assert_eq!(rescrub_capability(name), name);
    }
}

#[test]
fn http_basic_credentials_are_told_apart_from_the_word_basic() {
    for text in [
        "Basic dXNlcjpwYXNz",
        "my laptop, basic  dXNlcjpwYXNz.",
        "Basic dXNlcjpwYXNz-",
        "Basic dXNlcjpwYXNz-old",
        // A password may be Latin-1.
        "BASIC dXNlcjrkcOlzcw",
        "Basic dXNlcjpwYXNzd29yZA==",
        // Not a valid pair, but nothing else looks like this.
        "Basic c2VjcmV0dG9rZW4=",
        "Basic Zm9vYmFyc2VjcmV0MTIz",
    ] {
        assert_eq!(safe_text(text), "[REDACTED]", "{text}");
    }
    let summary = scrub_arguments(
        &json!({ "text": "Basic dXNlcjpwYXNz" }),
        AuditRedactionMode::TruncatedScrubbed,
    );
    assert_eq!(summary, json!({ "text": "[REDACTED]" }));
    for text in [
        "Basic laptop",
        "Basic key",
        "Basic notebook",
        "Basic keyboard",
        "Basic Authentication",
        // Decodes to something with a colon.
        "Basic azobenzene",
        "Basic NOTEBOOK",
        "Basic PlayStation",
        "Basic MacBookPro",
        "Basic laptop-2024",
        "Basic read/write",
        "Visual Basic",
        "Basic",
    ] {
        assert_eq!(safe_text(text), text);
    }
}
