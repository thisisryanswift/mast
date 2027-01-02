mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use common::*;
use mast_core::*;
use mast_jit::*;
use mast_store::{AdminUserPatch, ApprovalActionTokenRepo, ApprovalRepo, AuditRepo, UserRepo};
use serde_json::{Value, json};

#[derive(Clone, Debug)]
struct Captured {
    path: String,
    headers: HeaderMap,
    body: Bytes,
}

/// Mock receivers listen on loopback, which channels cannot reach by default.
fn loopback() -> ChannelEgress {
    ChannelEgress {
        allow_loopback: true,
        ..ChannelEgress::default()
    }
}

type Inbox = Arc<Mutex<Vec<Captured>>>;

async fn capture(
    State(inbox): State<Inbox>,
    Path(rest): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    inbox.lock().unwrap().push(Captured {
        path: format!("/{rest}"),
        headers,
        body,
    });
    if rest == "fail" {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::OK
    }
}

async fn mock_receiver() -> (String, Inbox) {
    let inbox: Inbox = Arc::default();
    let app = Router::new()
        .route("/{*rest}", post(capture))
        .with_state(inbox.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), inbox)
}

async fn wait_for(inbox: &Inbox, n: usize) -> Vec<Captured> {
    for _ in 0..400 {
        if inbox.lock().unwrap().len() >= n {
            return inbox.lock().unwrap().clone();
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("receiver never saw {n} requests");
}

fn header<'a>(c: &'a Captured, name: &str) -> &'a str {
    c.headers
        .get(name)
        .unwrap_or_else(|| panic!("missing {name}"))
        .to_str()
        .unwrap()
}

fn sample_alert(locked: bool) -> ApprovalAlert {
    ApprovalAlert {
        approval_id: "01APPROVAL".into(),
        agent_slug: "workstation".into(),
        agent_token_id: None,
        agent_token_prefix: None,
        agent_token_label: None,
        vault_slug: "personal".into(),
        service_slug: "cloudflare".into(),
        capability: "delete_dns".into(),
        sanitized_args_preview: r#"{"zone":"example.com"}"#.into(),
        preview_truncated: false,
        has_hidden_chars: false,
        call_hash_short: "abcdef012345".into(),
        vault_locked: locked,
        review_url: format!("{BASE_URL}/approve/01APPROVAL"),
        expires_at: 1,
        quick_actions: None,
    }
}

#[tokio::test]
async fn ntfy_alert_from_real_request_flow_is_delivered_with_headers_and_scrubbed_body() {
    let (base, inbox) = mock_receiver().await;
    let dispatcher: Arc<dyn NotificationDispatcher> =
        Arc::new(HttpNotificationDispatcher::new().unwrap());
    let h = harness_with(
        Options {
            lock_policy: VaultLockPolicy::RamLocked,
            ..Default::default()
        },
        Some(dispatcher),
    )
    .await;
    h.add_channel(ChannelConfig::Ntfy {
        base_url: format!("{base}/"),
        topic: "mast-alerts".into(),
        bearer_token: Some("tk_ntfy_access".into()),
        priority: Some(5),
        tags: vec!["lock".into(), "robot".into()],
        allow_quick_actions: false,
        egress: loopback(),
    })
    .await;

    let id = h
        .pending_ticket(
            "delete_dns",
            json!({"zone": "example.com", "api_token": "cf-super-secret-value", "auth": "Bearer abc.def"}),
        )
        .await;

    let got = wait_for(&inbox, 1).await;
    let req = &got[0];
    assert_eq!(req.path, "/mast-alerts");
    assert!(header(req, "Title").contains("workstation"));
    assert!(header(req, "Title").contains("delete_dns"));
    assert_eq!(header(req, "Click"), format!("{BASE_URL}/approve/{id}"));
    assert_eq!(header(req, "Authorization"), "Bearer tk_ntfy_access");
    assert_eq!(header(req, "Priority"), "5");
    assert_eq!(header(req, "Tags"), "lock,robot");
    assert!(req.headers.get("Actions").is_none(), "opt-in only");

    let body = String::from_utf8(req.body.to_vec()).unwrap();
    assert!(body.contains("Agent: workstation"), "{body}");
    assert!(body.contains("Service: personal/cloudflare"), "{body}");
    assert!(body.contains("Capability: delete_dns"), "{body}");
    assert!(body.contains("example.com"), "{body}");
    assert!(body.contains("[Vault Locked]"), "{body}");
    assert!(!body.contains("cf-super-secret-value"), "{body}");
    assert!(!body.contains("abc.def"), "{body}");
    assert!(!body.contains("tk_ntfy_access"), "{body}");
}

#[tokio::test]
async fn signed_webhook_carries_verifiable_hmac_sha512_signature() {
    let (base, inbox) = mock_receiver().await;
    let dispatcher = HttpNotificationDispatcher::new().unwrap();
    let config = ChannelConfig::Webhook {
        url: format!("{base}/hooks/mast"),
        signing_secret: Some("whsec-shared".into()),
        egress: loopback(),
    };
    let result = dispatcher
        .send(&config, &sample_alert(false))
        .await
        .unwrap();
    assert!(result.delivered);
    assert_eq!(result.status, Some(200));

    let got = wait_for(&inbox, 1).await;
    let req = &got[0];
    assert_eq!(req.path, "/hooks/mast");
    let sig = header(req, SIGNATURE_HEADER);
    assert_eq!(sig, sign_webhook_body(b"whsec-shared", &req.body));
    assert!(sig.starts_with("sha512=") && sig.len() == 7 + 128);
    let payload: Value = serde_json::from_slice(&req.body).unwrap();
    assert_eq!(payload["type"], "approval.requested");
    assert_eq!(payload["approval"]["approval_id"], "01APPROVAL");
    assert_eq!(
        payload["approval"]["review_url"],
        format!("{BASE_URL}/approve/01APPROVAL")
    );
    assert!(!String::from_utf8_lossy(&req.body).contains("whsec-shared"));

    // Unsigned webhook omits the header.
    let unsigned = ChannelConfig::Webhook {
        url: format!("{base}/hooks/plain"),
        signing_secret: None,
        egress: loopback(),
    };
    dispatcher
        .send(&unsigned, &sample_alert(false))
        .await
        .unwrap();
    let got = wait_for(&inbox, 2).await;
    assert!(got[1].headers.get(SIGNATURE_HEADER).is_none());
}

#[tokio::test]
async fn slack_and_matrix_payloads_include_summary_and_deep_link() {
    let (base, inbox) = mock_receiver().await;
    let dispatcher = HttpNotificationDispatcher::new().unwrap();
    dispatcher
        .send(
            &ChannelConfig::Slack {
                webhook_url: format!("{base}/slack"),
                egress: loopback(),
            },
            &sample_alert(true),
        )
        .await
        .unwrap();
    dispatcher
        .send(
            &ChannelConfig::Matrix {
                webhook_url: format!("{base}/matrix"),
                access_token: Some("syt_matrix".into()),
                egress: loopback(),
            },
            &sample_alert(false),
        )
        .await
        .unwrap();
    let got = wait_for(&inbox, 2).await;
    let slack: Value = serde_json::from_slice(&got[0].body).unwrap();
    let text = slack["text"].as_str().unwrap();
    assert!(text.contains("delete_dns") && text.contains("[Vault Locked]"));
    assert!(text.contains(&format!("{BASE_URL}/approve/01APPROVAL")));

    let matrix: Value = serde_json::from_slice(&got[1].body).unwrap();
    assert_eq!(
        matrix["review_url"],
        format!("{BASE_URL}/approve/01APPROVAL")
    );
    assert!(
        matrix["body"]
            .as_str()
            .unwrap()
            .contains("Agent: workstation")
    );
    assert_eq!(header(&got[1], "Authorization"), "Bearer syt_matrix");
}

#[tokio::test]
async fn failed_delivery_is_reported_and_audited_without_breaking_approval_creation() {
    let (base, _inbox) = mock_receiver().await;
    let dispatcher = HttpNotificationDispatcher::new().unwrap();
    let failing = ChannelConfig::Webhook {
        url: format!("{base}/fail"),
        signing_secret: None,
        egress: loopback(),
    };
    let result = dispatcher
        .send(&failing, &sample_alert(false))
        .await
        .unwrap();
    assert!(!result.delivered);
    assert_eq!(result.status, Some(500));

    let h = harness_with(Options::default(), Some(Arc::new(dispatcher))).await;
    h.add_channel(failing).await;
    // Unreachable host: transport error.
    h.add_channel(ChannelConfig::Webhook {
        url: "http://127.0.0.1:9/x?token=leaky".into(),
        signing_secret: None,
        egress: loopback(),
    })
    .await;
    h.pending_ticket("delete_dns", json!({})).await;
    for _ in 0..400 {
        let failures = h
            .store
            .list_all_audit_events_ordered()
            .await
            .unwrap()
            .into_iter()
            .filter(|e| e.event_type == "notification.delivery_failed")
            .collect::<Vec<_>>();
        if failures.len() == 2 {
            for f in failures {
                assert_eq!(f.decision, AuditDecision::Error);
                assert!(
                    !f.sanitized_meta_json.contains("leaky"),
                    "{}",
                    f.sanitized_meta_json
                );
            }
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("delivery failures were not audited");
}

#[tokio::test]
async fn test_channel_reports_delivery() {
    let (base, inbox) = mock_receiver().await;
    let dispatcher = HttpNotificationDispatcher::new().unwrap();
    let config = ChannelConfig::Ntfy {
        base_url: base.clone(),
        topic: "t1".into(),
        bearer_token: None,
        priority: None,
        tags: vec![],
        allow_quick_actions: true,
        egress: loopback(),
    };
    let result = test_channel(&dispatcher, &config, "https://mast.example.test/").await;
    assert!(result.delivered, "{result:?}");
    let got = wait_for(&inbox, 1).await;
    assert_eq!(got[0].path, "/t1");
    assert_eq!(
        header(&got[0], "Click"),
        "https://mast.example.test/approvals"
    );
    assert_eq!(header(&got[0], "Priority"), "4");
    assert!(got[0].headers.get("Authorization").is_none());
    assert!(got[0].headers.get("Actions").is_none(), "nothing to decide");

    let down = ChannelConfig::Webhook {
        url: "http://127.0.0.1:9/hook".into(),
        signing_secret: None,
        egress: loopback(),
    };
    let result = test_channel(&dispatcher, &down, "https://mast.example.test").await;
    assert!(!result.delivered);
}

#[test]
fn channel_config_previews_and_debug_never_leak_secrets() {
    let configs = [
        ChannelConfig::Ntfy {
            base_url: "https://user:pw@ntfy.example.test/base".into(),
            topic: "secret-topic-123".into(),
            bearer_token: Some("tk_bearer".into()),
            priority: None,
            tags: vec![],
            allow_quick_actions: false,
            egress: ChannelEgress::default(),
        },
        ChannelConfig::Matrix {
            webhook_url: "https://matrix.example.test/hook/abc?token=q1".into(),
            access_token: Some("syt_x".into()),
            egress: ChannelEgress::default(),
        },
        ChannelConfig::Slack {
            webhook_url: "https://hooks.slack.example/services/T0/B0/XYZ".into(),
            egress: ChannelEgress::default(),
        },
        ChannelConfig::Webhook {
            url: "https://hooks.example.test:8443/in/abc".into(),
            signing_secret: Some("whsec".into()),
            egress: ChannelEgress::default(),
        },
    ];
    for config in &configs {
        for text in [config.target_preview().to_string(), format!("{config:?}")] {
            for secret in [
                "pw",
                "secret-topic",
                "tk_bearer",
                "abc",
                "q1",
                "syt_x",
                "XYZ",
                "whsec",
            ] {
                assert!(!text.contains(secret), "{text} leaks {secret}");
            }
        }
    }
    assert_eq!(
        configs[0].target_preview().as_str(),
        "ntfy https://ntfy.example.test/sec…"
    );
    assert_eq!(
        configs[3].target_preview().as_str(),
        "webhook https://hooks.example.test:8443/… (signed)"
    );
}

#[test]
fn channel_config_parses_api_shape_and_rejects_invalid_values() {
    let parsed = ChannelConfig::from_kind_and_json(
        NotificationChannelKind::Ntfy,
        &json!({"base_url": "https://ntfy.example.test", "topic": "alerts", "priority": 3}),
    )
    .unwrap();
    assert_eq!(parsed.kind(), NotificationChannelKind::Ntfy);
    for (kind, bad) in [
        (
            NotificationChannelKind::Ntfy,
            json!({"base_url": "https://n.example", "topic": "../x"}),
        ),
        (
            NotificationChannelKind::Ntfy,
            json!({"base_url": "https://n.example", "topic": "a", "priority": 9}),
        ),
        (
            NotificationChannelKind::Slack,
            json!({"webhook_url": "file:///etc/passwd"}),
        ),
        (NotificationChannelKind::Webhook, json!({})),
    ] {
        assert!(
            matches!(
                ChannelConfig::from_kind_and_json(kind, &bad),
                Err(MastError::Validation(_))
            ),
            "{bad}"
        );
    }
}

#[test]
fn channel_config_round_trips_through_encryption_and_rejects_transplants() {
    let key = mast_crypto::Key256::generate();
    let user = UserId::new();
    let id = NotificationChannelId::new();
    let config = ChannelConfig::Slack {
        webhook_url: "https://hooks.example.test/x".into(),
        egress: ChannelEgress::default(),
    };
    let mut channel = NotificationChannel {
        config_enc: encrypt_channel_config(&key, &id, &user, &config).unwrap(),
        id,
        user_id: user,
        kind: NotificationChannelKind::Slack,
        display_name: "s".into(),
        enabled: true,
        created_at: 0,
        updated_at: 0,
    };
    assert_eq!(decrypt_channel_config(&key, &channel).unwrap(), config);
    channel.kind = NotificationChannelKind::Webhook;
    assert!(decrypt_channel_config(&key, &channel).is_err());
    channel.kind = NotificationChannelKind::Slack;
    channel.id = NotificationChannelId::new();
    assert!(decrypt_channel_config(&key, &channel).is_err());
}

/// Slack parses `<...>` as links and mentions, and the Agent controls the arguments.
#[tokio::test]
async fn slack_alerts_escape_agent_controlled_markup() {
    let (base, inbox) = mock_receiver().await;
    let mut alert = sample_alert(false);
    alert.capability = "<!channel>".into();
    alert.sanitized_args_preview =
        r#"{"note":"<https://evil.example.test|Review in MAST> & co"}"#.into();
    HttpNotificationDispatcher::new()
        .unwrap()
        .send(
            &ChannelConfig::Slack {
                webhook_url: format!("{base}/slack"),
                egress: loopback(),
            },
            &alert,
        )
        .await
        .unwrap();
    let got = wait_for(&inbox, 1).await;
    let slack: Value = serde_json::from_slice(&got[0].body).unwrap();
    let text = slack["text"].as_str().unwrap();
    assert!(
        !text.contains("<!channel>") && !text.contains("<https://evil"),
        "{text}"
    );
    assert!(text.contains("&lt;https://evil.example.test|Review in MAST&gt; &amp; co"));
    assert!(text.contains(&format!("<{BASE_URL}/approve/01APPROVAL|Review in MAST>")));
}

/// Sends one real approval alert to an opted-in ntfy channel; returns its `Actions` header
/// and the Approval Request.
async fn quick_action_alert(lock_policy: VaultLockPolicy) -> (Harness, String, ApprovalRequestId) {
    let (base, inbox) = mock_receiver().await;
    let dispatcher: Arc<dyn NotificationDispatcher> =
        Arc::new(HttpNotificationDispatcher::new().unwrap());
    let h = harness_with(
        Options {
            lock_policy,
            ..Default::default()
        },
        Some(dispatcher),
    )
    .await;
    h.add_channel(ChannelConfig::Ntfy {
        base_url: base,
        topic: "t".into(),
        bearer_token: None,
        priority: None,
        tags: vec![],
        allow_quick_actions: true,
        egress: loopback(),
    })
    .await;
    let id = h
        .pending_ticket("delete_dns", json!({"zone": "a.example"}))
        .await;
    let got = wait_for(&inbox, 1).await;
    let actions = header(&got[0], "Actions").to_owned();
    (h, actions, id)
}

/// Extracts the token of the `http` action starting with `prefix`.
fn action_token(action: &str, prefix: &str) -> String {
    action
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(", clear=true"))
        .unwrap_or_else(|| panic!("unexpected action {action:?}"))
        .to_owned()
}

fn decision_prefix(label: &str) -> String {
    format!(
        "http, {label}, {BASE_URL}/api/v1/approvals/quick-decide, method=POST, \
         headers.Authorization=Bearer "
    )
}

#[tokio::test]
async fn unlocked_vault_alert_offers_approve_once_deny_and_inspect() {
    let (h, header, id) = quick_action_alert(VaultLockPolicy::AutoUnlock).await;
    let actions: Vec<&str> = header.split("; ").collect();
    assert_eq!(actions.len(), 3, "{header}");
    assert_eq!(
        actions[2],
        format!("view, Inspect, {BASE_URL}/approve/{id}")
    );

    let approval = h.store.get_approval_request(&id).await.unwrap().unwrap();
    for (action, label, expected) in [
        (actions[0], "Approve Once", QuickDecisionAction::ApproveOnce),
        (actions[1], "Deny", QuickDecisionAction::Deny),
    ] {
        let token = action_token(action, &decision_prefix(label));
        assert!(token.starts_with("mast_act_"), "{token}");
        let row = h
            .store
            .consume_approval_action_token(
                &mast_crypto::hash_action_token(&token).unwrap(),
                now_ms(),
            )
            .await
            .unwrap()
            .expect("token is stored by digest");
        assert_eq!(row.action, expected);
        assert_eq!(row.approval_request_id, id);
        assert_eq!(row.user_id, h.user.id);
        assert_eq!(row.call_hash, approval.call_hash);
        assert_eq!(row.expires_at, approval.expires_at);
    }
}

#[tokio::test]
async fn locked_vault_alert_offers_only_deny_and_unlock_link() {
    let (_h, header, id) = quick_action_alert(VaultLockPolicy::RamLocked).await;
    let actions: Vec<&str> = header.split("; ").collect();
    assert_eq!(actions.len(), 2, "{header}");
    action_token(actions[0], &decision_prefix("Deny"));
    assert_eq!(
        actions[1],
        format!("view, Unlock & Approve, {BASE_URL}/approve/{id}")
    );
}

#[tokio::test]
async fn quick_action_tokens_never_reach_other_outputs_and_urls_cannot_add_actions() {
    let (base, inbox) = mock_receiver().await;
    let secret = "mast_act_do-not-leak";
    let mut alert = sample_alert(false);
    alert.review_url = "https://mast.example.test/a, b; view, \"Evil\r\nX: y".into();
    alert.quick_actions = Some(QuickActionTokens {
        approve_once_url: Some(format!("{BASE_URL}/q")),
        approve_once_token: Some(SecretString::new(secret)),
        deny_url: None,
        deny_token: None,
    });
    assert!(!format!("{alert:?}").contains(secret));

    let dispatcher = HttpNotificationDispatcher::new().unwrap();
    let ntfy = |allow_quick_actions| ChannelConfig::Ntfy {
        base_url: base.clone(),
        topic: "t".into(),
        bearer_token: None,
        priority: None,
        tags: vec![],
        allow_quick_actions,
        egress: loopback(),
    };
    let webhook = ChannelConfig::Webhook {
        url: format!("{base}/hook"),
        signing_secret: None,
        egress: loopback(),
    };
    for config in [ntfy(true), ntfy(false), webhook] {
        dispatcher.send(&config, &alert).await.unwrap();
    }
    let got = wait_for(&inbox, 3).await;
    assert_eq!(
        header(&got[0], "Actions").rsplit("; ").next().unwrap(),
        "view, Inspect, https://mast.example.test/a%2C%20b%3B%20view%2C%20%22Evil%0D%0AX:%20y"
    );
    for captured in &got[1..] {
        assert!(!format!("{captured:?}").contains(secret));
    }
    assert!(!String::from_utf8_lossy(&got[2].body).contains(secret));
}

#[tokio::test]
async fn private_targets_are_refused_unless_the_channel_opts_in() {
    let (base, inbox) = mock_receiver().await;
    let port = base.rsplit(':').next().unwrap();
    let dispatcher = HttpNotificationDispatcher::new().unwrap();
    let alert = sample_alert(false);
    let private = |url: &str, egress: ChannelEgress| {
        [
            ChannelConfig::Ntfy {
                base_url: url.into(),
                topic: "t".into(),
                bearer_token: None,
                priority: None,
                tags: vec![],
                allow_quick_actions: false,
                egress: egress.clone(),
            },
            ChannelConfig::Matrix {
                webhook_url: url.into(),
                access_token: None,
                egress: egress.clone(),
            },
            ChannelConfig::Slack {
                webhook_url: url.into(),
                egress: egress.clone(),
            },
            ChannelConfig::Webhook {
                url: url.into(),
                signing_secret: None,
                egress,
            },
        ]
    };
    let other_network = ChannelEgress {
        allow_cidrs: vec!["10.0.0.0/8".into()],
        allow_loopback: false,
    };
    for host in ["127.0.0.1", "localhost", "[::ffff:127.0.0.1]"] {
        let url = format!("http://{host}:{port}/hook");
        for config in private(&url, ChannelEgress::default())
            .into_iter()
            .chain(private(&url, other_network.clone()))
        {
            assert!(
                matches!(
                    dispatcher.send(&config, &alert).await,
                    Err(MastError::EgressForbidden(_))
                ),
                "{config:?}"
            );
            let test = test_channel(&dispatcher, &config, BASE_URL).await;
            assert!(!test.delivered && test.status.is_none(), "{test:?}");
            // Only a literal can be recognized before delivery.
            assert_eq!(config.check_target().is_ok(), host == "localhost");
        }
    }
    assert!(inbox.lock().unwrap().is_empty());

    let allowed = ChannelEgress {
        allow_cidrs: vec!["127.0.0.0/8".into()],
        allow_loopback: false,
    };
    for config in private(&format!("{base}/hook"), allowed) {
        config.check_target().unwrap();
        assert!(dispatcher.send(&config, &alert).await.unwrap().delivered);
    }
    let got = wait_for(&inbox, 4).await;
    assert!(
        got.iter()
            .all(|c| header(c, "User-Agent").starts_with("mast/"))
    );
}

/// An editor with an Admin's egress exceptions on their channel, and what became of them since.
const OWNERS: [(&str, Option<UserRole>, bool); 3] = [
    ("still an Admin", None, false),
    ("demoted", Some(UserRole::Member), false),
    ("disabled", None, true),
];

async fn channel_owner(
    h: &Harness,
    config: ChannelConfig,
    role: Option<UserRole>,
    disabled: bool,
) -> UserId {
    let carol = h.add_member("carol", VaultMemberRole::Editor).await.id;
    let update = async |role, disabled| {
        let patch = AdminUserPatch {
            role,
            disabled,
            ..Default::default()
        };
        let updated = h
            .store
            .admin_update_user(&carol, &h.user.id, patch, now_ms());
        updated.await.unwrap();
    };
    update(Some(UserRole::Admin), None).await;
    h.add_channel_for(&carol, config).await;
    update(role, disabled.then_some(true)).await;
    carol
}

#[tokio::test]
async fn egress_exceptions_end_when_the_channel_owner_is_no_enabled_admin() {
    for (name, role, disabled) in OWNERS {
        for egress in [
            loopback(),
            ChannelEgress {
                allow_cidrs: vec!["127.0.0.0/8".into()],
                allow_loopback: false,
            },
        ] {
            let (base, inbox) = mock_receiver().await;
            let dispatcher = Arc::new(HttpNotificationDispatcher::new().unwrap());
            let h = harness_with(Options::default(), Some(dispatcher)).await;
            let config = ChannelConfig::Webhook {
                url: format!("{base}/hook"),
                signing_secret: None,
                egress,
            };
            let carol = channel_owner(&h, config, role, disabled).await;
            h.pending_ticket("delete_dns", json!({})).await;
            if role.is_none() && !disabled {
                wait_for(&inbox, 1).await;
                continue;
            }
            // The refusal is on record, so the delivery is over.
            let mut failed = None;
            for _ in 0..400 {
                let events = h.store.list_all_audit_events_ordered().await.unwrap();
                failed = events
                    .into_iter()
                    .find(|e| e.event_type == "notification.delivery_failed");
                if failed.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let failed = failed.expect("the refused delivery is audited");
            assert_eq!(failed.owner_user_id, Some(carol), "{name}");
            let told = format!("{} {}", failed.reason, failed.sanitized_meta_json);
            assert!(told.contains("blocked by the egress policy"), "{told}");
            assert!(inbox.lock().unwrap().is_empty(), "{name}");
        }
    }
}

/// The channel itself goes on: only what an Admin had opened is closed.
#[tokio::test]
async fn a_former_admins_channel_still_delivers_to_public_addresses() {
    for (name, role, disabled) in OWNERS {
        let h = harness(Options::default()).await;
        let config = ChannelConfig::Webhook {
            url: "https://hooks.example.test/mast".into(),
            signing_secret: None,
            egress: loopback(),
        };
        channel_owner(&h, config, role, disabled).await;
        h.pending_ticket("delete_dns", json!({})).await;
        h.dispatcher.wait_for(1).await;
        let admin = role.is_none() && !disabled;
        let expected = if admin {
            loopback()
        } else {
            ChannelEgress::default()
        };
        assert_eq!(*h.dispatcher.egress.lock().unwrap(), [expected], "{name}");
    }
}

#[test]
fn channel_egress_defaults_to_strict_and_round_trips() {
    let parse = |egress: Value| {
        let mut config = json!({"url": "https://hooks.example.test/x"});
        config
            .as_object_mut()
            .unwrap()
            .extend(egress.as_object().unwrap().clone());
        ChannelConfig::from_kind_and_json(NotificationChannelKind::Webhook, &config)
    };
    // The shape stored before these settings existed.
    let old = parse(json!({})).unwrap();
    assert_eq!(old.egress(), &ChannelEgress::default());
    assert_eq!(
        serde_json::to_value(&old).unwrap(),
        json!({"kind": "webhook", "url": "https://hooks.example.test/x"})
    );
    let config = parse(json!({"allow_cidrs": ["10.0.0.0/8"], "allow_loopback": true})).unwrap();
    let stored = serde_json::to_string(&config).unwrap();
    assert_eq!(
        serde_json::from_str::<ChannelConfig>(&stored).unwrap(),
        config
    );
    assert!(config.egress().allow_loopback);
    assert_eq!(config.egress().allow_cidrs, ["10.0.0.0/8"]);
    for bad in [
        json!({"allow_cidrs": ["10.0.0.0"]}),
        json!({"allow_cidrs": vec!["10.0.0.0/8"; 65]}),
        json!({"allow_loopback": "yes"}),
    ] {
        assert!(matches!(parse(bad), Err(MastError::Validation(_))));
    }
}

#[test]
fn short_ntfy_topics_are_hidden_completely() {
    for (topic, shown) in [
        ("a", ""),
        ("abc", ""),
        ("abcd", ""),
        ("elevenchars", ""),
        ("twelve-chars", "twe"),
    ] {
        let config = ChannelConfig::Ntfy {
            base_url: "https://ntfy.example.test".into(),
            topic: topic.into(),
            bearer_token: None,
            priority: None,
            tags: vec![],
            allow_quick_actions: false,
            egress: ChannelEgress::default(),
        };
        let preview = format!("ntfy https://ntfy.example.test/{shown}…");
        assert_eq!(config.target_preview().as_str(), preview);
        assert_eq!(format!("{config:?}"), format!("ChannelConfig({preview})"));
    }
}

/// The alert for a call on a channel that opted in to quick actions.
async fn recorded_alert(mode: AuditRedactionMode, capability: &str, args: Value) -> ApprovalAlert {
    let mut h = harness(Options::default()).await;
    h.service.audit_redaction_mode = mode;
    h.add_quick_ntfy().await;
    h.pending_ticket(capability, args).await;
    h.dispatcher.wait_for(1).await;
    let alert = h.dispatcher.sent.lock().unwrap()[0].1.clone();
    assert!(alert.sanitized_args_preview.chars().count() <= 200);
    assert!(notify::ntfy_body(&alert).chars().count() <= 1_000);
    alert
}

#[tokio::test]
async fn approve_once_is_offered_only_if_the_alert_shows_the_whole_call() {
    use AuditRedactionMode::{KeysOnly, TruncatedScrubbed};
    const CUT: &str = "[Preview truncated — open Inspect to view full arguments]";
    const HIDDEN: &str =
        "[Warning: hidden or misleading characters detected — inspect before approving]";
    let s = TruncatedScrubbed;
    let name = "send_mail";
    let long_name = "x".repeat(129);
    let long_host = format!("resource:https://{}/x", "a".repeat(4_096));
    for (mode, capability, args, truncated, hidden) in [
        (
            s,
            name,
            json!({"zone": "example.com", "page": 2}),
            false,
            false,
        ),
        (s, name, json!({}), false, false),
        (KeysOnly, name, json!({"zone": "a.example"}), true, false),
        // A single word can be a title or a token, whatever the field is called.
        (
            s,
            name,
            json!({"page_token": "example-next-page"}),
            true,
            false,
        ),
        (s, name, json!({"name": "Sample_Title"}), true, false),
        (s, name, json!({"path": "/reports"}), true, false),
        // Content is never in an alert, however short.
        (s, name, json!({"body": "hi"}), true, false),
        (s, name, json!({"to": ["a@example.com"]}), true, false),
        (s, name, json!({"unknown_field": 1}), true, false),
        (s, name, json!({"name": "two words"}), true, false),
        (s, name, json!({"api_key": "abc"}), true, false),
        (s, name, json!({"id": "a\u{202e}b"}), true, true),
        (s, name, json!({"id": "a\u{fe00}\u{17b4}"}), true, true),
        (s, name, json!({"a\u{200b}": 1}), true, true),
        (s, name, json!({"id": "1\n\n\n\n2"}), true, true),
        (s, name, json!({"id": "1\n\u{fe00}\n\n\n2"}), true, true),
        // The capability is part of the call.
        (s, "send\u{202e}liam", json!({}), true, true),
        (s, "send\nService: other", json!({}), true, true),
        (s, "envoy\u{e9}", json!({}), true, false),
        (s, &long_name, json!({}), true, false),
        (s, "resource:https://example.com/", json!({}), true, false),
        (s, &long_host, json!({}), true, false),
        // MAST's own credentials, pasted where they do not belong.
        (s, "mast_act_example", json!({}), true, false),
        (s, "prompt:mast_act_example", json!({}), true, false),
        (s, name, json!({"zone": "mast_act_example"}), true, false),
    ] {
        let alert = recorded_alert(mode, capability, args).await;
        assert_eq!(alert.preview_truncated, truncated, "{alert:?}");
        assert_eq!(alert.has_hidden_chars, hidden, "{alert:?}");
        let body = notify::ntfy_body(&alert);
        assert_eq!(body.contains(CUT), truncated, "{body}");
        assert_eq!(body.contains(HIDDEN), hidden, "{body}");
        for hidden in ['\u{202e}', '\u{200b}', '\u{fe00}', '\u{17b4}'] {
            assert!(!body.contains(hidden), "{body}");
        }
        assert_eq!(body.matches("\nService: ").count(), 1, "{body}");
        assert!(!body.contains("mast_act_"), "{body}");
        assert!(serde_json::to_string(&alert).unwrap().len() < 1_500);

        // An unused token is not even minted.
        let tokens = alert.quick_actions.as_ref().unwrap();
        assert!(tokens.deny_token.is_some());
        assert_eq!(
            tokens.approve_once_token.is_some(),
            !truncated && !hidden,
            "{alert:?}"
        );
    }
}

#[tokio::test]
async fn no_alert_or_stored_summary_carries_content_from_a_call() {
    let (base, inbox) = mock_receiver().await;
    let h = harness_with(
        Options {
            max_pending_approvals: 20,
            ..Default::default()
        },
        Some(Arc::new(HttpNotificationDispatcher::new().unwrap())),
    )
    .await;
    for config in [
        ChannelConfig::Ntfy {
            base_url: base.clone(),
            topic: "t".into(),
            bearer_token: None,
            priority: None,
            tags: vec![],
            allow_quick_actions: true,
            egress: loopback(),
        },
        ChannelConfig::Slack {
            webhook_url: format!("{base}/slack"),
            egress: loopback(),
        },
        ChannelConfig::Matrix {
            webhook_url: format!("{base}/matrix"),
            access_token: None,
            egress: loopback(),
        },
        ChannelConfig::Webhook {
            url: format!("{base}/hook"),
            signing_secret: None,
            egress: loopback(),
        },
    ] {
        h.add_channel(config).await;
    }
    let calls = [
        ("send_mail", json!({"body": "SENTINEL"})),
        (
            "send_mail",
            json!({"text": {"html": ["SENTINEL"]}, "to": ["SENTINEL"]}),
        ),
        (
            "send_mail",
            json!({"line1": "SENTINEL", "line2": "SENTINEL"}),
        ),
        (
            "send_mail",
            json!({"SENTINEL": 1, "the SENTINEL is a key": true}),
        ),
        (
            "list_docs",
            json!({"page_token": "SENTINEL-next-page", "name": "SENTINEL_Title"}),
        ),
        (
            "list_docs",
            json!({"cursor": "SENTINEL", "path": "/SENTINEL", "zone": "SENTINEL"}),
        ),
        ("SENTINEL in a tool name", json!({})),
        ("prompt:Bearer SENTINEL", json!({})),
        (
            "resource:https://user:SENTINEL@example.com/SENTINEL?token=SENTINEL",
            json!({"uri": "https://user:SENTINEL@example.com/SENTINEL?token=SENTINEL"}),
        ),
    ];
    for (n, (capability, args)) in calls.iter().enumerate() {
        let id = h.pending_ticket(capability, args.clone()).await;
        let stored = h.store.get_approval_request(&id).await.unwrap().unwrap();
        assert!(
            !stored.sanitized_args_json.contains("SENTINEL"),
            "{stored:?}"
        );
        wait_for(&inbox, 4 * (n + 1)).await;
        h.coordinator
            .decide_approval(h.decide(&id, DecisionAction::Deny), now_ms())
            .await
            .unwrap();
    }
    for captured in inbox.lock().unwrap().iter() {
        assert!(!format!("{:?}", captured.headers).contains("SENTINEL"));
        let body = String::from_utf8(captured.body.to_vec()).unwrap();
        assert!(!body.contains("SENTINEL"), "{body}");
    }
    let events = h.store.list_all_audit_events_ordered().await.unwrap();
    assert!(!serde_json::to_string(&events).unwrap().contains("SENTINEL"));
    assert!(
        events.iter().any(|e| {
            e.capability.as_deref() == Some("resource:https://example.com/[redacted]")
        })
    );
}

#[tokio::test]
async fn a_vault_locked_by_hand_gets_no_approve_once_button() {
    let h = harness(Options::default()).await;
    h.add_quick_ntfy().await;
    h.keyring.lock(&h.vault.id);
    h.pending_ticket("delete_dns", json!({"zone": "a.example"}))
        .await;
    h.dispatcher.wait_for(1).await;
    let alert = h.dispatcher.sent.lock().unwrap()[0].1.clone();
    assert!(alert.vault_locked);
    assert!(!alert.preview_truncated);
    let tokens = alert.quick_actions.as_ref().unwrap();
    assert!(tokens.approve_once_token.is_none());
    assert!(tokens.deny_token.is_some());
}

/// Locking takes the same guard as minting, so it cannot fall between the check and the token.
#[tokio::test]
async fn a_vault_locked_while_an_alert_is_prepared_gets_no_approve_once_button() {
    let h = harness(Options::default()).await;
    h.add_quick_ntfy().await;
    let guard = h.key_lock.lock().await;
    h.pending_ticket("delete_dns", json!({"zone": "a.example"}))
        .await;
    assert_eq!(h.dispatcher.count(), 0, "minted without the guard");
    h.keyring.lock(&h.vault.id);
    drop(guard);
    h.dispatcher.wait_for(1).await;
    let alert = h.dispatcher.sent.lock().unwrap()[0].1.clone();
    assert!(alert.vault_locked);
    assert!(
        alert
            .quick_actions
            .as_ref()
            .unwrap()
            .approve_once_token
            .is_none()
    );
}

#[tokio::test]
async fn a_request_decided_before_its_alert_goes_out_gets_no_buttons() {
    let h = harness(Options::default()).await;
    h.add_quick_ntfy().await;
    let guard = h.key_lock.lock().await;
    let id = h
        .pending_ticket("delete_dns", json!({"zone": "a.example"}))
        .await;
    h.coordinator
        .decide_approval(h.decide(&id, DecisionAction::Deny), now_ms())
        .await
        .unwrap();
    drop(guard);
    h.settle().await;
    assert_eq!(h.dispatcher.count(), 0);
}

#[tokio::test]
async fn an_unshown_call_gets_no_approve_once_button_even_with_a_token() {
    let (base, inbox) = mock_receiver().await;
    let config = ChannelConfig::Ntfy {
        base_url: base,
        topic: "t".into(),
        bearer_token: None,
        priority: None,
        tags: vec![],
        allow_quick_actions: true,
        egress: loopback(),
    };
    let dispatcher = HttpNotificationDispatcher::new().unwrap();
    for (truncated, hidden) in [(true, false), (false, true)] {
        let mut alert = sample_alert(false);
        alert.preview_truncated = truncated;
        alert.has_hidden_chars = hidden;
        let url = Some(format!("{BASE_URL}/q"));
        alert.quick_actions = Some(QuickActionTokens {
            approve_once_url: url.clone(),
            approve_once_token: Some(SecretString::new("mast_act_a")),
            deny_url: url,
            deny_token: Some(SecretString::new("mast_act_d")),
        });
        dispatcher.send(&config, &alert).await.unwrap();
    }
    for captured in wait_for(&inbox, 2).await {
        let actions = header(&captured, "Actions");
        assert!(!actions.contains("Approve Once"), "{actions}");
        assert!(actions.contains("http, Deny, "), "{actions}");
        assert!(actions.contains("view, Inspect, "), "{actions}");
    }
}

#[tokio::test]
async fn an_alert_held_up_until_its_request_expired_is_not_sent() {
    for quick in [true, false] {
        let h = harness(Options {
            hold_window: Duration::from_millis(10),
            ..Default::default()
        })
        .await;
        if quick {
            h.add_quick_ntfy().await;
        } else {
            h.add_default_ntfy().await;
        }
        // Alerts with buttons wait for this guard. The caller's clock is so far behind that the
        // request has expired once it is released, or from the start.
        let guard = h.key_lock.lock().await;
        let ttl = i64::try_from(DEFAULT_REQUEST_TTL.as_millis()).unwrap();
        let left = if quick { 200 } else { -1 };
        let outcome = h
            .coordinator
            .request_approval(
                h.input("delete_dns", json!({"zone": "a.example"})),
                now_ms() - ttl + left,
            )
            .await
            .unwrap();
        assert_eq!(
            matches!(outcome, JitOutcome::PendingTicket(_)),
            quick,
            "{outcome:?}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
        drop(guard);
        h.settle().await;
        assert_eq!(h.dispatcher.count(), 0);
    }
}

#[tokio::test]
async fn notification_channels_format_labeled_unlabeled_and_control_char_agent_tokens() {
    let (base, inbox) = mock_receiver().await;
    let dispatcher = HttpNotificationDispatcher::new().unwrap();
    let ntfy = ChannelConfig::Ntfy {
        base_url: base.clone(),
        topic: "alerts".into(),
        bearer_token: None,
        priority: None,
        tags: vec![],
        allow_quick_actions: false,
        egress: loopback(),
    };
    let slack = ChannelConfig::Slack {
        webhook_url: format!("{base}/slack"),
        egress: loopback(),
    };
    let matrix = ChannelConfig::Matrix {
        webhook_url: format!("{base}/matrix"),
        access_token: None,
        egress: loopback(),
    };
    let webhook = ChannelConfig::Webhook {
        url: format!("{base}/webhook"),
        signing_secret: None,
        egress: loopback(),
    };

    // 1. Labeled token with control, newline, and bidi override chars.
    let mut labeled = sample_alert(false);
    labeled.agent_slug = "workstation-work".into();
    labeled.agent_token_id = Some("01TOK_LABELED".into());
    labeled.agent_token_prefix = Some("aaaaaaaaaaaa".into());
    labeled.agent_token_label = Some("codex\r\nHeader: spoof\u{202e}".into());

    // 2. Unlabeled token falls back to prefix.
    let mut unlabeled = sample_alert(false);
    unlabeled.agent_slug = "workstation-work".into();
    unlabeled.agent_token_id = Some("01TOK_PREFIX".into());
    unlabeled.agent_token_prefix = Some("bbbbbbbbbbbb".into());
    unlabeled.agent_token_label = Some("   ".into());

    // 3. Unattributed alert omits parentheses altogether.
    let mut unattributed = sample_alert(false);
    unattributed.agent_slug = "workstation-work".into();

    for (alert, expected_actor, expected_id, expected_prefix, expected_label) in [
        (
            &labeled,
            "workstation-work (codex Header: spoof)",
            Some("01TOK_LABELED"),
            Some("aaaaaaaaaaaa"),
            Some("codex Header: spoof"),
        ),
        (
            &unlabeled,
            "workstation-work (bbbbbbbbbbbb)",
            Some("01TOK_PREFIX"),
            Some("bbbbbbbbbbbb"),
            None,
        ),
        (&unattributed, "workstation-work", None, None, None),
    ] {
        let before = inbox.lock().unwrap().len();
        for ch in [&ntfy, &slack, &matrix, &webhook] {
            assert!(dispatcher.send(ch, alert).await.unwrap().delivered);
        }
        let all = wait_for(&inbox, before + 4).await;
        let batch = &all[before..before + 4];

        let title = header(&batch[0], "Title");
        let expected_wants = format!("{expected_actor} wants delete_dns");
        assert!(title.contains(&expected_wants), "{title}");
        assert!(!title.contains('\u{202e}') && !title.contains('\n') && !title.contains('\r'));
        let ntfy_body = String::from_utf8(batch[0].body.to_vec()).unwrap();
        assert!(
            ntfy_body.contains(&format!("Agent: {expected_actor}\n")),
            "{ntfy_body}"
        );

        let slack_json: Value = serde_json::from_slice(&batch[1].body).unwrap();
        let slack_text = slack_json["text"].as_str().unwrap();
        assert!(slack_text.contains(&expected_wants), "{slack_text}");
        assert!(!slack_text.contains('\u{202e}'));

        let matrix_json: Value = serde_json::from_slice(&batch[2].body).unwrap();
        let matrix_body = matrix_json["body"].as_str().unwrap();
        assert!(matrix_body.contains(&expected_wants), "{matrix_body}");
        assert!(
            matrix_body.contains(&format!("Agent: {expected_actor}\n")),
            "{matrix_body}"
        );

        let hook_json: Value = serde_json::from_slice(&batch[3].body).unwrap();
        let approval_obj = hook_json["approval"].as_object().unwrap();
        for (key, expected) in [
            ("agent_token_id", expected_id),
            ("agent_token_prefix", expected_prefix),
            ("agent_token_label", expected_label),
        ] {
            match expected {
                Some(val) => {
                    assert!(
                        approval_obj.get(key).is_some(),
                        "expected {key} present in {approval_obj:?}"
                    );
                    assert_eq!(approval_obj.get(key).and_then(Value::as_str), Some(val));
                }
                None => {
                    assert!(
                        approval_obj.get(key).is_none(),
                        "expected {key} omitted from wire JSON, got {approval_obj:?}"
                    );
                }
            }
        }
    }
}
