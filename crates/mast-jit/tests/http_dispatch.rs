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
use mast_store::AuditRepo;
use serde_json::{Value, json};

#[derive(Clone, Debug)]
struct Captured {
    path: String,
    headers: HeaderMap,
    body: Bytes,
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
        vault_slug: "personal".into(),
        service_slug: "cloudflare".into(),
        capability: "delete_dns".into(),
        sanitized_args_preview: r#"{"zone":"example.com"}"#.into(),
        call_hash_short: "abcdef012345".into(),
        vault_locked: locked,
        review_url: format!("{BASE_URL}/approve/01APPROVAL"),
        expires_at: 1,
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

    let down = ChannelConfig::Webhook {
        url: "http://127.0.0.1:9/hook".into(),
        signing_secret: None,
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
        },
        ChannelConfig::Matrix {
            webhook_url: "https://matrix.example.test/hook/abc?token=q1".into(),
            access_token: Some("syt_x".into()),
        },
        ChannelConfig::Slack {
            webhook_url: "https://hooks.slack.example/services/T0/B0/XYZ".into(),
        },
        ChannelConfig::Webhook {
            url: "https://hooks.example.test:8443/in/abc".into(),
            signing_secret: Some("whsec".into()),
        },
    ];
    for config in &configs {
        for text in [config.redacted_target_preview(), format!("{config:?}")] {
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
        configs[0].redacted_target_preview(),
        "ntfy https://ntfy.example.test/sec…"
    );
    assert_eq!(
        configs[3].redacted_target_preview(),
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
