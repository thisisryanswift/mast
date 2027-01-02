mod common;

use std::time::Duration;

use common::*;
use mast_core::*;
use mast_jit::*;
use mast_store::*;
use serde_json::json;

#[tokio::test]
async fn inline_approval_within_hold_window_names_its_unspent_lease() {
    let h = harness(Options {
        hold_window: Duration::from_millis(500),
        ..Default::default()
    })
    .await;
    h.add_default_ntfy().await;
    let args = json!({"zone": "example.com", "record": "www"});

    let coordinator = h.coordinator.clone();
    let input = h.input("delete_dns", args.clone());
    let started = std::time::Instant::now();
    let waiter = tokio::spawn(async move { coordinator.request_approval(input, now_ms()).await });

    // The human sees the alert, then approves 30ms later.
    h.dispatcher.wait_for(1).await;
    let approval_id = h.dispatcher.sent.lock().unwrap()[0].1.approval_id.clone();
    tokio::time::sleep(Duration::from_millis(30)).await;
    let decided = h
        .coordinator
        .decide_approval(
            h.decide(
                &ApprovalRequestId::from(approval_id.as_str()),
                DecisionAction::ApproveOnce,
            ),
            now_ms(),
        )
        .await
        .unwrap();
    assert_eq!(decided.approval.status, ApprovalStatus::Approved);

    let outcome = waiter.await.unwrap().unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(450),
        "should resolve before the hold window"
    );
    match outcome {
        JitOutcome::ApprovedInline {
            approval_id: id,
            lease_id,
        } => {
            assert_eq!(id.as_str(), approval_id);
            assert_eq!(lease_id, decided.lease_id);
        }
        other => panic!("expected ApprovedInline, got {other:?}"),
    }

    // Whoever runs the call spends the Lease, after rechecking what may have changed.
    let hash = h.call_hash("delete_dns", &args);
    let claim = async || h.claim("delete_dns", &hash, now_ms()).await;
    assert_eq!(claim().await.map(|lease| lease.id), decided.lease_id);
    assert!(claim().await.is_none());
}

#[tokio::test]
async fn hold_window_expiry_returns_pending_ticket_and_later_approval_allows_exactly_one_retry() {
    let h = harness(Options::default()).await;
    let args = json!({"zone": "example.com", "record": "www"});

    let started = std::time::Instant::now();
    let outcome = h
        .coordinator
        .request_approval(h.input("delete_dns", args.clone()), now_ms())
        .await
        .unwrap();
    assert!(started.elapsed() >= Duration::from_millis(50));
    let JitOutcome::PendingTicket(PendingApproval {
        approval_id,
        review_path,
        expires_at,
        retry_hint,
    }) = outcome
    else {
        panic!("expected PendingTicket, got {outcome:?}");
    };
    assert_eq!(review_path, format!("/approve/{approval_id}"));
    assert!(expires_at > now_ms());
    assert!(retry_hint.contains(&format!("{BASE_URL}/approve/{approval_id}")));
    assert!(retry_hint.contains("identical"));

    let stored = h
        .store
        .get_approval_request(&approval_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, ApprovalStatus::Pending);
    assert_eq!(stored.approver_user_id, h.user.id);
    assert_eq!(stored.call_hash, h.call_hash("delete_dns", &args));

    // Human approves after the agent already got its ticket.
    let out = h
        .coordinator
        .decide_approval(
            h.decide(&approval_id, DecisionAction::ApproveOnce),
            now_ms(),
        )
        .await
        .unwrap();
    let lease_id = out.lease_id.expect("once lease");

    let hash = h.call_hash("delete_dns", &args);
    let tampered = h.call_hash("delete_dns", &json!({"zone": "example.com", "record": "*"}));
    assert!(h.claim("delete_dns", &tampered, now_ms()).await.is_none());
    let lease = h
        .claim("delete_dns", &hash, now_ms())
        .await
        .expect("first retry succeeds");
    assert_eq!(lease.id, lease_id);
    assert_eq!(lease.remaining_uses, Some(0));
    assert!(lease.expires_at <= now_ms() + ONCE_LEASE_WINDOW_MS);
    assert!(h.claim("delete_dns", &hash, now_ms()).await.is_none());
}

#[tokio::test]
async fn deciding_twice_is_rejected_as_conflict() {
    let h = harness(Options::default()).await;
    let id = h.pending_ticket("delete_dns", json!({"a": 1})).await;
    h.coordinator
        .decide_approval(h.decide(&id, DecisionAction::ApproveOnce), now_ms())
        .await
        .unwrap();
    let err = h
        .coordinator
        .decide_approval(h.decide(&id, DecisionAction::Deny), now_ms())
        .await
        .unwrap_err();
    assert!(matches!(err, MastError::Conflict(_)), "{err:?}");
}

#[tokio::test]
async fn ttl_lease_allows_repeated_calls_until_expiry() {
    let h = harness(Options::default()).await;
    let id = h
        .pending_ticket("list_records", json!({"zone": "a.example"}))
        .await;
    let now = now_ms();
    let out = h
        .coordinator
        .decide_approval(
            h.decide(&id, DecisionAction::ApproveLease { ttl_seconds: 60 }),
            now,
        )
        .await
        .unwrap();
    assert_eq!(out.approval.decision_scope, Some(DecisionScope::Lease));

    // Different arguments are covered by the TTL lease, repeatedly.
    for zone in ["a.example", "b.example", "c.example"] {
        let hash = h.call_hash("list_records", &json!({"zone": zone}));
        let lease = h
            .claim("list_records", &hash, now + 1_000)
            .await
            .expect("lease reusable");
        assert_eq!(lease.remaining_uses, None);
        assert_eq!(Some(lease.id), out.lease_id);
    }
    // Other capabilities are not covered.
    let other = h.call_hash("delete_dns", &json!({}));
    assert!(h.claim("delete_dns", &other, now + 1_000).await.is_none());
    // Expired after ttl.
    let hash = h.call_hash("list_records", &json!({"zone": "a.example"}));
    assert!(h.claim("list_records", &hash, now + 60_000).await.is_none());
}

#[tokio::test]
async fn lease_ttl_outside_bounds_is_rejected_without_deciding() {
    let h = harness(Options::default()).await;
    let id = h.pending_ticket("list_records", json!({})).await;
    for ttl in [0, -5, 86_401] {
        let err = h
            .coordinator
            .decide_approval(
                h.decide(&id, DecisionAction::ApproveLease { ttl_seconds: ttl }),
                now_ms(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, MastError::Validation(_)), "{err:?}");
    }
    assert_eq!(
        h.store
            .get_approval_request(&id)
            .await
            .unwrap()
            .unwrap()
            .status,
        ApprovalStatus::Pending
    );
}

#[tokio::test]
async fn promote_allow_persists_allow_rule_and_wakes_inline_caller() {
    let h = harness(Options {
        hold_window: Duration::from_millis(500),
        ..Default::default()
    })
    .await;
    let coordinator = h.coordinator.clone();
    let input = h.input("purge_cache", json!({"zone": "example.com"}));
    let mut events = h.coordinator.subscribe();
    let waiter = tokio::spawn(async move { coordinator.request_approval(input, now_ms()).await });

    // Find the pending request once it's persisted.
    let id = loop {
        let pending = h.approvals(Some(ApprovalStatus::Pending)).await;
        if let Some(r) = pending.first() {
            break r.request.id.clone();
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    let out = h
        .coordinator
        .decide_approval(h.decide(&id, DecisionAction::PromoteAllow), now_ms())
        .await
        .unwrap();
    assert_eq!(
        out.approval.decision_scope,
        Some(DecisionScope::PromoteAllow)
    );

    let event = events.recv().await.unwrap();
    assert_eq!(event.approval_id, id);
    assert_eq!(event.status, ApprovalStatus::Approved);

    let outcome = waiter.await.unwrap().unwrap();
    assert!(
        matches!(
            outcome,
            JitOutcome::ApprovedInline {
                lease_id: Some(_),
                ..
            }
        ),
        "{outcome:?}"
    );

    let rules = h.store.list_policy_rules(&h.grant.id).await.unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].capability, "purge_cache");
    assert_eq!(rules[0].effect, PolicyEffect::Allow);
}

#[tokio::test]
async fn pending_cap_returns_rate_limited_without_extra_dispatches() {
    let h = harness(Options {
        max_pending_approvals: 2,
        ..Default::default()
    })
    .await;
    h.add_default_ntfy().await;
    h.pending_ticket("delete_dns", json!({"n": 1})).await;
    h.pending_ticket("delete_dns", json!({"n": 2})).await;
    h.dispatcher.wait_for(2).await;

    let outcome = h
        .coordinator
        .request_approval(h.input("delete_dns", json!({"n": 3})), now_ms())
        .await
        .unwrap();
    assert!(
        matches!(outcome, JitOutcome::RateLimited { .. }),
        "{outcome:?}"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(h.dispatcher.count(), 2);
    assert_eq!(
        h.store
            .count_pending_approvals_for_grant(&h.grant.id, now_ms())
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        h.audit_types().await.last().unwrap(),
        "approval.rate_limited"
    );
}

#[tokio::test]
async fn retrying_a_still_pending_call_reuses_the_ticket_without_new_alerts() {
    let h = harness(Options {
        max_pending_approvals: 1,
        ..Default::default()
    })
    .await;
    h.add_default_ntfy().await;
    let first = h.pending_ticket("delete_dns", json!({"n": 1})).await;
    h.dispatcher.wait_for(1).await;
    let second = h.pending_ticket("delete_dns", json!({"n": 1})).await;
    assert_eq!(first, second);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(h.dispatcher.count(), 1);
}

#[tokio::test]
async fn denial_blocks_identical_call_during_cooldown_without_dispatching() {
    let h = harness(Options::default()).await;
    h.add_default_ntfy().await;
    let args = json!({"zone": "example.com"});
    let id = h.pending_ticket("delete_dns", args.clone()).await;
    h.dispatcher.wait_for(1).await;
    let denied_at = now_ms();
    let out = h
        .coordinator
        .decide_approval(h.decide(&id, DecisionAction::Deny), denied_at)
        .await
        .unwrap();
    assert_eq!(out.approval.status, ApprovalStatus::Denied);
    assert_eq!(out.lease_id, None);

    let outcome = h
        .coordinator
        .request_approval(h.input("delete_dns", args.clone()), now_ms())
        .await
        .unwrap();
    match outcome {
        JitOutcome::Denied { cooldown_until, .. } => {
            assert_eq!(cooldown_until, Some(denied_at + 300_000))
        }
        other => panic!("expected Denied, got {other:?}"),
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(h.dispatcher.count(), 1);
    assert_eq!(
        h.audit_types().await.last().unwrap(),
        "approval.cooldown_blocked"
    );

    // A different call is still allowed to ask.
    h.pending_ticket("delete_dns", json!({"zone": "other.example"}))
        .await;
    h.dispatcher.wait_for(2).await;
    // After the cooldown, the identical call can ask again.
    let later = h
        .coordinator
        .request_approval(h.input("delete_dns", args), denied_at + 300_001)
        .await
        .unwrap();
    assert!(matches!(later, JitOutcome::PendingTicket(_)), "{later:?}");
}

#[tokio::test]
async fn inline_denial_returns_denied_with_cooldown() {
    let h = harness(Options {
        hold_window: Duration::from_millis(500),
        ..Default::default()
    })
    .await;
    h.add_default_ntfy().await;
    let coordinator = h.coordinator.clone();
    let input = h.input("delete_dns", json!({}));
    let waiter = tokio::spawn(async move { coordinator.request_approval(input, now_ms()).await });
    h.dispatcher.wait_for(1).await;
    let id = ApprovalRequestId::from(h.dispatcher.sent.lock().unwrap()[0].1.approval_id.as_str());
    let at = now_ms();
    h.coordinator
        .decide_approval(h.decide(&id, DecisionAction::Deny), at)
        .await
        .unwrap();
    match waiter.await.unwrap().unwrap() {
        JitOutcome::Denied { cooldown_until, .. } => assert_eq!(cooldown_until, Some(at + 300_000)),
        other => panic!("expected Denied, got {other:?}"),
    }
}

#[tokio::test]
async fn unlock_and_approve_requires_valid_master_password_for_locked_vault() {
    let h = harness(Options {
        lock_policy: VaultLockPolicy::RamLocked,
        ..Default::default()
    })
    .await;
    h.add_default_ntfy().await;
    let vault_key = h.add_master_password_wrapper().await;
    assert!(!h.keyring.is_unlocked(&h.vault.id));

    let id = h
        .pending_ticket("delete_dns", json!({"zone": "example.com"}))
        .await;
    h.dispatcher.wait_for(1).await;
    assert!(h.dispatcher.sent.lock().unwrap()[0].1.vault_locked);

    // No password: fail closed.
    let err = h
        .coordinator
        .decide_approval(h.decide(&id, DecisionAction::ApproveOnce), now_ms())
        .await
        .unwrap_err();
    match err {
        MastError::VaultLocked(msg) => assert!(msg.contains("provide master password")),
        other => panic!("expected VaultLocked, got {other:?}"),
    }
    // Wrong password: fail closed, still pending, still locked.
    let mut wrong = h.decide(&id, DecisionAction::ApproveOnce);
    wrong.vault_master_password = Some(SecretString::new("nope"));
    let err = h
        .coordinator
        .decide_approval(wrong, now_ms())
        .await
        .unwrap_err();
    assert!(matches!(err, MastError::Unauthorized(_)), "{err:?}");
    assert!(!h.keyring.is_unlocked(&h.vault.id));
    assert_eq!(
        h.store
            .get_approval_request(&id)
            .await
            .unwrap()
            .unwrap()
            .status,
        ApprovalStatus::Pending
    );

    // Correct password: one-step unlock + approve.
    let mut input = h.decide(&id, DecisionAction::ApproveOnce);
    input.vault_master_password = Some(SecretString::new(MASTER_PASSWORD));
    let out = h
        .coordinator
        .decide_approval(input, now_ms())
        .await
        .unwrap();
    assert!(out.vault_unlocked);
    assert_eq!(out.approval.status, ApprovalStatus::Approved);
    assert!(out.lease_id.is_some());
    assert_eq!(
        h.keyring.get(&h.vault.id).unwrap().as_bytes(),
        vault_key.as_bytes()
    );

    let types = h.audit_types().await;
    assert_eq!(
        types,
        vec![
            "approval.requested",
            "vault.unlock_failed",
            "vault.unlocked",
            "approval.decided"
        ]
    );
    // Audit metadata never carries the password.
    for e in h.store.list_all_audit_events_ordered().await.unwrap() {
        assert!(!e.sanitized_meta_json.contains(MASTER_PASSWORD));
        assert!(!e.reason.contains(MASTER_PASSWORD));
    }
}

#[tokio::test]
async fn denying_a_locked_vault_request_needs_no_password() {
    let h = harness(Options {
        lock_policy: VaultLockPolicy::RamLocked,
        ..Default::default()
    })
    .await;
    let id = h.pending_ticket("delete_dns", json!({})).await;
    let out = h
        .coordinator
        .decide_approval(h.decide(&id, DecisionAction::Deny), now_ms())
        .await
        .unwrap();
    assert_eq!(out.approval.status, ApprovalStatus::Denied);
    assert!(!out.vault_unlocked);
    assert!(!h.keyring.is_unlocked(&h.vault.id));
}

#[tokio::test]
async fn another_user_cannot_decide() {
    let h = harness(Options::default()).await;
    let intruder = User {
        id: UserId::new(),
        username: "intruder".into(),
        display_name: "Intruder".into(),
        email: None,
        password_hash: None,
        role: UserRole::Admin,
        require_strong_auth: false,
        disabled_at: None,
        created_at: now_ms(),
        updated_at: now_ms(),
    };
    h.store.create_user(&intruder).await.unwrap();
    let id = h.pending_ticket("delete_dns", json!({})).await;
    for decision in [
        DecisionAction::ApproveOnce,
        DecisionAction::PromoteAllow,
        DecisionAction::Deny,
    ] {
        let mut input = h.decide(&id, decision);
        input.approver_user_id = intruder.id.clone();
        let err = h
            .coordinator
            .decide_approval(input, now_ms())
            .await
            .unwrap_err();
        assert!(matches!(err, MastError::Forbidden(_)), "{err:?}");
    }
    assert_eq!(
        h.store
            .get_approval_request(&id)
            .await
            .unwrap()
            .unwrap()
            .status,
        ApprovalStatus::Pending
    );
    assert!(
        h.store
            .list_policy_rules(&h.grant.id)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn revoked_grant_or_mismatched_rows_fail_closed() {
    let h = harness(Options::default()).await;
    let mut input = h.input("delete_dns", json!({}));
    input.grant.revoked_at = Some(now_ms() - 1);
    assert!(matches!(
        h.coordinator.request_approval(input, now_ms()).await,
        Err(MastError::Forbidden(_))
    ));

    let mut input = h.input("delete_dns", json!({}));
    input.vault.id = VaultId::new();
    assert!(matches!(
        h.coordinator.request_approval(input, now_ms()).await,
        Err(MastError::Validation(_))
    ));
    assert!(h.approvals(None).await.is_empty());
}

#[tokio::test]
async fn stored_and_alerted_arguments_are_scrubbed() {
    let h = harness(Options::default()).await;
    h.add_default_ntfy().await;
    let id = h
        .pending_ticket(
            "set_secret",
            json!({"name": "db", "api_key": "sk-live-abcdef123456", "note": "Bearer xyz"}),
        )
        .await;
    h.dispatcher.wait_for(1).await;
    let stored = h.store.get_approval_request(&id).await.unwrap().unwrap();
    let alert = h.dispatcher.sent.lock().unwrap()[0].1.clone();
    for text in [&stored.sanitized_args_json, &alert.sanitized_args_preview] {
        assert!(!text.contains("sk-live"), "{text}");
        assert!(!text.contains("xyz"), "{text}");
        assert!(text.contains("[REDACTED]"));
        assert!(!text.contains("db"));
        assert!(text.contains("[string: 2 chars]"));
    }
    assert_eq!(alert.review_url, format!("{BASE_URL}/approve/{id}"));
    assert_eq!(alert.call_hash_short.len(), 12);
    assert_eq!(
        (
            alert.agent_slug.as_str(),
            alert.vault_slug.as_str(),
            alert.service_slug.as_str()
        ),
        ("workstation", "personal", "cloudflare")
    );
}

#[tokio::test]
async fn disabled_or_undecryptable_channels_are_skipped_and_audited() {
    let h = harness(Options::default()).await;
    // Channel encrypted under a different key.
    let id = NotificationChannelId::new();
    let config = ChannelConfig::Slack {
        webhook_url: "https://hooks.example.test/x".into(),
        egress: ChannelEgress::default(),
    };
    h.store
        .create_notification_channel(&NotificationChannel {
            config_enc: encrypt_channel_config(
                &mast_crypto::Key256::generate(),
                &id,
                &h.user.id,
                &config,
            )
            .unwrap(),
            id,
            user_id: h.user.id.clone(),
            kind: NotificationChannelKind::Slack,
            display_name: "bad".into(),
            enabled: true,
            created_at: now_ms(),
            updated_at: now_ms(),
        })
        .await
        .unwrap();
    let id = NotificationChannelId::new();
    h.store
        .create_notification_channel(&NotificationChannel {
            config_enc: encrypt_channel_config(&h.channel_key, &id, &h.user.id, &config).unwrap(),
            id,
            user_id: h.user.id.clone(),
            kind: NotificationChannelKind::Slack,
            display_name: "off".into(),
            enabled: false,
            created_at: now_ms(),
            updated_at: now_ms(),
        })
        .await
        .unwrap();
    h.pending_ticket("delete_dns", json!({})).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(h.dispatcher.count(), 0);
    assert!(
        h.audit_types()
            .await
            .contains(&"notification.delivery_failed".to_string())
    );
}

#[tokio::test]
async fn concurrent_identical_calls_share_one_ticket_and_one_alert() {
    let h = harness(Options::default()).await;
    h.add_default_ntfy().await;
    let calls: Vec<_> = (0..8)
        .map(|_| {
            let coordinator = h.coordinator.clone();
            let input = h.input("delete_dns", json!({"zone": "example.com"}));
            tokio::spawn(async move { coordinator.request_approval(input, now_ms()).await })
        })
        .collect();
    let mut tickets = std::collections::HashSet::new();
    for call in calls {
        match call.await.unwrap().unwrap() {
            JitOutcome::PendingTicket(PendingApproval { approval_id, .. }) => {
                tickets.insert(approval_id)
            }
            other => panic!("expected PendingTicket, got {other:?}"),
        };
    }
    assert_eq!(tickets.len(), 1);
    assert_eq!(h.dispatcher.count(), 1);
}

#[tokio::test]
async fn concurrent_distinct_calls_cannot_exceed_the_pending_cap() {
    let h = harness(Options {
        max_pending_approvals: 2,
        ..Default::default()
    })
    .await;
    let calls: Vec<_> = (0..8)
        .map(|i| {
            let coordinator = h.coordinator.clone();
            let input = h.input("delete_dns", json!({ "record": i }));
            tokio::spawn(async move { coordinator.request_approval(input, now_ms()).await })
        })
        .collect();
    let mut limited = 0;
    for call in calls {
        if let JitOutcome::RateLimited { .. } = call.await.unwrap().unwrap() {
            limited += 1;
        }
    }
    let pending = h
        .store
        .count_pending_approvals_for_grant(&h.grant.id, now_ms())
        .await
        .unwrap();
    assert_eq!((pending, limited), (2, 6));
}

/// The Agent picks the capability string, so promoting a call to a tool named `*`
/// must allow that one name rather than every tool on the Service.
#[tokio::test]
async fn promote_allow_never_turns_an_agent_supplied_name_into_a_wildcard() {
    use mast_policy::{PolicyDecision, PolicyInput, evaluate_policy};

    for name in [
        "*",
        "!x",
        "{a,b}",
        "[a-z]",
        "resource:file:///a?b=**",
        "back\\slash*",
    ] {
        let h = harness(Options::default()).await;
        let id = h.pending_ticket(name, json!({})).await;
        h.coordinator
            .decide_approval(h.decide(&id, DecisionAction::PromoteAllow), now_ms())
            .await
            .unwrap();
        let rules = h.store.list_policy_rules(&h.grant.id).await.unwrap();
        let args = json!({});
        let decide = |capability: &str| {
            evaluate_policy(PolicyInput {
                grant: Some(&h.grant),
                rules: &rules,
                active_lease: None,
                capability,
                args: &args,
                now_ms: now_ms(),
            })
        };
        assert!(
            matches!(decide(name), PolicyDecision::Allow { .. }),
            "{name} itself is promoted"
        );
        for other in [
            r"\*",
            "delete_everything",
            "a",
            "b",
            "resource:file:///aXb=secret",
        ] {
            assert!(
                matches!(decide(other), PolicyDecision::Ask { .. }),
                "promoting {name} must not allow {other}"
            );
        }
    }
}

#[tokio::test]
async fn a_call_held_while_its_service_moves_is_denied_instead_of_ticketed() {
    let h = harness(Options {
        hold_window: Duration::from_millis(300),
        ..Default::default()
    })
    .await;
    h.add_default_ntfy().await;
    let coordinator = h.coordinator.clone();
    let input = h.input("delete_dns", json!({}));
    let call = tokio::spawn(async move { coordinator.request_approval(input, now_ms()).await });
    h.dispatcher.wait_for(1).await;
    let mut moved = h.service.clone();
    moved.upstream_url = Some("https://moved.example.test/mcp".into());
    h.store.update_service(&moved).await.unwrap();
    let outcome = call.await.unwrap().unwrap();
    assert!(matches!(outcome, JitOutcome::Denied { .. }), "{outcome:?}");
}

/// Polls `future` up to `polls` times, then drops it as a crash or disconnect would.
async fn abandon_after<F: Future>(future: F, polls: usize) -> Option<F::Output> {
    let mut future = Box::pin(future);
    let mut left = polls;
    std::future::poll_fn(move |cx| {
        if left == 0 {
            return std::task::Poll::Ready(None);
        }
        left -= 1;
        match future.as_mut().poll(cx) {
            std::task::Poll::Ready(output) => std::task::Poll::Ready(Some(output)),
            std::task::Poll::Pending if left == 0 => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    })
    .await
}

/// Interrupting a decision at any await point leaves it either not made at all, or made
/// together with its Lease, Policy Rule, and Audit Event.
#[tokio::test]
async fn an_interrupted_decision_is_never_partially_stored() {
    let mut interrupted = 0;
    for polls in 1.. {
        let h = harness(Options {
            hold_window: Duration::from_millis(1),
            ..Default::default()
        })
        .await;
        let id = h.pending_ticket("delete_dns", json!({})).await;
        let finished = abandon_after(
            h.coordinator
                .decide_approval(h.decide(&id, DecisionAction::PromoteAllow), now_ms()),
            polls,
        )
        .await;

        // Once it reached the store, the decision completes on its own.
        h.settle().await;
        let approval = h.store.get_approval_request(&id).await.unwrap().unwrap();
        let leases = h
            .store
            .list_active_leases(&h.grant.id, "delete_dns", now_ms())
            .await
            .unwrap()
            .len();
        let rules = h.store.list_policy_rules(&h.grant.id).await.unwrap().len();
        let audited = h
            .audit_types()
            .await
            .iter()
            .filter(|event| *event == "approval.decided")
            .count();
        let stored = (approval.status, leases, rules, audited);
        assert!(
            stored == (ApprovalStatus::Pending, 0, 0, 0)
                || stored == (ApprovalStatus::Approved, 1, 1, 1),
            "partially stored after {polls} polls: {stored:?}"
        );
        if let Some(output) = finished {
            output.unwrap();
            assert_eq!(stored.0, ApprovalStatus::Approved);
            break;
        }
        interrupted += 1;
    }
    // Background SQLite queries can complete before the next poll under slow-runner scheduling,
    // so assert multiple interruption points were exercised rather than a fixed poll count.
    assert!(interrupted >= 3, "only {interrupted} interruption points");
}

#[tokio::test]
async fn racing_deciders_store_exactly_one_complete_decision() {
    let h = harness(Options::default()).await;
    let id = h.pending_ticket("delete_dns", json!({})).await;
    let deciders: Vec<_> = (0..8)
        .map(|i| {
            let coordinator = h.coordinator.clone();
            let action = if i % 2 == 0 {
                DecisionAction::ApproveOnce
            } else {
                DecisionAction::Deny
            };
            let input = h.decide(&id, action);
            tokio::spawn(async move { coordinator.decide_approval(input, now_ms()).await })
        })
        .collect();
    let mut winners = Vec::new();
    for decider in deciders {
        match decider.await.unwrap() {
            Ok(output) => winners.push(output),
            Err(error) => assert!(matches!(error, MastError::Conflict(_)), "{error:?}"),
        }
    }
    assert_eq!(winners.len(), 1);
    let leases = h
        .store
        .list_active_leases(&h.grant.id, "delete_dns", now_ms())
        .await
        .unwrap();
    assert_eq!(leases.first().map(|l| &l.id), winners[0].lease_id.as_ref());
    assert_eq!(
        h.audit_types().await,
        ["approval.requested", "approval.decided"]
    );
}

#[tokio::test]
async fn exact_arguments_are_sealed_and_bound_to_their_request() {
    let h = harness(Options {
        max_pending_approvals: 10,
        ..Default::default()
    })
    .await;
    let args = json!({
        "to": ["a@example.com", "b@example.com"],
        "body": format!("{}the end", "long ".repeat(1_000)),
        "ratio": 0.1,
        "id": u64::MAX,
    });
    let id = h.pending_ticket("send_mail", args.clone()).await;
    let stored = h.store.get_approval_request(&id).await.unwrap().unwrap();
    assert!(!stored.sanitized_args_json.contains("the end"));

    let sealed = stored.full_args_enc.as_ref().unwrap();
    let envelope: EncryptedEnvelope = serde_json::from_slice(sealed.expose_secret()).unwrap();
    assert_eq!(envelope.suite_id, CryptoSuiteId::XChaCha20Poly1305V1);

    let opened = open_call(&h.channel_key, &stored).unwrap().unwrap();
    assert_eq!(opened.args.value(), &args);
    assert_eq!(
        opened.args.canonical_json().unwrap(),
        canonical_call_json_string(&args)
    );
    assert!(!format!("{opened:?}").contains("the end"));

    // Another key, request or call hash does not open it.
    let other = h.pending_ticket("send_mail", json!({"to": []})).await;
    let other = h.store.get_approval_request(&other).await.unwrap().unwrap();
    let forged = |change: &dyn Fn(&mut ApprovalRequest)| {
        let mut row = stored.clone();
        change(&mut row);
        open_call(&h.channel_key, &row).unwrap_err()
    };
    let key = mast_crypto::Key256::generate();
    assert!(open_call(&key, &stored).is_err());
    forged(&|row| row.id = other.id.clone());
    forged(&|row| row.call_hash = other.call_hash.clone());
    forged(&|row| row.full_args_enc = other.full_args_enc.clone());
    // Neither do intact arguments of a different call.
    forged(&|row| row.agent_id = AgentId::new());
    forged(&|row| {
        let sealed = seal_call(
            &h.channel_key,
            &row.id,
            &row.call_hash,
            "delete_mail",
            opened.args.canonical_json().unwrap(),
        );
        row.full_args_enc = Some(sealed.unwrap());
    });
    forged(&|row| {
        // Cut short, or with a length that does not fit.
        let sealed = mast_crypto::encrypt_blob(&h.channel_key, b"", 1, &[0xff; 9]).unwrap();
        row.full_args_enc = Some(SecretBytes::new(sealed));
    });
    forged(&|row| {
        let sealed = seal_call(
            &h.channel_key,
            &row.id,
            &row.call_hash,
            "send_mail",
            r#"{"to":[]}"#,
        );
        row.full_args_enc = Some(sealed.unwrap());
    });
}

#[tokio::test]
async fn arguments_too_large_to_show_are_refused_without_a_ticket() {
    let h = harness(Options::default()).await;
    h.add_default_ntfy().await;
    let args = |len: usize| {
        let text = "x".repeat(len - r#"{"b":""}"#.len());
        json!({ "b": text })
    };
    h.pending_ticket("send_mail", args(MAX_CALL_ARGS_BYTES))
        .await;
    h.dispatcher.wait_for(1).await;

    let outcome = h
        .coordinator
        .request_approval(
            h.input("send_mail", args(MAX_CALL_ARGS_BYTES + 1)),
            now_ms(),
        )
        .await
        .unwrap();
    assert!(
        matches!(&outcome, JitOutcome::Denied { reason, .. } if reason.contains("too large")),
        "{outcome:?}"
    );
    let pending = h
        .store
        .count_pending_approvals_for_grant(&h.grant.id, now_ms())
        .await
        .unwrap();
    assert_eq!(pending, 1);
    assert_eq!(h.dispatcher.count(), 1);
    let events = h.store.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(events.last().unwrap().event_type, "approval.args_too_large");
    assert!(
        events
            .iter()
            .all(|e| !e.sanitized_meta_json.contains("xxx"))
    );
}

#[tokio::test]
async fn summary_arguments_replace_the_exact_ones_everywhere_but_for_approvers() {
    let h = harness(Options::default()).await;
    h.add_default_ntfy().await;
    let args = json!({ "reason": "the pager says so" });
    let mut input = h.input("secret:checkout", args.clone());
    input.summary_args = Some(json!({ "reason_length": 17 }));
    assert!(!format!("{input:?}").contains("pager"));
    let JitOutcome::PendingTicket(PendingApproval { approval_id, .. }) = h
        .coordinator
        .request_approval(input, now_ms())
        .await
        .unwrap()
    else {
        panic!("expected a ticket");
    };
    h.dispatcher.wait_for(1).await;
    let alert = h.dispatcher.sent.lock().unwrap()[0].1.clone();
    assert_eq!(alert.sanitized_args_preview, r#"{"reason_length":17}"#);
    assert!(alert.preview_truncated);

    let stored = h.store.get_approval_request(&approval_id).await.unwrap();
    let stored = stored.unwrap();
    assert_eq!(stored.sanitized_args_json, r#"{"reason_length":17}"#);
    assert_eq!(stored.call_hash, h.call_hash("secret:checkout", &args));
    let opened = open_call(&h.channel_key, &stored).unwrap().unwrap();
    assert_eq!(opened.args.value(), &args);
}

#[tokio::test]
async fn arguments_that_fail_their_check_can_be_denied_but_not_approved() {
    let h = harness(Options::default()).await;
    let id = h.pending_ticket("send_mail", json!({"to": "a"})).await;
    let mut forged = h.store.get_approval_request(&id).await.unwrap().unwrap();
    forged.id = ApprovalRequestId::new();
    h.store
        .create_approval_request(&forged, h.service.upstream_url.as_deref())
        .await
        .unwrap();
    for decision in [
        DecisionAction::ApproveOnce,
        DecisionAction::ApproveLease { ttl_seconds: 60 },
        DecisionAction::PromoteAllow,
    ] {
        let refused = h
            .coordinator
            .decide_approval(h.decide(&forged.id, decision), now_ms())
            .await;
        assert!(
            matches!(&refused, Err(MastError::Conflict(m)) if m.contains("integrity")),
            "{refused:?}"
        );
    }
    let denied = h
        .coordinator
        .decide_approval(h.decide(&forged.id, DecisionAction::Deny), now_ms())
        .await
        .unwrap();
    assert_eq!(denied.approval.status, ApprovalStatus::Denied);
}

/// A pending request on a locked Vault, and what tells that its decision was completed.
struct LockedRequest {
    h: Harness,
    id: ApprovalRequestId,
    decided: tokio::sync::broadcast::Receiver<ApprovalBroadcastEvent>,
    stream: tokio::sync::broadcast::Receiver<ApprovalStreamEvent>,
}

impl LockedRequest {
    async fn new() -> Self {
        let h = harness(Options {
            hold_window: Duration::from_millis(1),
            lock_policy: VaultLockPolicy::RamLocked,
            ..Default::default()
        })
        .await;
        h.add_master_password_wrapper().await;
        let id = h.pending_ticket("delete_dns", json!({})).await;
        let decided = h.coordinator.subscribe();
        let stream = h.coordinator.subscribe_stream();
        Self {
            h,
            id,
            decided,
            stream,
        }
    }

    fn unlock_and_approve(&self) -> DecideInput {
        let mut input = self.h.decide(&self.id, DecisionAction::ApproveOnce);
        input.vault_master_password = Some(SecretString::new(MASTER_PASSWORD));
        input
    }

    async fn is_approved(&self) -> bool {
        let stored = self.h.store.get_approval_request(&self.id).await.unwrap();
        stored.unwrap().status == ApprovalStatus::Approved
    }

    /// Whenever the decision was stored, the Vault is unlocked, and live streams and held
    /// calls heard about it. Returns whether it was.
    async fn check_completed(mut self) -> bool {
        self.h.settle().await;
        let approved = self.is_approved().await;
        let h = &self.h;
        assert_eq!(h.keyring.is_unlocked(&h.vault.id), approved);
        assert_eq!(self.decided.try_recv().is_ok(), approved);
        assert_eq!(self.stream.try_recv().is_ok(), approved);
        // Nothing keeps holding the lock of Vault Keys.
        assert!(h.key_lock.try_lock().is_ok());
        approved
    }
}

/// A client can disconnect at any moment of Unlock & Approve.
#[tokio::test]
async fn a_stored_decision_is_always_completed_whoever_disconnects() {
    for polls in 1.. {
        let request = LockedRequest::new().await;
        let decision = request
            .h
            .coordinator
            .decide_approval(request.unlock_and_approve(), now_ms());
        let finished = abandon_after(decision, polls).await.is_some();
        let approved = request.check_completed().await;
        assert!(approved || !finished, "{polls}");
        assert!(polls > 1 || !approved);
        if finished {
            break;
        }
    }
}

/// The client leaves after its decision was committed, but before it could see that.
#[tokio::test]
async fn a_client_that_leaves_right_after_the_commit_changes_nothing() {
    let request = LockedRequest::new().await;
    let mut decision = Box::pin(
        request
            .h
            .coordinator
            .decide_approval(request.unlock_and_approve(), now_ms()),
    );
    loop {
        let poll = std::future::poll_fn(|cx| std::task::Poll::Ready(decision.as_mut().poll(cx)));
        assert!(
            poll.await.is_pending(),
            "answered before the commit was seen"
        );
        // Whatever this poll started runs to its end, without the decision being polled again.
        request.h.settle().await;
        if request.is_approved().await {
            break;
        }
    }
    drop(decision);
    assert!(request.check_completed().await);
}

#[tokio::test]
async fn a_held_call_learns_of_a_decision_it_was_never_told_about() {
    for approve in [true, false] {
        let h = harness(Options {
            hold_window: Duration::from_millis(400),
            ..Default::default()
        })
        .await;
        h.add_default_ntfy().await;
        let coordinator = h.coordinator.clone();
        let input = h.input("delete_dns", json!({}));
        let call = tokio::spawn(async move { coordinator.request_approval(input, now_ms()).await });
        h.dispatcher.wait_for(1).await;

        // Decided in the store, without any broadcast.
        let id = h.approvals(None).await[0].request.id.clone();
        let request = h.store.get_approval_request(&id).await.unwrap().unwrap();
        let outcome = if approve {
            ApprovalOutcome::Approved {
                reviewed: Box::new(ReviewedCall {
                    capability: request.capability.clone(),
                    call_hash: request.call_hash.clone(),
                    full_args_enc: request.full_args_enc.clone().unwrap(),
                }),
                scope: DecisionScope::Once,
                lease: Box::new(EphemeralLease {
                    id: LeaseId::new(),
                    approval_request_id: id.clone(),
                    grant_id: request.grant_id.clone(),
                    capability: request.capability.clone(),
                    call_hash: Some(request.call_hash.clone()),
                    remaining_uses: Some(1),
                    expires_at: now_ms() + 60_000,
                    revoked_at: None,
                    created_at: now_ms(),
                }),
                upstream_url: h.service.upstream_url.clone(),
                promoted_rule: None,
                expected_rules: None,
                approval_proof_enc: None,
                passkey_use: None,
            }
        } else {
            ApprovalOutcome::Denied
        };
        h.store
            .decide_approval_request(ApprovalDecision {
                approval_id: id.clone(),
                decided_by: h.user.id.clone(),
                outcome,
                audit_events: vec![],
                now_ms: now_ms(),
            })
            .await
            .unwrap()
            .unwrap();

        let outcome = call.await.unwrap().unwrap();
        if approve {
            assert!(
                matches!(&outcome, JitOutcome::ApprovedInline { approval_id, lease_id: Some(_) }
                    if *approval_id == id),
                "{outcome:?}"
            );
        } else {
            assert!(
                matches!(
                    &outcome,
                    JitOutcome::Denied {
                        cooldown_until: Some(_),
                        ..
                    }
                ),
                "{outcome:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_request_without_its_arguments_can_only_be_denied() {
    let h = harness(Options::default()).await;
    let args = json!({"zone": "a.example"});
    let id = h.pending_ticket("delete_dns", args.clone()).await;
    let complete = h.store.get_approval_request(&id).await.unwrap().unwrap();
    h.coordinator
        .decide_approval(h.decide(&id, DecisionAction::Deny), now_ms())
        .await
        .unwrap();
    let bare = ApprovalRequest {
        id: ApprovalRequestId::new(),
        full_args_enc: None,
        ..complete
    };
    h.store
        .create_approval_request(&bare, h.service.upstream_url.as_deref())
        .await
        .unwrap();
    // Not even by a button from before.
    for via in [DecisionVia::Session, DecisionVia::QuickAction] {
        for decision in [
            DecisionAction::ApproveOnce,
            DecisionAction::ApproveLease { ttl_seconds: 60 },
            DecisionAction::PromoteAllow,
        ] {
            let mut input = h.decide(&bare.id, decision);
            input.via = via;
            let refused = h.coordinator.decide_approval(input, now_ms()).await;
            assert!(
                matches!(&refused, Err(MastError::Conflict(m)) if m.contains("only be denied")),
                "{refused:?}"
            );
        }
    }
    let leases = h
        .store
        .list_active_leases(&h.grant.id, "delete_dns", now_ms())
        .await
        .unwrap();
    assert!(leases.is_empty());

    // The Agent's next try does not get stuck on it, but makes a request that can be approved.
    let mut h = h;
    h.grant.deny_cooldown_seconds = 0;
    let retried = h.pending_ticket("delete_dns", args).await;
    assert_ne!(retried, bare.id);
    h.coordinator
        .decide_approval(h.decide(&bare.id, DecisionAction::Deny), now_ms())
        .await
        .unwrap();
    h.coordinator
        .decide_approval(h.decide(&retried, DecisionAction::ApproveOnce), now_ms())
        .await
        .unwrap();
}

#[tokio::test]
async fn a_hand_locked_auto_unlock_vault_is_locked_for_approvals_too() {
    let h = harness(Options::default()).await;
    let id = h
        .pending_ticket("delete_dns", json!({"zone": "a.example"}))
        .await;
    h.keyring.lock(&h.vault.id);
    for password in [None, Some(SecretString::new(MASTER_PASSWORD))] {
        let mut input = h.decide(&id, DecisionAction::ApproveOnce);
        input.vault_master_password = password;
        let refused = h.coordinator.decide_approval(input, now_ms()).await;
        assert!(
            matches!(&refused, Err(MastError::VaultLocked(m)) if m.contains("unlock it before")),
            "{refused:?}"
        );
    }
    h.keyring.unlock(&h.vault, mast_crypto::Key256::generate());
    h.coordinator
        .decide_approval(h.decide(&id, DecisionAction::ApproveOnce), now_ms())
        .await
        .unwrap();
}

#[tokio::test]
async fn an_approval_for_one_zero_does_not_cover_another() {
    let zeros = ["0", "0.0", "-0.0"];
    for approved in zeros {
        let h = harness(Options::default()).await;
        let args = |zero: &str| serde_json::from_str(&format!(r#"{{"offset":{zero}}}"#)).unwrap();
        let id = h.pending_ticket("scroll", args(approved)).await;
        let stored = h.store.get_approval_request(&id).await.unwrap().unwrap();
        let shown = open_call(&h.channel_key, &stored).unwrap().unwrap();
        assert_eq!(
            shown.args.canonical_json().unwrap(),
            format!(r#"{{"offset":{approved}}}"#)
        );
        h.coordinator
            .decide_approval(h.decide(&id, DecisionAction::ApproveOnce), now_ms())
            .await
            .unwrap();
        let claim = async |zero: &str| {
            let hash = h.call_hash("scroll", &args(zero));
            h.claim("scroll", &hash, now_ms()).await.is_some()
        };
        for other in zeros.into_iter().filter(|zero| *zero != approved) {
            assert!(!claim(other).await, "{approved} covered {other}");
        }
        assert!(claim(approved).await);
    }
}

#[tokio::test]
async fn calls_too_complex_to_show_are_refused_without_a_ticket() {
    let h = harness(Options::default()).await;
    let deep = (0..MAX_CALL_ARGS_DEPTH + 1).fold(json!("sentinel"), |inner, _| json!([inner]));
    let wide = json!({ "items": vec!["sentinel"; MAX_CALL_ARGS_NODES] });
    for args in [deep, wide] {
        let outcome = h
            .coordinator
            .request_approval(h.input("send_mail", args), now_ms())
            .await
            .unwrap();
        assert!(
            matches!(&outcome, JitOutcome::Denied { reason, .. } if reason.contains("too large")),
            "{outcome:?}"
        );
    }
    assert!(h.approvals(None).await.is_empty());
    let events = h.store.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(events.len(), 2);
    assert!(
        events
            .iter()
            .all(|e| !e.sanitized_meta_json.contains("sentinel"))
    );
}

#[tokio::test]
async fn a_held_call_ends_with_its_request() {
    let mut h = harness(Options {
        hold_window: Duration::from_secs(30),
        ..Default::default()
    })
    .await;
    // The caller read the clock long ago: the request has 300 ms left.
    let ttl = i64::try_from(DEFAULT_REQUEST_TTL.as_millis()).unwrap();
    let asked_at = now_ms() - ttl + 300;
    let started = std::time::Instant::now();
    let call = h
        .coordinator
        .request_approval(h.input("delete_dns", json!({})), asked_at);
    let held = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let request = &h.approvals(None).await[0].request;
        let until = h.coordinator.hold_until_ms(&request.id);
        assert_eq!(until, Some(request.expires_at));
    };
    let (outcome, ()) = tokio::join!(call, held);
    assert!(
        matches!(outcome.as_ref().unwrap(), JitOutcome::Denied { reason, cooldown_until: None, .. }
            if reason.contains("expired")),
        "{outcome:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(10));

    // Joining a request that is about to expire is no different, and trying again after that
    // makes a new one.
    h.grant.deny_cooldown_seconds = 0;
    let asked_at = now_ms() - ttl + 400;
    let input = || h.input("delete_dns", json!({"page": 1}));
    let (first, second) = tokio::join!(
        h.coordinator.request_approval(input(), asked_at),
        h.coordinator.request_approval(input(), asked_at),
    );
    for outcome in [first.unwrap(), second.unwrap()] {
        assert!(matches!(outcome, JitOutcome::Denied { .. }), "{outcome:?}");
    }
    assert_eq!(h.approvals(None).await.len(), 2);
    assert_eq!(h.approvals(Some(ApprovalStatus::Pending)).await.len(), 0);
}

#[tokio::test]
async fn the_exact_capability_exists_only_in_the_sealed_call() {
    const URI: &str = "resource:https://example.com/private/report.pdf?token=secret123";
    for decision in [
        DecisionAction::ApproveOnce,
        DecisionAction::ApproveLease { ttl_seconds: 60 },
        DecisionAction::PromoteAllow,
    ] {
        let h = harness(Options::default()).await;
        let args = json!({"uri": &URI["resource:".len()..]});
        let id = h.pending_ticket(URI, args.clone()).await;
        let stored = h.store.get_approval_request(&id).await.unwrap().unwrap();
        assert_eq!(stored.capability, "resource:https://example.com/[redacted]");
        assert!(!format!("{stored:?}").contains("secret123"));
        let opened = open_call(&h.channel_key, &stored).unwrap().unwrap();
        assert_eq!(opened.capability, URI);
        // The same call joins it, another resource on the same host does not.
        assert_eq!(h.pending_ticket(URI, args.clone()).await, id);
        let other = "resource:https://example.com/other";
        assert_ne!(h.pending_ticket(other, args.clone()).await, id);

        // What is approved is the exact resource, and only that.
        h.coordinator
            .decide_approval(h.decide(&id, decision), now_ms())
            .await
            .unwrap();
        let claim = async |capability: &str| {
            let hash = h.call_hash(capability, &args);
            h.claim(capability, &hash, now_ms()).await.is_some()
        };
        assert!(!claim(other).await);
        assert!(!claim(&stored.capability).await);
        assert!(claim(URI).await);
        let rules = h.store.list_policy_rules(&h.grant.id).await.unwrap();
        if decision == DecisionAction::PromoteAllow {
            assert_eq!(rules[0].capability, mast_policy::escape_capability(URI));
        } else {
            assert!(rules.is_empty());
        }
    }
}

#[tokio::test]
async fn a_call_that_may_not_be_held_gets_its_ticket_at_once() {
    let h = harness(Options {
        hold_window: Duration::from_secs(60),
        ..Default::default()
    })
    .await;
    h.add_default_ntfy().await;
    let mut stream = h.coordinator.subscribe_stream();
    let mut tickets = Vec::new();
    // Also when it joins a request that is pending already.
    for _ in 0..2 {
        let input = JitRequestInput {
            may_hold: false,
            ..h.input("delete_dns", json!({"id": 7}))
        };
        let outcome = h.coordinator.request_approval(input, now_ms());
        let outcome = tokio::time::timeout(Duration::from_secs(10), outcome).await;
        let JitOutcome::PendingTicket(ticket) = outcome.expect("held").unwrap() else {
            panic!("expected PendingTicket");
        };
        assert_eq!(h.coordinator.hold_until_ms(&ticket.approval_id), None);
        tickets.push(ticket);
    }
    assert_eq!(tickets[0], tickets[1]);
    // Approvers hear of it like of any other.
    h.dispatcher.wait_for(1).await;
    let created = stream.recv().await.unwrap();
    assert_eq!(created.approval_id, tickets[0].approval_id);
}

/// Rows from before migration 0007 could hold the exact capability. The rules of today apply
/// when they are read, also for the Audit Events about them.
#[tokio::test]
async fn deciding_an_older_request_does_not_audit_what_its_capability_gave_away() {
    let h = harness(Options::default()).await;
    let id = ApprovalRequestId::new();
    let now = now_ms();
    let older = ApprovalRequest {
        id: id.clone(),
        grant_id: h.grant.id.clone(),
        agent_id: h.agent.id.clone(),
        service_id: h.service.id.clone(),
        approver_user_id: h.user.id.clone(),
        capability: "resource:https://docs.example.com/s3ntinel/plan?token=s3ntinel".into(),
        call_hash: vec![7; 64],
        sanitized_args_json: "{}".into(),
        full_args_enc: None,
        approval_mode: ApprovalMode::Any,
        approval_proof_enc: None,
        status: ApprovalStatus::Pending,
        decision_scope: None,
        decided_by_user_id: None,
        decided_at: None,
        consumed_at: None,
        expires_at: now + 60_000,
        created_at: now,
        agent_token_id: None,
        agent_token_prefix: None,
        agent_token_label: None,
    };
    h.store
        .create_approval_request(&older, h.service.upstream_url.as_deref())
        .await
        .unwrap();
    h.coordinator
        .decide_approval(h.decide(&id, DecisionAction::Deny), now_ms())
        .await
        .unwrap();
    let events = h.store.list_all_audit_events_ordered().await.unwrap();
    let decided = events.last().unwrap();
    assert_eq!(decided.event_type, "approval.decided");
    assert_eq!(
        decided.capability.as_deref(),
        Some("resource:https://docs.example.com/[redacted]")
    );
    assert!(!format!("{events:?}").contains("s3ntinel"));
}

/// Fails every delivery, and says things a dispatcher should not.
struct LeakyDispatcher {
    refused: bool,
}

const LEAKED: &str = "https://hooks.example.com/s3ntinel?token=mast_act_s3ntinel";

#[async_trait::async_trait]
impl NotificationDispatcher for LeakyDispatcher {
    async fn send(&self, _: &ChannelConfig, _: &ApprovalAlert) -> MastResult<DeliveryResult> {
        if self.refused {
            Ok(DeliveryResult {
                delivered: false,
                status: Some(503),
                detail: LEAKED.into(),
            })
        } else {
            Err(MastError::Upstream(LEAKED.into()))
        }
    }
}

#[tokio::test]
async fn a_failed_delivery_never_audits_what_the_dispatcher_said() {
    for (refused, detail) in [
        (true, "receiver responded with HTTP 503"),
        (false, "receiver could not be reached"),
    ] {
        let dispatcher = std::sync::Arc::new(LeakyDispatcher { refused });
        let h = harness_with(Options::default(), Some(dispatcher)).await;
        h.add_default_ntfy().await;
        h.pending_ticket("delete_dns", json!({})).await;
        let mut events = Vec::new();
        for _ in 0..400 {
            events = h.store.list_all_audit_events_ordered().await.unwrap();
            events.retain(|event| event.event_type == "notification.delivery_failed");
            if !events.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(events.len(), 1);
        let meta: serde_json::Value = serde_json::from_str(&events[0].sanitized_meta_json).unwrap();
        assert_eq!(meta["detail"], detail);
        assert!(!format!("{events:?}").contains("s3ntinel"));
    }
}
