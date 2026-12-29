//! Shared Vault multi-approver fan-out, per-member PQ Unlock & Approve, and live
//! hold / stream metadata.

mod common;

use std::time::Duration;

use common::*;
use mast_core::*;
use mast_jit::*;
use mast_store::*;
use serde_json::json;
use tokio::sync::broadcast;

const EDITOR_PASSWORD: &str = "editor account passphrase";

async fn next_event(stream: &mut broadcast::Receiver<ApprovalStreamEvent>) -> ApprovalStreamEvent {
    tokio::time::timeout(Duration::from_secs(2), stream.recv())
        .await
        .expect("stream event")
        .unwrap()
}

fn sorted(mut ids: Vec<UserId>) -> Vec<UserId> {
    ids.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    ids
}

fn decide_as(
    h: &Harness,
    id: &ApprovalRequestId,
    user: &UserId,
    decision: DecisionAction,
) -> DecideInput {
    let mut input = h.decide(id, decision);
    input.approver_user_id = user.clone();
    input
}

#[tokio::test]
async fn shared_vault_alerts_owner_and_editor_and_first_decision_wins() {
    let h = harness(Options::default()).await;
    let editor = h.add_member("editor", VaultMemberRole::Editor).await;
    let member = h.add_member("member", VaultMemberRole::Member).await;
    h.add_ntfy_for(&h.user.id, "owner-alerts").await;
    h.add_ntfy_for(&editor.id, "editor-alerts").await;
    h.add_ntfy_for(&member.id, "member-alerts").await;
    let mut stream = h.coordinator.subscribe_stream();

    let id = h.pending_ticket("delete_dns", json!({"zone": "a"})).await;
    h.dispatcher.wait_for(2).await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    let mut topics = h.dispatcher.topics.lock().unwrap().clone();
    topics.sort();
    assert_eq!(topics, ["editor-alerts", "owner-alerts"]);

    let created = next_event(&mut stream).await;
    assert_eq!(created.action, ApprovalStreamAction::Created);
    assert_eq!(created.action.as_str(), "created");
    assert_eq!(created.approval_id, id);
    assert_eq!(created.vault_id, h.vault.id);
    let approvers = sorted(vec![h.user.id.clone(), editor.id.clone()]);
    assert_eq!(sorted(created.approver_user_ids), approvers);

    // A plain member can see the Vault but never decide its approvals.
    for decision in [DecisionAction::ApproveOnce, DecisionAction::Deny] {
        let err = h
            .coordinator
            .decide_approval(decide_as(&h, &id, &member.id, decision), now_ms())
            .await
            .unwrap_err();
        assert!(matches!(err, MastError::Forbidden(_)), "{err:?}");
    }

    // The editor decides first; the owner's later decision loses.
    let won = h
        .coordinator
        .decide_approval(
            decide_as(&h, &id, &editor.id, DecisionAction::ApproveOnce),
            now_ms(),
        )
        .await
        .unwrap();
    assert_eq!(won.approval.status, ApprovalStatus::Approved);
    assert_eq!(won.approval.decided_by_user_id, Some(editor.id.clone()));
    assert_eq!(won.approval.approver_user_id, h.user.id);
    let err = h
        .coordinator
        .decide_approval(
            decide_as(&h, &id, &h.user.id, DecisionAction::Deny),
            now_ms(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(&err, MastError::Conflict(msg) if msg == "Approval request already decided or expired"),
        "{err:?}"
    );

    let decided = next_event(&mut stream).await;
    assert_eq!(decided.action, ApprovalStreamAction::Decided);
    assert_eq!(decided.approval_id, id);
    assert_eq!(sorted(decided.approver_user_ids), approvers);
    assert!(
        stream.try_recv().is_err(),
        "losing decision must not publish"
    );
}

#[tokio::test]
async fn concurrent_owner_and_editor_decisions_have_exactly_one_winner() {
    let h = harness(Options::default()).await;
    let editor = h.add_member("editor", VaultMemberRole::Editor).await;
    let id = h.pending_ticket("delete_dns", json!({"zone": "b"})).await;

    let (editor_result, owner_result) = tokio::join!(
        h.coordinator.decide_approval(
            decide_as(&h, &id, &editor.id, DecisionAction::ApproveOnce),
            now_ms(),
        ),
        h.coordinator.decide_approval(
            decide_as(&h, &id, &h.user.id, DecisionAction::Deny),
            now_ms(),
        ),
    );
    let (winner, loser) = match (editor_result, owner_result) {
        (Ok(out), Err(err)) => ((out, editor.id.clone()), err),
        (Err(err), Ok(out)) => ((out, h.user.id.clone()), err),
        other => panic!("expected exactly one winner, got {other:?}"),
    };
    assert!(matches!(loser, MastError::Conflict(_)), "{loser:?}");
    let stored = h.store.get_approval_request(&id).await.unwrap().unwrap();
    assert_eq!(stored.decided_by_user_id, Some(winner.1));
    assert_eq!(stored.status, winner.0.approval.status);
    let decided = h
        .audit_types()
        .await
        .into_iter()
        .filter(|t| t == "approval.decided")
        .count();
    assert_eq!(decided, 1);
}

#[tokio::test]
async fn editor_unlocks_and_approves_with_own_account_password_via_pq_wrapper() {
    let h = harness(Options {
        lock_policy: VaultLockPolicy::RamLocked,
        ..Default::default()
    })
    .await;
    let vault_key = h.add_master_password_wrapper().await;
    let editor = h.add_member("editor", VaultMemberRole::Editor).await;
    h.add_user_pq_wrapper(&editor, EDITOR_PASSWORD, &vault_key)
        .await;
    assert!(!h.keyring.is_unlocked(&h.vault.id));
    let id = h.pending_ticket("delete_dns", json!({"zone": "c"})).await;

    let unlock = |password: &str| {
        let mut input = decide_as(&h, &id, &editor.id, DecisionAction::ApproveOnce);
        input.vault_master_password = Some(SecretString::new(password));
        input
    };
    // The editor's PQ wrapper takes precedence: neither a wrong password nor the
    // shared master password unlocks it.
    for password in ["wrong", MASTER_PASSWORD] {
        let err = h
            .coordinator
            .decide_approval(unlock(password), now_ms())
            .await
            .unwrap_err();
        assert!(matches!(err, MastError::Unauthorized(_)), "{err:?}");
        assert!(!h.keyring.is_unlocked(&h.vault.id));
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

    let out = h
        .coordinator
        .decide_approval(unlock(EDITOR_PASSWORD), now_ms())
        .await
        .unwrap();
    assert!(out.vault_unlocked);
    assert_eq!(out.approval.status, ApprovalStatus::Approved);
    assert_eq!(out.approval.decided_by_user_id, Some(editor.id.clone()));
    assert_eq!(
        h.keyring.get(&h.vault.id).unwrap().as_bytes(),
        vault_key.as_bytes()
    );
    let events = h.store.list_all_audit_events_ordered().await.unwrap();
    assert_eq!(
        events
            .iter()
            .map(|e| e.event_type.as_str())
            .collect::<Vec<_>>(),
        [
            "approval.requested",
            "vault.unlock_failed",
            "vault.unlock_failed",
            "vault.unlocked",
            "approval.decided"
        ]
    );
    for event in &events[1..] {
        assert_eq!(event.actor_id.as_deref(), Some(editor.id.as_str()));
        assert!(!event.sanitized_meta_json.contains(EDITOR_PASSWORD));
    }
}

#[tokio::test]
async fn owner_without_pq_wrapper_falls_back_to_master_password() {
    let h = harness(Options {
        lock_policy: VaultLockPolicy::RamLocked,
        ..Default::default()
    })
    .await;
    let vault_key = h.add_master_password_wrapper().await;
    let editor = h.add_member("editor", VaultMemberRole::Editor).await;
    h.add_user_pq_wrapper(&editor, EDITOR_PASSWORD, &vault_key)
        .await;
    let id = h.pending_ticket("delete_dns", json!({"zone": "d"})).await;
    let mut input = h.decide(&id, DecisionAction::ApproveOnce);
    input.vault_master_password = Some(SecretString::new(MASTER_PASSWORD));
    let out = h
        .coordinator
        .decide_approval(input, now_ms())
        .await
        .unwrap();
    assert!(out.vault_unlocked);
    assert_eq!(
        h.keyring.get(&h.vault.id).unwrap().as_bytes(),
        vault_key.as_bytes()
    );
}

#[tokio::test]
async fn hold_until_is_visible_only_while_an_inline_hold_is_active() {
    let h = harness(Options {
        hold_window: Duration::from_millis(400),
        ..Default::default()
    })
    .await;
    let mut stream = h.coordinator.subscribe_stream();
    let started = now_ms();
    let coordinator = h.coordinator.clone();
    let input = h.input("delete_dns", json!({"zone": "e"}));
    let waiter = tokio::spawn(async move { coordinator.request_approval(input, started).await });

    let created = next_event(&mut stream).await;
    assert_eq!(created.action, ApprovalStreamAction::Created);
    let until = h
        .coordinator
        .hold_until_ms(&created.approval_id)
        .expect("active hold");
    // Counted from when the hold began, shortly after the call came in.
    assert!((started + 400..started + 5_000).contains(&until), "{until}");

    h.coordinator
        .decide_approval(
            h.decide(&created.approval_id, DecisionAction::ApproveOnce),
            now_ms(),
        )
        .await
        .unwrap();
    let outcome = waiter.await.unwrap().unwrap();
    assert!(
        matches!(outcome, JitOutcome::ApprovedInline { .. }),
        "{outcome:?}"
    );
    assert_eq!(h.coordinator.hold_until_ms(&created.approval_id), None);
    let decided = next_event(&mut stream).await;
    assert_eq!(decided.action.as_str(), "decided");
    assert_eq!(decided.approval_id, created.approval_id);
}

#[tokio::test]
async fn hold_until_clears_when_the_hold_window_times_out() {
    let h = harness(Options {
        hold_window: Duration::from_millis(150),
        ..Default::default()
    })
    .await;
    let mut stream = h.coordinator.subscribe_stream();
    let coordinator = h.coordinator.clone();
    let input = h.input("delete_dns", json!({"zone": "f"}));
    let waiter = tokio::spawn(async move { coordinator.request_approval(input, now_ms()).await });
    let created = next_event(&mut stream).await;
    assert!(h.coordinator.hold_until_ms(&created.approval_id).is_some());

    let outcome = waiter.await.unwrap().unwrap();
    assert!(
        matches!(outcome, JitOutcome::PendingTicket { .. }),
        "{outcome:?}"
    );
    assert_eq!(h.coordinator.hold_until_ms(&created.approval_id), None);
    // Still pending and decidable after the hold ends, but no longer held.
    assert_eq!(
        h.store
            .get_approval_request(&created.approval_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        ApprovalStatus::Pending
    );
}

#[test]
fn default_hold_window_is_sixty_seconds() {
    assert_eq!(DEFAULT_HOLD_WINDOW, Duration::from_secs(60));
    let config = JitConfig::new(BASE_URL, mast_crypto::Key256::generate());
    assert_eq!(config.hold_window, Duration::from_secs(60));
}
