//! Unlock & Approve goes through the shared Vault unlock: it respects the process-wide
//! KDF limit and never publishes, or approves with, a rotated Vault Key.

mod common;

use std::time::Duration;

use common::*;
use mast_core::*;
use mast_crypto::{Argon2KdfParams, Key256};
use mast_jit::*;
use mast_store::*;
use serde_json::json;
use tokio::task::JoinHandle;

async fn locked_harness() -> Harness {
    harness(Options {
        lock_policy: VaultLockPolicy::RamLocked,
        hold_window: Duration::from_millis(1),
        ..Default::default()
    })
    .await
}

fn spawn_unlock_and_approve(
    h: &Harness,
    id: &ApprovalRequestId,
) -> JoinHandle<MastResult<DecideOutput>> {
    let mut input = h.decide(id, DecisionAction::ApproveOnce);
    input.vault_master_password = Some(SecretString::new(MASTER_PASSWORD));
    let coordinator = h.coordinator.clone();
    tokio::spawn(async move { coordinator.decide_approval(input, now_ms()).await })
}

async fn status(h: &Harness, id: &ApprovalRequestId) -> ApprovalStatus {
    h.store
        .get_approval_request(id)
        .await
        .unwrap()
        .unwrap()
        .status
}

#[tokio::test]
async fn unlock_and_approve_waits_for_a_kdf_permit() {
    let h = locked_harness().await;
    h.add_master_password_wrapper().await;
    let id = h.pending_ticket("delete_dns", json!({})).await;

    let busy = h.kdf_permits.clone().acquire_owned().await.unwrap();
    let decision = spawn_unlock_and_approve(&h, &id);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!decision.is_finished(), "derived a key without a permit");
    assert!(!h.keyring.is_unlocked(&h.vault.id));
    assert_eq!(status(&h, &id).await, ApprovalStatus::Pending);

    drop(busy);
    assert!(decision.await.unwrap().unwrap().vault_unlocked);
    assert_eq!(h.kdf_permits.available_permits(), 1);
}

/// A client that disconnects must not free its slot while its derivation still runs, or
/// repeated disconnects would start any number of them.
#[tokio::test]
async fn an_abandoned_unlock_keeps_its_kdf_permit_until_the_derivation_ends() {
    let h = locked_harness().await;
    // Production-strength parameters, so that the derivation outlives the abort.
    let params = Argon2KdfParams::generate();
    let wrapped_vk = mast_crypto::wrap_vault_key_with_password(
        &SecretString::new(MASTER_PASSWORD),
        &params,
        &h.vault.id,
        1,
        &Key256::generate(),
    )
    .unwrap();
    h.store
        .add_vault_key_wrapper(&VaultKeyWrapper {
            id: VaultKeyWrapperId::new(),
            vault_id: h.vault.id.clone(),
            user_id: None,
            wrapper_kind: WrapperKind::MasterPassword,
            suite_id: CryptoSuiteId::Argon2idXChaCha20Poly1305V1,
            kek_version: 1,
            kdf_params_json: Some(serde_json::to_string(&params).unwrap()),
            wrapped_vk,
            created_at: now_ms(),
        })
        .await
        .unwrap();
    let id = h.pending_ticket("delete_dns", json!({})).await;

    let decision = spawn_unlock_and_approve(&h, &id);
    // This runtime has one thread, so observing the taken permit also shows that the
    // derivation does not block the runtime.
    while h.kdf_permits.available_permits() == 1 {
        assert!(!decision.is_finished());
        tokio::task::yield_now().await;
    }
    decision.abort();
    assert!(decision.await.unwrap_err().is_cancelled());
    assert_eq!(h.kdf_permits.available_permits(), 0);

    let _released = tokio::time::timeout(Duration::from_secs(30), h.kdf_permits.acquire())
        .await
        .expect("the finished derivation releases its permit");
    assert!(!h.keyring.is_unlocked(&h.vault.id));
    assert_eq!(status(&h, &id).await, ApprovalStatus::Pending);
}

#[tokio::test]
async fn unlock_and_approve_that_raced_a_key_rotation_decides_nothing() {
    let h = locked_harness().await;
    h.add_master_password_wrapper().await;
    let id = h.pending_ticket("delete_dns", json!({})).await;

    // A rotation is running when the password has been verified.
    let rotation = h.key_lock.clone().lock_owned().await;
    let decision = spawn_unlock_and_approve(&h, &id);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!decision.is_finished(), "did not wait for the rotation");
    h.store
        .rotate_vault_key_atomic(&h.vault.id, 2, &[], &[], &h.user.id, now_ms())
        .await
        .unwrap();
    drop(rotation);

    let error = decision.await.unwrap().unwrap_err();
    assert!(matches!(error, MastError::Conflict(_)), "{error:?}");
    assert!(!h.keyring.is_unlocked(&h.vault.id));
    assert_eq!(status(&h, &id).await, ApprovalStatus::Pending);
    assert_eq!(
        h.audit_types().await,
        ["approval.requested", "vault.key_rotated"]
    );
}

#[tokio::test]
async fn a_grant_revoked_during_unlock_and_approve_gains_no_lease_or_rule() {
    let h = locked_harness().await;
    h.add_master_password_wrapper().await;
    let id = h.pending_ticket("delete_dns", json!({})).await;

    let busy = h.kdf_permits.clone().acquire_owned().await.unwrap();
    let mut input = h.decide(&id, DecisionAction::PromoteAllow);
    input.vault_master_password = Some(SecretString::new(MASTER_PASSWORD));
    let coordinator = h.coordinator.clone();
    let decision = tokio::spawn(async move { coordinator.decide_approval(input, now_ms()).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut revoked = h.grant.clone();
    revoked.revoked_at = Some(now_ms());
    h.store.update_grant(&revoked).await.unwrap();
    drop(busy);

    let error = decision.await.unwrap().unwrap_err();
    assert!(matches!(error, MastError::Forbidden(_)), "{error:?}");
    assert!(!h.keyring.is_unlocked(&h.vault.id));
    assert_eq!(status(&h, &id).await, ApprovalStatus::Pending);

    h.store.update_grant(&h.grant).await.unwrap();
    let leases = h
        .store
        .list_active_leases(&h.grant.id, "delete_dns", now_ms())
        .await
        .unwrap();
    assert!(leases.is_empty());
    let rules = h.store.list_policy_rules(&h.grant.id).await.unwrap();
    assert!(rules.is_empty());
}
