//! Live Audit Event and signed checkpoint verification shared by the management API and offline CLI.
use mast_core::{
    AuditCheckpoint, AuditCheckpointKind, AuditCheckpointSignature, AuditSignatureSuiteId,
    LiveAuditCheckpoint, MastResult,
};
use mast_crypto::{
    AuditChainVerifier, AuditCheckpointClaim, AuditVerificationReport, AuditVerifyingKey,
};
use mast_store::AuditRepo;

#[derive(Clone, Copy, Debug)]
pub enum CheckpointVerificationMode<'a> {
    /// Verify any signed checkpoints present (against `expected_key` when supplied, or against
    /// each row's self-consistent public key when running offline without `--verifying-key`).
    /// Unsigned pre-0011 archive checkpoints and uncheckpointed logs remain valid.
    IfPresent {
        expected_key: Option<&'a AuditVerifyingKey>,
    },
    /// Require at least one signed checkpoint, reject unsigned archive checkpoints, and require
    /// every checkpoint signature to verify under `key`.
    Required(&'a AuditVerifyingKey),
}

/// Off-host verified checkpoint receipt `(seq, event_hash)` that the database chain must contain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedCheckpoint {
    pub seq: i64,
    pub event_hash: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct SignedCheckpointSummary {
    pub seq: i64,
    pub event_hash_hex: String,
    pub kind: AuditCheckpointKind,
    pub suite_id: AuditSignatureSuiteId,
    pub key_id: String,
    pub signed_at: i64,
}

#[derive(serde::Serialize)]
pub struct StoreAuditVerification {
    #[serde(flatten)]
    pub report: AuditVerificationReport,
    pub checkpoint_seq: Option<i64>,
    pub checkpoint_hash_hex: Option<String>,
    pub archive_sha256_hex: Option<String>,
    pub archived_at: Option<i64>,
    pub checkpoint_signed: Option<bool>,
    pub signature_valid: Option<bool>,
    pub signed_checkpoint: Option<SignedCheckpointSummary>,
    #[serde(skip)]
    pub verified_head: Option<(i64, Vec<u8>)>,
}

pub async fn verify_store_audit_chain(store: &dyn AuditRepo) -> MastResult<StoreAuditVerification> {
    verify_store_audit_chain_with_mode(
        store,
        CheckpointVerificationMode::IfPresent { expected_key: None },
    )
    .await
}

pub async fn verify_store_audit_chain_with_mode(
    store: &dyn AuditRepo,
    mode: CheckpointVerificationMode<'_>,
) -> MastResult<StoreAuditVerification> {
    verify_store_audit_chain_with_options(store, mode, None).await
}

pub async fn verify_store_audit_chain_with_options(
    store: &dyn AuditRepo,
    mode: CheckpointVerificationMode<'_>,
    expected_checkpoint: Option<&ExpectedCheckpoint>,
) -> MastResult<StoreAuditVerification> {
    let mut snapshot = store.audit_snapshot().await?;
    let archive_cps: Vec<AuditCheckpoint> = snapshot.archive_checkpoints().to_vec();
    let archive_cp: Option<AuditCheckpoint> = archive_cps.last().cloned();
    let live_cps: Vec<LiveAuditCheckpoint> = snapshot.live_checkpoints().to_vec();

    let checkpoint_seq = archive_cp.as_ref().map(|cp| cp.seq);
    let checkpoint_hash_hex = archive_cp.as_ref().map(|cp| hex::encode(&cp.event_hash));
    let archive_sha256_hex = archive_cp
        .as_ref()
        .map(|cp| hex::encode(&cp.archive_sha256));
    let archived_at = archive_cp.as_ref().map(|cp| cp.archived_at);
    let checkpoint_signed =
        (!archive_cps.is_empty()).then(|| archive_cps.iter().all(|cp| cp.signature.is_some()));

    let mut verifier = match &archive_cp {
        Some(cp) => AuditChainVerifier::from_checkpoint(cp.seq, cp.event_hash.clone())?,
        None => AuditChainVerifier::from_genesis(),
    };
    let mut needs_archive_event = archive_cp.is_some();
    let mut seen_live_cp = vec![false; live_cps.len()];
    let mut mismatched_live_seq: Option<i64> = None;
    let mut seen_expected_live = false;
    let mut mismatched_expected = false;
    let mut verified_head: Option<(i64, Vec<u8>)> = None;

    // Start at the first stored row so a reinserted archived row also fails verification.
    'pages: loop {
        let events = snapshot.next_page(1000).await?;
        if events.is_empty() {
            break;
        }
        for event in events {
            if !verifier.push(&event) {
                break 'pages;
            }
            verified_head = Some((event.seq, event.event_hash.clone()));
            if needs_archive_event
                && archive_cp
                    .as_ref()
                    .is_some_and(|cp| cp.matches_archive_event(&event))
            {
                needs_archive_event = false;
            }
            if let Ok(idx) = live_cps.binary_search_by_key(&event.seq, |cp| cp.seq) {
                if live_cps[idx].event_hash == event.event_hash {
                    seen_live_cp[idx] = true;
                } else if mismatched_live_seq.is_none() {
                    mismatched_live_seq = Some(event.seq);
                }
            }
            if let Some(expected) = expected_checkpoint
                && event.seq == expected.seq
            {
                if event.event_hash == expected.event_hash {
                    seen_expected_live = true;
                } else {
                    mismatched_expected = true;
                }
            }
        }
    }

    let mut report = verifier.finish();
    // A successful prune always retained a live head and appended its own Audit Event.
    // Preserve a more specific link failure if the scan stopped before reaching it.
    if report.valid && needs_archive_event {
        report.valid = false;
        report.first_invalid_seq = checkpoint_seq.map(|seq| seq + 1);
    }
    if let Some(seq) = mismatched_live_seq {
        record_invalid(&mut report, seq);
    }

    let pinned_key = match mode {
        CheckpointVerificationMode::IfPresent { expected_key } => expected_key,
        CheckpointVerificationMode::Required(key) => Some(key),
    };

    let mut has_any_signed = false;
    let mut all_sigs_ok = true;
    let mut latest_signed: Option<SignedCheckpointSummary> = None;
    let mut prev_archive_seq = 0i64;

    for cp in &archive_cps {
        if cp.seq <= prev_archive_seq {
            record_invalid(&mut report, cp.seq.max(1));
        }
        prev_archive_seq = cp.seq;
        match &cp.signature {
            Some(sig) => {
                has_any_signed = true;
                latest_signed = Some(SignedCheckpointSummary {
                    seq: cp.seq,
                    event_hash_hex: hex::encode(&cp.event_hash),
                    kind: AuditCheckpointKind::Archive,
                    suite_id: sig.suite_id,
                    key_id: sig.key_id.clone(),
                    signed_at: sig.signed_at,
                });
                let claim = AuditCheckpointClaim::archive(
                    sig.suite_id,
                    &sig.key_id,
                    cp.seq,
                    &cp.event_hash,
                    &cp.archive_sha256,
                    sig.signed_at,
                );
                if !verify_signature(claim, sig, pinned_key) {
                    all_sigs_ok = false;
                    record_invalid(&mut report, cp.seq);
                }
            }
            None => {
                if matches!(mode, CheckpointVerificationMode::Required(_)) {
                    all_sigs_ok = false;
                    record_invalid(&mut report, cp.seq);
                }
            }
        }
    }

    for (idx, live_cp) in live_cps.iter().enumerate() {
        has_any_signed = true;
        let sig = &live_cp.signature;
        latest_signed = Some(SignedCheckpointSummary {
            seq: live_cp.seq,
            event_hash_hex: hex::encode(&live_cp.event_hash),
            kind: AuditCheckpointKind::Live,
            suite_id: sig.suite_id,
            key_id: sig.key_id.clone(),
            signed_at: sig.signed_at,
        });

        let overlaps_archive = archive_cp
            .as_ref()
            .is_some_and(|acp| live_cp.seq <= acp.seq);
        let claim = AuditCheckpointClaim::live(
            sig.suite_id,
            &sig.key_id,
            live_cp.seq,
            &live_cp.event_hash,
            sig.signed_at,
        );
        let sig_ok = !overlaps_archive && verify_signature(claim, sig, pinned_key);
        if !sig_ok {
            all_sigs_ok = false;
            record_invalid(&mut report, live_cp.seq);
        } else if report.valid && !seen_live_cp[idx] {
            // The chain verified up to an earlier head, meaning events up to `live_cp.seq` were truncated.
            record_invalid(&mut report, live_cp.seq);
        }
    }

    if let Some(expected) = expected_checkpoint {
        if expected.seq <= 0 || expected.event_hash.len() != mast_core::AUDIT_HASH_LEN {
            record_invalid(&mut report, expected.seq.max(1));
        } else {
            let matched_latest_archive = archive_cp
                .as_ref()
                .is_some_and(|cp| cp.seq == expected.seq && cp.event_hash == expected.event_hash);
            if mismatched_expected || (!seen_expected_live && !matched_latest_archive) {
                record_invalid(&mut report, expected.seq);
            }
        }
    }

    if matches!(mode, CheckpointVerificationMode::Required(_)) && !has_any_signed {
        all_sigs_ok = false;
        report.valid = false;
        if report.first_invalid_seq.is_none() && report.checked_count > 0 {
            report.first_invalid_seq = Some(checkpoint_seq.unwrap_or(1));
        }
    }

    let signature_valid = if !all_sigs_ok {
        Some(false)
    } else if has_any_signed {
        Some(true)
    } else {
        None
    };

    Ok(StoreAuditVerification {
        report,
        checkpoint_seq,
        checkpoint_hash_hex,
        archive_sha256_hex,
        archived_at,
        checkpoint_signed,
        signature_valid,
        signed_checkpoint: latest_signed,
        verified_head,
    })
}

fn record_invalid(report: &mut AuditVerificationReport, seq: i64) {
    report.valid = false;
    report.first_invalid_seq = Some(match report.first_invalid_seq {
        Some(existing) => existing.min(seq),
        None => seq,
    });
}

fn verify_signature(
    claim: MastResult<AuditCheckpointClaim>,
    sig: &AuditCheckpointSignature,
    pinned_key: Option<&AuditVerifyingKey>,
) -> bool {
    let Ok(claim) = claim else {
        return false;
    };
    let Ok(row_vk) = AuditVerifyingKey::parse(&sig.public_key) else {
        return false;
    };
    if row_vk.suite_id() != sig.suite_id || row_vk.key_id() != sig.key_id {
        return false;
    }
    let verifier = match pinned_key {
        Some(expected) => {
            if expected != &row_vk {
                return false;
            }
            expected
        }
        None => &row_vk,
    };
    verifier.verify_checkpoint(&claim, &sig.signature).is_ok()
}
