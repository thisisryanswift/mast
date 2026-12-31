//! Live Audit Event verification shared by the management API and offline CLI.
use mast_core::MastResult;
use mast_crypto::{AuditChainVerifier, AuditVerificationReport};
use mast_store::AuditRepo;

#[derive(serde::Serialize)]
pub struct StoreAuditVerification {
    #[serde(flatten)]
    pub report: AuditVerificationReport,
    pub checkpoint_seq: Option<i64>,
    pub checkpoint_hash_hex: Option<String>,
    pub archive_sha256_hex: Option<String>,
    pub archived_at: Option<i64>,
}

pub async fn verify_store_audit_chain(store: &dyn AuditRepo) -> MastResult<StoreAuditVerification> {
    let mut snapshot = store.audit_snapshot().await?;
    let checkpoint = snapshot.checkpoint();
    let checkpoint_seq = checkpoint.map(|cp| cp.seq);
    let checkpoint_hash_hex = checkpoint.map(|cp| hex::encode(&cp.event_hash));
    let archive_sha256_hex = checkpoint.map(|cp| hex::encode(&cp.archive_sha256));
    let archived_at = checkpoint.map(|cp| cp.archived_at);
    let mut verifier = match checkpoint {
        Some(cp) => AuditChainVerifier::from_checkpoint(cp.seq, cp.event_hash.clone())?,
        None => AuditChainVerifier::from_genesis(),
    };
    let mut needs_archive_event = checkpoint.is_some();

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
            if needs_archive_event
                && snapshot
                    .checkpoint()
                    .is_some_and(|cp| cp.matches_archive_event(&event))
            {
                needs_archive_event = false;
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
    Ok(StoreAuditVerification {
        report,
        checkpoint_seq,
        checkpoint_hash_hex,
        archive_sha256_hex,
        archived_at,
    })
}
