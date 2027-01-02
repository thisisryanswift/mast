use std::fs;
use std::path::PathBuf;

use mast_core::{
    AUDIT_SIGNING_SECRET_KEY_PREFIX, AuditCheckpointKind, AuditEventId, AuditSignatureSuiteId,
};
use mast_crypto::{
    AUDIT_VERIFYING_KEY_PREFIX, AuditArchiveManifest, AuditArchiveSummary, AuditCheckpointClaim,
    AuditSigningKey, AuditVerifyingKey, HYBRID_ED25519_MLDSA65_SIG_LEN,
    default_audit_signing_key_path, load_audit_signing_key, load_or_create_audit_signing_key,
};
use zeroize::ZeroizeOnDrop;

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("mast-crypto-sig-{}", AuditEventId::new()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn hybrid_signing_round_trips_and_fails_closed_on_any_component_or_payload_tamper() {
    assert_zeroize_on_drop::<AuditSigningKey>();

    let signer = AuditSigningKey::generate();
    let other_signer = AuditSigningKey::generate();
    assert_eq!(signer.suite_id(), AuditSignatureSuiteId::Ed25519MlDsa65V1);
    assert_eq!(signer.key_id().len(), 64);
    assert_ne!(signer.key_id(), other_signer.key_id());

    // Debug output must never leak secret prefixes or raw key material.
    let debug_repr = format!("{signer:?}");
    assert!(debug_repr.contains("[REDACTED]"));
    assert!(!debug_repr.contains(AUDIT_SIGNING_SECRET_KEY_PREFIX));

    // Public verifying key parses from both compact mast-vk1-... and exported JSON document.
    let vk = signer.verifying_key();
    assert!(vk.public_key().starts_with(AUDIT_VERIFYING_KEY_PREFIX));
    let parsed_compact = AuditVerifyingKey::parse(vk.public_key()).unwrap();
    let doc_json = serde_json::to_string_pretty(&vk.to_document()).unwrap();
    let parsed_json = AuditVerifyingKey::parse(&doc_json).unwrap();
    assert_eq!(&parsed_compact, vk);
    assert_eq!(&parsed_json, vk);

    // Mismatched key_id or unknown fields in JSON verifying key document fail closed.
    let mut bad_doc = serde_json::to_value(vk.to_document()).unwrap();
    bad_doc["key_id"] = serde_json::json!("0".repeat(64));
    assert!(AuditVerifyingKey::parse(&bad_doc.to_string()).is_err());
    let mut extra_field = serde_json::to_value(vk.to_document()).unwrap();
    extra_field["extra"] = serde_json::json!(true);
    assert!(AuditVerifyingKey::parse(&extra_field.to_string()).is_err());

    // Sign a live checkpoint and verify.
    let event_hash = [0x42u8; 64];
    let live_sig = signer
        .sign_live_checkpoint(17, &event_hash, 1_700_000_000_123)
        .unwrap();
    assert_eq!(live_sig.signature.len(), HYBRID_ED25519_MLDSA65_SIG_LEN);
    let live_claim = AuditCheckpointClaim::live(
        live_sig.suite_id,
        &live_sig.key_id,
        17,
        &event_hash,
        live_sig.signed_at,
    )
    .unwrap();
    parsed_json
        .verify_checkpoint(&live_claim, &live_sig.signature)
        .unwrap();

    // Wrong verifying key fails closed.
    assert!(
        other_signer
            .verifying_key()
            .verify_checkpoint(&live_claim, &live_sig.signature)
            .is_err()
    );

    // Tampering with Ed25519 bytes ONLY (first 64 bytes) MUST fail closed even though ML-DSA-65 is intact!
    for idx in [0usize, 31, 63] {
        let mut bad_ed = live_sig.signature.clone();
        bad_ed[idx] ^= 0x01;
        assert!(
            parsed_json.verify_checkpoint(&live_claim, &bad_ed).is_err(),
            "Ed25519 tamper at byte {idx} must reject"
        );
    }

    // Tampering with ML-DSA-65 bytes ONLY (bytes 64..3373) MUST fail closed even though Ed25519 is intact!
    for idx in [64usize, 512, 2048, HYBRID_ED25519_MLDSA65_SIG_LEN - 1] {
        let mut bad_pq = live_sig.signature.clone();
        bad_pq[idx] ^= 0x01;
        assert!(
            parsed_json.verify_checkpoint(&live_claim, &bad_pq).is_err(),
            "ML-DSA-65 tamper at byte {idx} must reject"
        );
    }

    // Truncated or trailing signature bytes fail closed.
    assert!(
        parsed_json
            .verify_checkpoint(&live_claim, &live_sig.signature[..64])
            .is_err()
    );
    let mut extended = live_sig.signature.clone();
    extended.push(0);
    assert!(
        parsed_json
            .verify_checkpoint(&live_claim, &extended)
            .is_err()
    );

    // Tampering with any signed claim field MUST fail closed.
    let archive_sha = [0x99u8; 32];
    let archive_sig = signer
        .sign_archive_checkpoint(17, &event_hash, &archive_sha, 1_700_000_000_123)
        .unwrap();
    let archive_claim = AuditCheckpointClaim::archive(
        archive_sig.suite_id,
        &archive_sig.key_id,
        17,
        &event_hash,
        &archive_sha,
        archive_sig.signed_at,
    )
    .unwrap();
    parsed_json
        .verify_checkpoint(&archive_claim, &archive_sig.signature)
        .unwrap();

    // Cross-kind confusion: live signature rejected for archive claim and vice versa.
    assert!(
        parsed_json
            .verify_checkpoint(&archive_claim, &live_sig.signature)
            .is_err()
    );
    assert!(
        parsed_json
            .verify_checkpoint(&live_claim, &archive_sig.signature)
            .is_err()
    );

    let mut bad_seq = archive_claim.clone();
    bad_seq.seq = 18;
    assert!(
        parsed_json
            .verify_checkpoint(&bad_seq, &archive_sig.signature)
            .is_err()
    );

    let mut bad_hash = archive_claim.clone();
    bad_hash.event_hash_hex = hex::encode([0x43u8; 64]);
    assert!(
        parsed_json
            .verify_checkpoint(&bad_hash, &archive_sig.signature)
            .is_err()
    );

    let mut bad_sha = archive_claim.clone();
    bad_sha.archive_sha256_hex = Some(hex::encode([0x98u8; 32]));
    assert!(
        parsed_json
            .verify_checkpoint(&bad_sha, &archive_sig.signature)
            .is_err()
    );

    let mut bad_time = archive_claim.clone();
    bad_time.signed_at += 1;
    assert!(
        parsed_json
            .verify_checkpoint(&bad_time, &archive_sig.signature)
            .is_err()
    );

    let mut bad_key_id = archive_claim.clone();
    bad_key_id.key_id = other_signer.key_id().to_owned();
    assert!(
        parsed_json
            .verify_checkpoint(&bad_key_id, &archive_sig.signature)
            .is_err()
    );

    // Invalid structural combinations fail validation before signature math.
    let mut live_with_sha = live_claim.clone();
    live_with_sha.archive_sha256_hex = Some(hex::encode(archive_sha));
    assert!(live_with_sha.validate().is_err());

    let mut archive_without_sha = archive_claim;
    archive_without_sha.kind = AuditCheckpointKind::Archive;
    archive_without_sha.archive_sha256_hex = None;
    assert!(archive_without_sha.validate().is_err());
}

#[test]
fn key_file_lifecycle_enforces_0600_permissions_and_fails_closed_on_corruption() {
    let dir = TempDir::new();
    let db_path = dir.0.join("sub").join("mast.db");
    let key_path = default_audit_signing_key_path(&db_path);
    assert_eq!(key_path, dir.0.join("sub").join("mast-audit-signing.key"));

    let created = load_or_create_audit_signing_key(&key_path).unwrap();
    let reloaded = load_or_create_audit_signing_key(&key_path).unwrap();
    assert_eq!(created.key_id(), reloaded.key_id());
    assert_eq!(created.verifying_key(), reloaded.verifying_key());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // World/group-readable permissions MUST fail closed!
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_or_create_audit_signing_key(&key_path).is_err());
        assert!(load_audit_signing_key(&key_path).is_err());
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_audit_signing_key(&key_path).is_ok());

        // Symlink key path MUST fail closed!
        let link_path = dir.0.join("symlink.key");
        std::os::unix::fs::symlink(&key_path, &link_path).unwrap();
        assert!(load_or_create_audit_signing_key(&link_path).is_err());
    }

    // Corrupt existing key file MUST fail closed rather than overwriting with a fresh key!
    fs::write(&key_path, "corrupt key contents\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(load_or_create_audit_signing_key(&key_path).is_err());
}

#[test]
fn archive_manifest_verifies_summary_and_hybrid_signature() {
    let signer = AuditSigningKey::generate();
    let rogue = AuditSigningKey::generate();
    let summary = AuditArchiveSummary {
        from_seq: 1,
        to_seq: 25,
        archived_count: 25,
        event_hash: vec![0x11; 64],
        archive_sha256: vec![0x22; 32],
    };
    let sig = signer
        .sign_archive_checkpoint(
            summary.to_seq,
            &summary.event_hash,
            &summary.archive_sha256,
            1_700_000_000_999,
        )
        .unwrap();
    let manifest = AuditArchiveManifest::from_signed_summary(&summary, &sig);

    manifest
        .verify(&summary, Some(signer.verifying_key()))
        .unwrap();
    manifest.verify(&summary, None).unwrap();
    assert!(
        manifest
            .verify(&summary, Some(rogue.verifying_key()))
            .is_err()
    );

    let mut altered_summary = AuditArchiveSummary {
        from_seq: summary.from_seq,
        to_seq: summary.to_seq,
        archived_count: summary.archived_count,
        event_hash: summary.event_hash.clone(),
        archive_sha256: vec![0x23; 32],
    };
    assert!(
        manifest
            .verify(&altered_summary, Some(signer.verifying_key()))
            .is_err()
    );
    altered_summary.archive_sha256 = summary.archive_sha256.clone();
    altered_summary.to_seq = 24;
    assert!(
        manifest
            .verify(&altered_summary, Some(signer.verifying_key()))
            .is_err()
    );
}

#[test]
fn unknown_suite_id_is_rejected_at_verifying_key_and_archive_manifest_json_boundaries() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

    let signer = AuditSigningKey::generate();
    let vk = signer.verifying_key();

    // 1. Unknown `suite_id` in serialized verifying-key JSON document MUST fail closed.
    for unknown in [
        "ed25519-only-v1",
        "mldsa65-only-v1",
        "ed25519-mldsa87-v2",
        "",
    ] {
        let mut vk_json = serde_json::to_value(vk.to_document()).unwrap();
        vk_json["suite_id"] = serde_json::json!(unknown);
        let rendered = vk_json.to_string();
        assert!(
            serde_json::from_str::<mast_crypto::AuditVerifyingKeyDocument>(&rendered).is_err(),
            "verifying key JSON must reject unknown suite_id '{unknown}'"
        );
        assert!(
            AuditVerifyingKey::parse(&rendered).is_err(),
            "AuditVerifyingKey::parse must reject unknown suite_id '{unknown}'"
        );
    }

    // 2. Unknown `suite_id` inside compact `mast-vk1-...` binary header MUST fail closed.
    let bad_suite = b"ed25519-mldsa87-v2";
    let mut raw = Vec::new();
    raw.extend_from_slice(&1u16.to_be_bytes());
    raw.extend_from_slice(&(bad_suite.len() as u16).to_be_bytes());
    raw.extend_from_slice(bad_suite);
    raw.extend_from_slice(&[0x11u8; 32 + 1952]);
    let bad_compact = format!(
        "{AUDIT_VERIFYING_KEY_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(raw)
    );
    assert!(AuditVerifyingKey::parse(&bad_compact).is_err());

    // 3. Unknown `suite_id` in serialized archive manifest JSON MUST fail closed.
    let summary = AuditArchiveSummary {
        from_seq: 1,
        to_seq: 5,
        archived_count: 5,
        event_hash: vec![0x33; 64],
        archive_sha256: vec![0x44; 32],
    };
    let sig = signer
        .sign_archive_checkpoint(
            summary.to_seq,
            &summary.event_hash,
            &summary.archive_sha256,
            1_700_000_001_000,
        )
        .unwrap();
    let manifest = AuditArchiveManifest::from_signed_summary(&summary, &sig);
    for unknown in ["ed25519-only-v1", "ed25519-mldsa87-v2", ""] {
        let mut manifest_json = serde_json::to_value(&manifest).unwrap();
        manifest_json["suite_id"] = serde_json::json!(unknown);
        assert!(
            serde_json::from_value::<AuditArchiveManifest>(manifest_json).is_err(),
            "archive manifest JSON must reject unknown suite_id '{unknown}'"
        );
    }
}
