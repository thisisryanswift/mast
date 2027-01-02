use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use mast_core::{AuditEventId, AuditRecord};
use mast_store::{AuditRepo, SqliteStore};
use serde_json::Value;

struct Fixture(PathBuf);

impl Fixture {
    async fn new(count: i64, corrupt_at: Option<i64>) -> Self {
        let dir = std::env::temp_dir().join(format!("mast-audit-{}", AuditEventId::new()));
        fs::create_dir(&dir).unwrap();
        let store = SqliteStore::connect(dir.join("mast.db").to_str().unwrap())
            .await
            .unwrap();
        for i in 1..=count {
            let mut event = AuditRecord::PasswordLoginDenied { user: None }.at(i);
            event.reason = format!("audit fixture event {i}");
            if corrupt_at == Some(i) {
                // Hash construction uses an empty object for malformed metadata.
                // Verification must still reject the damaged payload.
                event.sanitized_meta_json = "{".into();
            }
            store.append_audit_event(event).await.unwrap();
        }
        store.close().await;
        mast_crypto::load_or_create_audit_signing_key(&dir.join("mast-audit-signing.key")).unwrap();
        Self(dir)
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_mast"))
            .current_dir(&self.0)
            .env_remove("MAST_DB")
            .env_remove("MAST_AUDIT_SIGNING_KEY")
            .arg("audit")
            .args(args)
            .output()
            .unwrap()
    }

    fn assert_no_partial(&self) {
        for file in fs::read_dir(&self.0).unwrap() {
            assert!(
                !file
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".partial.")
            );
        }
    }

    fn success(&self, args: &[&str]) -> Value {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn archive_round_trip_pins_segments_and_keeps_the_live_head() {
    let f = Fixture::new(1004, None).await;
    let args = [
        "archive",
        "--db",
        "mast.db",
        "--out",
        "first",
        "--before-seq",
        "1002",
        "--vacuum",
    ];
    let first = f.success(&args);
    f.assert_no_partial();
    let wal = f.0.join("mast.db-wal");
    assert!(
        !wal.exists() || wal.metadata().unwrap().len() == 0,
        "VACUUM left a nonempty WAL"
    );
    assert_eq!(first["from_seq"], 1);
    assert_eq!(first["to_seq"], 1001);
    assert_eq!(first["archived_count"], 1001);
    let path = f.0.join("first");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    }
    let data = fs::read_to_string(&path).unwrap();
    assert_eq!(data.lines().count(), 1001);
    let line: Value = serde_json::from_str(data.lines().next().unwrap()).unwrap();
    assert_eq!(line["prev_hash_hex"], "00".repeat(64));
    assert_eq!(line["event_hash_hex"].as_str().unwrap().len(), 128);
    assert!(line.get("owner_user_id").is_some());
    let verified = f.success(&["verify-archive", "first"]);
    assert_eq!(verified["archive_sha256_hex"], first["archive_sha256_hex"]);
    assert_eq!(
        verified["checkpoint_hash_hex"],
        first["checkpoint_hash_hex"]
    );
    let live = f.success(&["verify", "--db", "mast.db"]);
    assert_eq!(live["checkpoint_seq"], 1001);
    assert_eq!(live["checkpoint_hash_hex"], first["checkpoint_hash_hex"]);
    assert_eq!(live["checked_count"], 4);
    assert_eq!(live["archive_sha256_hex"], first["archive_sha256_hex"]);
    assert!(live["archived_at"].is_i64());

    assert!(
        !f.run(&["archive", "--out", "first", "--before-seq", "1003"])
            .status
            .success()
    );
    f.assert_no_partial();
    assert_eq!(fs::read_to_string(&path).unwrap(), data);
    let second = f.success(&["archive", "--out", "second", "--older-than-days", "1"]);
    assert_eq!(second["from_seq"], 1002);
    assert_eq!(second["to_seq"], 1004);
    let pinned = f.success(&[
        "verify-archive",
        "second",
        "--expected-prev-hash",
        first["checkpoint_hash_hex"].as_str().unwrap(),
        "--expected-start-seq",
        "1002",
        "--expected-sha256",
        second["archive_sha256_hex"].as_str().unwrap(),
        "--expected-end-seq",
        "1004",
    ]);
    assert_eq!(pinned["archive_sha256_hex"], second["archive_sha256_hex"]);
    for (option, value) in [
        ("--expected-prev-hash", "00".repeat(64)),
        ("--expected-start-seq", "1".into()),
        ("--expected-sha256", "00".repeat(32)),
        ("--expected-end-seq", "1003".into()),
    ] {
        assert!(
            !f.run(&["verify-archive", "second", option, &value])
                .status
                .success()
        );
    }
    assert_eq!(
        f.success(&["archive", "--out", "empty", "--older-than-days", "1"])["archived_count"],
        0
    );
    assert!(!f.0.join("empty").exists());
    let latest = f.success(&["verify"]);
    assert_eq!(latest["valid"], true);
    assert_eq!(latest["checked_count"], 2);
    assert_eq!(latest["archive_sha256_hex"], second["archive_sha256_hex"]);
    for invalid in [
        String::new(),
        data.replace("fixture", "changed"),
        data.trim_end().into(),
        data.lines().skip(1).take(2).collect::<Vec<_>>().join("\n"),
    ] {
        fs::write(f.0.join("bad"), invalid).unwrap();
        assert!(!f.run(&["verify-archive", "bad"]).status.success());
    }
}

#[tokio::test]
async fn tampering_before_or_after_a_checkpoint_aborts_archival_without_pruning() {
    use mast_store::AuditTestSupport;

    for archived in [0, 1] {
        let f = Fixture::new(4, (archived == 0).then_some(3)).await;
        if archived == 1 {
            f.success(&["archive", "--out", "first", "--before-seq", "2"]);
            let store = SqliteStore::connect(f.0.join("mast.db").to_str().unwrap())
                .await
                .unwrap();
            store.alter_audit_reason(3).await.unwrap();
            store.close().await;
        }
        assert!(
            !f.run(&["archive", "--out", "bad", "--before-seq", "4"])
                .status
                .success()
        );
        // Even archiving a prefix strictly below the tampered event MUST abort!
        assert!(
            !f.run(&["archive", "--out", "bad-prefix", "--before-seq", "3"])
                .status
                .success()
        );
        assert!(!f.0.join("bad").exists());
        assert!(!f.0.join("bad-prefix").exists());
        f.assert_no_partial();
        let verify = f.run(&["verify"]);
        assert_eq!(verify.status.code(), Some(2));
        let report: Value = serde_json::from_slice(&verify.stdout).unwrap();
        assert_eq!(report["first_invalid_seq"], 3);
        assert_eq!(report["checked_count"], 3 - archived);
    }
}

#[tokio::test]
async fn a_whole_line_prefix_fails_either_completeness_check() {
    let f = Fixture::new(3, None).await;
    let summary = f.success(&["archive", "--out", "out", "--before-seq", "3"]);
    let data = fs::read_to_string(f.0.join("out")).unwrap();
    fs::write(
        f.0.join("prefix"),
        data.split_inclusive('\n').next().unwrap(),
    )
    .unwrap();
    assert_eq!(f.success(&["verify-archive", "prefix"])["to_seq"], 1);
    for (option, value) in [
        ("--expected-end-seq", "2"),
        (
            "--expected-sha256",
            summary["archive_sha256_hex"].as_str().unwrap(),
        ),
    ] {
        let result = f.run(&["verify-archive", "prefix", option, value]);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn interrupted_write_never_publishes_a_prefix() {
    use std::os::unix::process::{CommandExt, ExitStatusExt};

    let f = Fixture::new(500, None).await;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mast"));
    cmd.current_dir(&f.0).env_clear().args([
        "audit",
        "archive",
        "--out",
        "out",
        "--before-seq",
        "500",
    ]);
    // Interrupt the child on a large write, after SQLite has opened the database.
    // SAFETY: the child changes only its own file size limit, before exec.
    unsafe {
        cmd.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: 131072,
                rlim_max: 131072,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    let partial = f.0.join(format!("out.partial.{}", child.id()));
    assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGXFSZ));
    assert!(partial.metadata().unwrap().len() > 0);
    assert!(!f.0.join("out").exists());
    let live = f.success(&["verify"]);
    assert_eq!(live["checked_count"], 500);
    assert!(live["checkpoint_seq"].is_null());
}

#[tokio::test]
async fn full_db_writer_rewrite_attack_is_detected_by_exported_verifying_key() {
    use mast_core::LiveAuditCheckpoint;
    use mast_crypto::AuditSigningKey;
    use mast_store::AuditTestSupport;

    let f = Fixture::new(6, None).await;

    // 1. Export public verifying key via `export-key` (and confirm `verifying-key` alias matches).
    let exported = f.success(&[
        "export-key",
        "--db",
        "mast.db",
        "--out",
        "vk.json",
        "--json",
    ]);
    let aliased = f.success(&["verifying-key", "--db", "mast.db", "--json"]);
    assert_eq!(exported, aliased);
    assert_eq!(exported["suite_id"], "ed25519-mldsa65-v1");
    assert!(f.0.join("vk.json").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key_mode =
            f.0.join("mast-audit-signing.key")
                .metadata()
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
        assert_eq!(key_mode, 0o600);
    }

    // Before any checkpoint is signed, `--verifying-key` must fail closed!
    let unanchored = f.run(&["verify", "--db", "mast.db", "--verifying-key", "vk.json"]);
    assert_eq!(unanchored.status.code(), Some(2));
    let unanchored_json: Value = serde_json::from_slice(&unanchored.stdout).unwrap();
    assert_eq!(unanchored_json["valid"], false);
    assert_eq!(unanchored_json["signature_valid"], false);

    // 2. Record a signed live checkpoint at head (seq 6) and verify with `--verifying-key`.
    let cp = f.success(&[
        "checkpoint",
        "--db",
        "mast.db",
        "--out",
        "cp.json",
        "--json",
    ]);
    assert_eq!(cp["seq"], 6);
    assert_eq!(cp["kind"], "live");
    assert_eq!(cp["key_id"], exported["key_id"]);

    let valid_live = f.success(&["verify", "--db", "mast.db", "--verifying-key", "vk.json"]);
    assert_eq!(valid_live["valid"], true);
    assert_eq!(valid_live["signature_valid"], true);
    assert_eq!(valid_live["signed_checkpoint"]["seq"], 6);

    // Remove the private signing key file so the attacker only has SQLite write access.
    fs::remove_file(f.0.join("mast-audit-signing.key")).unwrap();

    // 3a. Attack A: Truncate valid suffix (drop events 5..=6 while checkpoint at 6 remains).
    let store = SqliteStore::connect(f.0.join("mast.db").to_str().unwrap())
        .await
        .unwrap();
    store.truncate_audit_after(4).await.unwrap();
    store.close().await;
    let truncated = f.run(&["verify", "--db", "mast.db", "--verifying-key", "vk.json"]);
    assert_eq!(truncated.status.code(), Some(2));

    // 3b. Attack B: Rewrite the entire SQLite audit_events table with a fresh valid SHA-512 chain (leaving old checkpoint).
    let forged_chain: Vec<_> = (1..=6)
        .map(|i| {
            let mut ev = AuditRecord::PasswordLoginDenied { user: None }.at(100 + i);
            ev.reason = format!("forged chain event {i}");
            ev
        })
        .collect();
    let store = SqliteStore::connect(f.0.join("mast.db").to_str().unwrap())
        .await
        .unwrap();
    store
        .forge_rewritten_audit_chain(&forged_chain, false)
        .await
        .unwrap();
    store.close().await;
    let rewritten_keep_cp = f.run(&["verify", "--db", "mast.db", "--verifying-key", "vk.json"]);
    assert_eq!(rewritten_keep_cp.status.code(), Some(2));
    // Even without `--verifying-key`, the stored checkpoint catches the hash mismatch.
    assert_eq!(f.run(&["verify", "--db", "mast.db"]).status.code(), Some(2));

    // 3c. Attack C: Attacker ALSO signs a brand-new checkpoint over the forged chain using a rogue hybrid keypair!
    let rogue = AuditSigningKey::generate();
    let store = SqliteStore::connect(f.0.join("mast.db").to_str().unwrap())
        .await
        .unwrap();
    let forged_head = store.latest_audit_event().await.unwrap().unwrap();
    let rogue_sig = rogue
        .sign_live_checkpoint(forged_head.seq, &forged_head.event_hash, 500)
        .unwrap();
    store
        .overwrite_live_checkpoint(&LiveAuditCheckpoint {
            seq: forged_head.seq,
            event_hash: forged_head.event_hash,
            signature: rogue_sig,
        })
        .await
        .unwrap();
    store.close().await;
    let rogue_verify = f.run(&["verify", "--db", "mast.db", "--verifying-key", "vk.json"]);
    assert_eq!(rogue_verify.status.code(), Some(2));
    let rogue_report: Value = serde_json::from_slice(&rogue_verify.stdout).unwrap();
    assert_eq!(rogue_report["valid"], false);
    assert_eq!(rogue_report["signature_valid"], false);

    // 3d. Attack D: Attacker deletes all checkpoint rows in SQLite so only their valid forged SHA-512 chain remains!
    let store = SqliteStore::connect(f.0.join("mast.db").to_str().unwrap())
        .await
        .unwrap();
    store
        .forge_rewritten_audit_chain(&forged_chain, true)
        .await
        .unwrap();
    store.close().await;
    let wiped_cp = f.run(&["verify", "--db", "mast.db", "--verifying-key", "vk.json"]);
    assert_eq!(wiped_cp.status.code(), Some(2));
    let wiped_report: Value = serde_json::from_slice(&wiped_cp.stdout).unwrap();
    assert_eq!(wiped_report["valid"], false);
    assert_eq!(wiped_report["signature_valid"], false);
}

#[tokio::test]
async fn offline_archive_manifest_verifies_hybrid_signature_and_rejects_tampering() {
    use mast_crypto::{AuditSigningKey, decode_signature_base64, encode_signature_base64};

    let f = Fixture::new(5, None).await;
    let vk_doc = f.success(&["export-key", "--out", "vk.json"]);
    // Also test compact single-line `mast-vk1-...` file format.
    fs::write(
        f.0.join("vk.pub"),
        format!("{}\n", vk_doc["public_key"].as_str().unwrap()),
    )
    .unwrap();
    let rogue = AuditSigningKey::generate();
    fs::write(
        f.0.join("rogue.pub"),
        format!("{}\n", rogue.verifying_key().public_key()),
    )
    .unwrap();

    let archived = f.success(&["archive", "--out", "seg.jsonl", "--before-seq", "4"]);
    assert_eq!(archived["manifest_path"], "seg.jsonl.manifest.json");
    assert_eq!(archived["suite_id"], "ed25519-mldsa65-v1");
    assert_eq!(archived["key_id"], vk_doc["key_id"]);

    let manifest_path = f.0.join("seg.jsonl.manifest.json");
    assert!(manifest_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            manifest_path.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // Live DB verifies against exported verifying key via its signed archive checkpoint.
    let live = f.success(&["verify", "--verifying-key", "vk.pub"]);
    assert_eq!(live["valid"], true);
    assert_eq!(live["checkpoint_signed"], true);
    assert_eq!(live["signature_valid"], true);
    assert_eq!(live["signed_checkpoint"]["kind"], "archive");
    assert_eq!(live["signed_checkpoint"]["seq"], 3);

    // Offline archive verifies with both JSON and compact verifying keys.
    let verified_a = f.success(&["verify-archive", "seg.jsonl", "--verifying-key", "vk.json"]);
    let verified_b = f.success(&[
        "verify-archive",
        "seg.jsonl",
        "--manifest",
        "seg.jsonl.manifest.json",
        "--verifying-key",
        "vk.pub",
    ]);
    assert_eq!(verified_a["signature_valid"], true);
    assert_eq!(verified_b["signature_valid"], true);

    // Wrong verifying key fails closed.
    assert!(
        !f.run(&[
            "verify-archive",
            "seg.jsonl",
            "--verifying-key",
            "rogue.pub"
        ])
        .status
        .success()
    );

    // Truncated valid prefix of `seg.jsonl` (first line only) is rejected by the signed manifest!
    let full_archive = fs::read_to_string(f.0.join("seg.jsonl")).unwrap();
    fs::write(
        f.0.join("truncated.jsonl"),
        full_archive.split_inclusive('\n').next().unwrap(),
    )
    .unwrap();
    assert!(
        !f.run(&[
            "verify-archive",
            "truncated.jsonl",
            "--manifest",
            "seg.jsonl.manifest.json",
            "--verifying-key",
            "vk.pub",
        ])
        .status
        .success()
    );

    // Missing manifest when `--verifying-key` is supplied fails closed!
    assert!(
        !f.run(&[
            "verify-archive",
            "truncated.jsonl",
            "--verifying-key",
            "vk.pub",
        ])
        .status
        .success()
    );

    // Tampering with Ed25519 bytes OR ML-DSA-65 bytes OR metadata in the manifest fails closed!
    let orig_manifest: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let orig_sig = decode_signature_base64(orig_manifest["signature"].as_str().unwrap()).unwrap();
    for flip_idx in [0usize, 100] {
        let mut bad_sig = orig_sig.clone();
        bad_sig[flip_idx] ^= 0x01;
        let mut bad_manifest = orig_manifest.clone();
        bad_manifest["signature"] = Value::String(encode_signature_base64(&bad_sig));
        let bad_path = f.0.join(format!("bad-{flip_idx}.manifest.json"));
        fs::write(&bad_path, serde_json::to_vec(&bad_manifest).unwrap()).unwrap();
        assert!(
            !f.run(&[
                "verify-archive",
                "seg.jsonl",
                "--manifest",
                bad_path.file_name().unwrap().to_str().unwrap(),
                "--verifying-key",
                "vk.pub",
            ])
            .status
            .success()
        );
    }
}

#[tokio::test]
async fn unsigned_pre_v11_checkpoints_and_corrupt_signing_keys_fail_closed() {
    use mast_store::AuditTestSupport;

    let f = Fixture::new(4, None).await;
    f.success(&["export-key", "--out", "vk.json"]);
    f.success(&["archive", "--out", "seg.jsonl", "--before-seq", "3"]);

    // Strip signature columns to simulate an upgraded v1.0.x database with an unsigned archive checkpoint.
    let store = SqliteStore::connect(f.0.join("mast.db").to_str().unwrap())
        .await
        .unwrap();
    store.strip_checkpoint_signatures().await.unwrap();
    store.close().await;

    // Without `--verifying-key`, legacy unsigned archive checkpoints remain valid.
    let compat = f.success(&["verify", "--db", "mast.db"]);
    assert_eq!(compat["valid"], true);
    assert_eq!(compat["checkpoint_signed"], false);
    assert!(compat["signature_valid"].is_null());

    // With `--verifying-key`, an unsigned checkpoint MUST fail closed rather than silently passing!
    let strict = f.run(&["verify", "--db", "mast.db", "--verifying-key", "vk.json"]);
    assert_eq!(strict.status.code(), Some(2));
    let strict_report: Value = serde_json::from_slice(&strict.stdout).unwrap();
    assert_eq!(strict_report["valid"], false);
    assert_eq!(strict_report["signature_valid"], false);

    // Corrupt `mast-audit-signing.key` on disk: both `audit checkpoint` and `mast serve` fail closed at startup!
    let key_path = f.0.join("mast-audit-signing.key");
    fs::write(&key_path, "corrupted-signing-key\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(!f.run(&["checkpoint", "--db", "mast.db"]).status.success());
    let serve_out = Command::new(env!("CARGO_BIN_EXE_mast"))
        .current_dir(&f.0)
        .env_remove("MAST_DB")
        .env_remove("MAST_AUDIT_SIGNING_KEY")
        .args(["serve", "--db", "mast.db", "--bind", "127.0.0.1:0"])
        .output()
        .unwrap();
    assert!(!serve_out.status.success());
    assert_eq!(
        fs::read_to_string(&key_path).unwrap(),
        "corrupted-signing-key\n"
    );
}

#[tokio::test]
async fn cli_checkpoint_and_archive_refuse_to_sign_tampered_logs_or_conflicting_checkpoints() {
    use mast_core::LiveAuditCheckpoint;
    use mast_crypto::AuditSigningKey;
    use mast_store::AuditTestSupport;

    // 1. Tampered event hash / reason: `audit checkpoint` and `audit archive` both reject,
    //    and subsequent `verify --verifying-key` still catches the original tampering!
    let f = Fixture::new(5, None).await;
    f.success(&["export-key", "--out", "vk.json"]);
    f.success(&["checkpoint", "--out", "cp1.json"]);

    let store = SqliteStore::connect(f.0.join("mast.db").to_str().unwrap())
        .await
        .unwrap();
    store.alter_audit_reason(3).await.unwrap();
    store.close().await;

    assert!(
        !f.run(&["checkpoint", "--out", "cp-bad.json"])
            .status
            .success()
    );
    assert!(!f.0.join("cp-bad.json").exists());
    assert!(
        !f.run(&["archive", "--out", "arch-bad.jsonl", "--before-seq", "3"])
            .status
            .success()
    );
    assert!(!f.0.join("arch-bad.jsonl").exists());
    let check_after = f.run(&["verify", "--verifying-key", "vk.json"]);
    assert_eq!(check_after.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&check_after.stdout).unwrap();
    assert_eq!(report["valid"], false);
    assert_eq!(report["first_invalid_seq"], 3);

    // 2. Conflicting wrong-key live checkpoint on an otherwise valid chain:
    //    `audit checkpoint` and `audit archive` MUST refuse to overwrite or prune the failing checkpoint!
    let f2 = Fixture::new(5, None).await;
    f2.success(&["export-key", "--out", "vk.json"]);
    let rogue = AuditSigningKey::generate();
    let store = SqliteStore::connect(f2.0.join("mast.db").to_str().unwrap())
        .await
        .unwrap();
    let ev2 = store
        .list_audit_events_after_seq(1, 1)
        .await
        .unwrap()
        .remove(0);
    let rogue_sig = rogue
        .sign_live_checkpoint(ev2.seq, &ev2.event_hash, 1234)
        .unwrap();
    store
        .overwrite_live_checkpoint(&LiveAuditCheckpoint {
            seq: ev2.seq,
            event_hash: ev2.event_hash,
            signature: rogue_sig,
        })
        .await
        .unwrap();
    store.close().await;

    assert!(!f2.run(&["checkpoint"]).status.success());
    assert!(
        !f2.run(&["archive", "--out", "seg.jsonl", "--before-seq", "4"])
            .status
            .success()
    );
    assert!(!f2.0.join("seg.jsonl").exists());
    let still_invalid = f2.run(&["verify", "--verifying-key", "vk.json"]);
    assert_eq!(still_invalid.status.code(), Some(2));
    let still_report: Value = serde_json::from_slice(&still_invalid.stdout).unwrap();
    assert_eq!(still_report["valid"], false);
    assert_eq!(still_report["signature_valid"], false);
    assert_eq!(still_report["first_invalid_seq"], 2);
}

#[tokio::test]
async fn verify_checks_every_archive_checkpoint_row_not_only_the_newest_one() {
    use mast_store::AuditTestSupport;

    // (a) Earlier archive signed by Key A, then key rotated/replaced by Key B and newer archive signed by Key B:
    //     verification pinned to Key B MUST fail closed at the earlier archive row!
    let fa = Fixture::new(6, None).await;
    fa.success(&["export-key", "--out", "vk_a.json"]);
    fa.success(&["archive", "--out", "seg1.jsonl", "--before-seq", "3"]);

    // Replace signing key file on disk with a fresh Key B before a second archive.
    fs::remove_file(fa.0.join("mast-audit-signing.key")).unwrap();
    let key_b = mast_crypto::load_or_create_audit_signing_key(&fa.0.join("mast-audit-signing.key"))
        .unwrap();
    fa.success(&["export-key", "--out", "vk_b.json"]);
    // `mast audit archive` itself refuses to sign a new archive when an earlier archive was signed by Key A!
    assert!(
        !fa.run(&["archive", "--out", "seg2.jsonl", "--before-seq", "5"])
            .status
            .success()
    );

    // Even if a database contains a second archive row signed by Key B (inserted directly in store),
    // `mast audit verify --verifying-key` checks ALL archive rows and rejects both `--verifying-key vk_b.json`
    // (row 1 at seq 2 fails) and `--verifying-key vk_a.json` (row 2 at seq 4 fails)!
    let store = SqliteStore::connect(fa.0.join("mast.db").to_str().unwrap())
        .await
        .unwrap();
    let ev4 = store
        .list_audit_events_after_seq(3, 1)
        .await
        .unwrap()
        .remove(0);
    assert_eq!(ev4.seq, 4);
    let sig_b = key_b
        .sign_archive_checkpoint(4, &ev4.event_hash, &[0x22; 32], 999)
        .unwrap();
    store
        .record_checkpoint_and_prune_audit(&mast_core::AuditCheckpoint {
            seq: 4,
            event_hash: ev4.event_hash,
            archived_count: 2,
            archive_sha256: vec![0x22; 32],
            archived_at: 999,
            signature: Some(sig_b),
        })
        .await
        .unwrap();
    store.close().await;

    // Unpinned self-consistency check verifies each archive row against its own stored public key.
    let unpinned_a = fa.success(&["verify"]);
    assert_eq!(unpinned_a["valid"], true);
    assert_eq!(unpinned_a["checkpoint_signed"], true);

    // Pinned verification against Key B MUST reject because archive row 1 (seq 2) was signed by Key A!
    let pinned_to_b = fa.run(&["verify", "--verifying-key", "vk_b.json"]);
    assert_eq!(pinned_to_b.status.code(), Some(2));
    let report_b: Value = serde_json::from_slice(&pinned_to_b.stdout).unwrap();
    assert_eq!(report_b["valid"], false);
    assert_eq!(report_b["signature_valid"], false);
    assert_eq!(report_b["first_invalid_seq"], 2);

    // Pinned verification against Key A MUST ALSO reject because archive row 2 (seq 4) was signed by Key B!
    let pinned_to_a = fa.run(&["verify", "--verifying-key", "vk_a.json"]);
    assert_eq!(pinned_to_a.status.code(), Some(2));
    let report_a: Value = serde_json::from_slice(&pinned_to_a.stdout).unwrap();
    assert_eq!(report_a["valid"], false);
    assert_eq!(report_a["signature_valid"], false);
    assert_eq!(report_a["first_invalid_seq"], 4);

    // (b) Earlier unsigned archive row (pre-0011 upgrade) followed by a newer signed archive row:
    //     unpinned verification stays compatible (`checkpoint_signed: false`), while `--verifying-key` fails closed!
    let fb = Fixture::new(6, None).await;
    fb.success(&["export-key", "--out", "vk.json"]);
    fb.success(&["archive", "--out", "seg1.jsonl", "--before-seq", "3"]);
    let store = SqliteStore::connect(fb.0.join("mast.db").to_str().unwrap())
        .await
        .unwrap();
    store
        .strip_archive_checkpoint_signature_at(2)
        .await
        .unwrap();
    store.close().await;

    fb.success(&["archive", "--out", "seg2.jsonl", "--before-seq", "5"]);

    let unpinned_b = fb.success(&["verify"]);
    assert_eq!(unpinned_b["valid"], true);
    assert_eq!(unpinned_b["checkpoint_signed"], false);
    assert_eq!(unpinned_b["signature_valid"], true);

    let pinned_b = fb.run(&["verify", "--verifying-key", "vk.json"]);
    assert_eq!(pinned_b.status.code(), Some(2));
    let pinned_b_report: Value = serde_json::from_slice(&pinned_b.stdout).unwrap();
    assert_eq!(pinned_b_report["valid"], false);
    assert_eq!(pinned_b_report["signature_valid"], false);
    assert_eq!(pinned_b_report["first_invalid_seq"], 2);
}

#[tokio::test]
async fn expect_checkpoint_pins_off_host_receipt_and_catches_rollback_and_wipe_and_resign() {
    use mast_store::AuditTestSupport;

    let f = Fixture::new(3, None).await;
    f.success(&["export-key", "--out", "vk.json"]);
    // Sign an older checkpoint at seq 3.
    f.success(&["checkpoint", "--out", "cp3.json"]);

    // Append events 4..=6 and sign a newer checkpoint receipt at seq 6.
    let store = SqliteStore::connect(f.0.join("mast.db").to_str().unwrap())
        .await
        .unwrap();
    for i in 4..=6 {
        let mut event = AuditRecord::PasswordLoginDenied { user: None }.at(i);
        event.reason = format!("audit fixture event {i}");
        store.append_audit_event(event).await.unwrap();
    }
    store.close().await;
    let cp6 = f.success(&["checkpoint", "--out", "cp6.json"]);
    assert_eq!(cp6["seq"], 6);

    // Also write the HTTP-wrapped `{ "checkpoint": ... }` shape returned by `POST /api/v1/audit/checkpoint`.
    fs::write(
        f.0.join("cp6-http.json"),
        serde_json::to_vec_pretty(&serde_json::json!({ "checkpoint": cp6 })).unwrap(),
    )
    .unwrap();

    // `--expect-checkpoint` without `--verifying-key` MUST fail closed.
    assert!(
        !f.run(&["verify", "--expect-checkpoint", "cp6.json"])
            .status
            .success()
    );

    // Unknown `suite_id` in receipt JSON MUST fail closed.
    let mut bad_suite_receipt = cp6.clone();
    bad_suite_receipt["suite_id"] = serde_json::json!("ed25519-mldsa87-v2");
    fs::write(
        f.0.join("cp-bad-suite.json"),
        serde_json::to_vec(&bad_suite_receipt).unwrap(),
    )
    .unwrap();
    assert!(
        !f.run(&[
            "verify",
            "--verifying-key",
            "vk.json",
            "--expect-checkpoint",
            "cp-bad-suite.json",
        ])
        .status
        .success()
    );

    // Both CLI receipt (`cp6.json`) and HTTP envelope receipt (`cp6-http.json`) verify cleanly,
    // as does `cp3.json`.
    for receipt in ["cp3.json", "cp6.json", "cp6-http.json"] {
        let ok = f.success(&[
            "verify",
            "--verifying-key",
            "vk.json",
            "--expect-checkpoint",
            receipt,
        ]);
        assert_eq!(ok["valid"], true);
        assert_eq!(ok["signature_valid"], true);
    }

    // Also test on a separate database that archiving `1..=3` (`--before-seq 4`) still satisfies
    // `--expect-checkpoint cp3.json` when `seq = 3` is the LATEST archive replay boundary, while
    // `--expect-checkpoint cp6.json` matches the replayed live chain; once a SECOND archive
    // (`--before-seq 6`) advances the latest archive boundary to `seq = 5`, the historical receipt
    // `cp3.json` (`seq = 3 < 5`) MUST fail closed while `cp6.json` (`seq = 6`, live) still verifies!
    {
        let fa = Fixture::new(3, None).await;
        fa.success(&["export-key", "--out", "vk.json"]);
        fa.success(&["checkpoint", "--out", "cp3.json"]);
        let store = SqliteStore::connect(fa.0.join("mast.db").to_str().unwrap())
            .await
            .unwrap();
        for i in 4..=6 {
            let mut event = AuditRecord::PasswordLoginDenied { user: None }.at(i);
            event.reason = format!("audit fixture event {i}");
            store.append_audit_event(event).await.unwrap();
        }
        store.close().await;
        fa.success(&["checkpoint", "--out", "cp6.json"]);
        fa.success(&["archive", "--out", "seg3.jsonl", "--before-seq", "4"]);
        for receipt in ["cp3.json", "cp6.json"] {
            let ok = fa.success(&[
                "verify",
                "--verifying-key",
                "vk.json",
                "--expect-checkpoint",
                receipt,
            ]);
            assert_eq!(ok["valid"], true);
        }

        // Second archive advances the latest replay boundary to `seq = 5`.
        fa.success(&["archive", "--out", "seg5.jsonl", "--before-seq", "6"]);
        assert_eq!(
            fa.success(&[
                "verify",
                "--verifying-key",
                "vk.json",
                "--expect-checkpoint",
                "cp6.json",
            ])["valid"],
            true
        );
        let stale_boundary = fa.run(&[
            "verify",
            "--verifying-key",
            "vk.json",
            "--expect-checkpoint",
            "cp3.json",
        ]);
        assert_eq!(stale_boundary.status.code(), Some(2));
        let stale_report: Value = serde_json::from_slice(&stale_boundary.stdout).unwrap();
        assert_eq!(stale_report["valid"], false);
        assert_eq!(stale_report["first_invalid_seq"], 3);
        assert!(
            String::from_utf8_lossy(&stale_boundary.stderr)
                .contains("precedes latest archive boundary")
        );
    }

    // Attack 1 (Rollback): Attacker deletes events 4..=6 AND deletes live checkpoint 6, rolling back to
    // the genuine signed checkpoint at seq 3!
    let store = SqliteStore::connect(f.0.join("mast.db").to_str().unwrap())
        .await
        .unwrap();
    store.truncate_audit_after(3).await.unwrap();
    // Keep only cp3 in audit_live_checkpoints by archiving/re-reading cp3 via raw fixture copy:
    let cp3_doc: Value =
        serde_json::from_str(&fs::read_to_string(f.0.join("cp3.json")).unwrap()).unwrap();
    let cp3_live = mast_core::LiveAuditCheckpoint {
        seq: 3,
        event_hash: hex::decode(cp3_doc["event_hash_hex"].as_str().unwrap()).unwrap(),
        signature: mast_core::AuditCheckpointSignature {
            suite_id: mast_core::AuditSignatureSuiteId::Ed25519MlDsa65V1,
            key_id: cp3_doc["key_id"].as_str().unwrap().to_owned(),
            public_key: cp3_doc["public_key"].as_str().unwrap().to_owned(),
            signature: mast_crypto::decode_signature_base64(cp3_doc["signature"].as_str().unwrap())
                .unwrap(),
            signed_at: cp3_doc["signed_at"].as_i64().unwrap(),
        },
    };
    store.strip_checkpoint_signatures().await.unwrap();
    store.overwrite_live_checkpoint(&cp3_live).await.unwrap();
    store.close().await;

    // Without `--expect-checkpoint`, the rolled-back DB at seq 3 has a valid signature;
    // WITH `--expect-checkpoint cp6.json`, rollback is caught and fails closed!
    assert_eq!(
        f.success(&["verify", "--verifying-key", "vk.json"])["valid"],
        true
    );
    let rolled_back = f.run(&[
        "verify",
        "--verifying-key",
        "vk.json",
        "--expect-checkpoint",
        "cp6.json",
    ]);
    assert_eq!(rolled_back.status.code(), Some(2));
    let rb_report: Value = serde_json::from_slice(&rolled_back.stdout).unwrap();
    assert_eq!(rb_report["valid"], false);
    assert_eq!(rb_report["first_invalid_seq"], 6);

    // Attack 2 (Full wipe-and-resign with compromised signing key): Attacker wipes SQLite completely,
    // writes 8 forged events, and runs `mast audit checkpoint` with the real `mast-audit-signing.key`!
    let forged_chain: Vec<_> = (1..=8)
        .map(|i| {
            let mut ev = AuditRecord::PasswordLoginDenied { user: None }.at(500 + i);
            ev.reason = format!("wiped and resigned event {i}");
            ev
        })
        .collect();
    let store = SqliteStore::connect(f.0.join("mast.db").to_str().unwrap())
        .await
        .unwrap();
    store
        .forge_rewritten_audit_chain(&forged_chain, true)
        .await
        .unwrap();
    store.close().await;
    f.success(&["checkpoint", "--out", "forged-cp8.json"]);

    // `--expect-checkpoint cp6.json` detects that seq 6 in the new chain does not match `cp6.event_hash_hex`!
    let resigned = f.run(&[
        "verify",
        "--verifying-key",
        "vk.json",
        "--expect-checkpoint",
        "cp6.json",
    ]);
    assert_eq!(resigned.status.code(), Some(2));
    let rs_report: Value = serde_json::from_slice(&resigned.stdout).unwrap();
    assert_eq!(rs_report["valid"], false);
    assert_eq!(rs_report["first_invalid_seq"], 6);
}

#[tokio::test]
async fn export_key_and_offline_audit_writes_never_create_stray_keys_for_missing_databases() {
    let f = Fixture::new(3, None).await;

    // 1. Typo'd `--db` in a nonexistent subdirectory: `export-key`, `checkpoint`, and `archive`
    //    MUST all fail closed without creating `typo-dir` or any `mast-audit-signing.key`!
    for args in [
        &["export-key", "--db", "typo-dir/mast.db"][..],
        &["checkpoint", "--db", "typo-dir/mast.db"][..],
        &[
            "archive",
            "--db",
            "typo-dir/mast.db",
            "--out",
            "out.jsonl",
            "--before-seq",
            "2",
        ][..],
    ] {
        assert!(!f.run(args).status.success(), "must fail for {args:?}");
        assert!(
            !f.0.join("typo-dir").exists(),
            "must not create typo-dir for {args:?}"
        );
    }

    // 2. Existing database whose signing key has not been created yet: `export-key` MUST fail closed
    //    without minting a new key, whereas `checkpoint` creates `0600` `mast-audit-signing.key`.
    let key_path = f.0.join("mast-audit-signing.key");
    fs::remove_file(&key_path).unwrap();
    assert!(!f.run(&["export-key", "--db", "mast.db"]).status.success());
    assert!(!key_path.exists());

    f.success(&["checkpoint", "--db", "mast.db"]);
    assert!(key_path.exists());
    assert!(f.run(&["export-key", "--db", "mast.db"]).status.success());
}

#[tokio::test]
async fn verify_and_archive_round_trip_mixed_legacy_and_token_attributed_events() {
    use mast_core::AgentTokenId;

    let f = Fixture::new(2, None).await;
    let tok_id = AgentTokenId::new();
    let store = SqliteStore::connect(f.0.join("mast.db").to_str().unwrap())
        .await
        .unwrap();
    let mut attributed = AuditRecord::PasswordLoginDenied { user: None }.at(3);
    attributed.event_type = "mcp.tool_call".into();
    attributed.agent_token_id = Some(tok_id.clone());
    attributed.agent_token_prefix = Some("aaaaaaaaaaaa".into());
    attributed.agent_token_label = Some("codex".into());
    store.append_audit_event(attributed).await.unwrap();
    store
        .append_audit_event(AuditRecord::PasswordLoginDenied { user: None }.at(4))
        .await
        .unwrap();
    store.close().await;

    let verified = f.success(&["verify", "--db", "mast.db"]);
    assert_eq!(verified["valid"], true);
    assert_eq!(verified["checked_count"], 4);

    let archived = f.success(&[
        "archive",
        "--db",
        "mast.db",
        "--out",
        "mixed.jsonl",
        "--before-seq",
        "4",
    ]);
    assert_eq!(archived["archived_count"], 3);
    let check_archive = f.success(&["verify-archive", "mixed.jsonl"]);
    assert_eq!(
        check_archive["archive_sha256_hex"],
        archived["archive_sha256_hex"]
    );

    let lines: Vec<Value> = fs::read_to_string(f.0.join("mixed.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert!(lines[0].get("agent_token_id").is_none());
    assert_eq!(lines[2]["agent_token_id"], tok_id.as_str());
    assert_eq!(lines[2]["agent_token_prefix"], "aaaaaaaaaaaa");
    assert_eq!(lines[2]["agent_token_label"], "codex");

    // Tampering with agent_token_label in the JSONL archive fails verify-archive.
    let raw = fs::read_to_string(f.0.join("mixed.jsonl")).unwrap();
    fs::write(f.0.join("tampered.jsonl"), raw.replace("codex", "claude")).unwrap();
    assert!(
        !f.run(&["verify-archive", "tampered.jsonl"])
            .status
            .success()
    );
}
