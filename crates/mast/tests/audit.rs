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
    for archived in [0, 1] {
        let f = Fixture::new(4, Some(3)).await;
        if archived == 1 {
            f.success(&["archive", "--out", "first", "--before-seq", "2"]);
        }
        assert!(
            !f.run(&["archive", "--out", "bad", "--before-seq", "4"])
                .status
                .success()
        );
        assert!(!f.0.join("bad").exists());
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
