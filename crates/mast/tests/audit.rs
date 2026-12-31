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
            .arg("audit")
            .args(args)
            .output()
            .unwrap()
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
    assert_eq!(live["checked_count"], 3);

    assert!(
        !f.run(&["archive", "--out", "first", "--before-seq", "1003"])
            .status
            .success()
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), data);
    let second = f.success(&["archive", "--out", "second", "--older-than-days", "1"]);
    assert_eq!(second["from_seq"], 1002);
    assert_eq!(second["to_seq"], 1003);
    let pinned = f.success(&[
        "verify-archive",
        "second",
        "--expected-prev-hash",
        first["checkpoint_hash_hex"].as_str().unwrap(),
        "--expected-start-seq",
        "1002",
    ]);
    assert_eq!(pinned["archive_sha256_hex"], second["archive_sha256_hex"]);
    for (option, value) in [
        ("--expected-prev-hash", "00".repeat(64)),
        ("--expected-start-seq", "1".into()),
    ] {
        assert!(
            !f.run(&["verify-archive", "second", option, &value])
                .status
                .success()
        );
    }
    assert_eq!(
        f.success(&["archive", "--out", "empty", "--before-seq", "2000"])["archived_count"],
        0
    );
    assert!(!f.0.join("empty").exists());
    assert_eq!(f.success(&["verify"])["checked_count"], 1);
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
        let verify = f.run(&["verify"]);
        assert_eq!(verify.status.code(), Some(2));
        let report: Value = serde_json::from_slice(&verify.stdout).unwrap();
        assert_eq!(report["first_invalid_seq"], 3);
        assert_eq!(report["checked_count"], 3 - archived);
    }
}
