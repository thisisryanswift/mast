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
