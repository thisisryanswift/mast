//! `mast serve --require-setup-token` and `MAST_SETUP_TOKEN` startup wiring.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "mast-setup-token-{label}-{}-{}",
            std::process::id(),
            mast_core::UserId::new()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn free_loopback_addr() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.start_kill();
    }
}

async fn start_and_collect_startup_stderr(
    dir: &TempDir,
    extra_args: &[&str],
    setup_token_env: Option<&str>,
) -> (ChildGuard, String, Vec<String>) {
    let addr = free_loopback_addr();
    let db = dir.0.join("mast.db");
    let host_key = dir.0.join("mast-host.key");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mast"));
    cmd.args(["serve", "--bind", &addr.to_string(), "--db"])
        .arg(&db)
        .arg("--host-key")
        .arg(&host_key)
        .args(extra_args)
        .env("RUST_LOG", "warn")
        .env_remove("MAST_SETUP_TOKEN")
        .env_remove("MAST_REQUIRE_SETUP_TOKEN")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(token) = setup_token_env {
        cmd.env("MAST_SETUP_TOKEN", token);
    }
    let mut child = cmd.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut lines = BufReader::new(stderr).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let _ = tx.send(line);
        }
    });

    let mut stdout_lines = BufReader::new(stdout).lines();
    let ready = tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(line) = stdout_lines.next_line().await.unwrap() {
            if line.contains("MAST listening") {
                return true;
            }
        }
        false
    })
    .await
    .unwrap();
    assert!(ready, "mast serve never reported listening");

    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut stderr_lines = Vec::new();
    while let Ok(line) = rx.try_recv() {
        stderr_lines.push(line);
    }
    (ChildGuard(child), format!("http://{addr}"), stderr_lines)
}

#[tokio::test]
async fn require_setup_token_prints_once_before_setup_and_never_after_init() {
    let dir = TempDir::new("require");
    let (mut child, base, stderr) =
        start_and_collect_startup_stderr(&dir, &["--require-setup-token"], None).await;
    let token_line = stderr
        .iter()
        .find(|line| line.contains("MAST first-run setup token (one-time): "))
        .expect("expected generated setup token on stderr");
    let token = token_line
        .split("MAST first-run setup token (one-time): ")
        .nth(1)
        .unwrap()
        .trim()
        .to_owned();
    assert!(token.len() >= 32, "generated token unexpectedly short");

    let client = reqwest::Client::new();
    let status: Value = client
        .get(format!("{base}/api/v1/auth/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["initialized"], false);
    assert_eq!(status["setup_token_required"], true);

    let rejected = client
        .post(format!("{base}/api/v1/auth/setup"))
        .header("X-MAST-CSRF", "1")
        .json(&json!({
            "username": "admin",
            "display_name": "Admin",
            "password": "correct-horse-battery",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), reqwest::StatusCode::FORBIDDEN);

    let accepted = client
        .post(format!("{base}/api/v1/auth/setup"))
        .header("X-MAST-CSRF", "1")
        .json(&json!({
            "username": "admin",
            "display_name": "Admin",
            "password": "correct-horse-battery",
            "setup_token": token,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(accepted.status(), reqwest::StatusCode::CREATED);

    let _ = child.0.kill().await;

    // Restarting on the initialized DB must not generate or print a setup token.
    let (mut child2, base2, stderr2) =
        start_and_collect_startup_stderr(&dir, &["--require-setup-token"], None).await;
    assert!(
        !stderr2.iter().any(|line| line.contains("setup token")),
        "setup token printed after initialization"
    );
    let status2: Value = client
        .get(format!("{base2}/api/v1/auth/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status2["initialized"], true);
    assert_eq!(status2["setup_token_required"], false);
    let _ = child2.0.kill().await;
}

#[tokio::test]
async fn env_setup_token_strips_trailing_newline_stays_silent_and_rejects_blank() {
    let dir = TempDir::new("env");
    let db = dir.0.join("mast.db");
    let host_key = dir.0.join("mast-host.key");
    let addr = free_loopback_addr();

    // Blank / padded token fails startup without echoing any value.
    for bad in ["", "   ", " padded-secret "] {
        let out = Command::new(env!("CARGO_BIN_EXE_mast"))
            .args(["serve", "--bind", &addr.to_string(), "--db"])
            .arg(&db)
            .arg("--host-key")
            .arg(&host_key)
            .env("MAST_SETUP_TOKEN", bad)
            .env_remove("MAST_REQUIRE_SETUP_TOKEN")
            .output()
            .await
            .unwrap();
        assert!(!out.status.success(), "expected startup failure");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("padded-secret"));
    }

    // Valid token with a trailing newline is accepted and never printed.
    let (mut child, base, stderr) =
        start_and_collect_startup_stderr(&dir, &[], Some("operator-fixed-token\n")).await;
    assert!(
        !stderr.iter().any(|l| l.contains("operator-fixed-token")),
        "operator setup token was printed"
    );
    let client = reqwest::Client::new();
    let ok = client
        .post(format!("{base}/api/v1/auth/setup"))
        .header("X-MAST-CSRF", "1")
        .json(&json!({
            "username": "admin",
            "display_name": "Admin",
            "password": "correct-horse-battery",
            "setup_token": "operator-fixed-token",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), reqwest::StatusCode::CREATED);
    let _ = child.0.kill().await;
}
