//! `mast serve` runs as PID 1 in the container image, where an unhandled SIGTERM is
//! ignored and `podman stop` has to fall back to SIGKILL.
#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

#[test]
fn serve_shuts_down_cleanly_on_sigterm() {
    // The proxy announces itself first, so its line must not precede the handler either.
    // `info` adds the log lines, which come before the matching plain ones.
    for (ready, log) in [
        ("MAST listening", "off"),
        ("MITM CONNECT proxy listening", "off"),
        ("MAST listening", "info"),
        ("MITM CONNECT proxy listening", "info"),
    ] {
        terminate_when_ready(ready, log);
    }
}

fn terminate_when_ready(ready: &str, log: &str) {
    let dir = std::env::temp_dir().join(format!("mast-sigterm-{}", mast_core::VaultId::new()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_mast"))
        .args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--proxy-bind",
            "127.0.0.1:0",
            "--db",
        ])
        .arg(dir.join("mast.db"))
        .arg("--host-key")
        .arg(dir.join("host.key"))
        .env("RUST_LOG", log)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    assert!(lines.by_ref().any(|line| line.unwrap().contains(ready)));
    let sent = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
    let status = child.wait().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(
        status.success(),
        "{ready} ({log}): expected a clean exit, got {status}"
    );
}
