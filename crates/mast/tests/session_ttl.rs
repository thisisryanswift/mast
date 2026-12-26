//! `mast serve --session-ttl-hours` / `MAST_SESSION_TTL_HOURS`.

use std::process::{Command, Output};

fn serve(configure: impl FnOnce(&mut Command)) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mast"));
    command.arg("serve").env_remove("MAST_SESSION_TTL_HOURS");
    configure(&mut command);
    command.output().unwrap()
}

#[test]
fn session_ttl_defaults_to_seven_days_and_rejects_values_outside_1h_to_30d() {
    let help = serve(|c| {
        c.arg("--help");
    });
    let help = String::from_utf8(help.stdout).unwrap();
    let ttl = &help[help.find("--session-ttl-hours").unwrap()..];
    assert!(ttl.contains("[default: 168]"), "{ttl}");

    for hours in ["0", "721", "-1", "week"] {
        for output in [
            serve(|c| {
                c.arg(format!("--session-ttl-hours={hours}"));
            }),
            serve(|c| {
                c.env("MAST_SESSION_TTL_HOURS", hours);
            }),
        ] {
            assert_eq!(output.status.code(), Some(2), "{hours}");
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(stderr.contains("--session-ttl-hours"), "{stderr}");
        }
    }
}
