//! Secrets typed on the terminal, and untrusted text and JSON printed to it.

use std::fs::File;
use std::io::{Read, Write};

use mast_core::SecretString;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::read_secret_env;

const MAX_LINE: usize = 4096;
#[cfg(unix)]
const CTRL_C: u8 = 3;

/// Escapes control and bidirectional characters, which could rewrite what the User sees.
pub fn printable(text: &str) -> String {
    text.split('\n')
        .map(mast_policy::printable_name)
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn emit_json(value: &Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    println!("{}", escape_json_text(&text));
    Ok(())
}

/// JSON may carry C1 control and bidi characters unescaped, which a terminal would act on.
/// Outside strings pretty-printed JSON has only ASCII, so escaping them keeps it equivalent.
fn escape_json_text(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c != '\n' && mast_policy::is_unprintable(c) {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Turns terminal echo off until dropped.
#[cfg(unix)]
struct EchoGuard {
    fd: std::os::unix::io::RawFd,
    original: libc::termios,
}

#[cfg(unix)]
impl EchoGuard {
    /// `None` if the terminal did not accept it, in which case nothing must be typed.
    fn disable(fd: std::os::unix::io::RawFd) -> Option<Self> {
        // SAFETY: both calls only read and write the `termios` values passed to them, and fail
        // if `fd` is not a terminal.
        unsafe {
            let mut original: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut original) != 0 {
                return None;
            }
            let mut silent = original;
            // Ctrl-C would otherwise end the process with echo still off. It arrives as input
            // instead, and ends the line.
            silent.c_lflag &= !(libc::ECHO | libc::ISIG);
            silent.c_cc[libc::VEOL] = CTRL_C;
            if libc::tcsetattr(fd, libc::TCSAFLUSH, &silent) != 0 {
                return None;
            }
            let guard = Self { fd, original };
            // `tcsetattr` succeeds if any of the changes took effect, so check this one.
            let mut actual: libc::termios = std::mem::zeroed();
            let applied = libc::tcgetattr(fd, &mut actual) == 0 && actual.c_lflag & libc::ECHO == 0;
            applied.then_some(guard)
        }
    }
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        // SAFETY: restores the attributes read from the same descriptor, which outlives this.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
        }
    }
}

/// Asks on `tty` without echo. Prints and reads nothing unless echo is off.
#[cfg(unix)]
fn prompt_on(mut tty: &File, prompt: &str) -> Result<Zeroizing<String>, String> {
    use std::os::unix::io::AsRawFd;
    let guard = EchoGuard::disable(tty.as_raw_fd()).ok_or(
        "cannot hide input on this terminal; set the password or code in an environment variable \
         instead (see --password-env and --totp-code-env)",
    )?;
    let failed = |e: std::io::Error| format!("cannot use the terminal: {e}");
    write!(tty, "{prompt}")
        .and_then(|()| tty.flush())
        .map_err(failed)?;
    // Allocated once, so that growing does not leave copies behind.
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_LINE));
    let mut byte = Zeroizing::new([0u8]);
    let result = loop {
        match tty.read(&mut *byte) {
            Ok(0) => break Ok(()),
            Ok(_) => match byte[0] {
                b'\n' => break Ok(()),
                CTRL_C => break Err("cancelled".to_owned()),
                _ if line.len() == MAX_LINE => break Err("the input is too long".to_owned()),
                other => line.push(other),
            },
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => break Err(failed(e)),
        }
    };
    drop(guard);
    let _ = writeln!(tty);
    result?;
    let text = std::str::from_utf8(&line).map_err(|_| "the input is not valid text")?;
    Ok(Zeroizing::new(text.trim_end_matches('\r').to_owned()))
}

#[cfg(not(unix))]
fn prompt_on(_: &File, _: &str) -> Result<Zeroizing<String>, String> {
    Err("cannot hide input on this terminal; use an environment variable instead".into())
}

/// Asks on the terminal without echo. `None` if there is no terminal.
fn prompt_secret(prompt: &str) -> Result<Option<Zeroizing<String>>, String> {
    let options = File::options().read(true).write(true).open("/dev/tty");
    match options {
        Ok(tty) => prompt_on(&tty, prompt).map(Some),
        Err(_) => Ok(None),
    }
}

pub fn prompt_mfa_code(prompt: &str) -> Result<SecretString, String> {
    let line = prompt_secret(prompt)?
        .ok_or("2FA is required; set MAST_TOTP_CODE or run interactively on a terminal")?;
    match line.trim() {
        "" => Err("2FA code cannot be empty".into()),
        code => Ok(SecretString::new(code)),
    }
}

/// The 2FA code from `env_name`, or else from the terminal. Also tells whether it was the
/// former.
pub fn read_mfa_code(env_name: &str, prompt: &str) -> Result<(SecretString, bool), String> {
    if let Ok(raw) = std::env::var(env_name).map(Zeroizing::new)
        && !raw.trim().is_empty()
    {
        return Ok((SecretString::new(raw.trim()), true));
    }
    Ok((prompt_mfa_code(prompt)?, false))
}

/// The account password from `env_name`, or else from the terminal.
pub fn read_password(env_name: &str) -> Result<SecretString, String> {
    let not_set = match read_secret_env(env_name) {
        Ok(password) => return Ok(password),
        Err(error) => error,
    };
    let line = prompt_secret("MAST account password: ")?
        .ok_or_else(|| format!("{not_set}, and there is no terminal to ask on"))?;
    match line.as_str() {
        "" => Err("the password cannot be empty".into()),
        password => Ok(SecretString::new(password)),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::io::Seek;
    use std::os::fd::{AsRawFd, FromRawFd};

    use super::*;

    #[test]
    fn nothing_is_printed_or_read_if_echo_cannot_be_turned_off() {
        let path = std::env::temp_dir().join(format!("mast-tty-{}", mast_core::VaultId::new()));
        std::fs::write(&path, "typed-secret\n").unwrap();
        let mut file = File::options().read(true).write(true).open(&path).unwrap();
        let error = prompt_on(&file, "Password: ").unwrap_err();
        assert!(error.contains("environment variable"), "{error}");
        assert_eq!(file.stream_position().unwrap(), 0);
        assert_eq!(std::fs::read(&path).unwrap(), b"typed-secret\n");
        std::fs::remove_file(path).unwrap();
    }

    fn pty() -> (File, File) {
        let (mut master, mut slave) = (0, 0);
        let null = std::ptr::null_mut::<libc::c_void>();
        // SAFETY: `openpty` writes two new descriptors, which the `File`s then own.
        unsafe {
            let made = libc::openpty(
                &mut master,
                &mut slave,
                null.cast(),
                null.cast(),
                null.cast(),
            );
            assert_eq!(made, 0);
            (File::from_raw_fd(master), File::from_raw_fd(slave))
        }
    }

    /// Types `input` once the prompt is visible, and returns the result and all output.
    fn type_at_prompt(input: &'static [u8]) -> (Result<Zeroizing<String>, String>, String) {
        let (mut master, slave) = pty();
        let user = std::thread::spawn(move || {
            let mut seen = Vec::new();
            let mut buffer = [0; 256];
            while !seen.ends_with(b"Password: ") {
                let n = master.read(&mut buffer).unwrap();
                seen.extend_from_slice(&buffer[..n]);
            }
            master.write_all(input).unwrap();
            // The newline printed after the answer.
            let n = master.read(&mut buffer).unwrap();
            seen.extend_from_slice(&buffer[..n]);
            // Return `master` so it stays open until the caller inspects `slave`'s termios.
            (String::from_utf8(seen).unwrap(), master)
        });
        let answer = prompt_on(&slave, "Password: ");
        // SAFETY: only writes to the `termios` value while `master` is still alive.
        let echo = unsafe {
            let mut now: libc::termios = std::mem::zeroed();
            assert_eq!(libc::tcgetattr(slave.as_raw_fd(), &mut now), 0);
            now.c_lflag & libc::ECHO != 0
        };
        assert!(echo, "echo was not restored");
        let (seen, _master) = user.join().unwrap();
        (answer, seen)
    }

    #[test]
    fn typed_secrets_are_not_echoed_and_echo_comes_back() {
        let (answer, seen) = type_at_prompt(b"typed secret\n");
        assert_eq!(answer.unwrap().as_str(), "typed secret");
        assert!(!seen.contains("typed"), "{seen}");
        let (answer, _) = type_at_prompt(b"typed\x03");
        assert_eq!(answer.unwrap_err(), "cancelled");
    }

    #[test]
    fn printable_keeps_lines_and_escapes_controls() {
        assert_eq!(
            printable("a\nb\u{1b}[2J\u{202e}"),
            "a\nb\\u{1b}[2J\\u{202e}"
        );
    }
}
