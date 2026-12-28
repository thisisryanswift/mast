//! `mast login`, `mast logout` and `mast whoami`.

use std::io::IsTerminal;
use std::time::{Duration, Instant};

use mast_core::now_ms;
use mast_server::cli_login::code_challenge;
use serde_json::{Value, json};

use crate::remote::{
    NewSession, Origin, RemoteConfig, Resumed, SESSION_ENV, Session, emit_json, http_client,
    new_session, password_login, post_anonymous, read_password,
};
use crate::session_store::{CachedSession, LoginMethod, SessionStore, normalize_url};

const MAX_LABEL_CHARS: usize = 64;
const MAX_POLL_INTERVAL: Duration = Duration::from_secs(10);

pub async fn login(cfg: &RemoteConfig, browser: bool) -> Result<(), String> {
    let base = normalize_url(&cfg.url)?;
    let store = SessionStore::required()?;
    store.check_writable()?;
    let client = http_client()?;
    let (created, method) = match &cfg.username {
        Some(username) if !browser => {
            let password = read_password(&cfg.password_env)?;
            let created =
                password_login(&client, &base, username, &password, &cfg.totp_code_env).await?;
            (created, LoginMethod::Password)
        }
        _ => (browser_login(&client, &base).await?, LoginMethod::Browser),
    };

    let origin = Origin::Cached {
        method,
        expires_at: created.expires_at,
    };
    let mut session = Session::new(client.clone(), base.clone(), &created.token, origin, cfg)?;
    let saved = match session.identify().await {
        Ok(()) => {
            let username = session.identity().map(|me| me.username.clone());
            store.put(
                &base,
                CachedSession {
                    token: created.token,
                    username: username.unwrap_or_default(),
                    login_method: method,
                    expires_at: created.expires_at,
                },
            )
        }
        Err(e) => Err(format!("the new session does not work: {}", e.message())),
    };
    let replaced = match saved {
        Ok(replaced) => replaced,
        Err(error) => {
            // Nobody could use or end it any more.
            let _ = session.revoke().await;
            return Err(error);
        }
    };
    if let Some(old) = replaced {
        let old = Session::new(client, base.clone(), &old.token, origin, cfg)?;
        let _ = old.revoke().await;
    }

    let me = session.identity().ok_or("missing User")?;
    if let Some(wanted) = &cfg.username
        && !wanted.eq_ignore_ascii_case(&me.username)
    {
        eprintln!(
            "warning: you approved this login as {}, but the requested username is {wanted}; \
             commands for {wanted} will not use this session",
            me.username
        );
    }
    if std::env::var_os(SESSION_ENV).is_some_and(|v| !v.is_empty()) {
        eprintln!("warning: {SESSION_ENV} is set and still overrides this session");
    }
    if cfg.json {
        return emit_json(&json!({
            "url": base,
            "user": { "id": me.id, "username": me.username, "role": me.role },
            "expires_at": created.expires_at,
        }));
    }
    println!(
        "logged in to {base} as {} ({}); the session ends in {}",
        me.username,
        me.role,
        remaining(created.expires_at)
    );
    Ok(())
}

pub async fn logout(cfg: &RemoteConfig) -> Result<(), String> {
    let base = normalize_url(&cfg.url)?;
    let store = SessionStore::required()?;
    let cached = store.get(&base)?;
    let mut revoked = false;
    if let Some(cached) = &cached {
        let origin = Origin::Cached {
            method: cached.login_method,
            expires_at: cached.expires_at,
        };
        let session = Session::new(http_client()?, base.clone(), &cached.token, origin, cfg)?;
        let result = session.revoke().await;
        store.remove(&base, &cached.token)?;
        match result {
            Ok(()) => revoked = true,
            Err(e) => eprintln!(
                "warning: the server did not end the session ({}); it stays valid for {}",
                e.message(),
                remaining(cached.expires_at)
            ),
        }
    }
    if std::env::var_os(SESSION_ENV).is_some_and(|v| !v.is_empty()) {
        eprintln!("warning: {SESSION_ENV} is set and was not logged out");
    }
    if cfg.json {
        return emit_json(&json!({
            "url": base,
            "logged_out": cached.is_some(),
            "revoked": revoked,
        }));
    }
    match cached {
        Some(cached) => println!("logged out of {base} ({})", cached.username),
        None => println!("not logged in to {base}"),
    }
    Ok(())
}

pub async fn whoami(cfg: &RemoteConfig) -> Result<(), String> {
    let session = match Session::resume(&http_client()?, cfg).await? {
        Resumed::Active(session) => session,
        Resumed::Missing(reason) => {
            let reason = reason.unwrap_or_else(|| format!("not logged in to {}", cfg.url));
            return Err(format!("{reason}; run `mast login`"));
        }
    };
    let me = session.identity().ok_or("missing User")?;
    let step_up = me.step_up_valid_until.filter(|until| *until > now_ms());
    let (source, expires_at) = match session.origin() {
        Origin::Cached { expires_at, .. } => ("cache", Some(expires_at)),
        _ => ("environment", None),
    };
    if cfg.json {
        return emit_json(&json!({
            "url": session.base(),
            "user": { "id": me.id, "username": me.username, "role": me.role },
            "step_up_active": step_up.is_some(),
            "step_up_valid_until": me.step_up_valid_until,
            "session_source": source,
            "expires_at": expires_at,
        }));
    }
    println!("user:    {}", me.username);
    println!("role:    {}", me.role);
    println!("server:  {}", session.base());
    match step_up {
        Some(until) => println!("step-up: active for {}", remaining(until)),
        None => println!("step-up: not active"),
    }
    match expires_at {
        Some(at) => println!("session: ends in {}", remaining(at)),
        None => println!("session: from {SESSION_ENV}"),
    }
    Ok(())
}

/// Has a signed-in User approve this login in a browser, on this machine or any other.
async fn browser_login(client: &reqwest::Client, base: &str) -> Result<NewSession, String> {
    // 256 random bits in base64url, which is what a PKCE verifier has to be.
    let (verifier, _) = mast_crypto::generate_session_token();
    let mut request = json!({ "code_challenge": code_challenge(verifier.expose_secret()) });
    if let Some(label) = machine_label() {
        request["label"] = json!(label);
    }
    let response = post_anonymous(client, base, "/auth/cli/start", &request).await?;
    let status = response.status().as_u16();
    let started: Value = response.json().await.unwrap_or(Value::Null);
    match status {
        200 => {}
        404 => return Err("this server does not support `mast login --browser`".into()),
        429 => return Err("too many CLI logins; wait a minute and try again".into()),
        _ => return Err(format!("could not start the login: HTTP {status}")),
    }
    let malformed = || "the server sent an invalid login response".to_owned();
    let login_id = started["login_id"].as_str().ok_or_else(malformed)?;
    let user_code = started["user_code"]
        .as_str()
        .filter(|code| code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        .ok_or_else(malformed)?;
    // Printed and handed to the desktop, so accept nothing but a web address.
    let authorize_url = started["authorize_url"]
        .as_str()
        .and_then(|raw| url::Url::parse(raw).ok())
        .filter(|url| matches!(url.scheme(), "http" | "https"))
        .ok_or_else(malformed)?;
    let lifetime = Duration::from_secs(started["expires_in"].as_u64().unwrap_or(300).min(900));
    let interval = Duration::from_secs(started["poll_interval"].as_u64().unwrap_or(2).max(1));

    eprintln!("Open this page in a browser to approve the login:\n\n  {authorize_url}\n");
    eprintln!("Check that it shows this code:\n\n  {user_code}\n");
    if can_open_browser() {
        open_browser(authorize_url.as_str());
    }
    eprintln!("Waiting for approval...");
    let poll = json!({ "login_id": login_id, "code_verifier": verifier.expose_secret() });
    wait_for_approval(client, base, &poll, lifetime, interval).await
}

async fn wait_for_approval(
    client: &reqwest::Client,
    base: &str,
    poll: &Value,
    lifetime: Duration,
    interval: Duration,
) -> Result<NewSession, String> {
    const EXPIRED: &str = "the login expired before it was approved; run `mast login` again";
    let deadline = Instant::now() + lifetime;
    let mut interval = interval.min(MAX_POLL_INTERVAL);
    while Instant::now() < deadline {
        tokio::time::sleep(interval).await;
        // A dropped connection must not end a login that is being approved.
        let Ok(response) = post_anonymous(client, base, "/auth/cli/poll", poll).await else {
            continue;
        };
        match response.status().as_u16() {
            200 => {
                if let Some(session) = new_session(&response) {
                    return Ok(session);
                }
                let body: Value = response.json().await.unwrap_or(Value::Null);
                if body["status"] != "pending" {
                    return Err("the server approved the login but sent no session".into());
                }
            }
            403 => return Err("the login was denied in the browser".into()),
            404 | 410 => return Err(EXPIRED.into()),
            429 | 500..=599 => interval = (interval * 2).min(MAX_POLL_INTERVAL),
            status => return Err(format!("the login failed: HTTP {status}")),
        }
    }
    Err(EXPIRED.into())
}

/// This machine's name, which the approval page shows.
fn machine_label() -> Option<String> {
    #[cfg(unix)]
    let name = {
        let mut buffer = [0u8; 256];
        // SAFETY: the pointer and length describe `buffer`, which outlives the call.
        if unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) } != 0 {
            return None;
        }
        let end = buffer.iter().position(|b| *b == 0).unwrap_or(buffer.len());
        String::from_utf8_lossy(&buffer[..end]).into_owned()
    };
    #[cfg(not(unix))]
    let name = std::env::var("COMPUTERNAME").ok()?;
    let label: String = name
        .chars()
        .filter(|c| !mast_policy::is_unprintable(*c))
        .take(MAX_LABEL_CHARS)
        .collect();
    (!label.trim().is_empty()).then_some(label)
}

/// Only for someone sitting at this machine: not over SSH, in scripts, or without a desktop.
fn can_open_browser() -> bool {
    let set = |name| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    std::io::stderr().is_terminal()
        && !set("SSH_CONNECTION")
        && (cfg!(any(target_os = "macos", windows)) || set("DISPLAY") || set("WAYLAND_DISPLAY"))
}

/// Best effort: the address is on the terminal either way.
fn open_browser(url: &str) {
    use std::process::{Command, Stdio};
    let mut command = if cfg!(target_os = "macos") {
        Command::new("open")
    } else if cfg!(windows) {
        let mut command = Command::new("rundll32");
        command.arg("url.dll,FileProtocolHandler");
        command
    } else {
        Command::new("xdg-open")
    };
    let _ = command
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

/// Time left until `at`, in its two largest units.
fn remaining(at: i64) -> String {
    let seconds = (at - now_ms()).max(0) / 1000;
    let (days, hours, minutes) = (seconds / 86_400, seconds / 3600 % 24, seconds / 60 % 60);
    match (days, hours, minutes) {
        (0, 0, 0) => format!("{seconds}s"),
        (0, 0, _) => format!("{minutes}m {}s", seconds % 60),
        (0, _, _) => format!("{hours}h {minutes}m"),
        _ => format!("{days}d {hours}h"),
    }
}
