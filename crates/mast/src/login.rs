//! `mast login`, `mast logout` and `mast whoami`.

use std::io::IsTerminal;
use std::time::{Duration, Instant};

use mast_core::now_ms;
use mast_server::cli_login::code_challenge;
use serde::{Deserialize, Serialize};
use serde_json::json;
use url::Url;

use crate::server_url::{ServerUrl, is_loopback};
use crate::session::{
    IdentifiedUser, NewSession, Origin, RemoteConfig, Resumed, SESSION_ENV, Session, http_client,
    new_session, password_login, post_anonymous,
};
use crate::session_store::{CachedSession, LoginMethod, SessionStore};
use crate::terminal::{emit_json, read_password};

const MAX_LABEL_CHARS: usize = 64;
const MAX_POLL_INTERVAL: Duration = Duration::from_secs(10);
const START_TIMEOUT: Duration = Duration::from_secs(15);
/// Kept for one last poll before a login expires, so that a late approval is not missed.
const FINAL_POLL: Duration = Duration::from_secs(2);

pub async fn login(cfg: &RemoteConfig, browser: bool) -> Result<(), String> {
    let base = &cfg.url;
    let store = SessionStore::required()?;
    store.check_writable()?;
    let client = http_client(&cfg.url)?;
    let (created, approver, method) = match &cfg.username {
        Some(username) if !browser => {
            let password = read_password(&cfg.password_env)?;
            let created =
                password_login(&client, base, username, &password, &cfg.totp_code_env).await?;
            (created, None, LoginMethod::Password)
        }
        _ => {
            let (created, approver) = browser_login(&client, base).await?;
            (created, Some(approver), LoginMethod::Browser)
        }
    };

    let origin = Origin::Cached {
        method,
        expires_at: created.expires_at,
    };
    let mut session = Session::new(client.clone(), created.token.clone(), origin, cfg);
    let accepted = match accept(&mut session, approver.as_ref(), cfg).await {
        Ok(username) => store.put(
            base,
            CachedSession {
                token: created.token,
                username,
                login_method: method,
                expires_at: created.expires_at,
            },
        ),
        Err(error) => Err(error),
    };
    let replaced = match accepted {
        Ok(replaced) => replaced,
        Err(error) => {
            // Nobody could use or end it any more. An earlier session is still in place.
            let _ = session.revoke().await;
            return Err(error);
        }
    };
    if let Some(old) = replaced {
        let _ = Session::new(client, old.token, origin, cfg).revoke().await;
    }

    if std::env::var_os(SESSION_ENV).is_some() {
        eprintln!("warning: {SESSION_ENV} is set and still overrides this session");
    }
    let me = &session.identity().ok_or("missing User")?.user;
    if cfg.json {
        return emit_json(&json!({
            "url": base.as_str(),
            "user": me,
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

/// Checks a new session before it replaces anything, and returns its username.
async fn accept(
    session: &mut Session,
    approver: Option<&IdentifiedUser>,
    cfg: &RemoteConfig,
) -> Result<String, String> {
    session
        .identify()
        .await
        .map_err(|e| format!("the new session does not work: {}", e.message()))?;
    if let Some(other) = session.other_user(cfg) {
        return Err(format!(
            "the new session {other}, so it was ended and nothing was saved"
        ));
    }
    let me = &session.identity().ok_or("missing User")?.user;
    if approver.is_some_and(|approver| approver.id != me.id) {
        return Err("the new session is not the approving User's; nothing was saved".into());
    }
    Ok(me.username.clone())
}

pub async fn logout(cfg: &RemoteConfig) -> Result<(), String> {
    let base = &cfg.url;
    let store = SessionStore::required()?;
    let cached = store.get(base)?;
    let mut revoked = false;
    if let Some(cached) = &cached {
        let result = revoke(cached, cfg).await;
        // Whatever the server said, or did not say in time.
        store.remove(base, &cached.token)?;
        match result {
            Ok(()) => revoked = true,
            Err(error) => eprintln!(
                "warning: could not confirm that the server ended the session ({error}); it may \
                 stay valid for {}",
                remaining(cached.expires_at)
            ),
        }
    }
    if std::env::var_os(SESSION_ENV).is_some() {
        eprintln!("warning: {SESSION_ENV} is set and was not logged out");
    }
    if cfg.json {
        return emit_json(&json!({
            "url": base.as_str(),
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

async fn revoke(cached: &CachedSession, cfg: &RemoteConfig) -> Result<(), String> {
    let origin = Origin::Cached {
        method: cached.login_method,
        expires_at: cached.expires_at,
    };
    Session::new(http_client(&cfg.url)?, cached.token.clone(), origin, cfg)
        .revoke()
        .await
        .map_err(|e| e.message().to_owned())
}

pub async fn whoami(cfg: &RemoteConfig) -> Result<(), String> {
    let session = match Session::resume(&http_client(&cfg.url)?, cfg).await? {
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
            "url": cfg.url.as_str(),
            "user": me.user,
            "step_up_active": step_up.is_some(),
            "step_up_valid_until": me.step_up_valid_until,
            "session_source": source,
            "expires_at": expires_at,
        }));
    }
    println!("user:    {}", me.user.username);
    println!("role:    {}", me.user.role);
    println!("server:  {}", cfg.url);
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

#[derive(Serialize)]
struct StartRequest {
    code_challenge: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<String>,
}

#[derive(Deserialize)]
struct Started {
    login_id: String,
    user_code: String,
    authorize_url: String,
    expires_in: u64,
    poll_interval: u64,
}

#[derive(Serialize)]
struct PollRequest<'a> {
    login_id: &'a str,
    code_verifier: &'a str,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum PollReply {
    Pending,
    Approved {
        user: IdentifiedUser,
        expires_at: i64,
    },
}

/// Has a signed-in User approve this login in a browser, on this machine or any other.
async fn browser_login(
    client: &reqwest::Client,
    base: &ServerUrl,
) -> Result<(NewSession, IdentifiedUser), String> {
    // 256 random bits in base64url, which is what a PKCE verifier has to be.
    let (verifier, _) = mast_crypto::generate_session_token();
    let request = StartRequest {
        code_challenge: code_challenge(verifier.expose_secret()),
        label: machine_label(),
    };
    // The server starts counting after this.
    let requested = Instant::now();
    let response = post_anonymous(client, base, "/auth/cli/start", &request, START_TIMEOUT).await?;
    match response.status().as_u16() {
        200 => {}
        404 => return Err("this server does not support `mast login --browser`".into()),
        429 => return Err("too many CLI logins; wait a minute and try again".into()),
        status => return Err(format!("could not start the login: HTTP {status}")),
    }
    let started: Started = response
        .json()
        .await
        .map_err(|_| "the server sent an invalid login response")?;
    let page = ApprovalPage::check(&started, base)?;

    eprintln!(
        "Open this page in a browser to approve the login:\n\n  {}\n",
        page.url
    );
    eprintln!(
        "Check that it shows this code:\n\n  {}\n",
        started.user_code
    );
    if !page.trusted {
        eprintln!("The page is not at {base}. Only open it if you know that address.\n");
    } else if can_open_browser() {
        open_browser(page.url.as_str());
    }
    eprintln!("Waiting for approval...");
    let poll = PollRequest {
        login_id: &started.login_id,
        code_verifier: verifier.expose_secret(),
    };
    let deadline = requested + Duration::from_secs(started.expires_in.min(900));
    let interval = Duration::from_secs(started.poll_interval.max(1));
    wait_for_approval(client, base, &poll, deadline, interval).await
}

/// The address a server wants opened to approve one particular login.
#[derive(Debug)]
struct ApprovalPage {
    url: Url,
    /// It is on the server the User named, so it may be opened for them.
    trusted: bool,
}

impl ApprovalPage {
    /// Refuses addresses that are not the approval page of this login. A page on another host
    /// is possible, if the server is reached through an internal address, but not trusted.
    fn check(started: &Started, base: &ServerUrl) -> Result<Self, String> {
        let invalid = || "the server sent an invalid address for approving the login".to_owned();
        let code_ok = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
        if !started.user_code.bytes().all(code_ok) {
            return Err(invalid());
        }
        let url = Url::parse(&started.authorize_url).map_err(|_| invalid())?;
        let server = base.url();
        match (base.is_https(), url.scheme()) {
            (true, "https") | (false, "http") => {}
            // Its session cookie would be refused after the approval.
            (false, "https") => {
                return Err(
                    "this server only allows its sessions over https://; use its https:// address"
                        .into(),
                );
            }
            _ => return Err(invalid()),
        }
        let mut query: Vec<_> = url.query_pairs().collect();
        query.sort();
        let expected = [("code", &started.user_code), ("id", &started.login_id)];
        let query_ok = query.len() == expected.len()
            && query
                .iter()
                .zip(expected)
                .all(|(found, (name, value))| found.0 == name && found.1 == value.as_str());
        let clean =
            url.username().is_empty() && url.password().is_none() && url.fragment().is_none();
        if !(query_ok && clean && url.path().ends_with("/cli-login")) {
            return Err(invalid());
        }
        let same_host = url.host() == server.host() || (is_loopback(&url) && is_loopback(server));
        let same_path = url.path() == format!("{}/cli-login", server.path().trim_end_matches('/'));
        let trusted =
            same_host && url.port_or_known_default() == server.port_or_known_default() && same_path;
        Ok(Self { url, trusted })
    }
}

async fn wait_for_approval(
    client: &reqwest::Client,
    base: &ServerUrl,
    poll: &PollRequest<'_>,
    deadline: Instant,
    interval: Duration,
) -> Result<(NewSession, IdentifiedUser), String> {
    const EXPIRED: &str = "the login expired before it was approved; run `mast login` again";
    let last_poll = deadline.checked_sub(FINAL_POLL).unwrap_or(deadline);
    let mut interval = interval.min(MAX_POLL_INTERVAL);
    let mut last = false;
    while !last {
        let next = (Instant::now() + interval).min(last_poll);
        last = next == last_poll;
        tokio::time::sleep_until(next.into()).await;
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        // A dropped or stalled connection must not end a login that is being approved.
        let timeout = left.min(MAX_POLL_INTERVAL);
        let Ok(response) = post_anonymous(client, base, "/auth/cli/poll", poll, timeout).await
        else {
            continue;
        };
        match response.status().as_u16() {
            200 => {
                let session = new_session(&response, base);
                let Ok(body) = response.bytes().await else {
                    continue;
                };
                let reply = serde_json::from_slice(&body)
                    .map_err(|_| "the server sent an invalid login response")?;
                // Only an approval counts, whatever cookies come with other replies.
                let PollReply::Approved { user, expires_at } = reply else {
                    continue;
                };
                let session =
                    session?.ok_or("the server approved the login but sent no session")?;
                if !user.is_valid() || expires_at <= now_ms() {
                    return Err("the server sent an invalid login response".into());
                }
                let session = NewSession {
                    token: session.token,
                    expires_at,
                };
                return Ok((session, user));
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

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "login-id";
    const CODE: &str = "ABCD-2345";

    fn check(base: &str, address: &str) -> Result<ApprovalPage, String> {
        let started = Started {
            login_id: ID.into(),
            user_code: CODE.into(),
            authorize_url: address.replace("QUERY", &format!("id={ID}&code={CODE}")),
            expires_in: 300,
            poll_interval: 2,
        };
        ApprovalPage::check(&started, &ServerUrl::parse(base).unwrap())
    }

    #[test]
    fn only_the_servers_own_approval_page_is_opened() {
        for (base, address) in [
            (
                "https://a.example.test",
                "https://a.example.test/cli-login?QUERY",
            ),
            (
                "https://a.example.test/m",
                "https://a.example.test/m/cli-login?QUERY",
            ),
            (
                "http://127.0.0.1:8443",
                "http://localhost:8443/cli-login?QUERY",
            ),
            (
                "http://localhost:8443",
                "http://localhost:8443/cli-login?QUERY",
            ),
        ] {
            assert!(check(base, address).unwrap().trusted, "{address}");
        }
        for (base, address) in [
            (
                "https://a.example.test",
                "https://b.example.test/cli-login?QUERY",
            ),
            (
                "https://a.example.test",
                "https://a.example.test:444/cli-login?QUERY",
            ),
            (
                "https://a.example.test",
                "https://a.example.test/x/cli-login?QUERY",
            ),
            (
                "http://localhost:9000",
                "http://localhost:8443/cli-login?QUERY",
            ),
        ] {
            assert!(!check(base, address).unwrap().trusted, "{address}");
        }
    }

    #[test]
    fn addresses_for_anything_but_this_login_are_refused() {
        for address in [
            "http://a.example.test/cli-login?QUERY",
            "https://user:pw@a.example.test/cli-login?QUERY",
            "https://a.example.test/cli-login?QUERY#x",
            "https://a.example.test/vaults?QUERY",
            "https://a.example.test/cli-login",
            "https://a.example.test/cli-login?id=login-id",
            "https://a.example.test/cli-login?id=other&code=ABCD-2345",
            "https://a.example.test/cli-login?id=login-id&code=XXXX-2345",
            "https://a.example.test/cli-login?QUERY&id=other",
            "https://a.example.test/cli-login?QUERY&next=x",
            "file:///cli-login?QUERY",
            "-flag",
        ] {
            assert!(
                check("https://a.example.test", address).is_err(),
                "{address}"
            );
        }
        let error = check("http://127.0.0.1", "https://a.example.test/cli-login?QUERY");
        assert!(error.unwrap_err().contains("https://"));
    }
}
