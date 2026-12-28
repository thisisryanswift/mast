//! Commands that act on a running MAST instance through its management API.
//!
//! Designed to be both human-friendly and agent-friendly (`--json`), while keeping
//! secret values strictly in environment variables (never CLI arguments or stdout logs).

use std::path::Path;

use mast_core::{SecretString, now_ms};
use mast_policy::GrantPreset;
use reqwest::Method;
use reqwest::header::{COOKIE, SET_COOKIE};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::grant_plan::{self, PlanInput};
use crate::read_secret_env;

#[derive(Clone, Debug)]
pub struct RemoteConfig {
    pub url: String,
    pub username: String,
    pub password_env: String,
    pub totp_code_env: String,
    pub json: bool,
}

struct Session {
    client: reqwest::Client,
    base: String,
    cookie: String,
    password: SecretString,
    stepped_up: bool,
}

fn extract_session_cookie(response: &reqwest::Response) -> Option<String> {
    response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("mast_session="))
        .and_then(|v| v.split(';').next())
        .map(str::to_owned)
}

#[cfg(unix)]
struct EchoGuard {
    fd: std::os::unix::io::RawFd,
    orig: libc::termios,
}

#[cfg(unix)]
impl EchoGuard {
    fn disable(fd: std::os::unix::io::RawFd) -> Option<Self> {
        // SAFETY: `tcgetattr`/`tcsetattr` operate on a valid open tty file descriptor.
        unsafe {
            let mut orig: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut orig) != 0 {
                return None;
            }
            let mut noecho = orig;
            noecho.c_lflag &= !libc::ECHO;
            if libc::tcsetattr(fd, libc::TCSANOW, &noecho) != 0 {
                return None;
            }
            Some(Self { fd, orig })
        }
    }
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        // SAFETY: Restores the saved termios attributes on the open tty fd.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
    }
}

fn read_mfa_code_tty(prompt: &str) -> Result<SecretString, String> {
    use std::io::{BufRead, Write};
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| {
            "2FA is required; set MAST_TOTP_CODE or run interactively on a terminal".to_owned()
        })?;
    write!(tty, "{prompt}")
        .and_then(|_| tty.flush())
        .map_err(|e| format!("failed to prompt for 2FA code: {e}"))?;
    #[cfg(unix)]
    let _echo_guard = {
        use std::os::unix::io::AsRawFd;
        EchoGuard::disable(tty.as_raw_fd())
    };
    let mut line = Zeroizing::new(String::new());
    let read_res = std::io::BufReader::new(&tty).read_line(&mut line);
    drop(_echo_guard);
    let _ = writeln!(tty);
    read_res.map_err(|e| format!("failed to read 2FA code: {e}"))?;
    let trimmed = line.trim().to_owned();
    if trimmed.is_empty() {
        return Err("2FA code cannot be empty".into());
    }
    Ok(SecretString::new(trimmed))
}

fn read_mfa_code(env_name: &str) -> Result<(SecretString, bool), String> {
    if let Ok(raw) = std::env::var(env_name) {
        let value = Zeroizing::new(raw);
        let trimmed = value.trim().to_owned();
        if !trimmed.is_empty() {
            return Ok((SecretString::new(trimmed), true));
        }
    }
    Ok((
        read_mfa_code_tty("MAST 2FA code (6-digit TOTP or recovery code): ")?,
        false,
    ))
}

fn mfa_verify_error(status: u16, code: Option<&str>) -> String {
    match (status, code) {
        (429, _) | (_, Some("rate_limited")) => {
            "2FA verification rate-limited or temporarily locked; wait and try again".to_owned()
        }
        (409, _) | (_, Some("conflict")) => {
            "2FA verification conflict; retry the command".to_owned()
        }
        (401, _) | (403, _) => {
            "2FA verification failed: invalid, replayed, or expired code".to_owned()
        }
        _ => format!("2FA verification failed (HTTP {status})"),
    }
}

impl Session {
    async fn login(cfg: &RemoteConfig) -> Result<Self, String> {
        mast_crypto::install_pq_crypto_provider().map_err(|e| e.to_string())?;
        let password = read_secret_env(&cfg.password_env)?;
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        let base = cfg.url.trim_end_matches('/').to_owned();
        let response = client
            .post(format!("{base}/api/v1/auth/login"))
            .header("X-MAST-CSRF", "1")
            .json(&json!({
                "username": cfg.username,
                "password": password.expose_secret()
            }))
            .send()
            .await
            .map_err(|e| format!("could not reach {base}: {}", e.without_url()))?;
        if !response.status().is_success() {
            return Err(format!("login failed: HTTP {}", response.status().as_u16()));
        }
        let cookie = extract_session_cookie(&response);
        let cookie = if let Some(cookie) = cookie {
            cookie
        } else {
            let body: Value = response.json().await.unwrap_or(Value::Null);
            let Some(challenge_id) = body
                .get("mfa_required")
                .and_then(Value::as_bool)
                .filter(|v| *v)
                .and_then(|_| body.get("mfa_challenge_id").and_then(Value::as_str))
            else {
                return Err("login response did not set a session cookie".into());
            };
            let methods = body.get("methods").and_then(Value::as_array);
            let supports_code = methods.is_none_or(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|m| matches!(m, "totp" | "recovery_code"))
            });
            if !supports_code {
                return Err(
                    "this account requires a Passkey second factor after password login, which is only supported in a browser (enable TOTP 2FA if you also need CLI login)"
                        .into(),
                );
            }
            let (mut code, mut from_env) = read_mfa_code(&cfg.totp_code_env)?;
            loop {
                let mfa_resp = client
                    .post(format!("{base}/api/v1/auth/mfa/verify"))
                    .header("X-MAST-CSRF", "1")
                    .json(&json!({
                        "challenge_id": challenge_id,
                        "code": code.expose_secret(),
                    }))
                    .send()
                    .await
                    .map_err(|e| format!("could not reach {base}: {}", e.without_url()))?;
                if mfa_resp.status().is_success() {
                    break extract_session_cookie(&mfa_resp)
                        .ok_or("2FA verify response did not set a session cookie")?;
                }
                let status = mfa_resp.status().as_u16();
                let parsed: Value = mfa_resp.json().await.unwrap_or(Value::Null);
                let err_code = parsed["error"]["code"].as_str();
                if from_env
                    && status == 401
                    && let Ok(fresh) = read_mfa_code_tty(
                        "2FA code from env was rejected; enter a fresh 6-digit TOTP or recovery code: ",
                    )
                {
                    code = fresh;
                    from_env = false;
                    continue;
                }
                return Err(mfa_verify_error(status, err_code));
            }
        };
        Ok(Self {
            client,
            base,
            cookie,
            password,
            // Both password and password+MFA logins return a freshly stepped-up session.
            stepped_up: true,
        })
    }

    async fn ensure_step_up(&mut self) -> Result<(), String> {
        if self.stepped_up {
            return Ok(());
        }
        let body = json!({ "password": self.password.expose_secret() });
        self.call_json(Method::POST, "/auth/step-up/password", Some(&body))
            .await?;
        self.stepped_up = true;
        Ok(())
    }

    async fn call_json(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, String> {
        let mut request = self
            .client
            .request(method.clone(), format!("{}/api/v1{path}", self.base))
            .header(COOKIE, &self.cookie);
        if method != Method::GET {
            request = request.header("X-MAST-CSRF", "1");
            if let Some(payload) = body {
                request = request.json(payload);
            } else if method != Method::DELETE {
                request = request.json(&json!({}));
            }
        }
        let response = request
            .send()
            .await
            .map_err(|e| e.without_url().to_string())?;
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if !status.is_success() {
            let msg = parsed["error"]["message"]
                .as_str()
                .or_else(|| parsed["error"]["code"].as_str())
                .unwrap_or("");
            return Err(format!("{path}: HTTP {} {msg}", status.as_u16())
                .trim()
                .to_owned());
        }
        Ok(parsed)
    }

    async fn logout(&self) {
        let _ = self.call_json(Method::POST, "/auth/logout", None).await;
    }

    async fn resolve_vault(&self, id_or_slug: &str) -> Result<Value, String> {
        let listed = self.call_json(Method::GET, "/vaults", None).await?;
        let matches: Vec<&Value> = listed["vaults"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|v| v["id"] == id_or_slug || v["slug"] == id_or_slug)
            .collect();
        match matches.as_slice() {
            [only] => Ok((*only).clone()),
            [] => Err(format!("vault '{id_or_slug}' not found")),
            _ => Err(format!(
                "vault slug '{id_or_slug}' is ambiguous across shared vaults; pass the vault ID"
            )),
        }
    }

    async fn resolve_service(&self, vault_id: &str, id_or_slug: &str) -> Result<Value, String> {
        let listed = self
            .call_json(Method::GET, &format!("/vaults/{vault_id}/services"), None)
            .await?;
        listed["services"]
            .as_array()
            .and_then(|arr| {
                arr.iter()
                    .find(|s| s["id"] == id_or_slug || s["slug"] == id_or_slug)
            })
            .cloned()
            .ok_or_else(|| format!("service '{id_or_slug}' not found in vault"))
    }

    async fn resolve_agent(&self, id_or_slug: &str) -> Result<Value, String> {
        let listed = self.call_json(Method::GET, "/agents", None).await?;
        listed["agents"]
            .as_array()
            .and_then(|arr| {
                arr.iter()
                    .find(|a| a["id"] == id_or_slug || a["slug"] == id_or_slug)
            })
            .cloned()
            .ok_or_else(|| format!("agent '{id_or_slug}' not found"))
    }
}

fn emit_json(value: &Value) -> Result<(), String> {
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

// ---------------------------------------------------------------------------
// Vaults
// ---------------------------------------------------------------------------

pub async fn vault_list(cfg: &RemoteConfig) -> Result<(), String> {
    let session = Session::login(cfg).await?;
    let res = async {
        let body = session.call_json(Method::GET, "/vaults", None).await?;
        if cfg.json {
            return emit_json(&body);
        }
        for v in body["vaults"].as_array().into_iter().flatten() {
            println!(
                "{:<24} {:<12} {:<10} {:<12} services={} id={}",
                v["slug"].as_str().unwrap_or(""),
                v["lock_policy"].as_str().unwrap_or(""),
                if v["unlocked"].as_bool().unwrap_or(false) {
                    "unlocked"
                } else {
                    "locked"
                },
                v["unmatched_host_policy"].as_str().unwrap_or("deny"),
                v["service_count"].as_i64().unwrap_or(0),
                v["id"].as_str().unwrap_or(""),
            );
        }
        Ok(())
    }
    .await;
    session.logout().await;
    res
}

pub struct VaultCreateArgs {
    pub slug: String,
    pub display_name: String,
    pub lock_policy: String,
    pub unmatched_host_policy: String,
    pub auto_lock_seconds: Option<i64>,
    pub master_password_env: Option<String>,
}

pub async fn vault_create(cfg: &RemoteConfig, args: VaultCreateArgs) -> Result<(), String> {
    let mut session = Session::login(cfg).await?;
    let res = async {
        session.ensure_step_up().await?;
        let mut payload = json!({
            "slug": args.slug,
            "display_name": args.display_name,
            "lock_policy": args.lock_policy,
            "unmatched_host_policy": args.unmatched_host_policy,
        });
        if let Some(secs) = args.auto_lock_seconds {
            payload["auto_lock_seconds"] = json!(secs);
        }
        if let Some(env_name) = &args.master_password_env {
            let pw = read_secret_env(env_name)?;
            payload["master_password"] = json!(pw.expose_secret());
        }
        let body = session
            .call_json(Method::POST, "/vaults", Some(&payload))
            .await?;
        if cfg.json {
            return emit_json(&body);
        }
        let v = &body["vault"];
        println!(
            "created vault {} ({}) id={}",
            v["slug"].as_str().unwrap_or(""),
            v["lock_policy"].as_str().unwrap_or(""),
            v["id"].as_str().unwrap_or(""),
        );
        Ok(())
    }
    .await;
    session.logout().await;
    res
}

pub async fn vault_unlock(
    cfg: &RemoteConfig,
    vault: &str,
    master_password_env: Option<&str>,
) -> Result<(), String> {
    let session = Session::login(cfg).await?;
    let res = async {
        let target = session.resolve_vault(vault).await?;
        let id = target["id"].as_str().ok_or("missing vault id")?;
        let payload = if let Some(env_name) = master_password_env {
            let pw = read_secret_env(env_name)?;
            json!({ "master_password": pw.expose_secret() })
        } else if target["lock_policy"] == "ram_locked" {
            json!({ "master_password": session.password.expose_secret() })
        } else {
            json!({})
        };
        let body = session
            .call_json(
                Method::POST,
                &format!("/vaults/{id}/unlock"),
                Some(&payload),
            )
            .await?;
        if cfg.json {
            return emit_json(&body);
        }
        println!("unlocked vault {}", target["slug"].as_str().unwrap_or(id));
        Ok(())
    }
    .await;
    session.logout().await;
    res
}

/// Locks one Vault (by ID or slug) or, with `vault = None`, triggers Panic Lock.
pub async fn lock(cfg: &RemoteConfig, vault: Option<&str>) -> Result<(), String> {
    let session = Session::login(cfg).await?;
    let result = async {
        match vault {
            Some(wanted) => {
                let target = session.resolve_vault(wanted).await?;
                let id = target["id"].as_str().ok_or("missing vault id")?;
                let body = session
                    .call_json(Method::POST, &format!("/vaults/{id}/lock"), None)
                    .await?;
                if cfg.json {
                    return emit_json(&body);
                }
                println!("locked vault {wanted} ({id})");
            }
            None => {
                let body = session
                    .call_json(Method::POST, "/vaults/panic-lock", None)
                    .await?;
                if cfg.json {
                    return emit_json(&body);
                }
                let count = body["locked_vault_ids"]
                    .as_array()
                    .map_or(0, std::vec::Vec::len);
                println!("panic-locked {count} vault(s)");
            }
        }
        Ok(())
    }
    .await;
    session.logout().await;
    result
}

// ---------------------------------------------------------------------------
// Services
// ---------------------------------------------------------------------------

pub async fn service_list(cfg: &RemoteConfig, vault: &str) -> Result<(), String> {
    let session = Session::login(cfg).await?;
    let res = async {
        let v = session.resolve_vault(vault).await?;
        let vid = v["id"].as_str().ok_or("missing vault id")?;
        let body = session
            .call_json(Method::GET, &format!("/vaults/{vid}/services"), None)
            .await?;
        if cfg.json {
            return emit_json(&body);
        }
        for s in body["services"].as_array().into_iter().flatten() {
            println!(
                "{:<24} {:<15} {:<14} cred={:<5} tools={:<3} {}",
                s["slug"].as_str().unwrap_or(""),
                s["service_kind"].as_str().unwrap_or(""),
                s["auth_mode"].as_str().unwrap_or(""),
                s["has_credential"].as_bool().unwrap_or(false),
                s["discovered_tools"].as_array().map_or(0, Vec::len),
                s["upstream_url"].as_str().unwrap_or("-"),
            );
        }
        Ok(())
    }
    .await;
    session.logout().await;
    res
}

pub struct ServiceAddArgs {
    pub vault: String,
    pub slug: String,
    pub display_name: String,
    pub service_kind: String,
    pub auth_mode: String,
    pub upstream_url: Option<String>,
    pub mcp_transport: Option<String>,
    pub audit_redaction_mode: String,
    pub secret_env: Option<String>,
    pub header_name: Option<String>,
    pub header_prefix: Option<String>,
    pub cookie_name: Option<String>,
    pub cookie_value_env: Option<String>,
    pub placeholder: Option<String>,
    pub path_prefix: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub allowed_cidrs: Vec<String>,
    pub oauth_client_id_env: Option<String>,
    pub oauth_client_secret_env: Option<String>,
    pub oauth_scopes: Vec<String>,
    pub oauth_authorize_url: Option<String>,
    pub oauth_token_url: Option<String>,
    pub oauth_issuer: Option<String>,
    pub oauth_token_auth_method: Option<String>,
    pub login_username: Option<String>,
    pub login_password_env: Option<String>,
    pub allow_break_glass: bool,
    pub generate_ssh_ca: bool,
}

fn build_service_payload(args: &ServiceAddArgs) -> Result<Value, String> {
    let mut payload = json!({
        "slug": args.slug,
        "display_name": args.display_name,
        "service_kind": args.service_kind,
        "auth_mode": args.auth_mode,
        "audit_redaction_mode": args.audit_redaction_mode,
    });
    if let Some(url) = &args.upstream_url {
        payload["upstream_url"] = json!(url);
    }
    if let Some(transport) = &args.mcp_transport {
        payload["mcp_transport"] = json!(transport);
    } else if args.service_kind == "mcp_remote" {
        payload["mcp_transport"] = json!("streamable_http");
    }

    if let Some(env_name) = &args.secret_env {
        let value = read_secret_env(env_name)?;
        let mut static_secret = Map::new();
        static_secret.insert("value".into(), json!(value.expose_secret()));
        if let Some(h) = &args.header_name {
            static_secret.insert("header_name".into(), json!(h));
        }
        if let Some(cookie_env) = &args.cookie_value_env {
            let cv = read_secret_env(cookie_env)?;
            static_secret.insert("cookie_value".into(), json!(cv.expose_secret()));
        }
        payload["static_secret"] = Value::Object(static_secret);
    } else if args.cookie_value_env.is_some() {
        return Err("--cookie-value-env requires --secret-env".into());
    }

    if let Some(username) = &args.login_username {
        let pw_env = args
            .login_password_env
            .as_deref()
            .ok_or("--login-username requires --login-password-env")?;
        let pw = read_secret_env(pw_env)?;
        payload["generic_login"] = json!({
            "username": username,
            "password": pw.expose_secret(),
            "allow_break_glass_checkout": args.allow_break_glass,
        });
    }

    let mut proxy_cfg = Map::new();
    if let Some(prefix) = &args.header_prefix {
        proxy_cfg.insert("header_prefix".into(), json!(prefix));
    }
    if let Some(cookie_name) = &args.cookie_name {
        proxy_cfg.insert("cookie_name".into(), json!(cookie_name));
    }
    if let Some(placeholder) = &args.placeholder {
        proxy_cfg.insert("placeholder".into(), json!(placeholder));
    }
    if let Some(path_prefix) = &args.path_prefix {
        proxy_cfg.insert("path_prefix".into(), json!(path_prefix));
    }
    if !args.allowed_hosts.is_empty() {
        proxy_cfg.insert("allowed_hosts".into(), json!(args.allowed_hosts));
    }
    if !args.allowed_cidrs.is_empty() {
        proxy_cfg.insert("allowed_cidrs".into(), json!(args.allowed_cidrs));
    }
    if !proxy_cfg.is_empty() {
        payload["proxy_config"] = Value::Object(proxy_cfg);
    }

    if let Some(oauth_client) = build_oauth_client_payload(args)? {
        payload["oauth_client"] = oauth_client;
    }

    if args.generate_ssh_ca {
        payload["generate_ssh_ca"] = json!(true);
    }
    Ok(payload)
}

fn build_oauth_client_payload(args: &ServiceAddArgs) -> Result<Option<Value>, String> {
    let Some(id_env) = &args.oauth_client_id_env else {
        if args.oauth_client_secret_env.is_some()
            || args.oauth_authorize_url.is_some()
            || args.oauth_token_url.is_some()
            || args.oauth_issuer.is_some()
            || args.oauth_token_auth_method.is_some()
            || !args.oauth_scopes.is_empty()
        {
            return Err(
                "oauth_* options require --oauth-client-id-env / oauth_client_id_env".into(),
            );
        }
        return Ok(None);
    };
    let client_id = read_secret_env(id_env)?;
    let mut obj = Map::new();
    obj.insert("client_id".into(), json!(client_id.expose_secret()));
    if let Some(secret_env) = &args.oauth_client_secret_env {
        let client_secret = read_secret_env(secret_env)?;
        obj.insert("client_secret".into(), json!(client_secret.expose_secret()));
    }
    if !args.oauth_scopes.is_empty() {
        obj.insert("scopes".into(), json!(args.oauth_scopes));
    }
    if let Some(url) = &args.oauth_authorize_url {
        obj.insert("authorize_url".into(), json!(url));
    }
    if let Some(url) = &args.oauth_token_url {
        obj.insert("token_url".into(), json!(url));
    }
    if let Some(issuer) = &args.oauth_issuer {
        obj.insert("issuer".into(), json!(issuer));
    }
    if let Some(method) = &args.oauth_token_auth_method {
        obj.insert("token_auth_method".into(), json!(method));
    }
    Ok(Some(Value::Object(obj)))
}

pub async fn service_add(cfg: &RemoteConfig, args: ServiceAddArgs) -> Result<(), String> {
    let mut session = Session::login(cfg).await?;
    let res = async {
        session.ensure_step_up().await?;
        let v = session.resolve_vault(&args.vault).await?;
        let vid = v["id"].as_str().ok_or("missing vault id")?;
        let payload = build_service_payload(&args)?;
        let body = session
            .call_json(
                Method::POST,
                &format!("/vaults/{vid}/services"),
                Some(&payload),
            )
            .await?;
        if cfg.json {
            return emit_json(&body);
        }
        let s = &body["service"];
        println!(
            "created service {}/{} ({}, {}) id={}",
            s["vault_slug"].as_str().unwrap_or(""),
            s["slug"].as_str().unwrap_or(""),
            s["service_kind"].as_str().unwrap_or(""),
            s["auth_mode"].as_str().unwrap_or(""),
            s["id"].as_str().unwrap_or(""),
        );
        if let Some(pubkey) = body["ssh_ca_public_key"].as_str() {
            println!("ssh_ca_public_key: {pubkey}");
        }
        Ok(())
    }
    .await;
    session.logout().await;
    res
}

pub async fn service_delete(cfg: &RemoteConfig, vault: &str, service: &str) -> Result<(), String> {
    let mut session = Session::login(cfg).await?;
    let res = async {
        session.ensure_step_up().await?;
        let v = session.resolve_vault(vault).await?;
        let vid = v["id"].as_str().ok_or("missing vault id")?;
        let s = session.resolve_service(vid, service).await?;
        let sid = s["id"].as_str().ok_or("missing service id")?;
        session
            .call_json(Method::DELETE, &format!("/services/{sid}"), None)
            .await?;
        if cfg.json {
            return emit_json(&json!({ "deleted": true, "service_id": sid }));
        }
        println!(
            "deleted service {vault}/{}",
            s["slug"].as_str().unwrap_or(sid)
        );
        Ok(())
    }
    .await;
    session.logout().await;
    res
}

pub async fn service_oauth_start(
    cfg: &RemoteConfig,
    vault: &str,
    service: &str,
    callback_mode: &str,
    custom_redirect_uri: Option<&str>,
    scopes: &[String],
) -> Result<(), String> {
    let mut session = Session::login(cfg).await?;
    let res = async {
        session.ensure_step_up().await?;
        let v = session.resolve_vault(vault).await?;
        let vid = v["id"].as_str().ok_or("missing vault id")?;
        let s = session.resolve_service(vid, service).await?;
        let sid = s["id"].as_str().ok_or("missing service id")?;
        let mut payload = json!({ "callback_mode": callback_mode });
        if let Some(uri) = custom_redirect_uri {
            payload["custom_redirect_uri"] = json!(uri);
        }
        if !scopes.is_empty() {
            payload["scopes"] = json!(scopes);
        }
        let body = session
            .call_json(
                Method::POST,
                &format!("/services/{sid}/oauth/start"),
                Some(&payload),
            )
            .await?;
        if cfg.json {
            return emit_json(&body);
        }
        println!("state:         {}", body["state"].as_str().unwrap_or(""));
        println!(
            "redirect_uri:  {}",
            body["redirect_uri"].as_str().unwrap_or("")
        );
        println!(
            "authorize_url: {}",
            body["authorize_url"].as_str().unwrap_or("")
        );
        Ok(())
    }
    .await;
    session.logout().await;
    res
}

pub async fn service_oauth_paste(
    cfg: &RemoteConfig,
    vault: &str,
    service: &str,
    state: &str,
    pasted_redirect_url: &str,
) -> Result<(), String> {
    let mut session = Session::login(cfg).await?;
    let res = async {
        session.ensure_step_up().await?;
        let v = session.resolve_vault(vault).await?;
        let vid = v["id"].as_str().ok_or("missing vault id")?;
        let s = session.resolve_service(vid, service).await?;
        let sid = s["id"].as_str().ok_or("missing service id")?;
        let payload = json!({
            "state": state,
            "pasted_redirect_url": pasted_redirect_url,
        });
        let body = session
            .call_json(
                Method::POST,
                &format!("/services/{sid}/oauth/paste-redirect"),
                Some(&payload),
            )
            .await?;
        if cfg.json {
            return emit_json(&body);
        }
        println!(
            "connected OAuth for {}/{} (tools_discovered={})",
            vault,
            s["slug"].as_str().unwrap_or(sid),
            body["tools_discovered"].as_i64().unwrap_or(0),
        );
        Ok(())
    }
    .await;
    session.logout().await;
    res
}

pub async fn service_sync_tools(
    cfg: &RemoteConfig,
    vault: &str,
    service: &str,
) -> Result<(), String> {
    let session = Session::login(cfg).await?;
    let res = async {
        let v = session.resolve_vault(vault).await?;
        let vid = v["id"].as_str().ok_or("missing vault id")?;
        let s = session.resolve_service(vid, service).await?;
        let sid = s["id"].as_str().ok_or("missing service id")?;
        let body = session
            .call_json(Method::POST, &format!("/services/{sid}/tools/sync"), None)
            .await?;
        if cfg.json {
            return emit_json(&body);
        }
        let tools = body["tools"].as_array().map_or(0, Vec::len);
        println!(
            "synced {tools} tool(s) for {}/{}",
            vault,
            s["slug"].as_str().unwrap_or(sid)
        );
        for t in body["tools"].as_array().into_iter().flatten() {
            println!("  - {}", t["name"].as_str().unwrap_or(""));
        }
        Ok(())
    }
    .await;
    session.logout().await;
    res
}

// ---------------------------------------------------------------------------
// Agents
// ---------------------------------------------------------------------------

pub async fn agent_list(cfg: &RemoteConfig) -> Result<(), String> {
    let session = Session::login(cfg).await?;
    let res = async {
        let body = session.call_json(Method::GET, "/agents", None).await?;
        if cfg.json {
            return emit_json(&body);
        }
        for a in body["agents"].as_array().into_iter().flatten() {
            let active_tokens = a["tokens"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|t| t["revoked_at"].is_null())
                .count();
            println!(
                "{:<24} {:<24} tokens={} id={}",
                a["slug"].as_str().unwrap_or(""),
                a["display_name"].as_str().unwrap_or(""),
                active_tokens,
                a["id"].as_str().unwrap_or(""),
            );
        }
        Ok(())
    }
    .await;
    session.logout().await;
    res
}

pub async fn agent_create(
    cfg: &RemoteConfig,
    slug: &str,
    display_name: &str,
    description: &str,
) -> Result<(), String> {
    let session = Session::login(cfg).await?;
    let res = async {
        let payload = json!({
            "slug": slug,
            "display_name": display_name,
            "description": description,
        });
        let body = session
            .call_json(Method::POST, "/agents", Some(&payload))
            .await?;
        if cfg.json {
            return emit_json(&body);
        }
        let a = &body["agent"];
        println!(
            "created agent {} id={}",
            a["slug"].as_str().unwrap_or(""),
            a["id"].as_str().unwrap_or(""),
        );
        Ok(())
    }
    .await;
    session.logout().await;
    res
}

pub async fn agent_mint_token(
    cfg: &RemoteConfig,
    agent: &str,
    label: &str,
    expires_days: Option<i64>,
) -> Result<(), String> {
    let mut session = Session::login(cfg).await?;
    let res = async {
        session.ensure_step_up().await?;
        let a = session.resolve_agent(agent).await?;
        let aid = a["id"].as_str().ok_or("missing agent id")?;
        let mut payload = json!({ "label": label });
        if let Some(days) = expires_days {
            if days <= 0 {
                return Err("--expires-days must be positive".into());
            }
            payload["expires_at"] = json!(now_ms() + days * 86_400_000);
        }
        let body = session
            .call_json(
                Method::POST,
                &format!("/agents/{aid}/tokens"),
                Some(&payload),
            )
            .await?;
        if cfg.json {
            return emit_json(&body);
        }
        eprintln!(
            "minted one-time token for agent '{}' (prefix {}); store it safely — it will not be shown again",
            a["slug"].as_str().unwrap_or(aid),
            body["token"]["token_prefix"].as_str().unwrap_or(""),
        );
        println!("{}", body["plaintext_token"].as_str().unwrap_or(""));
        Ok(())
    }
    .await;
    session.logout().await;
    res
}

// ---------------------------------------------------------------------------
// Grants & Policy Rules
// ---------------------------------------------------------------------------

pub fn parse_rule_spec(raw: &str) -> Result<Value, String> {
    let (capability, effect) = raw
        .rsplit_once('=')
        .ok_or_else(|| format!("invalid rule '{raw}'; expected <capability>=allow|ask|deny"))?;
    let capability = capability.trim();
    let effect = effect.trim();
    if capability.is_empty() {
        return Err(format!("empty capability in rule '{raw}'"));
    }
    if !matches!(effect, "allow" | "ask" | "deny") {
        return Err(format!(
            "invalid effect '{effect}' in rule '{raw}'; expected allow, ask, or deny"
        ));
    }
    Ok(json!({ "capability": capability, "effect": effect }))
}

pub async fn grant_list(cfg: &RemoteConfig) -> Result<(), String> {
    let session = Session::login(cfg).await?;
    let res = async {
        let body = session.call_json(Method::GET, "/grants", None).await?;
        if cfg.json {
            return emit_json(&body);
        }
        for g in body["grants"].as_array().into_iter().flatten() {
            println!(
                "{:<20} -> {:<28} unknown={:<4} rules={:<2} {}{} {}",
                g["agent_slug"].as_str().unwrap_or(""),
                format!(
                    "{}/{}",
                    g["vault_slug"].as_str().unwrap_or(""),
                    g["service_slug"].as_str().unwrap_or("")
                ),
                g["unknown_tool_action"].as_str().unwrap_or("deny"),
                g["rules"].as_array().map_or(0, Vec::len),
                if g["revoked_at"].is_null() {
                    "active"
                } else {
                    "revoked"
                },
                match g["unreviewed_tool_count"].as_u64() {
                    Some(count) if count > 0 => format!(" uncovered={count}"),
                    _ => String::new(),
                },
                g["mcp_endpoint_path"].as_str().unwrap_or(""),
            );
        }
        Ok(())
    }
    .await;
    session.logout().await;
    res
}

async fn find_grant(session: &Session, aid: &str, sid: &str) -> Result<Option<Value>, String> {
    let listed = session
        .call_json(
            Method::GET,
            &format!("/grants?agent_id={aid}&service_id={sid}"),
            None,
        )
        .await?;
    Ok(listed["grants"]
        .as_array()
        .and_then(|grants| grants.first())
        .cloned())
}

/// Creates the Grant, or replaces the settings and Policy Rules of `existing` in one request
/// that fails with `409` if its rules changed since they were read. A revoked Grant is
/// restored only after its new policy is saved, so a failure never revives the old one.
async fn save_grant(
    session: &Session,
    existing: Option<&Value>,
    (aid, sid): (&str, &str),
    unknown_tool_action: Option<&str>,
    rules: &[Value],
) -> Result<Value, String> {
    let Some(grant) = existing else {
        return session
            .call_json(
                Method::POST,
                "/grants",
                Some(&json!({
                    "agent_id": aid,
                    "service_id": sid,
                    "unknown_tool_action": unknown_tool_action,
                    "rules": rules,
                })),
            )
            .await;
    };
    let gid = grant["id"].as_str().ok_or("missing grant id")?;
    let expected: Vec<&Value> = grant["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|rule| &rule["id"])
        .collect();
    let mut body = json!({ "rules": rules, "expected_rule_ids": expected });
    if let Some(action) = unknown_tool_action {
        body["unknown_tool_action"] = json!(action);
    }
    let saved = session
        .call_json(Method::PUT, &format!("/grants/{gid}/rules"), Some(&body))
        .await?;
    if saved["grant"]["revoked_at"].is_null() {
        return Ok(saved);
    }
    session
        .call_json(
            Method::PATCH,
            &format!("/grants/{gid}"),
            Some(&json!({ "revoked": false })),
        )
        .await
}

pub struct GrantSetArgs {
    pub agent: String,
    pub vault: String,
    pub service: String,
    pub unknown: Option<String>,
    pub preset: Option<GrantPreset>,
    pub new_only: bool,
    pub sync: bool,
    pub dry_run: bool,
    pub rules: Vec<String>,
}

pub async fn grant_set(cfg: &RemoteConfig, args: &GrantSetArgs) -> Result<(), String> {
    let overrides: Vec<Value> = args
        .rules
        .iter()
        .map(|spec| parse_rule_spec(spec))
        .collect::<Result<_, _>>()?;
    if args
        .unknown
        .as_deref()
        .is_some_and(|action| !matches!(action, "deny" | "ask"))
    {
        return Err("--unknown must be deny or ask".into());
    }
    let mut session = Session::login(cfg).await?;
    let res = async {
        let a = session.resolve_agent(&args.agent).await?;
        let aid = a["id"].as_str().ok_or("missing agent id")?;
        let v = session.resolve_vault(&args.vault).await?;
        let vid = v["id"].as_str().ok_or("missing vault id")?;
        let mut s = session.resolve_service(vid, &args.service).await?;
        let sid = s["id"].as_str().ok_or("missing service id")?.to_owned();
        let sid = sid.as_str();

        let existing = find_grant(&session, aid, sid).await?;
        let revoked = existing
            .as_ref()
            .is_some_and(|grant| !grant["revoked_at"].is_null());
        if args.new_only {
            if existing.is_none() {
                return Err("--new-only extends an existing Grant, but there is none".into());
            }
            if revoked {
                return Err(
                    "this Grant is revoked; restore it in the web UI, or run without --new-only \
                     to replace its rules and restore it"
                        .into(),
                );
            }
        }
        if args.sync {
            let synced = session
                .call_json(Method::POST, &format!("/services/{sid}/tools/sync"), None)
                .await?;
            s = synced["service"].clone();
        }
        let preset = args.preset.map(GrantPreset::as_str);
        let catalog = if preset.is_some()
            || (args.dry_run && s["service_kind"].as_str() == Some("mcp_remote"))
        {
            let mut query = vec![];
            query.extend(preset.map(|preset| format!("preset={preset}")));
            if let Some(grant) = &existing {
                let gid = grant["id"].as_str().ok_or("missing grant id")?;
                query.push(format!("grant_id={gid}"));
            }
            session
                .call_json(
                    Method::GET,
                    &format!("/services/{sid}/presets?{}", query.join("&")),
                    None,
                )
                .await?
        } else {
            json!({ "tools": s["discovered_tools"] })
        };
        if preset.is_some()
            && s["service_kind"].as_str() == Some("mcp_remote")
            && catalog["tools"].as_array().is_none_or(Vec::is_empty)
        {
            return Err("this Service has no cached tools; sync tools first (add --sync)".into());
        }
        let mut plan = grant_plan::plan(&PlanInput {
            preset,
            new_only: args.new_only,
            catalog: &catalog,
            existing: existing.as_ref(),
            overrides: &overrides,
            unknown: args.unknown.as_deref(),
        })?;
        if preset.is_some()
            && s["service_kind"].as_str() == Some("mcp_remote")
            && catalog["has_annotations"] == false
        {
            plan.warnings.push(
                "no MCP annotations are cached, so tools are classified by name alone; run with \
                 --sync to refresh"
                    .into(),
            );
        }
        if revoked && !args.dry_run {
            plan.warnings
                .push("this Grant was revoked; saving restores it".into());
        }
        if args.dry_run {
            if cfg.json {
                return emit_json(&plan.to_json());
            }
            println!(
                "{}",
                plan.render(&format!(
                    "{} -> {}/{}",
                    args.agent, args.vault, args.service
                ))
            );
            return Ok(());
        }
        for warning in &plan.warnings {
            eprintln!("warning: {warning}");
        }
        for rule in &plan.removed {
            eprintln!("replacing existing rule: {rule}");
        }
        session.ensure_step_up().await?;
        let body = save_grant(
            &session,
            existing.as_ref(),
            (aid, sid),
            plan.unknown.as_deref(),
            &plan.rules,
        )
        .await?;
        if cfg.json {
            return emit_json(&body);
        }
        let g = &body["grant"];
        println!(
            "grant set: {} -> {}/{} ({} rule(s), endpoint={})",
            g["agent_slug"].as_str().unwrap_or(""),
            g["vault_slug"].as_str().unwrap_or(""),
            g["service_slug"].as_str().unwrap_or(""),
            g["rules"].as_array().map_or(0, Vec::len),
            g["mcp_endpoint_path"].as_str().unwrap_or(""),
        );
        Ok(())
    }
    .await;
    session.logout().await;
    res
}

pub async fn grant_revoke(
    cfg: &RemoteConfig,
    agent: &str,
    vault: &str,
    service: &str,
) -> Result<(), String> {
    let mut session = Session::login(cfg).await?;
    let res = async {
        session.ensure_step_up().await?;
        let a = session.resolve_agent(agent).await?;
        let aid = a["id"].as_str().ok_or("missing agent id")?;
        let v = session.resolve_vault(vault).await?;
        let vid = v["id"].as_str().ok_or("missing vault id")?;
        let s = session.resolve_service(vid, service).await?;
        let sid = s["id"].as_str().ok_or("missing service id")?;
        let existing = find_grant(&session, aid, sid).await?;
        let gid = existing
            .as_ref()
            .and_then(|g| g["id"].as_str())
            .ok_or("grant not found")?;
        let body = session
            .call_json(
                Method::PATCH,
                &format!("/grants/{gid}"),
                Some(&json!({ "revoked": true })),
            )
            .await?;
        if cfg.json {
            return emit_json(&body);
        }
        println!("revoked grant {gid}");
        Ok(())
    }
    .await;
    session.logout().await;
    res
}

// ---------------------------------------------------------------------------
// Bundles
// ---------------------------------------------------------------------------

pub async fn bundle_list(cfg: &RemoteConfig) -> Result<(), String> {
    let session = Session::login(cfg).await?;
    let res = async {
        let body = session.call_json(Method::GET, "/bundles", None).await?;
        if cfg.json {
            return emit_json(&body);
        }
        for b in body["bundles"].as_array().into_iter().flatten() {
            println!(
                "{:<24} services={:<2} {}",
                b["slug"].as_str().unwrap_or(""),
                b["services"].as_array().map_or(0, Vec::len),
                b["mcp_endpoint_path"].as_str().unwrap_or(""),
            );
        }
        Ok(())
    }
    .await;
    session.logout().await;
    res
}

pub fn parse_bundle_entry(raw: &str) -> Result<(String, String, String), String> {
    let (target, prefix) = raw.rsplit_once('=').ok_or_else(|| {
        format!("invalid bundle entry '{raw}'; expected <vault>/<service>=<tool_prefix>")
    })?;
    let (vault, service) = target.split_once('/').ok_or_else(|| {
        format!("invalid bundle entry '{raw}'; expected <vault>/<service>=<tool_prefix>")
    })?;
    let (vault, service, prefix) = (vault.trim(), service.trim(), prefix.trim());
    if vault.is_empty() || service.is_empty() || prefix.is_empty() {
        return Err(format!(
            "invalid bundle entry '{raw}'; vault, service, and prefix must be non-empty"
        ));
    }
    Ok((vault.to_owned(), service.to_owned(), prefix.to_owned()))
}

pub async fn bundle_create(
    cfg: &RemoteConfig,
    slug: &str,
    display_name: &str,
    description: &str,
    entries: &[String],
) -> Result<(), String> {
    let parsed: Vec<(String, String, String)> = entries
        .iter()
        .map(|e| parse_bundle_entry(e))
        .collect::<Result<_, _>>()?;
    if parsed.is_empty() {
        return Err("at least one --entry <vault>/<service>=<prefix> is required".into());
    }
    let mut session = Session::login(cfg).await?;
    let res = async {
        session.ensure_step_up().await?;
        let mut services = Vec::with_capacity(parsed.len());
        for (vault, service, prefix) in &parsed {
            let v = session.resolve_vault(vault).await?;
            let vid = v["id"].as_str().ok_or("missing vault id")?;
            let s = session.resolve_service(vid, service).await?;
            let sid = s["id"].as_str().ok_or("missing service id")?;
            services.push(json!({ "service_id": sid, "tool_prefix": prefix }));
        }
        let body = session
            .call_json(
                Method::POST,
                "/bundles",
                Some(&json!({
                    "slug": slug,
                    "display_name": display_name,
                    "description": description,
                    "services": services,
                })),
            )
            .await?;
        if cfg.json {
            return emit_json(&body);
        }
        let b = &body["bundle"];
        println!(
            "created bundle {} endpoint={}",
            b["slug"].as_str().unwrap_or(""),
            b["mcp_endpoint_path"].as_str().unwrap_or(""),
        );
        Ok(())
    }
    .await;
    session.logout().await;
    res
}

// ---------------------------------------------------------------------------
// Declarative idempotent apply (`mast apply -f manifest.json`)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct Manifest {
    #[serde(default)]
    vaults: Vec<ManifestVault>,
    #[serde(default)]
    services: Vec<ManifestService>,
    #[serde(default)]
    agents: Vec<ManifestAgent>,
    #[serde(default)]
    grants: Vec<ManifestGrant>,
    #[serde(default)]
    bundles: Vec<ManifestBundle>,
}

#[derive(Debug, Deserialize)]
struct ManifestVault {
    slug: String,
    display_name: String,
    #[serde(default = "default_auto_unlock")]
    lock_policy: String,
    #[serde(default = "default_deny")]
    unmatched_host_policy: String,
    auto_lock_seconds: Option<i64>,
    master_password_env: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ManifestService {
    vault: String,
    slug: String,
    display_name: String,
    service_kind: String,
    auth_mode: String,
    upstream_url: Option<String>,
    mcp_transport: Option<String>,
    #[serde(default = "default_keys_only")]
    audit_redaction_mode: String,
    secret_env: Option<String>,
    header_name: Option<String>,
    header_prefix: Option<String>,
    cookie_name: Option<String>,
    cookie_value_env: Option<String>,
    placeholder: Option<String>,
    path_prefix: Option<String>,
    #[serde(default)]
    allowed_hosts: Vec<String>,
    #[serde(default)]
    allowed_cidrs: Vec<String>,
    oauth_client_id_env: Option<String>,
    oauth_client_secret_env: Option<String>,
    #[serde(default)]
    oauth_scopes: Vec<String>,
    oauth_authorize_url: Option<String>,
    oauth_token_url: Option<String>,
    oauth_issuer: Option<String>,
    oauth_token_auth_method: Option<String>,
    login_username: Option<String>,
    login_password_env: Option<String>,
    #[serde(default)]
    allow_break_glass: bool,
    #[serde(default)]
    generate_ssh_ca: bool,
}

#[derive(Debug, Deserialize)]
struct ManifestAgent {
    slug: String,
    display_name: String,
    #[serde(default)]
    description: String,
}

#[derive(Debug, Deserialize)]
struct ManifestGrant {
    agent: String,
    vault: String,
    service: String,
    #[serde(default = "default_deny")]
    unknown_tool_action: String,
    #[serde(default)]
    rules: Vec<ManifestRule>,
}

#[derive(Debug, Deserialize)]
struct ManifestRule {
    capability: String,
    effect: String,
    #[serde(default)]
    constraints: Option<Map<String, Value>>,
    priority: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct ManifestBundle {
    slug: String,
    display_name: String,
    #[serde(default)]
    description: String,
    services: Vec<ManifestBundleEntry>,
}

#[derive(Debug, Deserialize)]
struct ManifestBundleEntry {
    vault: String,
    service: String,
    tool_prefix: String,
}

fn default_auto_unlock() -> String {
    "auto_unlock".into()
}
fn default_deny() -> String {
    "deny".into()
}
fn default_keys_only() -> String {
    "keys_only".into()
}

fn manifest_service_to_add_args(ms: &ManifestService) -> ServiceAddArgs {
    ServiceAddArgs {
        vault: ms.vault.clone(),
        slug: ms.slug.clone(),
        display_name: ms.display_name.clone(),
        service_kind: ms.service_kind.clone(),
        auth_mode: ms.auth_mode.clone(),
        upstream_url: ms.upstream_url.clone(),
        mcp_transport: ms.mcp_transport.clone(),
        audit_redaction_mode: ms.audit_redaction_mode.clone(),
        secret_env: ms.secret_env.clone(),
        header_name: ms.header_name.clone(),
        header_prefix: ms.header_prefix.clone(),
        cookie_name: ms.cookie_name.clone(),
        cookie_value_env: ms.cookie_value_env.clone(),
        placeholder: ms.placeholder.clone(),
        path_prefix: ms.path_prefix.clone(),
        allowed_hosts: ms.allowed_hosts.clone(),
        allowed_cidrs: ms.allowed_cidrs.clone(),
        oauth_client_id_env: ms.oauth_client_id_env.clone(),
        oauth_client_secret_env: ms.oauth_client_secret_env.clone(),
        oauth_scopes: ms.oauth_scopes.clone(),
        oauth_authorize_url: ms.oauth_authorize_url.clone(),
        oauth_token_url: ms.oauth_token_url.clone(),
        oauth_issuer: ms.oauth_issuer.clone(),
        oauth_token_auth_method: ms.oauth_token_auth_method.clone(),
        login_username: ms.login_username.clone(),
        login_password_env: ms.login_password_env.clone(),
        allow_break_glass: ms.allow_break_glass,
        generate_ssh_ca: ms.generate_ssh_ca,
    }
}

pub async fn apply(cfg: &RemoteConfig, file: &Path) -> Result<(), String> {
    let raw = if file == Path::new("-") {
        use std::io::Read;
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed reading manifest from stdin: {e}"))?;
        buf
    } else {
        std::fs::read_to_string(file)
            .map_err(|e| format!("could not read manifest {}: {e}", file.display()))?
    };
    let manifest: Manifest = serde_json::from_str(&raw).map_err(|e| {
        format!(
            "invalid manifest JSON at line {} column {}",
            e.line(),
            e.column()
        )
    })?;

    let mut session = Session::login(cfg).await?;
    let res = async {
        session.ensure_step_up().await?;

        let mut summary = json!({
            "vaults_created": 0,
            "vaults_updated": 0,
            "services_created": 0,
            "services_updated": 0,
            "services_existing": 0,
            "agents_created": 0,
            "grants_upserted": 0,
            "bundles_upserted": 0,
            "oauth_pending": [],
        });

        // 1. Vaults
        let existing_vaults = session.call_json(Method::GET, "/vaults", None).await?;
        for mv in &manifest.vaults {
            if let Some(found) = existing_vaults["vaults"]
                .as_array()
                .and_then(|arr| arr.iter().find(|v| v["slug"] == mv.slug))
            {
                let vid = found["id"].as_str().ok_or("missing vault id")?;
                let needs_patch = found["display_name"] != mv.display_name
                    || found["unmatched_host_policy"] != mv.unmatched_host_policy;
                if needs_patch {
                    session
                        .call_json(
                            Method::PATCH,
                            &format!("/vaults/{vid}"),
                            Some(&json!({
                                "display_name": mv.display_name,
                                "unmatched_host_policy": mv.unmatched_host_policy,
                            })),
                        )
                        .await?;
                    summary["vaults_updated"] =
                        json!(summary["vaults_updated"].as_i64().unwrap_or(0) + 1);
                }
            } else {
                let mut payload = json!({
                    "slug": mv.slug,
                    "display_name": mv.display_name,
                    "lock_policy": mv.lock_policy,
                    "unmatched_host_policy": mv.unmatched_host_policy,
                });
                if let Some(secs) = mv.auto_lock_seconds {
                    payload["auto_lock_seconds"] = json!(secs);
                }
                if let Some(env_name) = &mv.master_password_env {
                    let pw = read_secret_env(env_name)?;
                    payload["master_password"] = json!(pw.expose_secret());
                }
                session
                    .call_json(Method::POST, "/vaults", Some(&payload))
                    .await?;
                summary["vaults_created"] =
                    json!(summary["vaults_created"].as_i64().unwrap_or(0) + 1);
            }
        }

        // 2. Services
        for ms in &manifest.services {
            let v = session.resolve_vault(&ms.vault).await?;
            let vid = v["id"].as_str().ok_or("missing vault id")?;
            let listed = session
                .call_json(Method::GET, &format!("/vaults/{vid}/services"), None)
                .await?;
            let existing = listed["services"]
                .as_array()
                .and_then(|arr| arr.iter().find(|s| s["slug"] == ms.slug));
            if let Some(svc) = existing {
                let sid = svc["id"].as_str().ok_or("missing service id")?;
                let mut patch = Map::new();
                if ms.service_kind == "http_upstream" {
                    let mut proxy_patch = Map::new();
                    if !ms.allowed_hosts.is_empty() {
                        let current_hosts: Vec<String> = svc["allowed_hosts"]
                            .as_array()
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str().map(str::to_owned))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let desired_hosts: Vec<String> = ms
                            .allowed_hosts
                            .iter()
                            .map(|h| h.trim().to_ascii_lowercase())
                            .collect();
                        if current_hosts != desired_hosts {
                            proxy_patch.insert("allowed_hosts".into(), json!(ms.allowed_hosts));
                        }
                    }
                    if let Some(prefix) = &ms.path_prefix
                        && svc["path_prefix"].as_str() != Some(prefix.as_str())
                    {
                        proxy_patch.insert("path_prefix".into(), json!(prefix));
                    }
                    if !proxy_patch.is_empty() {
                        patch.insert("proxy_config".into(), Value::Object(proxy_patch));
                    }
                }
                if svc["auth_mode"] == "oauth21"
                    && !svc["has_credential"].as_bool().unwrap_or(false)
                    && ms.oauth_client_id_env.is_some()
                {
                    let oauth_args = manifest_service_to_add_args(ms);
                    if let Some(oauth_client) = build_oauth_client_payload(&oauth_args)? {
                        patch.insert("oauth_client".into(), oauth_client);
                    }
                }
                if !patch.is_empty() {
                    session
                        .call_json(
                            Method::PATCH,
                            &format!("/services/{sid}"),
                            Some(&Value::Object(patch)),
                        )
                        .await?;
                    summary["services_updated"] =
                        json!(summary["services_updated"].as_i64().unwrap_or(0) + 1);
                }
                summary["services_existing"] =
                    json!(summary["services_existing"].as_i64().unwrap_or(0) + 1);
                if svc["auth_mode"] == "oauth21" && !svc["has_credential"].as_bool().unwrap_or(false)
                {
                    summary["oauth_pending"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!(format!("{}/{}", ms.vault, ms.slug)));
                }
            } else {
                let add_args = manifest_service_to_add_args(ms);
                let payload = build_service_payload(&add_args)?;
                let created = session
                    .call_json(
                        Method::POST,
                        &format!("/vaults/{vid}/services"),
                        Some(&payload),
                    )
                    .await?;
                summary["services_created"] =
                    json!(summary["services_created"].as_i64().unwrap_or(0) + 1);
                if created["service"]["auth_mode"] == "oauth21"
                    && !created["service"]["has_credential"]
                        .as_bool()
                        .unwrap_or(false)
                {
                    summary["oauth_pending"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!(format!("{}/{}", ms.vault, ms.slug)));
                }
            }
        }

        // 3. Agents
        let existing_agents = session.call_json(Method::GET, "/agents", None).await?;
        for ma in &manifest.agents {
            let exists = existing_agents["agents"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|a| a["slug"] == ma.slug));
            if !exists {
                session
                    .call_json(
                        Method::POST,
                        "/agents",
                        Some(&json!({
                            "slug": ma.slug,
                            "display_name": ma.display_name,
                            "description": ma.description,
                        })),
                    )
                    .await?;
                summary["agents_created"] =
                    json!(summary["agents_created"].as_i64().unwrap_or(0) + 1);
            }
        }

        // 4. Grants
        for mg in &manifest.grants {
            let a = session.resolve_agent(&mg.agent).await?;
            let aid = a["id"].as_str().ok_or("missing agent id")?;
            let v = session.resolve_vault(&mg.vault).await?;
            let vid = v["id"].as_str().ok_or("missing vault id")?;
            let s = session.resolve_service(vid, &mg.service).await?;
            let sid = s["id"].as_str().ok_or("missing service id")?;
            let rules: Vec<Value> = mg
                .rules
                .iter()
                .map(|r| {
                    let mut obj = json!({
                        "capability": r.capability,
                        "effect": r.effect,
                    });
                    if let Some(c) = &r.constraints {
                        obj["constraints"] = Value::Object(c.clone());
                    }
                    if let Some(p) = r.priority {
                        obj["priority"] = json!(p);
                    }
                    obj
                })
                .collect();
            let existing = find_grant(&session, aid, sid).await?;
            save_grant(
                &session,
                existing.as_ref(),
                (aid, sid),
                Some(&mg.unknown_tool_action),
                &rules,
            )
            .await?;
            summary["grants_upserted"] =
                json!(summary["grants_upserted"].as_i64().unwrap_or(0) + 1);
        }

        // 5. Bundles
        let existing_bundles = session.call_json(Method::GET, "/bundles", None).await?;
        for mb in &manifest.bundles {
            let mut entries = Vec::with_capacity(mb.services.len());
            for entry in &mb.services {
                let v = session.resolve_vault(&entry.vault).await?;
                let vid = v["id"].as_str().ok_or("missing vault id")?;
                let s = session.resolve_service(vid, &entry.service).await?;
                let sid = s["id"].as_str().ok_or("missing service id")?;
                entries.push(json!({ "service_id": sid, "tool_prefix": entry.tool_prefix }));
            }
            if let Some(found) = existing_bundles["bundles"]
                .as_array()
                .and_then(|arr| arr.iter().find(|b| b["slug"] == mb.slug))
            {
                let bid = found["id"].as_str().ok_or("missing bundle id")?;
                session
                    .call_json(
                        Method::PATCH,
                        &format!("/bundles/{bid}"),
                        Some(&json!({
                            "display_name": mb.display_name,
                            "description": mb.description,
                            "services": entries,
                        })),
                    )
                    .await?;
            } else {
                session
                    .call_json(
                        Method::POST,
                        "/bundles",
                        Some(&json!({
                            "slug": mb.slug,
                            "display_name": mb.display_name,
                            "description": mb.description,
                            "services": entries,
                        })),
                    )
                    .await?;
            }
            summary["bundles_upserted"] =
                json!(summary["bundles_upserted"].as_i64().unwrap_or(0) + 1);
        }

        if cfg.json {
            return emit_json(&summary);
        }
        println!(
            "applied manifest: vaults (+{} ~{}), services (+{} ={}), agents (+{}), grants ({}), bundles ({})",
            summary["vaults_created"],
            summary["vaults_updated"],
            summary["services_created"],
            summary["services_existing"],
            summary["agents_created"],
            summary["grants_upserted"],
            summary["bundles_upserted"],
        );
        let pending = summary["oauth_pending"].as_array().cloned().unwrap_or_default();
        if !pending.is_empty() {
            println!("OAuth 2.1 enrollment still needed:");
            for item in pending {
                if let Some(pair) = item.as_str() {
                    let (v, s) = pair.split_once('/').unwrap_or(("", pair));
                    println!("  mast service oauth-start --vault {v} {s}");
                }
            }
        }
        Ok(())
    }
    .await;
    session.logout().await;
    res
}
