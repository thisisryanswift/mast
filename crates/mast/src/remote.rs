//! Commands that act on a running MAST instance through its management API.
//!
//! Designed to be both human-friendly and agent-friendly (`--json`), while keeping
//! secret values strictly in environment variables (never CLI arguments or stdout logs).

use std::path::Path;
use std::time::Duration;

use mast_core::{SecretString, now_ms};
use mast_policy::GrantPreset;
use reqwest::Method;
use reqwest::header::{COOKIE, HeaderValue, SET_COOKIE};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::grant_plan::{self, PlanInput};
use crate::read_secret_env;
use crate::server_url::ServerUrl;
use crate::session_store::{LoginMethod, SessionStore};
use crate::terminal::{printable, prompt_mfa_code, read_mfa_code, read_password};

#[derive(Clone, Debug)]
pub struct RemoteConfig {
    pub url: ServerUrl,
    /// The User to act as. A session of another User is never used.
    pub username: Option<String>,
    pub password_env: String,
    pub totp_code_env: String,
    /// Ignore cached sessions and sign in for this command only.
    pub fresh_login: bool,
    pub json: bool,
}

/// Overrides the session cache: a session token, or a `mast_session=<token>` cookie.
pub(crate) const SESSION_ENV: &str = "MAST_SESSION_COOKIE";
/// The server `MAST_SESSION_COOKIE` belongs to. It is never sent anywhere else.
pub(crate) const SESSION_URL_ENV: &str = "MAST_SESSION_URL";
const COOKIE_PREFIX: &str = "mast_session=";
/// A step-up this close to its end may not survive the next request.
const STEP_UP_MARGIN_MS: i64 = 5_000;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// For requests that only check credentials.
pub(crate) const AUTH_TIMEOUT: Duration = Duration::from_secs(30);
/// Ending a session is best effort and must not hold up the command.
const REVOKE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_SERVER_TEXT: usize = 500;

/// A session the server just created.
pub(crate) struct NewSession {
    pub token: SecretString,
    pub expires_at: i64,
}

/// Where a [`Session`] comes from, and so who ends it and how its step-up is renewed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Origin {
    /// Signed in for this command only.
    Ephemeral,
    /// From the session cache.
    Cached {
        method: LoginMethod,
        expires_at: i64,
    },
    /// From `MAST_SESSION_COOKIE`.
    Environment,
}

/// The User behind a session, as `GET /auth/me` describes them. A response without all of this
/// does not identify anyone.
#[derive(Deserialize)]
pub(crate) struct Identity {
    pub user: IdentifiedUser,
    mfa: MfaState,
    pub step_up_valid_until: Option<i64>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct IdentifiedUser {
    pub id: String,
    pub username: String,
    pub role: Role,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Role {
    Admin,
    Member,
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Admin => "admin",
            Self::Member => "member",
        })
    }
}

#[derive(Deserialize)]
struct MfaState {
    totp_enabled: bool,
    require_strong_auth: bool,
}

impl IdentifiedUser {
    pub fn is_valid(&self) -> bool {
        [&self.id, &self.username]
            .iter()
            .all(|text| !text.trim().is_empty() && !text.chars().any(mast_policy::is_unprintable))
    }

    pub fn is_named(&self, username: &str) -> bool {
        self.username.eq_ignore_ascii_case(username)
    }
}

pub(crate) struct Session {
    client: reqwest::Client,
    base: ServerUrl,
    token: SecretString,
    origin: Origin,
    /// `None` for an ephemeral session, which is freshly stepped up.
    identity: Option<Identity>,
    password: Option<SecretString>,
    password_env: String,
    totp_code_env: String,
}

pub(crate) struct CallError {
    /// `None` if the server did not answer.
    pub status: Option<u16>,
    code: String,
    /// Safe to print.
    message: String,
}

/// What became of looking for a session to reuse.
pub(crate) enum Resumed {
    Active(Box<Session>),
    /// There is none, and possibly a reason worth telling.
    Missing(Option<String>),
}

pub(crate) fn http_client(base: &ServerUrl) -> Result<reqwest::Client, String> {
    mast_crypto::install_pq_crypto_provider().map_err(|e| e.to_string())?;
    let mut builder = reqwest::Client::builder()
        .use_rustls_tls()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT);
    if !base.is_https() {
        // Plain HTTP is only for this machine, so a proxy must not see it.
        builder = builder.no_proxy();
    }
    builder.build().map_err(|e| e.to_string())
}

/// `timeout` covers the whole exchange, including reading the response body.
pub(crate) async fn post_anonymous<B: Serialize>(
    client: &reqwest::Client,
    base: &ServerUrl,
    path: &str,
    body: &B,
    timeout: Duration,
) -> Result<reqwest::Response, String> {
    client
        .post(format!("{base}/api/v1{path}"))
        .header("X-MAST-CSRF", "1")
        .timeout(timeout)
        .json(body)
        .send()
        .await
        .map_err(|e| format!("could not reach {base}: {}", e.without_url()))
}

/// The session a response's `Set-Cookie` header signs the client in with, if any.
pub(crate) fn new_session(
    response: &reqwest::Response,
    base: &ServerUrl,
) -> Result<Option<NewSession>, String> {
    let Some(header) = response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(COOKIE_PREFIX))
    else {
        return Ok(None);
    };
    let mut parts = header.split(';').map(str::trim);
    let token = parts
        .next()
        .and_then(|cookie| cookie.strip_prefix(COOKIE_PREFIX))
        .unwrap_or_default();
    let (mut secure, mut max_age) = (false, None);
    for attribute in parts {
        let (name, value) = attribute.split_once('=').unwrap_or((attribute, ""));
        if name.eq_ignore_ascii_case("Secure") {
            secure = true;
        } else if name.eq_ignore_ascii_case("Max-Age") {
            max_age = value.trim().parse::<i64>().ok();
        }
    }
    if secure && !base.is_https() {
        return Err(
            "this server only allows its sessions over https://; use its https:// address".into(),
        );
    }
    match max_age {
        Some(seconds) if is_session_token(token) => Ok(Some(NewSession {
            token: SecretString::new(token),
            expires_at: now_ms().saturating_add(seconds.saturating_mul(1000)),
        })),
        _ => Err("the server sent an invalid session cookie".into()),
    }
}

fn is_session_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// An environment variable that selects whom to act as. Present but unusable is an error, never
/// the same as absent.
fn selecting_env(name: &str) -> Result<Option<Zeroizing<String>>, String> {
    match std::env::var(name).map(Zeroizing::new) {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is not valid text")),
        Ok(value) if value.trim().is_empty() => Err(format!(
            "{name} is set but blank; unset it or give it a value"
        )),
        Ok(value) => Ok(Some(value)),
    }
}

/// The session token in `MAST_SESSION_COOKIE`, if it is set and belongs to `base`.
fn environment_token(base: &ServerUrl) -> Result<Option<SecretString>, String> {
    let Some(raw) = selecting_env(SESSION_ENV)? else {
        return Ok(None);
    };
    let raw = raw.trim();
    let token = raw.strip_prefix(COOKIE_PREFIX).unwrap_or(raw);
    if !is_session_token(token) {
        return Err(format!("{SESSION_ENV} does not hold a MAST session token"));
    }
    let owner = selecting_env(SESSION_URL_ENV)?.ok_or_else(|| {
        format!("{SESSION_ENV} also needs {SESSION_URL_ENV}, the URL of the server it is for")
    })?;
    let owner = ServerUrl::parse(&owner).map_err(|e| format!("{SESSION_URL_ENV}: {e}"))?;
    if owner != *base {
        return Err(format!(
            "{SESSION_ENV} is for {owner} (from {SESSION_URL_ENV}), not for {base}"
        ));
    }
    Ok(Some(SecretString::new(token)))
}

/// Server text that may be shown: without secrets, control characters or excessive length.
fn server_text(raw: &str, secrets: &[&str]) -> String {
    if secrets.iter().any(|s| !s.is_empty() && raw.contains(s)) {
        return "(the server's message repeated a secret and is not shown)".into();
    }
    let short: String = raw.chars().take(MAX_SERVER_TEXT).collect();
    mast_policy::printable_name(&short)
}

/// The secret values in a request body, which an error response might repeat.
fn secret_fields<'a>(body: &'a Value, found: &mut Vec<&'a str>) {
    const NAMES: [&str; 8] = [
        "password",
        "master_password",
        "code",
        "value",
        "cookie_value",
        "client_id",
        "client_secret",
        "pasted_redirect_url",
    ];
    match body {
        Value::Object(fields) => {
            for (name, value) in fields {
                match value {
                    Value::String(text) if NAMES.contains(&name.as_str()) => found.push(text),
                    nested => secret_fields(nested, found),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| secret_fields(item, found)),
        _ => {}
    }
}

/// What to say about failures whose cause is known, instead of trusting the server's words.
fn local_message(path: &str, status: u16, code: &str) -> Option<&'static str> {
    Some(match (status, code) {
        (_, "step_up_required") => "a recent step-up is required",
        (401, _) => "not signed in",
        _ if !path.starts_with("/auth/") => return None,
        (403, _) => "not accepted",
        (429, _) => "too many attempts; wait a minute and try again",
        _ => "the request failed",
    })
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

/// Signs in with a password and, if the account has one, a TOTP or recovery code.
pub(crate) async fn password_login(
    client: &reqwest::Client,
    base: &ServerUrl,
    username: &str,
    password: &SecretString,
    totp_code_env: &str,
) -> Result<NewSession, String> {
    #[derive(Serialize)]
    struct Credentials<'a> {
        username: &'a str,
        password: &'a str,
    }
    #[derive(Serialize)]
    struct Answer<'a> {
        challenge_id: &'a str,
        code: &'a str,
    }

    let credentials = Credentials {
        username,
        password: password.expose_secret(),
    };
    let response = post_anonymous(client, base, "/auth/login", &credentials, AUTH_TIMEOUT).await?;
    if !response.status().is_success() {
        return Err(format!("login failed: HTTP {}", response.status().as_u16()));
    }
    if let Some(session) = new_session(&response, base)? {
        return Ok(session);
    }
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
            "this account needs a Passkey as its second factor; run `mast login --browser` to \
             sign in through your browser"
                .into(),
        );
    }
    let (mut code, mut from_env) = read_mfa_code(
        totp_code_env,
        "MAST 2FA code (6-digit TOTP or recovery code): ",
    )?;
    loop {
        let answer = Answer {
            challenge_id,
            code: code.expose_secret(),
        };
        let response =
            post_anonymous(client, base, "/auth/mfa/verify", &answer, AUTH_TIMEOUT).await?;
        if response.status().is_success() {
            return new_session(&response, base)?
                .ok_or_else(|| "2FA verify response did not set a session cookie".into());
        }
        let status = response.status().as_u16();
        let parsed: Value = response.json().await.unwrap_or(Value::Null);
        if from_env
            && status == 401
            && let Ok(fresh) = prompt_mfa_code(
                "2FA code from env was rejected; enter a fresh 6-digit TOTP or recovery code: ",
            )
        {
            code = fresh;
            from_env = false;
            continue;
        }
        return Err(mfa_verify_error(status, parsed["error"]["code"].as_str()));
    }
}

impl CallError {
    fn local(message: impl Into<String>) -> Self {
        Self {
            status: None,
            code: String::new(),
            message: message.into(),
        }
    }

    pub(crate) fn message(&self) -> &str {
        &self.message
    }

    fn describe(&self, path: &str) -> String {
        match self.status {
            Some(status) => format!("{path}: HTTP {status} {}", self.message)
                .trim()
                .to_owned(),
            None => self.message.clone(),
        }
    }
}

impl Session {
    pub(crate) fn new(
        client: reqwest::Client,
        token: SecretString,
        origin: Origin,
        cfg: &RemoteConfig,
    ) -> Self {
        Self {
            client,
            base: cfg.url.clone(),
            token,
            origin,
            identity: None,
            password: None,
            password_env: cfg.password_env.clone(),
            totp_code_env: cfg.totp_code_env.clone(),
        }
    }

    /// Reuses the cached session if there is one, and otherwise signs in for this command only.
    async fn open(cfg: &RemoteConfig) -> Result<Self, String> {
        let client = http_client(&cfg.url)?;
        let missing = if cfg.fresh_login {
            None
        } else {
            match Self::resume(&client, cfg).await? {
                Resumed::Active(session) => return Ok(*session),
                Resumed::Missing(reason) => reason,
            }
        };
        let password = read_secret_env(&cfg.password_env);
        let (Some(username), Ok(password)) = (&cfg.username, password) else {
            let reason = missing.unwrap_or_else(|| format!("not logged in to {}", cfg.url));
            return Err(format!(
                "{reason}; run `mast login`, or set MAST_USERNAME and {}",
                cfg.password_env
            ));
        };
        let created =
            password_login(&client, &cfg.url, username, &password, &cfg.totp_code_env).await?;
        let mut session = Self::new(client, created.token, Origin::Ephemeral, cfg);
        session.password = Some(password);
        Ok(session)
    }

    /// Finds a session in `MAST_SESSION_COOKIE` or the cache and checks it with the server.
    /// Never returns one that belongs to a User other than `cfg.username`.
    pub(crate) async fn resume(
        client: &reqwest::Client,
        cfg: &RemoteConfig,
    ) -> Result<Resumed, String> {
        let base = &cfg.url;
        if let Some(token) = environment_token(base)? {
            let mut session = Self::new(client.clone(), token, Origin::Environment, cfg);
            return match session.identify().await {
                Ok(()) => match session.other_user(cfg) {
                    None => Ok(Resumed::Active(Box::new(session))),
                    Some(other) => Err(format!("the session in {SESSION_ENV} {other}")),
                },
                Err(e) if e.status == Some(401) => Err(format!(
                    "the session in {SESSION_ENV} expired or was revoked"
                )),
                Err(e) => Err(e.describe("/auth/me")),
            };
        }
        let Some(store) = SessionStore::locate()? else {
            return Ok(Resumed::Missing(None));
        };
        let Some(cached) = store.get(base)? else {
            return Ok(Resumed::Missing(None));
        };
        let origin = Origin::Cached {
            method: cached.login_method,
            expires_at: cached.expires_at,
        };
        let mut session = Self::new(client.clone(), cached.token.clone(), origin, cfg);
        match session.identify().await {
            Ok(()) => Ok(match session.other_user(cfg) {
                None => Resumed::Active(Box::new(session)),
                Some(other) => {
                    Resumed::Missing(Some(format!("the cached session for {base} {other}")))
                }
            }),
            Err(e) if e.status == Some(401) => {
                store.remove(base, &cached.token)?;
                Ok(Resumed::Missing(Some(format!(
                    "your session for {base} expired or was revoked"
                ))))
            }
            Err(e) => Err(e.describe("/auth/me")),
        }
    }

    /// Asks the server whose session this is.
    pub(crate) async fn identify(&mut self) -> Result<(), CallError> {
        let me = self
            .request::<()>(Method::GET, "/auth/me", None, Some(AUTH_TIMEOUT), &[])
            .await?;
        let identity = serde_json::from_value::<Identity>(me)
            .ok()
            .filter(|me| me.user.is_valid())
            .ok_or_else(|| CallError::local("the server did not say whose session this is"))?;
        self.identity = Some(identity);
        Ok(())
    }

    /// If `cfg` asks for a User and this session is another's, how to say so.
    pub(crate) fn other_user(&self, cfg: &RemoteConfig) -> Option<String> {
        let wanted = cfg.username.as_deref()?;
        match &self.identity {
            Some(me) if me.user.is_named(wanted) => None,
            Some(me) => Some(format!(
                "belongs to another User ({}), not to {}",
                me.user.username,
                printable(wanted)
            )),
            None => Some("belongs to an unknown User".into()),
        }
    }

    pub(crate) fn identity(&self) -> Option<&Identity> {
        self.identity.as_ref()
    }

    pub(crate) fn origin(&self) -> Origin {
        self.origin
    }

    /// How the User can renew this session, or its step-up.
    fn login_hint(&self) -> String {
        let login = match self.origin {
            Origin::Cached {
                method: LoginMethod::Password,
                ..
            } => "run `mast login`",
            Origin::Environment => {
                return format!("unset {SESSION_ENV} and run `mast login --browser`");
            }
            _ => "run `mast login --browser`",
        };
        format!("{login} (server {})", self.base)
    }

    /// The account password, for commands that send it. Asks on the terminal if need be.
    fn account_password(&self) -> Result<SecretString, String> {
        match &self.password {
            Some(password) => Ok(password.clone()),
            None => read_password(&self.password_env),
        }
    }

    async fn ensure_step_up(&mut self) -> Result<(), String> {
        let Some(identity) = &self.identity else {
            return Ok(());
        };
        if identity
            .step_up_valid_until
            .is_some_and(|until| until > now_ms() + STEP_UP_MARGIN_MS)
        {
            return Ok(());
        }
        let (totp_enabled, strong_auth) =
            (identity.mfa.totp_enabled, identity.mfa.require_strong_auth);
        let expired = |why: &str| {
            format!(
                "this command needs a recent step-up{why}; {}",
                self.login_hint()
            )
        };
        let has_password = read_secret_env(&self.password_env).is_ok();
        let by_password = matches!(
            self.origin,
            Origin::Cached {
                method: LoginMethod::Password,
                ..
            }
        );
        #[derive(Serialize)]
        #[serde(rename_all = "snake_case")]
        enum Proof<'a> {
            Code(&'a str),
            Password(&'a str),
        }
        let (path, secret) = if totp_enabled {
            let prompt = "This command needs a step-up. MAST 2FA code (6 digits): ";
            let (code, _) = read_mfa_code(&self.totp_code_env, prompt).map_err(|_| expired(""))?;
            ("/auth/step-up/totp", code)
        } else if strong_auth || !(has_password || by_password) {
            return Err(expired(""));
        } else {
            let password = self.account_password().map_err(|_| expired(""))?;
            ("/auth/step-up/password", password)
        };
        let proof = match totp_enabled {
            true => Proof::Code(secret.expose_secret()),
            false => Proof::Password(secret.expose_secret()),
        };
        let renewed = self
            .request(Method::POST, path, Some(&proof), Some(AUTH_TIMEOUT), &[])
            .await;
        let renewed = match renewed {
            Ok(renewed) => renewed,
            Err(e) if e.status == Some(401) && self.forget_if_ended().await => {
                return Err(self.ended());
            }
            Err(e) => return Err(expired(&format!(" and it failed ({})", e.message))),
        };
        if let Some(identity) = &mut self.identity {
            identity.step_up_valid_until = renewed["step_up_valid_until"].as_i64();
        }
        Ok(())
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, CallError> {
        let mut secrets = Vec::new();
        if let Some(body) = body {
            secret_fields(body, &mut secrets);
        }
        let empty = json!({});
        let body =
            body.or_else(|| (method != Method::GET && method != Method::DELETE).then_some(&empty));
        self.request(method, path, body, None, &secrets).await
    }

    /// `secrets` are values in `body` that must not come back in an error message.
    async fn request<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        timeout: Option<Duration>,
        secrets: &[&str],
    ) -> Result<Value, CallError> {
        let token = self.token.expose_secret();
        let cookie = Zeroizing::new(format!("{COOKIE_PREFIX}{token}"));
        let mut cookie = HeaderValue::from_str(&cookie)
            .map_err(|_| CallError::local("the session token is invalid"))?;
        cookie.set_sensitive(true);
        let mut request = self
            .client
            .request(method.clone(), format!("{}/api/v1{path}", self.base))
            .header(COOKIE, cookie);
        if method != Method::GET {
            request = request.header("X-MAST-CSRF", "1");
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        if let Some(timeout) = timeout {
            request = request.timeout(timeout);
        }
        let unreachable = |e: reqwest::Error| {
            CallError::local(format!(
                "could not reach {}: {}",
                self.base,
                e.without_url()
            ))
        };
        let response = request.send().await.map_err(unreachable)?;
        let status = response.status();
        let text = response.text().await;
        if status.is_success() {
            let text = text.map_err(unreachable)?;
            if status.as_u16() == 204 {
                return Ok(Value::Null);
            }
            return serde_json::from_str(&text)
                .map_err(|_| CallError::local(format!("{} sent an invalid response", self.base)));
        }
        let parsed: Value = serde_json::from_str(&text.unwrap_or_default()).unwrap_or(Value::Null);
        let error = &parsed["error"];
        let code = error["code"].as_str().unwrap_or_default();
        let message = match local_message(path, status.as_u16(), code) {
            Some(message) => message.to_owned(),
            None => {
                let mut secrets = secrets.to_vec();
                secrets.push(token);
                secrets.extend(self.password.as_ref().map(SecretString::expose_secret));
                server_text(error["message"].as_str().unwrap_or(code), &secrets)
            }
        };
        Err(CallError {
            status: Some(status.as_u16()),
            code: code.to_owned(),
            message,
        })
    }

    /// After a `401`: whether the session itself has ended, rather than one request failing. If
    /// so, it is also dropped from the cache, unless a newer one replaced it there.
    async fn forget_if_ended(&self) -> bool {
        let checked = self
            .request::<()>(Method::GET, "/auth/me", None, Some(AUTH_TIMEOUT), &[])
            .await;
        if !matches!(checked, Err(e) if e.status == Some(401)) {
            return false;
        }
        if matches!(self.origin, Origin::Cached { .. })
            && let Ok(Some(store)) = SessionStore::locate()
            && let Err(error) = store.remove(&self.base, &self.token)
        {
            eprintln!("warning: {}", printable(&error));
        }
        true
    }

    fn ended(&self) -> String {
        format!(
            "your session ended before the command was done; {}, then check what was changed \
             before you repeat it",
            self.login_hint()
        )
    }

    async fn call_json(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, String> {
        let error = match self.send(method, path, body).await {
            Ok(value) => return Ok(value),
            Err(error) => error,
        };
        let reused = self.origin != Origin::Ephemeral;
        if error.status == Some(401) && reused && self.forget_if_ended().await {
            return Err(self.ended());
        }
        let message = error.describe(path);
        if error.code == "step_up_required" && reused {
            return Err(format!("{message}; {}", self.login_hint()));
        }
        Err(message)
    }

    /// Ends the session on the server.
    pub(crate) async fn revoke(&self) -> Result<(), CallError> {
        let body = json!({});
        let timeout = Some(REVOKE_TIMEOUT);
        self.request(Method::POST, "/auth/logout", Some(&body), timeout, &[])
            .await?;
        Ok(())
    }

    /// Ends a session that was only for this command. Reused ones stay signed in.
    async fn finish(&self) {
        if self.origin == Origin::Ephemeral {
            let _ = self.revoke().await;
        }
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

// ---------------------------------------------------------------------------
// Vaults
// ---------------------------------------------------------------------------

pub async fn vault_list(cfg: &RemoteConfig) -> Result<(), String> {
    let session = Session::open(cfg).await?;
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
    session.finish().await;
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
    let mut session = Session::open(cfg).await?;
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
    session.finish().await;
    res
}

pub async fn vault_unlock(
    cfg: &RemoteConfig,
    vault: &str,
    master_password_env: Option<&str>,
) -> Result<(), String> {
    let session = Session::open(cfg).await?;
    let res = async {
        let target = session.resolve_vault(vault).await?;
        let id = target["id"].as_str().ok_or("missing vault id")?;
        let payload = if let Some(env_name) = master_password_env {
            let pw = read_secret_env(env_name)?;
            json!({ "master_password": pw.expose_secret() })
        } else if target["lock_policy"] == "ram_locked" {
            json!({ "master_password": session.account_password()?.expose_secret() })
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
    session.finish().await;
    res
}

/// Locks one Vault (by ID or slug) or, with `vault = None`, triggers Panic Lock.
pub async fn lock(cfg: &RemoteConfig, vault: Option<&str>) -> Result<(), String> {
    let session = Session::open(cfg).await?;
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
    session.finish().await;
    result
}

// ---------------------------------------------------------------------------
// Services
// ---------------------------------------------------------------------------

pub async fn service_list(cfg: &RemoteConfig, vault: &str) -> Result<(), String> {
    let session = Session::open(cfg).await?;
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
    session.finish().await;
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
    let mut session = Session::open(cfg).await?;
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
    session.finish().await;
    res
}

pub async fn service_delete(cfg: &RemoteConfig, vault: &str, service: &str) -> Result<(), String> {
    let mut session = Session::open(cfg).await?;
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
    session.finish().await;
    res
}

/// One scope per entry, as the API requires, from `--scope` flags that may hold a
/// space-separated group. A blank flag is an error: dropping it could turn an empty choice
/// into the provider's default.
fn split_scope_flags(flags: &[String]) -> Result<Vec<String>, String> {
    let mut scopes = Vec::new();
    for flag in flags {
        if flag.chars().any(char::is_control) {
            return Err("--scope cannot contain control characters".into());
        }
        let before = scopes.len();
        let group = flag.split(' ').filter(|scope| !scope.is_empty());
        scopes.extend(group.map(str::to_owned));
        if scopes.len() == before {
            return Err("--scope cannot be blank; omit it for the default scopes".into());
        }
    }
    Ok(scopes)
}

pub async fn service_oauth_start(
    cfg: &RemoteConfig,
    vault: &str,
    service: &str,
    callback_mode: &str,
    custom_redirect_uri: Option<&str>,
    scopes: &[String],
) -> Result<(), String> {
    let scopes = split_scope_flags(scopes)?;
    let mut session = Session::open(cfg).await?;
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
    session.finish().await;
    res
}

pub async fn service_oauth_paste(
    cfg: &RemoteConfig,
    vault: &str,
    service: &str,
    state: &str,
    pasted_redirect_url: &str,
) -> Result<(), String> {
    let mut session = Session::open(cfg).await?;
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
    session.finish().await;
    res
}

pub async fn service_sync_tools(
    cfg: &RemoteConfig,
    vault: &str,
    service: &str,
) -> Result<(), String> {
    let session = Session::open(cfg).await?;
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
    session.finish().await;
    res
}

// ---------------------------------------------------------------------------
// Agents
// ---------------------------------------------------------------------------

pub async fn agent_list(cfg: &RemoteConfig) -> Result<(), String> {
    let session = Session::open(cfg).await?;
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
    session.finish().await;
    res
}

pub async fn agent_create(
    cfg: &RemoteConfig,
    slug: &str,
    display_name: &str,
    description: &str,
) -> Result<(), String> {
    let session = Session::open(cfg).await?;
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
    session.finish().await;
    res
}

pub async fn agent_mint_token(
    cfg: &RemoteConfig,
    agent: &str,
    label: &str,
    expires_days: Option<i64>,
) -> Result<(), String> {
    let mut session = Session::open(cfg).await?;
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
    session.finish().await;
    res
}

// ---------------------------------------------------------------------------
// Grants & Policy Rules
// ---------------------------------------------------------------------------

pub fn parse_rule_spec(raw: &str) -> Result<Value, String> {
    let (capability, effect) = raw
        .rsplit_once('=')
        .ok_or_else(|| format!("invalid rule '{raw}'; expected <capability>=allow|ask|deny"))?;
    let effect = effect.trim();
    if capability.is_empty() {
        return Err(format!("empty capability in rule '{raw}'"));
    }
    if capability.trim() != capability {
        // Trimming would write a rule for a different capability than the one named.
        return Err(format!(
            "capability in rule '{raw}' must not start or end with whitespace"
        ));
    }
    if !matches!(effect, "allow" | "ask" | "deny") {
        return Err(format!(
            "invalid effect '{effect}' in rule '{raw}'; expected allow, ask, or deny"
        ));
    }
    Ok(json!({ "capability": capability, "effect": effect }))
}

pub async fn grant_list(cfg: &RemoteConfig) -> Result<(), String> {
    let session = Session::open(cfg).await?;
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
                g["status"].as_str().unwrap_or("unknown"),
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
    session.finish().await;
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

/// What to save, and what it was planned against.
struct GrantSave<'a> {
    agent_id: &'a str,
    service: &'a Value,
    existing: Option<&'a Value>,
    service_revision: &'a str,
    unknown_tool_action: Option<&'a str>,
    rules: &'a [Value],
    /// Restore `existing`, which was revoked when it was read.
    restore: bool,
    require_active: bool,
}

/// Creates the Grant, or replaces the policy of `existing`, in one request. The server refuses
/// it with `409` if the Grant or Service changed since they were read. Only the caller's plan
/// decides whether a revoked Grant is restored, never the state found while saving.
async fn save_grant(session: &Session, save: GrantSave<'_>) -> Result<Value, String> {
    let mut body = json!({
        "rules": save.rules,
        "expected_service_revision": save.service_revision,
    });
    if let Some(action) = save.unknown_tool_action {
        body["unknown_tool_action"] = json!(action);
    }
    let Some(grant) = save.existing else {
        body["agent_id"] = json!(save.agent_id);
        body["service_id"] = save.service["id"].clone();
        return session
            .call_json(Method::POST, "/grants", Some(&body))
            .await;
    };
    body["expected_grant_revision"] = grant["grant_revision"].clone();
    body["restore"] = json!(save.restore);
    body["require_active"] = json!(save.require_active);
    let gid = grant["id"].as_str().ok_or("missing grant id")?;
    session
        .call_json(Method::PUT, &format!("/grants/{gid}/rules"), Some(&body))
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
    pub plan_digest: Option<String>,
    pub rules: Vec<String>,
}

pub async fn grant_set(cfg: &RemoteConfig, args: &GrantSetArgs) -> Result<(), String> {
    let overrides: Vec<Value> = args
        .rules
        .iter()
        .map(|spec| parse_rule_spec(spec))
        .collect::<Result<_, _>>()?;
    let mut session = Session::open(cfg).await?;
    let res = async {
        let a = session.resolve_agent(&args.agent).await?;
        let aid = a["id"].as_str().ok_or("missing agent id")?;
        let v = session.resolve_vault(&args.vault).await?;
        let vid = v["id"].as_str().ok_or("missing vault id")?;
        let mut service = session.resolve_service(vid, &args.service).await?;
        let sid = service["id"]
            .as_str()
            .ok_or("missing service id")?
            .to_owned();
        let is_mcp = service["service_kind"] == "mcp_remote";
        if args.new_only && !is_mcp {
            return Err(grant_plan::HTTP_NEW_ONLY.into());
        }
        if args.preset.is_some() && service["enabled"] == false {
            return Err("this Service is disabled; enable it before applying a preset".into());
        }
        if args.sync {
            let path = format!("/services/{sid}/tools/sync");
            let synced = session.call_json(Method::POST, &path, None).await?;
            service = synced["service"].clone();
        }

        let existing = find_grant(&session, aid, &sid).await?;
        if args.new_only {
            match existing.as_ref().map(|grant| &grant["status"]) {
                None => {
                    return Err("--new-only extends an existing Grant, but there is none".into());
                }
                Some(status) if status != "active" => {
                    return Err(format!(
                        "--new-only extends an active Grant, but this one is {}; run without \
                         --new-only to review a full replacement",
                        status.as_str().unwrap_or("inactive")
                    ));
                }
                Some(_) => {}
            }
        }
        let preset = args.preset.map(GrantPreset::as_str);
        // Classification is worth showing in any dry run, not only with a preset.
        let query = match preset {
            Some(preset) => Some(format!("?preset={preset}")),
            None => (args.dry_run && is_mcp).then(String::new),
        };
        let catalog = match query {
            Some(query) => {
                let path = format!("/services/{sid}/presets{query}");
                Some(session.call_json(Method::GET, &path, None).await?)
            }
            None => None,
        };
        if let Some(catalog) = catalog.as_ref().filter(|_| preset.is_some() && is_mcp)
            && catalog["tools"].as_array().is_none_or(Vec::is_empty)
        {
            return Err("this Service has no cached tools; sync tools first (add --sync)".into());
        }
        let mut plan = grant_plan::plan(&PlanInput {
            agent_id: aid,
            service: &service,
            preset,
            new_only: args.new_only,
            catalog: catalog.as_ref(),
            existing: existing.as_ref(),
            overrides: &overrides,
            unknown: args.unknown.as_deref(),
        })?;
        if preset.is_some()
            && is_mcp
            && catalog
                .as_ref()
                .is_some_and(|catalog| catalog["has_annotations"] == false)
        {
            plan.warnings.push(
                "no MCP annotations are cached, so tools are classified by name alone; run with \
                 --sync to refresh"
                    .into(),
            );
        }
        let target = format!("{} -> {}/{}", args.agent, args.vault, args.service);
        if args.dry_run {
            if cfg.json {
                return emit_json(&plan.to_json());
            }
            println!("{}", plan.render(&target));
            println!("Dry run: nothing was saved. Apply exactly this plan with --plan-digest.");
            return Ok(());
        }
        eprintln!("{}", plan.render(&target));
        accept_plan(&plan, args.plan_digest.as_deref())?;
        session.ensure_step_up().await?;
        let body = save_grant(
            &session,
            GrantSave {
                agent_id: aid,
                service: &service,
                existing: existing.as_ref(),
                service_revision: &plan.service_revision,
                unknown_tool_action: plan.unknown.as_deref(),
                rules: &plan.rules,
                restore: plan.restore,
                require_active: args.new_only,
            },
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
    session.finish().await;
    res
}

/// A plan that permits more, drops rules or restores access needs a User who saw it: here on
/// the terminal, or earlier in a dry run whose digest still matches.
fn accept_plan(plan: &grant_plan::Plan, reviewed: Option<&str>) -> Result<(), String> {
    use std::io::IsTerminal;
    if let Some(reviewed) = reviewed {
        if reviewed == plan.digest {
            return Ok(());
        }
        return Err(
            "the Grant, the Service or its tools changed since that plan was reviewed; nothing \
             was saved. Review it again with --dry-run"
                .into(),
        );
    }
    let reasons = plan.needs_acceptance();
    if reasons.is_empty() {
        return Ok(());
    }
    eprintln!("\nThis plan {}.", reasons.join(", and "));
    if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
        return Err(format!(
            "nothing was saved: this plan needs review. Repeat the command with --plan-digest {}",
            plan.digest
        ));
    }
    let accepted = grant_plan::ask_to_apply(&mut std::io::stdin().lock(), &mut std::io::stderr())
        .map_err(|e| format!("could not read an answer: {e}"))?;
    if accepted {
        Ok(())
    } else {
        Err("nothing was saved".into())
    }
}

pub async fn grant_revoke(
    cfg: &RemoteConfig,
    agent: &str,
    vault: &str,
    service: &str,
) -> Result<(), String> {
    let mut session = Session::open(cfg).await?;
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
    session.finish().await;
    res
}

// ---------------------------------------------------------------------------
// Bundles
// ---------------------------------------------------------------------------

pub async fn bundle_list(cfg: &RemoteConfig) -> Result<(), String> {
    let session = Session::open(cfg).await?;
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
    session.finish().await;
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
    let mut session = Session::open(cfg).await?;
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
    session.finish().await;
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

pub async fn apply(cfg: &RemoteConfig, file: &Path, restore_revoked: bool) -> Result<(), String> {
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

    let mut session = Session::open(cfg).await?;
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
            let revoked = existing
                .as_ref()
                .is_some_and(|grant| !grant["revoked_at"].is_null());
            if revoked && !restore_revoked {
                return Err(format!(
                    "the Grant for {} on {}/{} is revoked; pass --restore-revoked to restore it \
                     with the manifest's policy",
                    mg.agent, mg.vault, mg.service
                ));
            }
            save_grant(
                &session,
                GrantSave {
                    agent_id: aid,
                    service: &s,
                    existing: existing.as_ref(),
                    service_revision: s["service_revision"].as_str().unwrap_or_default(),
                    unknown_tool_action: Some(&mg.unknown_tool_action),
                    rules: &rules,
                    restore: revoked,
                    require_active: false,
                },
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
    session.finish().await;
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_messages_lose_secrets_controls_and_excess() {
        assert_eq!(server_text("slug taken", &["secret"]), "slug taken");
        let hidden = server_text("you sent secret, right?", &["", "secret"]);
        assert!(!hidden.contains("you sent"), "{hidden}");
        assert_eq!(
            server_text("a\u{1b}]0;x\u{7}\nb", &[]),
            "a\\u{1b}]0;x\\u{7}\\u{a}b"
        );
        assert_eq!(server_text(&"x".repeat(9_999), &[]).len(), MAX_SERVER_TEXT);
    }

    #[test]
    fn secrets_are_found_wherever_a_body_carries_them() {
        let body = json!({
            "slug": "visible",
            "static_secret": { "value": "s1", "header_name": "visible" },
            "oauth_client": { "client_secret": "s2" },
            "list": [{ "password": "s3" }],
        });
        let mut found = Vec::new();
        secret_fields(&body, &mut found);
        found.sort_unstable();
        assert_eq!(found, ["s1", "s2", "s3"]);
    }
}
