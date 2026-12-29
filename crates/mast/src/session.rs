//! Sessions with a running MAST instance: signing in, reusing and renewing a session, and
//! calling the management API with it.

use std::time::Duration;

use mast_core::{SecretString, now_ms};
use mast_server::auth::is_session_token;
use reqwest::Method;
use reqwest::header::{COOKIE, HeaderValue, SET_COOKIE};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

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
    pub(crate) fn account_password(&self) -> Result<SecretString, String> {
        match &self.password {
            Some(password) => Ok(password.clone()),
            None => read_password(&self.password_env),
        }
    }

    pub(crate) async fn ensure_step_up(&mut self) -> Result<(), String> {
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

    pub(crate) async fn call_json(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, String> {
        match self.send(method, path, body).await {
            Ok(value) => Ok(value),
            Err(error) => Err(self.explain(path, error).await),
        }
    }

    /// [`Self::call_json`] for a body that borrows its secrets instead of copying them into a
    /// [`Value`]. `secrets` are those that must not come back in an error message.
    pub(crate) async fn call_with_secrets<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: &B,
        secrets: &[&str],
    ) -> Result<Value, String> {
        let sent = self.request(method, path, Some(body), None, secrets).await;
        match sent {
            Ok(value) => Ok(value),
            Err(error) => Err(self.explain(path, error).await),
        }
    }

    /// What to tell the User about a request that failed.
    async fn explain(&self, path: &str, error: CallError) -> String {
        let reused = self.origin != Origin::Ephemeral;
        if error.status == Some(401) && reused && self.forget_if_ended().await {
            return self.ended();
        }
        let message = error.describe(path);
        if error.code == "step_up_required" && reused {
            return format!("{message}; {}", self.login_hint());
        }
        message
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

    pub(crate) async fn resolve_vault(&self, id_or_slug: &str) -> Result<Value, String> {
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

    /// The Service `id_or_slug` in the Vault `vault`, itself an ID or slug.
    pub(crate) async fn resolve_service(
        &self,
        vault: &str,
        id_or_slug: &str,
    ) -> Result<Value, String> {
        let vault = self.resolve_vault(vault).await?;
        let path = format!("/vaults/{}/services", id_of(&vault, "vault")?);
        let listed = self.call_json(Method::GET, &path, None).await?;
        listed["services"]
            .as_array()
            .and_then(|arr| {
                arr.iter()
                    .find(|s| s["id"] == id_or_slug || s["slug"] == id_or_slug)
            })
            .cloned()
            .ok_or_else(|| format!("service '{id_or_slug}' not found in vault"))
    }

    pub(crate) async fn resolve_agent(&self, id_or_slug: &str) -> Result<Value, String> {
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

/// The ID of a `kind` of object the server described.
pub(crate) fn id_of<'a>(object: &'a Value, kind: &str) -> Result<&'a str, String> {
    object["id"]
        .as_str()
        .ok_or_else(|| format!("missing {kind} id"))
}

/// When a command proves again who is running it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StepUp {
    /// Before anything else.
    First,
    /// Never, or later with [`Session::ensure_step_up`].
    NotYet,
}

/// Runs `command` in a session for `cfg`. One that was started for it ends with it, whether it
/// succeeds or fails; one that was reused stays signed in.
pub(crate) async fn with_session<T>(
    cfg: &RemoteConfig,
    step_up: StepUp,
    command: impl AsyncFnOnce(&mut Session) -> Result<T, String>,
) -> Result<T, String> {
    let mut session = Session::open(cfg).await?;
    let result = async {
        if step_up == StepUp::First {
            session.ensure_step_up().await?;
        }
        command(&mut session).await
    }
    .await;
    session.finish().await;
    result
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
