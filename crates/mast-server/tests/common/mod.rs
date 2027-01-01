//! A `mast-server` on a loopback port, driven over HTTP the way a browser or an Agent does.
//!
//! [`Harness`] holds the running server and one browser session. This file has the User's
//! side: the management API, sessions, Vaults and Services. [`agents`] has the Agent's side
//! and Approval Requests, and [`upstreams`] the servers that MAST talks to.
//!
//! Helpers that set something up assert that it worked. To see a refusal, send the request
//! with [`Harness::post`] and the like, and look at the [`Reply`].

#![allow(dead_code)] // Each test binary uses its own part of this.

pub mod agents;
pub mod upstreams;

use std::sync::Arc;
use std::time::Duration;

use mast_core::{UserId, UserSession, now_ms};
use mast_crypto::Key256;
use mast_server::{AppState, ServerConfig};
use mast_store::{AuditRepo, AuditTestSupport, SqliteStore, UserRepo};
use reqwest::header::{COOKIE, SET_COOKIE};
use reqwest::{Method, RequestBuilder, StatusCode};
use serde_json::{Value, json};

pub const PASSWORD: &str = "correct horse battery staple";

/// A browser session, as sent in the `Cookie` header. `None` is signed out.
pub type Cookie = Option<String>;

pub struct Harness {
    pub base: String,
    pub state: AppState,
    /// Sends nothing by itself: no cookie, no CSRF header, no token. Follows no redirects.
    pub client: reqwest::Client,
    /// The browser's current session. Assign another one to switch Users.
    pub cookie: Cookie,
    _server: tokio::task::JoinHandle<()>,
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: reqwest::header::HeaderMap,
    /// The JSON body, or a string with whatever else was sent.
    pub body: Value,
}

/// Leaves out headers and body: a refusal that wrongly succeeds may hold a session or token.
impl std::fmt::Debug for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reply")
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl Reply {
    /// Waits for the whole body, which has to be UTF-8. An event stream that stays open never
    /// gets past this.
    pub async fn read(response: reqwest::Response) -> Self {
        let status = response.status();
        let headers = response.headers().clone();
        // Not `Response::text`, which would put replacement characters for invalid UTF-8.
        let bytes = response.bytes().await;
        let bytes = bytes.map_err(reqwest::Error::without_url).unwrap();
        let text = std::str::from_utf8(&bytes).expect("a body in UTF-8");
        let body = serde_json::from_slice(&bytes).unwrap_or_else(|_| text.into());
        Self {
            status,
            headers,
            body,
        }
    }

    /// Asserts the status and returns the body, which a failure does not print.
    #[track_caller]
    pub fn expect_status(self, expected: StatusCode) -> Value {
        assert_eq!(self.status, expected);
        self.body
    }
}

/// Starting a server.
impl Harness {
    pub async fn start() -> Self {
        Self::start_with(|_| {}).await
    }

    pub async fn start_with(configure: impl FnOnce(&mut ServerConfig)) -> Self {
        let store = SqliteStore::connect_in_memory().await.unwrap();
        Self::start_on(store, configure).await
    }

    pub async fn start_on(store: SqliteStore, configure: impl FnOnce(&mut ServerConfig)) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut config = ServerConfig::new(base.clone());
        // Long enough for a test to decide a held call, even on a busy machine.
        config.jit_hold = Duration::from_secs(20);
        configure(&mut config);
        let state = AppState::new(Arc::new(store), Key256::generate(), config).unwrap();
        let server_state = state.clone();
        let server = tokio::spawn(async move {
            mast_server::serve(listener, server_state).await.unwrap();
        });
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        Self {
            base,
            state,
            client,
            cookie: None,
            _server: server,
        }
    }
}

/// Requests from the browser. Paths of the management API are relative to `/api/v1`.
impl Harness {
    pub async fn get(&mut self, path: &str) -> Reply {
        self.send(self.api(Method::GET, path)).await
    }

    pub async fn post(&mut self, path: &str, body: Value) -> Reply {
        self.send(self.api(Method::POST, path).json(&body)).await
    }

    pub async fn put(&mut self, path: &str, body: Value) -> Reply {
        self.send(self.api(Method::PUT, path).json(&body)).await
    }

    pub async fn patch(&mut self, path: &str, body: Value) -> Reply {
        self.send(self.api(Method::PATCH, path).json(&body)).await
    }

    pub async fn delete(&mut self, path: &str) -> Reply {
        self.send(self.api(Method::DELETE, path)).await
    }

    /// Opens a page outside the management API. `path` is complete.
    pub async fn open(&mut self, path: &str) -> Reply {
        self.send(self.browser(Method::GET, path)).await
    }

    /// Like the methods above, for a method that is not known in advance.
    pub async fn req(&mut self, method: Method, path: &str, body: Option<Value>) -> Reply {
        let request = with_default_body(self.api(method.clone(), path), &method, body);
        self.send(request).await
    }

    /// A request with another session than the browser's, which stays as it is.
    pub async fn req_with_cookie(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        cookie: Option<&str>,
    ) -> Reply {
        let request = self.api_as(method.clone(), path, cookie);
        let request = with_default_body(request, &method, body);
        Reply::read(respond(request).await).await
    }

    /// A request without any credential. `path` is complete.
    pub async fn anonymous(&self, method: Method, path: &str, body: Option<Value>) -> Reply {
        let mut request = self.client.request(method, self.url(path));
        if let Some(body) = body {
            request = request.json(&body);
        }
        Reply::read(respond(request).await).await
    }

    /// Sends a request and keeps the session it starts or ends, as a browser does.
    pub async fn send(&mut self, request: RequestBuilder) -> Reply {
        let response = respond(request).await;
        if let Some(cookie) = session_cookie(response.headers()) {
            self.cookie = (cookie != "mast_session=").then(|| cookie.to_owned());
        }
        Reply::read(response).await
    }

    /// An unsent management request, for a body or timing that [`Harness::post`] cannot express.
    pub fn api(&self, method: Method, path: &str) -> RequestBuilder {
        self.api_as(method, path, self.cookie.as_deref())
    }

    /// An unsent request for the complete `path`, without the CSRF header.
    pub fn browser(&self, method: Method, path: &str) -> RequestBuilder {
        with_cookie(
            self.client.request(method, self.url(path)),
            self.cookie.as_deref(),
        )
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn api_as(&self, method: Method, path: &str, cookie: Option<&str>) -> RequestBuilder {
        // Otherwise a test that expects a refusal could be content with the 404.
        assert!(!path.starts_with("/api/"), "{path} is relative to /api/v1");
        let url = self.url(&format!("/api/v1{path}"));
        let mut request = self.client.request(method.clone(), url);
        if method != Method::GET {
            request = request.header("X-MAST-CSRF", "1");
        }
        with_cookie(request, cookie)
    }
}

/// Users and their sessions.
impl Harness {
    /// Registers and signs in the first User, `alice`. Returns their ID and their default
    /// Vault's, `personal`.
    pub async fn setup_admin(&mut self) -> (UserId, String) {
        let setup = json!({
            "username": "alice",
            "display_name": "Alice",
            "email": "alice@example.test",
            "password": PASSWORD,
        });
        let body = self.post("/auth/setup", setup).await;
        let body = body.expect_status(StatusCode::CREATED);
        (
            UserId::from(id_of(&body["user"]).as_str()),
            id_of(&body["default_vault"]),
        )
    }

    /// The signed-in Admin invites `username`, who registers. The Admin stays signed in.
    /// Returns the new User's session, their ID, and their default Vault's.
    pub async fn invite_user(
        &mut self,
        username: &str,
        password: &str,
    ) -> (Cookie, String, String) {
        self.invite_user_with_role(username, password, "member")
            .await
    }

    pub async fn invite_user_with_role(
        &mut self,
        username: &str,
        password: &str,
        role: &str,
    ) -> (Cookie, String, String) {
        let registration = json!({ "username": username, "password": password });
        self.register_invited(json!({ "role": role }), registration, role)
            .await
    }

    /// Like [`Harness::invite_user`], with an invite that names nothing but the address it is
    /// for. The role is left to the server, which has to choose `member`.
    pub async fn invite_user_by_email(
        &mut self,
        username: &str,
        password: &str,
        email: &str,
    ) -> (Cookie, String, String) {
        let registration = json!({ "username": username, "password": password, "email": email });
        self.register_invited(json!({ "email": email }), registration, "member")
            .await
    }

    async fn register_invited(
        &mut self,
        invite: Value,
        mut registration: Value,
        expected_role: &str,
    ) -> (Cookie, String, String) {
        let invite = self.post("/users/invites", invite).await;
        let invite = invite.expect_status(StatusCode::CREATED);
        let token = invite["invite_token"].as_str();
        registration["invite_token"] = token.expect("a string invite token").into();
        registration["display_name"] = registration["username"].clone();
        let admin = self.cookie.take();
        let body = self.post("/auth/register", registration).await;
        let body = body.expect_status(StatusCode::CREATED);
        assert_eq!(body["user"]["role"], expected_role);
        let cookie = std::mem::replace(&mut self.cookie, admin);
        assert!(cookie.is_some());
        (cookie, id_of(&body["user"]), id_of(&body["default_vault"]))
    }

    /// The stored session that `cookie` belongs to.
    pub async fn session(&self, cookie: &str) -> UserSession {
        let token = cookie.strip_prefix("mast_session=").unwrap();
        self.state
            .store
            .get_session_by_hash(&mast_server::auth::hash_token(token), now_ms())
            .await
            .unwrap()
            .unwrap()
    }

    /// Makes the browser's session look as if it last stepped up `age_ms` ago.
    pub async fn set_step_up_age(&self, age_ms: i64) {
        let session = self.session(self.cookie.as_deref().unwrap()).await;
        self.state
            .store
            .update_session_step_up(&session.id, now_ms() - age_ms, "password")
            .await
            .unwrap();
    }
}

/// Vaults, Services and the audit log, as the signed-in User.
impl Harness {
    /// Returns the Vault's DTO.
    pub async fn create_vault(&mut self, vault: Value) -> Value {
        let created = self.post("/vaults", vault).await;
        created.expect_status(StatusCode::CREATED)["vault"].take()
    }

    pub async fn add_member(&mut self, vault_id: &str, user_id: &str, role: &str) -> Value {
        let path = format!("/vaults/{vault_id}/members");
        let member = json!({ "user_id": user_id, "role": role });
        let added = self.post(&path, member).await;
        added.expect_status(StatusCode::CREATED)["member"].take()
    }

    /// Returns the Service's DTO.
    pub async fn create_service(&mut self, vault_id: &str, service: Value) -> Value {
        let path = format!("/vaults/{vault_id}/services");
        let created = self.post(&path, service).await;
        created.expect_status(StatusCode::CREATED)["service"].take()
    }

    /// The latest Audit Events as text, to look for what must or must not be in there.
    /// Runs `during` while no Audit Event can be appended, because the sequence is used up.
    pub async fn without_audit<T>(&self, during: impl Future<Output = T>) -> T {
        let store = &self.state.store;
        let events = store.list_all_audit_events_ordered().await.unwrap();
        let head = events.last().unwrap().seq;
        store.move_audit_event(head, i64::MAX).await.unwrap();
        let result = during.await;
        store.move_audit_event(i64::MAX, head).await.unwrap();
        result
    }

    pub async fn audit_text(&mut self) -> String {
        let audit = self.get("/audit?limit=1000").await;
        audit.expect_status(StatusCode::OK).to_string()
    }

    pub async fn assert_audit_valid(&mut self) {
        let verified = self.post("/audit/verify", json!({})).await;
        let verified = verified.expect_status(StatusCode::OK);
        assert_eq!(verified["valid"], true);
    }
}

/// The `id` of a DTO.
#[track_caller]
pub fn id_of(dto: &Value) -> String {
    let id = dto["id"].as_str();
    id.expect("a DTO with an id").to_owned()
}

/// The TOTP secret that `/auth/mfa/totp/setup` shows, as bytes.
pub fn base32_decode(input: &str) -> Vec<u8> {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    for ch in input.bytes() {
        let val = ALPHA.iter().position(|&b| b == ch).expect("valid base32") as u32;
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}

/// The session cookie that a response sets, if any. It has no value if the session ends.
pub fn session_cookie(headers: &reqwest::header::HeaderMap) -> Option<&str> {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("mast_session="))
        .and_then(|v| v.split(';').next())
}

/// The session that a response starts. `None` if it starts none, or ends one.
pub fn extract_session_cookie(headers: &reqwest::header::HeaderMap) -> Cookie {
    session_cookie(headers)
        .filter(|pair| *pair != "mast_session=")
        .map(str::to_owned)
}

/// Sends `request` and returns once the response starts. A failure does not name the URL, which
/// may hold an authorization code.
pub async fn respond(request: RequestBuilder) -> reqwest::Response {
    let response = request.send().await;
    response.map_err(reqwest::Error::without_url).unwrap()
}

/// Sends `request` in the background, for one that is held until something else happens.
pub fn spawn(request: RequestBuilder) -> tokio::task::JoinHandle<Reply> {
    tokio::spawn(async move { Reply::read(respond(request).await).await })
}

fn with_cookie(request: RequestBuilder, cookie: Option<&str>) -> RequestBuilder {
    match cookie {
        Some(cookie) => request.header(COOKIE, cookie),
        None => request,
    }
}

fn with_default_body(
    request: RequestBuilder,
    method: &Method,
    body: Option<Value>,
) -> RequestBuilder {
    if *method == Method::GET {
        return request;
    }
    request.json(&body.unwrap_or_else(|| json!({})))
}
