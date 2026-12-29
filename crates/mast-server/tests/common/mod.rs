//! A `mast-server` on a loopback port, driven over HTTP the way a browser or an Agent does.

#![allow(dead_code)] // Each test binary uses its own part of this.

use std::sync::Arc;
use std::time::Duration;

use mast_core::UserId;
use mast_crypto::Key256;
use mast_server::{AppState, ServerConfig};
use mast_store::SqliteStore;
use reqwest::header::{COOKIE, SET_COOKIE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

pub const PASSWORD: &str = "correct horse battery staple";

pub struct Harness {
    pub base: String,
    pub state: AppState,
    pub client: reqwest::Client,
    pub cookie: Option<String>,
    _server: tokio::task::JoinHandle<()>,
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: reqwest::header::HeaderMap,
    pub body: Value,
}

impl Harness {
    pub async fn start() -> Self {
        Self::start_with(SqliteStore::connect_in_memory().await.unwrap()).await
    }

    pub async fn start_with(store: SqliteStore) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut config = ServerConfig::new(base.clone());
        config.jit_hold = Duration::from_secs(5);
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

    pub async fn req(&mut self, method: Method, path: &str, body: Option<Value>) -> Reply {
        let cookie = self.cookie.clone();
        let reply = self
            .req_with_cookie(method, path, body, cookie.as_deref())
            .await;
        if let Some(new_cookie) = extract_session_cookie(&reply.headers) {
            self.cookie = Some(new_cookie);
        }
        reply
    }

    pub async fn req_with_cookie(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        cookie: Option<&str>,
    ) -> Reply {
        let mut req = self
            .client
            .request(method.clone(), format!("{}/api/v1{path}", self.base));
        if let Some(cookie) = cookie {
            req = req.header(COOKIE, cookie);
        }
        if method != Method::GET {
            req = req.header("X-MAST-CSRF", "1");
            req = req.json(&body.unwrap_or_else(|| json!({})));
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let text = resp.text().await.unwrap_or_default();
        let body = serde_json::from_str(&text).unwrap_or(Value::Null);
        Reply {
            status,
            headers,
            body,
        }
    }

    pub async fn setup_admin(&mut self) -> (UserId, String) {
        let r = self
            .req(
                Method::POST,
                "/auth/setup",
                Some(json!({
                    "username": "alice",
                    "display_name": "Alice",
                    "password": PASSWORD,
                })),
            )
            .await;
        assert_eq!(r.status, StatusCode::CREATED);
        (
            UserId::from(r.body["user"]["id"].as_str().unwrap()),
            r.body["default_vault"]["id"].as_str().unwrap().to_owned(),
        )
    }
}

pub fn extract_session_cookie(headers: &reqwest::header::HeaderMap) -> Option<String> {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("mast_session="))
        .and_then(|v| v.split(';').next())
        .filter(|v| *v != "mast_session=")
        .map(str::to_owned)
}
