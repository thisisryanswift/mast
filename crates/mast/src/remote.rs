//! Commands that act on a running MAST instance through its management API.

use reqwest::header::{COOKIE, SET_COOKIE};
use serde_json::{Value, json};

use crate::read_secret_env;

struct Session {
    client: reqwest::Client,
    base: String,
    cookie: String,
}

impl Session {
    async fn login(base: &str, username: &str, password_env: &str) -> Result<Self, String> {
        let password = read_secret_env(password_env)?;
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        let base = base.trim_end_matches('/').to_owned();
        let response = client
            .post(format!("{base}/api/v1/auth/login"))
            .header("X-MAST-CSRF", "1")
            .json(&json!({ "username": username, "password": password.expose_secret() }))
            .send()
            .await
            .map_err(|e| format!("could not reach {base}: {}", e.without_url()))?;
        if !response.status().is_success() {
            return Err(format!("login failed: HTTP {}", response.status().as_u16()));
        }
        let cookie = response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with("mast_session="))
            .and_then(|v| v.split(';').next())
            .ok_or("login response did not set a session cookie")?
            .to_owned();
        Ok(Self {
            client,
            base,
            cookie,
        })
    }

    async fn call(&self, method: reqwest::Method, path: &str) -> Result<Value, String> {
        let mut request = self
            .client
            .request(method.clone(), format!("{}/api/v1{path}", self.base))
            .header(COOKIE, &self.cookie);
        if method != reqwest::Method::GET {
            request = request.header("X-MAST-CSRF", "1").json(&json!({}));
        }
        let response = request
            .send()
            .await
            .map_err(|e| e.without_url().to_string())?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            return Err(format!(
                "{path}: HTTP {} {}",
                status.as_u16(),
                body["error"]["message"].as_str().unwrap_or_default()
            ));
        }
        Ok(body)
    }

    async fn logout(&self) {
        let _ = self.call(reqwest::Method::POST, "/auth/logout").await;
    }
}

/// Locks one Vault (by ID or slug) or, with `vault = None`, triggers Panic Lock.
pub async fn lock(
    base: &str,
    username: &str,
    password_env: &str,
    vault: Option<&str>,
) -> Result<(), String> {
    mast_crypto::install_pq_crypto_provider().map_err(|e| e.to_string())?;
    let session = Session::login(base, username, password_env).await?;
    let result = async {
        match vault {
            Some(wanted) => {
                let vaults = session.call(reqwest::Method::GET, "/vaults").await?;
                let vault = vaults["vaults"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|v| v["id"] == wanted || v["slug"] == wanted)
                    .ok_or_else(|| format!("vault {wanted} not found"))?;
                let id = vault["id"].as_str().unwrap_or_default();
                let locked = session
                    .call(reqwest::Method::POST, &format!("/vaults/{id}/lock"))
                    .await?;
                println!(
                    "vault {} locked (unlocked={})",
                    locked["vault"]["slug"].as_str().unwrap_or(wanted),
                    locked["vault"]["unlocked"]
                );
            }
            None => {
                let result = session
                    .call(reqwest::Method::POST, "/vaults/panic-lock")
                    .await?;
                println!("panic lock: {}", result["locked_vault_ids"]);
            }
        }
        Ok(())
    }
    .await;
    session.logout().await;
    result
}
