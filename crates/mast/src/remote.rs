//! Commands that act on a running MAST instance through its management API.
//!
//! Designed to be both human-friendly and agent-friendly (`--json`), while keeping
//! secret values strictly in environment variables (never CLI arguments or stdout logs).

use mast_core::{SecretString, now_ms};
use mast_policy::GrantPreset;
use reqwest::Method;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Map, Value, json};

use crate::grant_plan::{self, PlanInput};
use crate::read_secret_env;
use crate::session::{RemoteConfig, Session, StepUp, id_of, with_session};
use crate::terminal::{emit_json, printable};

// ---------------------------------------------------------------------------
// Vaults
// ---------------------------------------------------------------------------

pub async fn vault_list(cfg: &RemoteConfig) -> Result<(), String> {
    with_session(cfg, StepUp::NotYet, async |session| {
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
    })
    .await
}

/// A Vault to create, from flags or a manifest.
#[derive(Deserialize)]
pub struct VaultCreateArgs {
    pub slug: String,
    pub display_name: String,
    #[serde(default = "auto_unlock")]
    pub lock_policy: String,
    #[serde(default = "deny")]
    pub unmatched_host_policy: String,
    pub auto_lock_seconds: Option<i64>,
    pub master_password_env: Option<String>,
}

fn auto_unlock() -> String {
    "auto_unlock".into()
}

pub(crate) fn deny() -> String {
    "deny".into()
}

pub(crate) fn build_vault_payload(args: &VaultCreateArgs) -> Result<Value, String> {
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
    Ok(payload)
}

pub async fn vault_create(cfg: &RemoteConfig, args: VaultCreateArgs) -> Result<(), String> {
    with_session(cfg, StepUp::First, async |session| {
        let payload = build_vault_payload(&args)?;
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
    })
    .await
}

pub async fn vault_unlock(
    cfg: &RemoteConfig,
    vault: &str,
    master_password_env: Option<&str>,
) -> Result<(), String> {
    with_session(cfg, StepUp::NotYet, async |session| {
        let target = session.resolve_vault(vault).await?;
        let id = id_of(&target, "vault")?;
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
    })
    .await
}

/// Locks one Vault (by ID or slug) or, with `vault = None`, triggers Panic Lock.
pub async fn lock(cfg: &RemoteConfig, vault: Option<&str>) -> Result<(), String> {
    with_session(cfg, StepUp::NotYet, async |session| {
        match vault {
            Some(wanted) => {
                let target = session.resolve_vault(wanted).await?;
                let id = id_of(&target, "vault")?;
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
    })
    .await
}

// ---------------------------------------------------------------------------
// Services
// ---------------------------------------------------------------------------

pub async fn service_list(cfg: &RemoteConfig, vault: &str) -> Result<(), String> {
    with_session(cfg, StepUp::NotYet, async |session| {
        let v = session.resolve_vault(vault).await?;
        let vid = id_of(&v, "vault")?;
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
    })
    .await
}

/// A Service to create, from flags or a manifest.
#[derive(Deserialize)]
pub struct ServiceAddArgs {
    pub vault: String,
    pub slug: String,
    pub display_name: String,
    pub service_kind: String,
    pub auth_mode: String,
    pub upstream_url: Option<String>,
    pub mcp_transport: Option<String>,
    #[serde(default = "keys_only")]
    pub audit_redaction_mode: String,
    pub secret_env: Option<String>,
    pub header_name: Option<String>,
    pub header_prefix: Option<String>,
    pub cookie_name: Option<String>,
    pub cookie_value_env: Option<String>,
    pub placeholder: Option<String>,
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    pub oauth_client_id_env: Option<String>,
    pub oauth_client_secret_env: Option<String>,
    #[serde(default)]
    pub oauth_scopes: Vec<String>,
    pub oauth_authorize_url: Option<String>,
    pub oauth_token_url: Option<String>,
    pub oauth_issuer: Option<String>,
    pub oauth_token_auth_method: Option<String>,
    pub login_username: Option<String>,
    pub login_password_env: Option<String>,
    #[serde(default)]
    pub allow_break_glass: bool,
    #[serde(default)]
    pub generate_ssh_ca: bool,
}

fn keys_only() -> String {
    "keys_only".into()
}

/// The body that creates a Service. Its secrets stay in their [`SecretString`]s, and are only
/// written out into the request itself.
#[derive(Serialize)]
pub(crate) struct NewService {
    #[serde(flatten)]
    fields: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    static_secret: Option<StaticSecret>,
    #[serde(skip_serializing_if = "Option::is_none")]
    generic_login: Option<GenericLogin>,
    #[serde(skip_serializing_if = "Option::is_none")]
    oauth_client: Option<OAuthClient>,
}

#[derive(Serialize)]
struct StaticSecret {
    #[serde(serialize_with = "exposed")]
    value: SecretString,
    #[serde(skip_serializing_if = "Option::is_none")]
    header_name: Option<String>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "exposed_option"
    )]
    cookie_value: Option<SecretString>,
}

#[derive(Serialize)]
struct GenericLogin {
    username: String,
    #[serde(serialize_with = "exposed")]
    password: SecretString,
    allow_break_glass_checkout: bool,
}

/// A static OAuth client as configured. The secret stays apart from what may be copied.
#[derive(Serialize)]
pub(crate) struct OAuthClient {
    #[serde(flatten)]
    pub fields: Map<String, Value>,
    #[serde(
        rename = "client_secret",
        skip_serializing_if = "Option::is_none",
        serialize_with = "exposed_option"
    )]
    pub secret: Option<SecretString>,
}

fn exposed<S: Serializer>(secret: &SecretString, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(secret.expose_secret())
}

fn exposed_option<S: Serializer>(
    secret: &Option<SecretString>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let secret = secret.as_ref().map(SecretString::expose_secret);
    secret.serialize(serializer)
}

impl OAuthClient {
    /// What the server's messages must not repeat.
    pub fn secrets(&self) -> impl Iterator<Item = &str> {
        let id = self.fields.get("client_id").and_then(Value::as_str);
        let secret = self.secret.as_ref().map(SecretString::expose_secret);
        id.into_iter().chain(secret)
    }
}

impl NewService {
    /// Creates the Service in the Vault `vault_id`. Returns the server's answer.
    pub async fn create(&self, session: &Session, vault_id: &str) -> Result<Value, String> {
        let path = format!("/vaults/{vault_id}/services");
        session
            .call_with_secrets(Method::POST, &path, self, &self.secrets())
            .await
    }

    /// What the server's messages must not repeat.
    fn secrets(&self) -> Vec<&str> {
        let own = self.static_secret.iter().flat_map(|s| {
            let cookie = s.cookie_value.as_ref();
            std::iter::once(&s.value).chain(cookie)
        });
        own.chain(self.generic_login.iter().map(|login| &login.password))
            .map(SecretString::expose_secret)
            .chain(self.oauth_client.iter().flat_map(OAuthClient::secrets))
            .collect()
    }
}

pub(crate) fn new_service(args: &ServiceAddArgs) -> Result<NewService, String> {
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

    let optional = |env: &Option<String>| env.as_deref().map(read_secret_env).transpose();
    let static_secret = match optional(&args.secret_env)? {
        Some(value) => Some(StaticSecret {
            value,
            header_name: args.header_name.clone(),
            cookie_value: optional(&args.cookie_value_env)?,
        }),
        None if args.cookie_value_env.is_some() => {
            return Err("--cookie-value-env requires --secret-env".into());
        }
        None => None,
    };
    let generic_login = match &args.login_username {
        Some(username) => Some(GenericLogin {
            username: username.clone(),
            password: optional(&args.login_password_env)?
                .ok_or("--login-username requires --login-password-env")?,
            allow_break_glass_checkout: args.allow_break_glass,
        }),
        None => None,
    };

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

    if args.generate_ssh_ca {
        payload["generate_ssh_ca"] = json!(true);
    }
    Ok(NewService {
        fields: payload,
        static_secret,
        generic_login,
        oauth_client: oauth_client(args)?,
    })
}

pub(crate) fn oauth_client(args: &ServiceAddArgs) -> Result<Option<OAuthClient>, String> {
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
    let secret_env = args.oauth_client_secret_env.as_deref();
    let secret = secret_env.map(read_secret_env).transpose()?;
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
    Ok(Some(OAuthClient {
        fields: obj,
        secret,
    }))
}

pub async fn service_add(cfg: &RemoteConfig, args: ServiceAddArgs) -> Result<(), String> {
    with_session(cfg, StepUp::First, async |session| {
        let v = session.resolve_vault(&args.vault).await?;
        let vid = id_of(&v, "vault")?;
        let body = new_service(&args)?.create(session, vid).await?;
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
    })
    .await
}

pub async fn service_delete(cfg: &RemoteConfig, vault: &str, service: &str) -> Result<(), String> {
    with_session(cfg, StepUp::First, async |session| {
        let s = session.resolve_service(vault, service).await?;
        let sid = id_of(&s, "service")?;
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
    })
    .await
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
    with_session(cfg, StepUp::First, async |session| {
        let s = session.resolve_service(vault, service).await?;
        let sid = id_of(&s, "service")?;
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
    })
    .await
}

pub async fn service_oauth_paste(
    cfg: &RemoteConfig,
    vault: &str,
    service: &str,
    state: &str,
    pasted_redirect_url: &str,
) -> Result<(), String> {
    with_session(cfg, StepUp::First, async |session| {
        let s = session.resolve_service(vault, service).await?;
        let sid = id_of(&s, "service")?;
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
    })
    .await
}

pub async fn service_sync_tools(
    cfg: &RemoteConfig,
    vault: &str,
    service: &str,
) -> Result<(), String> {
    with_session(cfg, StepUp::NotYet, async |session| {
        let s = session.resolve_service(vault, service).await?;
        let sid = id_of(&s, "service")?;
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
    })
    .await
}

// ---------------------------------------------------------------------------
// Agents
// ---------------------------------------------------------------------------

pub async fn agent_list(cfg: &RemoteConfig) -> Result<(), String> {
    with_session(cfg, StepUp::NotYet, async |session| {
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
    })
    .await
}

pub async fn agent_create(
    cfg: &RemoteConfig,
    slug: &str,
    display_name: &str,
    description: &str,
) -> Result<(), String> {
    with_session(cfg, StepUp::NotYet, async |session| {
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
    })
    .await
}

pub async fn agent_mint_token(
    cfg: &RemoteConfig,
    agent: &str,
    label: &str,
    expires_days: Option<i64>,
) -> Result<(), String> {
    with_session(cfg, StepUp::First, async |session| {
        let a = session.resolve_agent(agent).await?;
        let aid = id_of(&a, "agent")?;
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
    })
    .await
}

// ---------------------------------------------------------------------------
// Grants & Policy Rules
// ---------------------------------------------------------------------------

pub fn parse_rule_spec(raw: &str) -> Result<Value, String> {
    let (capability, spec) = raw.rsplit_once('=').ok_or_else(|| {
        format!(
            "invalid rule '{raw}'; expected <capability>=allow|ask|ask:once|ask:once_passkey|deny"
        )
    })?;
    let spec = spec.trim();
    if capability.is_empty() {
        return Err(format!("empty capability in rule '{raw}'"));
    }
    if capability.trim() != capability {
        // Trimming would write a rule for a different capability than the one named.
        return Err(format!(
            "capability in rule '{raw}' must not start or end with whitespace"
        ));
    }
    let (effect, approval_mode) = match spec {
        "allow" => ("allow", None),
        "deny" => ("deny", None),
        "ask" | "ask:any" => ("ask", None),
        "ask:once" => ("ask", Some("once")),
        "ask:once_passkey" => ("ask", Some("once_passkey")),
        _ => {
            return Err(format!(
                "invalid effect '{spec}' in rule '{raw}'; expected allow, ask, ask:once, ask:once_passkey, or deny"
            ));
        }
    };
    let mut out = json!({ "capability": capability, "effect": effect });
    if let Some(mode) = approval_mode {
        out["approval_mode"] = json!(mode);
    }
    Ok(out)
}

pub async fn grant_list(cfg: &RemoteConfig) -> Result<(), String> {
    with_session(cfg, StepUp::NotYet, async |session| {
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
    })
    .await
}

pub(crate) async fn find_grant(
    session: &Session,
    aid: &str,
    sid: &str,
) -> Result<Option<Value>, String> {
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
pub(crate) struct GrantSave<'a> {
    pub agent_id: &'a str,
    pub service: &'a Value,
    pub existing: Option<&'a Value>,
    pub service_revision: &'a str,
    pub unknown_tool_action: Option<&'a str>,
    pub rules: &'a [Value],
    /// Restore `existing`, which was revoked when it was read.
    pub restore: bool,
    pub require_active: bool,
}

/// Creates the Grant, or replaces the policy of `existing`, in one request. The server refuses
/// it with `409` if the Grant or Service changed since they were read. Only the caller's plan
/// decides whether a revoked Grant is restored, never the state found while saving.
pub(crate) async fn save_grant(session: &Session, save: GrantSave<'_>) -> Result<Value, String> {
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
    let gid = id_of(grant, "grant")?;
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
    pub destructive: Option<mast_policy::DestructiveMode>,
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
    with_session(cfg, StepUp::NotYet, async |session| {
        let a = session.resolve_agent(&args.agent).await?;
        let aid = id_of(&a, "agent")?;
        let mut service = session.resolve_service(&args.vault, &args.service).await?;
        let sid = id_of(&service, "service")?.to_owned();
        let is_mcp = service["service_kind"] == "mcp_remote";
        if args.new_only && !is_mcp {
            return Err(grant_plan::HTTP_NEW_ONLY.into());
        }
        if args.destructive == Some(mast_policy::DestructiveMode::Ask) {
            if let Some(preset) = args.preset
                && !preset.supports_destructive_mode()
            {
                return Err(format!(
                    "--destructive ask cannot be used with --preset {}; use read-ask or a curated Service preset",
                    preset.as_str().replace('_', "-")
                ));
            }
            if !is_mcp {
                return Err("--destructive ask works only for mcp_remote Services".into());
            }
        }
        if args.preset.is_some() && service["enabled"] == false {
            return Err("this Service is disabled; enable it before applying a preset".into());
        }
        if args.sync {
            let path = format!("/services/{sid}/tools/sync");
            let synced = session.call_json(Method::POST, &path, None).await?;
            service = synced["service"].clone();
        }

        let existing = find_grant(session, aid, &sid).await?;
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
        let query = match (preset, args.destructive) {
            (Some(preset), Some(destructive)) => Some(format!(
                "?preset={preset}&destructive={}",
                destructive.as_str()
            )),
            (Some(preset), None) => Some(format!("?preset={preset}")),
            (None, _) => (args.dry_run && is_mcp).then(String::new),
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
            session,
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
    })
    .await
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
    with_session(cfg, StepUp::First, async |session| {
        let a = session.resolve_agent(agent).await?;
        let aid = id_of(&a, "agent")?;
        let s = session.resolve_service(vault, service).await?;
        let sid = id_of(&s, "service")?;
        let existing = find_grant(session, aid, sid).await?;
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
    })
    .await
}

// ---------------------------------------------------------------------------
// Bundles
// ---------------------------------------------------------------------------

pub async fn bundle_list(cfg: &RemoteConfig) -> Result<(), String> {
    with_session(cfg, StepUp::NotYet, async |session| {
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
    })
    .await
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
    with_session(cfg, StepUp::First, async |session| {
        let mut services = Vec::with_capacity(parsed.len());
        for (vault, service, prefix) in &parsed {
            let s = session.resolve_service(vault, service).await?;
            let sid = id_of(&s, "service")?;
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
    })
    .await
}

// ---------------------------------------------------------------------------
// Audit Log
// ---------------------------------------------------------------------------

pub struct AuditListArgs {
    pub limit: Option<u32>,
    pub before_seq: Option<i64>,
    pub decision: Option<String>,
    pub service_id: Option<String>,
    pub agent_id: Option<String>,
    pub agent_token_id: Option<String>,
    pub event_type: Option<String>,
    pub exclude_event_types: Option<String>,
}

pub async fn audit_list(cfg: &RemoteConfig, args: AuditListArgs) -> Result<(), String> {
    let mut qs = url::form_urlencoded::Serializer::new(String::new());
    if let Some(limit) = args.limit {
        qs.append_pair("limit", &limit.to_string());
    }
    if let Some(before_seq) = args.before_seq {
        qs.append_pair("before_seq", &before_seq.to_string());
    }
    for (key, val) in [
        ("decision", args.decision.as_deref()),
        ("service_id", args.service_id.as_deref()),
        ("agent_id", args.agent_id.as_deref()),
    ] {
        if let Some(v) = val.filter(|s| !s.is_empty()) {
            qs.append_pair(key, v);
        }
    }
    for (key, val) in [
        ("agent_token_id", args.agent_token_id.as_deref()),
        ("event_type", args.event_type.as_deref()),
        ("exclude_event_types", args.exclude_event_types.as_deref()),
    ] {
        if let Some(v) = val {
            qs.append_pair(key, v);
        }
    }
    let encoded = qs.finish();
    let path = if encoded.is_empty() {
        "/audit".to_owned()
    } else {
        format!("/audit?{encoded}")
    };
    with_session(cfg, StepUp::NotYet, async |session| {
        let body = session.call_json(Method::GET, &path, None).await?;
        if cfg.json {
            return emit_json(&body);
        }
        for e in body["events"].as_array().into_iter().flatten() {
            let seq = e["seq"].as_i64().unwrap_or(0);
            let decision = printable(e["decision"].as_str().unwrap_or(""));
            let event_type = printable(e["event_type"].as_str().unwrap_or(""));
            let actor_kind = printable(e["actor_kind"].as_str().unwrap_or(""));
            let actor = e["actor_id"]
                .as_str()
                .map(printable)
                .unwrap_or_else(|| actor_kind.clone());
            let token_badge = e["agent_token_label"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(printable)
                .or_else(|| {
                    e["agent_token_prefix"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(|p| format!("{}...", printable(p)))
                })
                .or_else(|| {
                    e["agent_token_id"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(printable)
                });
            let actor_display = match token_badge {
                Some(tok) => format!("{actor} ({tok})"),
                None => actor,
            };
            let capability = printable(e["capability"].as_str().unwrap_or("-"));
            let reason = printable(e["reason"].as_str().unwrap_or(""));
            println!(
                "#{seq:<6} {decision:<5} {event_type:<28} actor={actor_display} cap={capability} reason={reason}"
            );
        }
        Ok(())
    })
    .await
}
