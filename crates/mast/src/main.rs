//! `mast` — single binary for the MAST capability broker, vault, and MCP gateway.

mod grant_plan;
mod login;
mod manifest;
mod offline;
mod remote;
mod server_url;
mod session;
mod session_store;
mod terminal;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use mast_broker::{MitmCa, MitmProxyServer};
use mast_core::SecretString;
use mast_policy::{DestructiveMode, GrantPreset};
use mast_server::state::{
    DEFAULT_PROXY_TIMEOUT_SECS, DEFAULT_SESSION_TTL_HOURS, OidcProviderConfig,
};
use mast_server::{AppState, ServerConfig, UiDir};
use mast_store::{SqliteStore, UserRepo};
use server_url::ServerUrl;

#[derive(Parser)]
#[command(
    name = "mast",
    version,
    about = "MAST — Managed Access, Secrets, and Trust"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args, Clone)]
struct StorageArgs {
    /// SQLite database path.
    #[arg(
        long,
        default_value = "./mast.db",
        env = "MAST_DB",
        hide_env_values = true
    )]
    db: PathBuf,
    /// Host-sealed key file used to auto-unlock `auto_unlock` Vaults (created 0600 if missing).
    #[arg(
        long,
        default_value = "./mast-host.key",
        env = "MAST_HOST_KEY",
        hide_env_values = true
    )]
    host_key: PathBuf,
}

#[derive(Args, Clone)]
struct RemoteArgs {
    /// Base URL of the running MAST instance.
    #[arg(
        long,
        default_value = "http://127.0.0.1:8443",
        env = "MAST_URL",
        hide_env_values = true
    )]
    url: String,
    /// Sign in as this User for one command if there is no session from `mast login`, and
    /// never use another User's session.
    #[arg(long, env = "MAST_USERNAME", hide_env_values = true)]
    username: Option<String>,
    /// Name of the environment variable holding the account password.
    #[arg(long, default_value = "MAST_PASSWORD")]
    password_env: String,
    /// Optional env var holding a single-use 6-digit TOTP or recovery code for non-interactive
    /// 2FA logins (defaults to `MAST_TOTP_CODE`; covers one command since codes are single-use).
    /// When unset on a terminal, `mast` prompts interactively without echo.
    #[arg(long, default_value = "MAST_TOTP_CODE")]
    totp_code_env: String,
    /// Ignore the session from `mast login` and sign in with a username and password for this
    /// command only.
    #[arg(long)]
    fresh_login: bool,
    /// Emit machine-readable JSON on stdout.
    #[arg(long)]
    json: bool,
}

impl RemoteArgs {
    fn config(&self) -> Result<session::RemoteConfig, String> {
        Ok(session::RemoteConfig {
            url: ServerUrl::parse(&self.url)?,
            username: requested_username(self.username.as_deref())?,
            password_env: self.password_env.clone(),
            totp_code_env: self.totp_code_env.clone(),
            fresh_login: self.fresh_login,
            json: self.json,
        })
    }
}

/// `--username` or `MAST_USERNAME`. A blank one is an error: a script that meant to name a User
/// must not end up as whoever is logged in.
fn requested_username(given: Option<&str>) -> Result<Option<String>, String> {
    match given.map(str::trim) {
        Some("") => {}
        None if std::env::var_os("MAST_USERNAME").is_some() => {}
        given => return Ok(given.map(str::to_owned)),
    }
    Err("the username (--username or MAST_USERNAME) is blank; name a User or leave it out".into())
}

#[derive(Args)]
struct LoginArgs {
    /// Base URL of the running MAST instance.
    #[arg(
        long,
        default_value = "http://127.0.0.1:8443",
        env = "MAST_URL",
        hide_env_values = true
    )]
    url: String,
    /// Approve the login in a browser, with a Passkey, password or single sign-on. This is the
    /// default without a username.
    #[arg(long)]
    browser: bool,
    /// Sign in with this User's password, and 2FA code if enabled, instead of a browser.
    #[arg(long, env = "MAST_USERNAME", hide_env_values = true)]
    username: Option<String>,
    /// Name of the environment variable holding the account password. When it is unset on a
    /// terminal, `mast` asks for the password without echo.
    #[arg(long, value_name = "VAR", default_value = "MAST_PASSWORD")]
    password_env: String,
    /// Name of the environment variable holding a 6-digit TOTP or recovery code. When it is
    /// unset on a terminal, `mast` asks for the code without echo.
    #[arg(long, value_name = "VAR", default_value = "MAST_TOTP_CODE")]
    totp_code_env: String,
    /// Emit machine-readable JSON on stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct SessionArgs {
    /// Base URL of the running MAST instance.
    #[arg(
        long,
        default_value = "http://127.0.0.1:8443",
        env = "MAST_URL",
        hide_env_values = true
    )]
    url: String,
    /// Emit machine-readable JSON on stdout.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct WhoamiArgs {
    /// Fail if the session belongs to another User than this one.
    #[arg(long, env = "MAST_USERNAME", hide_env_values = true)]
    username: Option<String>,
    #[command(flatten)]
    session: SessionArgs,
}

#[derive(Args)]
struct HealthArgs {
    /// Base URL of the running MAST instance.
    #[arg(
        long,
        default_value = "http://127.0.0.1:8443",
        env = "MAST_URL",
        hide_env_values = true
    )]
    url: String,
    /// Seconds to wait for the whole response (1 to 300).
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..=300))]
    timeout_secs: u64,
    /// Emit machine-readable JSON on stdout.
    #[arg(long)]
    json: bool,
}

impl LoginArgs {
    fn config(&self) -> Result<session::RemoteConfig, String> {
        Ok(session::RemoteConfig {
            url: ServerUrl::parse(&self.url)?,
            username: requested_username(self.username.as_deref())?,
            password_env: self.password_env.clone(),
            totp_code_env: self.totp_code_env.clone(),
            fresh_login: false,
            json: self.json,
        })
    }
}

impl SessionArgs {
    fn config(&self, username: Option<String>) -> Result<session::RemoteConfig, String> {
        Ok(session::RemoteConfig {
            url: ServerUrl::parse(&self.url)?,
            username,
            password_env: "MAST_PASSWORD".into(),
            totp_code_env: "MAST_TOTP_CODE".into(),
            fresh_login: false,
            json: self.json,
        })
    }
}

#[derive(Subcommand)]
enum Command {
    /// Sign in to a running MAST instance and reuse the session for later commands.
    ///
    /// The session is kept in $XDG_STATE_HOME/mast/sessions.json (default ~/.local/state, or
    /// the file MAST_SESSION_FILE names), readable only by you. MAST_SESSION_COOKIE, for the
    /// server MAST_SESSION_URL names, overrides it.
    Login(LoginArgs),
    /// End the session from `mast login`, on the server and on this machine.
    Logout(SessionArgs),
    /// Show whose session later commands use, and whether its step-up is active.
    Whoami(WhoamiArgs),
    /// Run the HTTP API, MCP gateway, and embedded Web UI.
    Serve {
        #[arg(
            long,
            default_value = "127.0.0.1:8443",
            env = "MAST_BIND",
            hide_env_values = true
        )]
        bind: SocketAddr,
        #[command(flatten)]
        storage: StorageArgs,
        /// Hybrid Ed25519 + ML-DSA-65 signing key file for Audit Log checkpoints (defaults to
        /// `<db dir>/mast-audit-signing.key`, created 0600 if missing).
        #[arg(long, env = "MAST_AUDIT_SIGNING_KEY", hide_env_values = true)]
        audit_signing_key: Option<PathBuf>,
        /// Externally visible origin (defaults to http://<bind>).
        #[arg(long, env = "MAST_PUBLIC_URL", hide_env_values = true)]
        public_url: Option<String>,
        /// Seconds an `ask` tool call is held open waiting for an inline approval.
        #[arg(
            long,
            default_value_t = 60,
            env = "MAST_JIT_HOLD_SECS",
            hide_env_values = true
        )]
        jit_hold_secs: u64,
        /// Hours a browser session stays signed in (1 hour to 30 days). Step-up windows
        /// are separate and stay short.
        #[arg(
            long,
            default_value_t = DEFAULT_SESSION_TTL_HOURS,
            value_parser = clap::value_parser!(i64).range(1..=720),
            env = "MAST_SESSION_TTL_HOURS", hide_env_values = true
        )]
        session_ttl_hours: i64,
        /// Idle-read timeout in seconds for proxied upstream HTTP requests and streams
        /// (5 to 3600 seconds; default 120).
        #[arg(
            long,
            default_value_t = DEFAULT_PROXY_TIMEOUT_SECS,
            value_parser = clap::value_parser!(u64).range(5..=3600),
            env = "MAST_PROXY_TIMEOUT_SECS", hide_env_values = true
        )]
        proxy_timeout_secs: u64,
        /// Optional explicit HTTPS CONNECT (MITM) proxy listener for `http_upstream`
        /// Services. Its Root CA (see `--ca-dir`) is served at `GET /api/v1/ca/cert`.
        #[arg(long, env = "MAST_PROXY_BIND", hide_env_values = true)]
        proxy_bind: Option<SocketAddr>,
        /// Directory holding the persistent MITM Root CA (`mast-proxy-ca.crt` +
        /// `mast-proxy-ca.key`, created on first run). Defaults to `<db dir>/ca`.
        #[arg(long, env = "MAST_CA_DIR", hide_env_values = true)]
        ca_dir: Option<PathBuf>,
        /// Optional JSON file with an array of OIDC SSO provider configs.
        #[arg(long, env = "MAST_OIDC_CONFIG", hide_env_values = true)]
        oidc_config: Option<PathBuf>,
        /// Development only: serve the Web UI from this directory (e.g. `web/apps/ui/dist`)
        /// instead of the embedded build. It must contain an `index.html`.
        #[arg(
            long,
            value_name = "PATH",
            env = "MAST_DEV_UI_DIR",
            hide_env_values = true
        )]
        ui_dir: Option<PathBuf>,
        /// Require a one-time setup token for first-run admin setup. Uses `MAST_SETUP_TOKEN`
        /// from the environment when set; otherwise generates a random token and prints it to
        /// stderr on startup while no Users exist.
        #[arg(long, env = "MAST_REQUIRE_SETUP_TOKEN", hide_env_values = true)]
        require_setup_token: bool,
    },
    /// Check that a running MAST instance is healthy. Exits 0 if it is, and needs no login.
    Health(HealthArgs),
    /// Bootstrap the admin User, default `personal` Vault, host key, and a PQ Recovery Kit.
    Init {
        #[arg(long)]
        username: String,
        #[arg(long)]
        display_name: String,
        #[arg(long)]
        email: Option<String>,
        /// Name of the environment variable holding the admin password.
        #[arg(long)]
        password_env: String,
        #[command(flatten)]
        storage: StorageArgs,
        /// Hybrid Ed25519 + ML-DSA-65 signing key file for Audit Log checkpoints (defaults to
        /// `<db dir>/mast-audit-signing.key`, created 0600 if missing).
        #[arg(long, env = "MAST_AUDIT_SIGNING_KEY", hide_env_values = true)]
        audit_signing_key: Option<PathBuf>,
        /// Directory for the Recovery Kit and its one-time secret key (defaults to the db directory).
        #[arg(long)]
        recovery_dir: Option<PathBuf>,
    },
    /// Audit log commands.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Manage Vaults on a running MAST instance.
    Vault {
        #[command(subcommand)]
        command: VaultCommand,
    },
    /// Manage Services and OAuth 2.1 enrollments on a running MAST instance.
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
    },
    /// Manage Agents and opaque Bearer tokens on a running MAST instance.
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
    /// Manage Grants and 3-state Policy Rules on a running MAST instance.
    Grant {
        #[command(subcommand)]
        command: GrantCommand,
    },
    /// Manage curated MCP Bundles on a running MAST instance.
    Bundle {
        #[command(subcommand)]
        command: BundleCommand,
    },
    /// Idempotently reconcile Vaults, Services, Agents, Grants, and Bundles from a JSON manifest.
    Apply {
        /// Path to manifest JSON file (or `-` to read from stdin).
        #[arg(short = 'f', long)]
        file: PathBuf,
        /// Restore Grants in the manifest that were revoked. Without it, a revoked Grant stops
        /// the run.
        #[arg(long)]
        restore_revoked: bool,
        /// Show which Services would be created or edited and what each edit costs, such as
        /// its Credential, and save nothing. The rest of the manifest is not checked.
        #[arg(long)]
        dry_run: bool,
        /// Do not ask before edits that delete Credentials, revoke Leases, expire Approval
        /// Requests or reach new hosts. Without a terminal there is only a warning.
        #[arg(long, conflicts_with = "dry_run")]
        yes: bool,
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Offline hybrid ML-KEM-768 + X25519 Recovery Kit export / restore.
    Recovery {
        #[command(subcommand)]
        command: RecoveryCommand,
    },
    /// Offline break-glass MFA recovery commands operating on the SQLite database.
    Mfa {
        #[command(subcommand)]
        command: MfaCommand,
    },
    /// Run the live-demo OAuth 2.1 MCP upstream and ntfy receiver.
    #[cfg(feature = "demo-upstream")]
    DemoUpstream {
        #[arg(long, default_value = "127.0.0.1:18444")]
        bind: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:18445")]
        ntfy_bind: SocketAddr,
    },
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Query Audit Events on a running MAST instance.
    List {
        /// Maximum Audit Events to return (1 to 1000, default 100).
        #[arg(long)]
        limit: Option<u32>,
        /// Only events with sequence numbers strictly below this value.
        #[arg(long)]
        before_seq: Option<i64>,
        /// Filter by decision: allow, ask, deny, error, or info.
        #[arg(long)]
        decision: Option<String>,
        /// Filter by Service ID.
        #[arg(long)]
        service_id: Option<String>,
        /// Filter by actor / Agent ID.
        #[arg(long)]
        agent_id: Option<String>,
        /// Filter by Agent token ID.
        #[arg(long)]
        agent_token_id: Option<String>,
        /// Comma-separated exact event types to include.
        #[arg(long)]
        event_type: Option<String>,
        /// Comma-separated exact event types to exclude.
        #[arg(long)]
        exclude_event_types: Option<String>,
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Export the public hybrid Ed25519 + ML-DSA-65 verifying key for off-host storage.
    #[command(visible_alias = "verifying-key")]
    ExportKey {
        #[arg(
            long,
            default_value = "./mast.db",
            env = "MAST_DB",
            hide_env_values = true
        )]
        db: PathBuf,
        /// Existing 0600 audit signing key file (defaults to `<db dir>/mast-audit-signing.key`).
        #[arg(long, env = "MAST_AUDIT_SIGNING_KEY", hide_env_values = true)]
        audit_signing_key: Option<PathBuf>,
        /// Optional new file to write the exported public verifying key JSON document.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Emit machine-readable JSON on stdout.
        #[arg(long)]
        json: bool,
    },
    /// Offline only. Sign and store a live checkpoint at the current Audit Log head.
    Checkpoint {
        #[arg(
            long,
            default_value = "./mast.db",
            env = "MAST_DB",
            hide_env_values = true
        )]
        db: PathBuf,
        /// Audit signing key file (defaults to `<db dir>/mast-audit-signing.key`, created 0600 if missing).
        #[arg(long, env = "MAST_AUDIT_SIGNING_KEY", hide_env_values = true)]
        audit_signing_key: Option<PathBuf>,
        /// Optional new file to write a detached JSON copy of the signed checkpoint receipt.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Emit machine-readable JSON on stdout.
        #[arg(long)]
        json: bool,
    },
    /// Offline only. Write a verified JSONL prefix, detached signed manifest, and prune the prefix.
    Archive {
        #[arg(
            long,
            default_value = "./mast.db",
            env = "MAST_DB",
            hide_env_values = true
        )]
        db: PathBuf,
        /// Audit signing key file (defaults to `<db dir>/mast-audit-signing.key`, created 0600 if missing).
        #[arg(long, env = "MAST_AUDIT_SIGNING_KEY", hide_env_values = true)]
        audit_signing_key: Option<PathBuf>,
        /// New, private archive file (never overwritten).
        #[arg(long)]
        out: PathBuf,
        /// Detached signed manifest path (defaults to `<out>.manifest.json`; never overwritten).
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Archive the contiguous prefix older than this many days.
        #[arg(
            long,
            required_unless_present = "before_seq",
            conflicts_with = "before_seq"
        )]
        older_than_days: Option<u64>,
        /// Archive events with sequence numbers strictly below this value.
        #[arg(long, required_unless_present = "older_than_days")]
        before_seq: Option<i64>,
        /// Reclaim unused SQLite space after pruning.
        #[arg(long)]
        vacuum: bool,
    },
    /// Verify a JSONL segment and optional detached hybrid-signed manifest.
    VerifyArchive {
        file: PathBuf,
        /// Detached signed manifest path (defaults to `<file>.manifest.json` when `--verifying-key`
        /// is supplied or when `<file>.manifest.json` exists next to `<file>`).
        #[arg(long, value_name = "PATH")]
        manifest: Option<PathBuf>,
        /// Trusted exported public verifying key file (`mast-vk1-...` or JSON from `export-key`).
        #[arg(long, value_name = "PATH")]
        verifying_key: Option<PathBuf>,
        /// Trusted SHA-512 head of the preceding segment.
        #[arg(long)]
        expected_prev_hash: Option<String>,
        #[arg(long)]
        expected_start_seq: Option<i64>,
        /// Trusted SHA-256 digest of the complete archive file.
        #[arg(long, value_name = "HEX")]
        expected_sha256: Option<String>,
        /// Trusted final sequence number (inclusive).
        #[arg(long)]
        expected_end_seq: Option<i64>,
    },
    /// Verify the live SHA-512 chain and hybrid Ed25519 + ML-DSA-65 signed checkpoints.
    Verify {
        #[arg(
            long,
            default_value = "./mast.db",
            env = "MAST_DB",
            hide_env_values = true
        )]
        db: PathBuf,
        /// Trusted exported public verifying key file (`mast-vk1-...` or JSON from `export-key`).
        /// Requires at least one signed checkpoint and fails closed on unsigned or forged checkpoints.
        #[arg(long, value_name = "PATH")]
        verifying_key: Option<PathBuf>,
        /// Trusted off-host signed checkpoint receipt JSON (from `audit checkpoint --out` or
        /// `POST /api/v1/audit/checkpoint`). Requires `--verifying-key` and fails closed on
        /// rollback, truncation, or full-chain re-signing.
        #[arg(long, value_name = "PATH", requires = "verifying_key")]
        expect_checkpoint: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum VaultCommand {
    /// List accessible Vaults.
    List {
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Create a new Vault.
    Create {
        #[arg(long)]
        slug: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "auto_unlock")]
        lock_policy: String,
        #[arg(long, default_value = "deny")]
        unmatched_host_policy: String,
        #[arg(long)]
        auto_lock_seconds: Option<i64>,
        /// Optional env var with a fallback master password for ram_locked Vaults.
        #[arg(long)]
        master_password_env: Option<String>,
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Unlock a Vault (by ID or slug).
    Unlock {
        vault: String,
        /// Optional env var holding the unlock password (defaults to your account password).
        #[arg(long)]
        master_password_env: Option<String>,
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Lock one Vault (by ID or slug).
    Lock {
        vault: String,
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Zeroize every unlocked RAM-Locked Vault Key.
    PanicLock {
        #[command(flatten)]
        remote: RemoteArgs,
    },
}

#[derive(Args)]
struct ServiceAddCliArgs {
    #[arg(long)]
    vault: String,
    #[arg(long)]
    slug: String,
    #[arg(long)]
    name: String,
    /// Service kind: mcp_remote, http_upstream, ssh_target, or generic_secret.
    #[arg(long, default_value = "mcp_remote")]
    kind: String,
    /// Auth mode: oauth21, static_bearer, static_header, http_basic, ssh_ca, or none.
    #[arg(long, default_value = "oauth21")]
    auth_mode: String,
    #[arg(long)]
    upstream_url: Option<String>,
    /// MCP transport: streamable_http, legacy_sse, or auto.
    #[arg(long)]
    mcp_transport: Option<String>,
    /// Audit redaction mode: keys_only or truncated_scrubbed.
    #[arg(long, default_value = "keys_only")]
    audit_redaction: String,
    /// Env var holding the static bearer token or API key value.
    #[arg(long)]
    secret_env: Option<String>,
    /// Header name for static_header auth (e.g. X-API-Key).
    #[arg(long)]
    header_name: Option<String>,
    /// Optional Authorization/header prefix (e.g. "Bearer " or "MediaBrowser Token=").
    #[arg(long)]
    header_prefix: Option<String>,
    /// Optional injected Cookie name for http_upstream.
    #[arg(long)]
    cookie_name: Option<String>,
    /// Env var holding the injected cookie value for http_upstream.
    #[arg(long)]
    cookie_value_env: Option<String>,
    /// Placeholder string to substitute in headers/query/body for http_upstream.
    #[arg(long)]
    placeholder: Option<String>,
    /// Literal path prefix for longest-match routing on shared hosts.
    #[arg(long)]
    path_prefix: Option<String>,
    /// Repeatable allowed hostnames or `*.domain.tld` wildcards for MITM proxy routing.
    #[arg(long = "allowed-host")]
    allowed_hosts: Vec<String>,
    /// Repeatable admin CIDR allowlist for private/tailnet HTTP upstreams (e.g. 100.64.0.1/32).
    #[arg(long = "allowed-cidr")]
    allowed_cidrs: Vec<String>,
    /// Env var holding a static OAuth 2.1 client_id (skips Dynamic Client Registration).
    #[arg(long)]
    oauth_client_id_env: Option<String>,
    /// Env var holding a static OAuth 2.1 client_secret.
    #[arg(long)]
    oauth_client_secret_env: Option<String>,
    /// Repeatable OAuth 2.1 scopes for a static OAuth client.
    #[arg(long = "oauth-scope")]
    oauth_scopes: Vec<String>,
    /// Static OAuth 2.1 authorization endpoint URL (may include provider params like `?access_type=offline&prompt=consent`).
    #[arg(long)]
    oauth_authorize_url: Option<String>,
    /// Static OAuth 2.1 token endpoint URL.
    #[arg(long)]
    oauth_token_url: Option<String>,
    /// Optional expected RFC 9207 OAuth issuer URL for a static OAuth client.
    #[arg(long)]
    oauth_issuer: Option<String>,
    /// Token endpoint authentication method for a static OAuth client: `post` (default) or `basic`.
    #[arg(long)]
    oauth_token_auth_method: Option<String>,
    /// Username for http_basic or generic_secret Services.
    #[arg(long)]
    login_username: Option<String>,
    /// Env var holding the password for http_basic or generic_secret Services.
    #[arg(long)]
    login_password_env: Option<String>,
    /// Opt in to JIT-gated break-glass raw checkout on generic_secret Services.
    #[arg(long)]
    allow_break_glass: bool,
    /// Generate an Ed25519 OpenSSH CA keypair on ssh_target creation.
    #[arg(long)]
    generate_ssh_ca: bool,
    #[command(flatten)]
    remote: RemoteArgs,
}

#[derive(Subcommand)]
enum ServiceCommand {
    /// List Services in a Vault.
    List {
        #[arg(long)]
        vault: String,
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Add a Service (MCP, HTTP upstream, SSH CA, or generic secret) to a Vault.
    Add(Box<ServiceAddCliArgs>),
    /// Delete a Service (by ID or slug).
    Delete {
        #[arg(long)]
        vault: String,
        service: String,
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Start an OAuth 2.1 DCR + PKCE enrollment and print the authorize URL.
    OauthStart {
        #[arg(long)]
        vault: String,
        service: String,
        /// server_callback or paste_redirect.
        #[arg(long, default_value = "server_callback")]
        callback_mode: String,
        #[arg(long)]
        custom_redirect_uri: Option<String>,
        /// Scope to request instead of the default. Repeat it for more. A space-separated
        /// group in one flag also works.
        #[arg(long = "scope")]
        scopes: Vec<String>,
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Complete a paste_redirect OAuth 2.1 flow.
    OauthPaste {
        #[arg(long)]
        vault: String,
        service: String,
        #[arg(long)]
        state: String,
        #[arg(long)]
        redirect_url: String,
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Sync the upstream MCP tool catalog for a Service.
    SyncTools {
        #[arg(long)]
        vault: String,
        service: String,
        #[command(flatten)]
        remote: RemoteArgs,
    },
}

#[derive(Subcommand)]
enum AgentCommand {
    /// List Agents owned by the current User.
    List {
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Create a new Agent.
    Create {
        #[arg(long)]
        slug: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Mint a one-time opaque Bearer token for an Agent.
    MintToken {
        /// Agent ID or slug.
        agent: String,
        #[arg(long)]
        label: String,
        #[arg(long)]
        expires_days: Option<i64>,
        #[command(flatten)]
        remote: RemoteArgs,
    },
}

fn parse_preset(raw: &str) -> Result<GrantPreset, String> {
    GrantPreset::parse(&raw.replace('-', "_")).ok_or_else(|| {
        "expected read-only, read-ask, ask-all, github, slack, google-workspace, or todoist".into()
    })
}

fn parse_destructive(raw: &str) -> Result<DestructiveMode, String> {
    DestructiveMode::parse(raw).ok_or_else(|| "expected deny or ask".into())
}

#[derive(Subcommand)]
enum GrantCommand {
    /// List Grants visible to the current User.
    List {
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Create a Grant, or replace the Policy Rules of an existing one. Shows the result and
    /// asks before allowing calls, dropping rules or restoring a revoked Grant.
    Set {
        #[arg(long)]
        agent: String,
        #[arg(long)]
        vault: String,
        #[arg(long)]
        service: String,
        /// Fallback for unmatched capabilities: deny or ask. Defaults to deny, except with
        /// --new-only, which keeps the Grant's current value.
        #[arg(long)]
        unknown: Option<String>,
        /// Suggest a rule for every cached tool (read-only, read-ask, ask-all, github, slack,
        /// google-workspace, or todoist). HTTP Services support read-only.
        /// --rule options override it. Check the result with --dry-run first.
        #[arg(
            long,
            value_parser = parse_preset,
            value_name = "read-only|read-ask|ask-all|github|slack|google-workspace|todoist"
        )]
        preset: Option<GrantPreset>,
        /// How read-ask and curated Service presets treat destructive tools: deny (default) or ask.
        #[arg(
            long,
            requires = "preset",
            value_parser = parse_destructive,
            value_name = "deny|ask"
        )]
        destructive: Option<DestructiveMode>,
        /// Keep an active Grant's rules and apply the preset only to tools no rule covers.
        /// MCP Services only.
        #[arg(long, requires = "preset")]
        new_only: bool,
        /// Refresh the tool catalog from the upstream first.
        #[arg(long, conflicts_with = "dry_run")]
        sync: bool,
        /// Print the effective decision for every tool, what would change and a plan digest,
        /// and save nothing.
        #[arg(long)]
        dry_run: bool,
        /// Apply only if planning again gives the plan with this digest, from --dry-run.
        /// Required to allow calls, drop rules or restore a Grant without a terminal.
        #[arg(long, conflicts_with = "dry_run", value_name = "DIGEST")]
        plan_digest: Option<String>,
        /// Repeatable rule in the form `<capability>=allow|ask|ask:once|ask:once_passkey|deny` (e.g. `list_*=allow`, `delete_*=ask:once_passkey`, `GET /v1/**=allow`).
        /// `*` stops at `/`; use `**` to match nested paths.
        #[arg(long = "rule")]
        rules: Vec<String>,
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Revoke an active Grant.
    Revoke {
        #[arg(long)]
        agent: String,
        #[arg(long)]
        vault: String,
        #[arg(long)]
        service: String,
        #[command(flatten)]
        remote: RemoteArgs,
    },
}

#[derive(Subcommand)]
enum BundleCommand {
    /// List curated MCP Bundles.
    List {
        #[command(flatten)]
        remote: RemoteArgs,
    },
    /// Create a curated MCP Bundle.
    Create {
        #[arg(long)]
        slug: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        /// Repeatable entry in the form `<vault>/<service>=<tool_prefix>`.
        #[arg(long = "entry")]
        entries: Vec<String>,
        #[command(flatten)]
        remote: RemoteArgs,
    },
}

#[derive(Subcommand)]
enum RecoveryCommand {
    /// Seal a Vault Key into an offline Recovery Kit.
    Export {
        /// Vault ID or slug.
        #[arg(long)]
        vault: String,
        #[command(flatten)]
        storage: StorageArgs,
        /// Existing `mast-pq1-pub-...` recipient; a fresh keypair is generated if omitted.
        #[arg(long)]
        recipient_public_key: Option<String>,
        /// Env var with the master password (required for ram_locked Vaults).
        #[arg(long)]
        master_password_env: Option<String>,
        /// Output directory for the kit (and generated secret key).
        #[arg(long, default_value = ".")]
        out_dir: PathBuf,
    },
    /// Recover a Vault Key from a kit and re-wrap it for this host.
    Restore {
        #[arg(long)]
        kit: PathBuf,
        /// Env var holding the `mast-pq1-sec-...` recovery secret key.
        #[arg(long)]
        secret_env: String,
        #[command(flatten)]
        storage: StorageArgs,
        /// Env var with a new master password (required for ram_locked Vaults).
        #[arg(long)]
        new_master_password_env: Option<String>,
    },
}

#[derive(Subcommand)]
enum MfaCommand {
    /// Offline break-glass: disable TOTP 2FA, remove recovery codes, and clear the
    /// strong-auth login policy for a User (writes a tamper-evident audit event).
    Disable {
        /// Username of the locked-out User.
        username: String,
        /// SQLite database path.
        #[arg(
            long,
            default_value = "./mast.db",
            env = "MAST_DB",
            hide_env_values = true
        )]
        db: PathBuf,
    },
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,sqlx=warn"));
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .try_init();
}

pub(crate) fn read_secret_env(name: &str) -> Result<mast_core::SecretString, String> {
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => Ok(mast_core::SecretString::new(value)),
        _ => Err(format!("environment variable {name} is not set")),
    }
}

pub(crate) async fn open_store(db: &std::path::Path) -> Result<SqliteStore, String> {
    SqliteStore::connect(&db.to_string_lossy())
        .await
        .map_err(|e| format!("could not open database {}: {e}", db.display()))
}

struct ServeArgs {
    bind: SocketAddr,
    storage: StorageArgs,
    audit_signing_key: Option<PathBuf>,
    public_url: Option<String>,
    jit_hold_secs: u64,
    session_ttl_hours: i64,
    proxy_timeout_secs: u64,
    proxy_bind: Option<SocketAddr>,
    ca_dir: Option<PathBuf>,
    oidc_config: Option<PathBuf>,
    ui_dir: Option<PathBuf>,
    require_setup_token: bool,
}

/// `--ca-dir`, defaulting to `<db parent>/ca` (or `./ca` for a bare db file name).
fn resolve_ca_dir(ca_dir: Option<PathBuf>, db: &std::path::Path) -> PathBuf {
    ca_dir.unwrap_or_else(|| {
        db.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
            .join("ca")
    })
}

fn load_oidc_config(path: &std::path::Path) -> Result<Vec<OidcProviderConfig>, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("could not read OIDC config {}: {e}", path.display()))?;
    let providers: Vec<OidcProviderConfig> = serde_json::from_str(&raw).map_err(|e| {
        // serde errors name fields and positions, never the (secret) values.
        format!(
            "invalid OIDC config {} at line {} column {}",
            path.display(),
            e.line(),
            e.column()
        )
    })?;
    let mut ids = std::collections::HashSet::new();
    for provider in &providers {
        if provider.id.is_empty() || !ids.insert(provider.id.clone()) {
            return Err("OIDC provider ids must be non-empty and unique".into());
        }
    }
    Ok(providers)
}

async fn serve(args: ServeArgs) -> Result<(), String> {
    let ServeArgs {
        bind,
        storage,
        audit_signing_key,
        public_url,
        jit_hold_secs,
        session_ttl_hours,
        proxy_timeout_secs,
        proxy_bind,
        ca_dir,
        oidc_config,
        ui_dir,
        require_setup_token,
    } = args;
    // First, so that a signal during startup or right after any readiness output counts.
    let shutdown = shutdown_signal()?;
    let ui_dir = ui_dir.as_deref().map(UiDir::open).transpose()?;
    mast_crypto::install_pq_crypto_provider().map_err(|e| e.to_string())?;
    let store = Arc::new(open_store(&storage.db).await?);
    let host_key =
        mast_crypto::load_or_create_host_key(&storage.host_key).map_err(|e| e.to_string())?;
    let audit_signing_key_path =
        offline::resolve_audit_signing_key_path(audit_signing_key, &storage.db);
    let audit_signing_key = mast_crypto::load_or_create_audit_signing_key(&audit_signing_key_path)
        .map_err(|e| format!("{e} ({})", audit_signing_key_path.display()))?;
    let default_public = if bind.ip().is_unspecified() {
        format!("http://localhost:{}", bind.port())
    } else {
        format!("http://{bind}")
    };
    let mut config = ServerConfig::new(public_url.unwrap_or(default_public));
    config.audit_signing_key = Some(Arc::new(audit_signing_key));
    config.jit_hold = Duration::from_secs(jit_hold_secs);
    config.session_ttl_ms = session_ttl_hours * 3_600_000;
    config.proxy_timeout = Duration::from_secs(proxy_timeout_secs);
    if let Some(path) = &oidc_config {
        config.oidc_providers = load_oidc_config(path)?;
    }
    let generated_setup_token = match std::env::var("MAST_SETUP_TOKEN") {
        Ok(raw) => {
            let trimmed = raw
                .strip_suffix('\n')
                .unwrap_or(&raw)
                .strip_suffix('\r')
                .unwrap_or_else(|| raw.strip_suffix('\n').unwrap_or(&raw));
            config.setup_token = Some(SecretString::new(trimmed.to_owned()));
            None
        }
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err("MAST_SETUP_TOKEN must be valid UTF-8".into());
        }
        Err(std::env::VarError::NotPresent) if require_setup_token => {
            if store.count_users().await.map_err(|e| e.to_string())? == 0 {
                let (token, _) = mast_crypto::generate_session_token();
                config.setup_token = Some(token.clone());
                Some(token)
            } else {
                None
            }
        }
        Err(std::env::VarError::NotPresent) => None,
    };
    let proxy_listener = match proxy_bind {
        Some(addr) => {
            if !addr.ip().is_loopback() {
                tracing::warn!(
                    %addr,
                    "MITM CONNECT proxy bound to non-loopback address; Proxy-Authorization is cleartext HTTP — keep behind a private tailnet or loopback"
                );
            }
            let ca_dir = resolve_ca_dir(ca_dir, &storage.db);
            let ca = MitmCa::load_or_generate(
                &ca_dir.join("mast-proxy-ca.crt"),
                &ca_dir.join("mast-proxy-ca.key"),
            )
            .map_err(|e| format!("could not load MITM Root CA from {}: {e}", ca_dir.display()))?;
            tracing::info!(ca_dir = %ca_dir.display(), "MITM Root CA loaded");
            config.mitm_ca = Some(Arc::new(ca));
            Some(
                tokio::net::TcpListener::bind(addr)
                    .await
                    .map_err(|e| format!("could not bind proxy {addr}: {e}"))?,
            )
        }
        None => None,
    };
    let public = config.public_base_url.clone();
    let oidc_count = config.oidc_providers.len();
    let state = AppState::new(store, host_key, config).map_err(|e| e.to_string())?;
    if let (Some(listener), Some(ca)) = (proxy_listener, state.mitm_ca.clone()) {
        let addr = listener
            .local_addr()
            .map_err(|e| format!("proxy listener: {e}"))?;
        let server = Arc::new(MitmProxyServer::new(state.http_broker.clone(), ca));
        tokio::spawn(async move {
            if let Err(error) = server.serve(listener).await {
                tracing::error!(%error, "MITM CONNECT proxy stopped");
            }
        });
        tracing::info!(%addr, "MITM CONNECT proxy listening");
        println!(
            "MITM CONNECT proxy listening on http://{addr} (Root CA: {public}/api/v1/ca/cert)"
        );
    }
    if oidc_count > 0 {
        let callback = mast_server::routes::oidc::callback_url(&state);
        tracing::info!(providers = oidc_count, %callback, "OIDC SSO enabled; register this callback with the provider");
    }
    let unlocked = state
        .bootstrap_auto_unlock_vaults()
        .await
        .map_err(|e| e.to_string())?;
    let _sweeper = state.spawn_sweeper();
    if let Some(dir) = &ui_dir {
        tracing::warn!(ui_dir = %dir.root().display(), "serving the Web UI from disk instead of the embedded build (development only)");
    }
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| format!("could not bind {bind}: {e}"))?;
    if let Some(token) = generated_setup_token {
        eprintln!(
            "MAST first-run setup token (one-time): {}",
            token.expose_secret()
        );
    }
    tracing::info!(%bind, public_url = %public, auto_unlocked_vaults = unlocked, pq_tls = mast_crypto::pq_kex_groups_enabled(), "MAST listening");
    println!(
        "MAST listening on http://{bind} (public URL {public}); {unlocked} auto-unlock vault(s) unsealed"
    );
    axum_serve(listener, state, ui_dir, shutdown).await
}

/// SIGINT, or SIGTERM from `podman stop` / systemd. The container runs `mast` as PID 1,
/// where the kernel discards SIGTERM unless a handler is installed, so the handler is
/// registered on call rather than when the returned future is first polled.
fn shutdown_signal() -> Result<impl Future<Output = ()>, String> {
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| format!("could not install the SIGTERM handler: {e}"))?;
    Ok(async move {
        #[cfg(unix)]
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
    })
}

async fn axum_serve(
    listener: tokio::net::TcpListener,
    state: AppState,
    ui_dir: Option<UiDir>,
    shutdown: impl Future<Output = ()>,
) -> Result<(), String> {
    tokio::select! {
        result = mast_server::serve_with_ui_dir(listener, state, ui_dir) => result.map_err(|e| e.to_string()),
        _ = shutdown => {
            println!("shutting down; RAM-locked vault keys are discarded");
            Ok(())
        }
    }
}

#[cfg(feature = "demo-upstream")]
async fn demo_upstream(bind: SocketAddr, ntfy_bind: SocketAddr) -> Result<(), String> {
    mast_crypto::install_pq_crypto_provider().map_err(|e| e.to_string())?;
    let upstream = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| format!("could not bind {bind}: {e}"))?;
    let ntfy = tokio::net::TcpListener::bind(ntfy_bind)
        .await
        .map_err(|e| format!("could not bind {ntfy_bind}: {e}"))?;
    let servers = mast_server::demo::DemoServers::start(upstream, ntfy)
        .await
        .map_err(|e| e.to_string())?;
    println!(
        "Demo OAuth 2.1 MCP upstream (Streamable HTTP): {}",
        servers.upstream.mcp_url()
    );
    println!(
        "Demo OAuth 2.1 MCP upstream (legacy SSE):      {}",
        servers.upstream.sse_url()
    );
    println!(
        "Demo upstream state:                           {}/_demo/state",
        servers.upstream.base_url
    );
    println!(
        "Demo ntfy receiver (publish base URL):         {}",
        servers.ntfy.base_url
    );
    println!(
        "Demo ntfy alerts feed:                         {}/_demo/alerts",
        servers.ntfy.base_url
    );
    let _ = tokio::signal::ctrl_c().await;
    Ok(())
}

/// Probes the public health endpoint. No session, token or password is read or sent, and errors
/// never repeat the response. Output names only the origin: a path prefix may hold a proxy's
/// token, and health output ends up in logs.
async fn health(args: HealthArgs) -> Result<(), String> {
    let base = ServerUrl::parse(&args.url)?;
    let origin = base.url().origin().ascii_serialization();
    let response = session::http_client(&base)?
        .get(format!("{base}/api/v1/health"))
        .timeout(Duration::from_secs(args.timeout_secs))
        .send()
        .await
        .map_err(|e| match e.is_timeout() {
            true => format!("{origin} did not answer within {}s", args.timeout_secs),
            false => format!("could not reach {origin}: {}", e.without_url()),
        })?;
    let status = response.status();
    if status != reqwest::StatusCode::OK {
        return Err(format!("{origin} is unhealthy: HTTP {}", status.as_u16()));
    }
    let body: serde_json::Value = response.json().await.map_err(|e| match e.is_timeout() {
        true => format!("{origin} did not answer within {}s", args.timeout_secs),
        false => format!("{origin} did not return a MAST health response"),
    })?;
    if body["status"] != "ok" {
        return Err(format!("{origin} is unhealthy: its status is not \"ok\""));
    }
    let version = body["version"].as_str();
    if args.json {
        return terminal::emit_json(
            &serde_json::json!({ "status": "ok", "url": origin, "version": version }),
        );
    }
    let version = version.unwrap_or("unknown version");
    println!("{origin} is healthy ({})", terminal::printable(version));
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing();
    match run(cli.command).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {}", terminal::printable(&error));
            ExitCode::FAILURE
        }
    }
}

async fn run(command: Command) -> Result<ExitCode, String> {
    let result = match command {
        Command::Serve {
            bind,
            storage,
            audit_signing_key,
            public_url,
            jit_hold_secs,
            session_ttl_hours,
            proxy_timeout_secs,
            proxy_bind,
            ca_dir,
            oidc_config,
            ui_dir,
            require_setup_token,
        } => {
            serve(ServeArgs {
                bind,
                storage,
                audit_signing_key,
                public_url,
                jit_hold_secs,
                session_ttl_hours,
                proxy_timeout_secs,
                proxy_bind,
                ca_dir,
                oidc_config,
                ui_dir,
                require_setup_token,
            })
            .await
        }
        Command::Health(args) => health(args).await,
        Command::Init {
            username,
            display_name,
            email,
            password_env,
            storage,
            audit_signing_key,
            recovery_dir,
        } => {
            offline::init(offline::InitArgs {
                username,
                display_name,
                email,
                password_env,
                db: storage.db,
                host_key: storage.host_key,
                audit_signing_key,
                recovery_dir,
            })
            .await
        }
        Command::Login(args) => login::login(&args.config()?, args.browser).await,
        Command::Logout(args) => login::logout(&args.config(None)?).await,
        Command::Whoami(args) => {
            let username = requested_username(args.username.as_deref())?;
            login::whoami(&args.session.config(username)?).await
        }
        Command::Audit {
            command:
                AuditCommand::List {
                    limit,
                    before_seq,
                    decision,
                    service_id,
                    agent_id,
                    agent_token_id,
                    event_type,
                    exclude_event_types,
                    remote,
                },
        } => {
            remote::audit_list(
                &remote.config()?,
                remote::AuditListArgs {
                    limit,
                    before_seq,
                    decision,
                    service_id,
                    agent_id,
                    agent_token_id,
                    event_type,
                    exclude_event_types,
                },
            )
            .await
        }
        Command::Audit {
            command:
                AuditCommand::ExportKey {
                    db,
                    audit_signing_key,
                    out,
                    json,
                },
        } => offline::audit_export_key(&db, audit_signing_key.as_deref(), out.as_deref(), json),
        Command::Audit {
            command:
                AuditCommand::Checkpoint {
                    db,
                    audit_signing_key,
                    out,
                    json,
                },
        } => {
            offline::audit_checkpoint(&db, audit_signing_key.as_deref(), out.as_deref(), json).await
        }
        Command::Audit {
            command:
                AuditCommand::Archive {
                    db,
                    audit_signing_key,
                    out,
                    manifest,
                    older_than_days,
                    before_seq,
                    vacuum,
                },
        } => {
            offline::audit_archive(
                &db,
                audit_signing_key.as_deref(),
                &out,
                manifest.as_deref(),
                older_than_days,
                before_seq,
                vacuum,
            )
            .await
        }
        Command::Audit {
            command:
                AuditCommand::VerifyArchive {
                    file,
                    manifest,
                    verifying_key,
                    expected_prev_hash,
                    expected_start_seq,
                    expected_sha256,
                    expected_end_seq,
                },
        } => offline::verify_archive(
            &file,
            manifest.as_deref(),
            verifying_key.as_deref(),
            expected_prev_hash.as_deref(),
            expected_start_seq,
            expected_sha256.as_deref(),
            expected_end_seq,
        ),
        Command::Audit {
            command:
                AuditCommand::Verify {
                    db,
                    verifying_key,
                    expect_checkpoint,
                },
        } => {
            match offline::audit_verify(&db, verifying_key.as_deref(), expect_checkpoint.as_deref())
                .await
            {
                Ok(true) => Ok(()),
                Ok(false) => return Ok(ExitCode::from(2)),
                Err(error) => Err(error),
            }
        }
        Command::Vault { command } => match command {
            VaultCommand::List { remote } => remote::vault_list(&remote.config()?).await,
            VaultCommand::Create {
                slug,
                name,
                lock_policy,
                unmatched_host_policy,
                auto_lock_seconds,
                master_password_env,
                remote,
            } => {
                remote::vault_create(
                    &remote.config()?,
                    remote::VaultCreateArgs {
                        slug,
                        display_name: name,
                        lock_policy,
                        unmatched_host_policy,
                        auto_lock_seconds,
                        master_password_env,
                    },
                )
                .await
            }
            VaultCommand::Unlock {
                vault,
                master_password_env,
                remote,
            } => {
                remote::vault_unlock(&remote.config()?, &vault, master_password_env.as_deref())
                    .await
            }
            VaultCommand::Lock { vault, remote } => {
                remote::lock(&remote.config()?, Some(&vault)).await
            }
            VaultCommand::PanicLock { remote } => remote::lock(&remote.config()?, None).await,
        },
        Command::Service { command } => match command {
            ServiceCommand::List { vault, remote } => {
                remote::service_list(&remote.config()?, &vault).await
            }
            ServiceCommand::Add(args) => {
                let ServiceAddCliArgs {
                    vault,
                    slug,
                    name,
                    kind,
                    auth_mode,
                    upstream_url,
                    mcp_transport,
                    audit_redaction,
                    secret_env,
                    header_name,
                    header_prefix,
                    cookie_name,
                    cookie_value_env,
                    placeholder,
                    path_prefix,
                    allowed_hosts,
                    allowed_cidrs,
                    oauth_client_id_env,
                    oauth_client_secret_env,
                    oauth_scopes,
                    oauth_authorize_url,
                    oauth_token_url,
                    oauth_issuer,
                    oauth_token_auth_method,
                    login_username,
                    login_password_env,
                    allow_break_glass,
                    generate_ssh_ca,
                    remote,
                } = *args;
                remote::service_add(
                    &remote.config()?,
                    remote::ServiceAddArgs {
                        vault,
                        slug,
                        display_name: name,
                        service_kind: kind,
                        auth_mode,
                        upstream_url,
                        mcp_transport,
                        audit_redaction_mode: audit_redaction,
                        secret_env,
                        header_name,
                        header_prefix,
                        cookie_name,
                        cookie_value_env,
                        placeholder,
                        path_prefix,
                        allowed_hosts,
                        allowed_cidrs,
                        oauth_client_id_env,
                        oauth_client_secret_env,
                        oauth_scopes,
                        oauth_authorize_url,
                        oauth_token_url,
                        oauth_issuer,
                        oauth_token_auth_method,
                        login_username,
                        login_password_env,
                        allow_break_glass,
                        generate_ssh_ca,
                    },
                )
                .await
            }
            ServiceCommand::Delete {
                vault,
                service,
                remote,
            } => remote::service_delete(&remote.config()?, &vault, &service).await,
            ServiceCommand::OauthStart {
                vault,
                service,
                callback_mode,
                custom_redirect_uri,
                scopes,
                remote,
            } => {
                remote::service_oauth_start(
                    &remote.config()?,
                    &vault,
                    &service,
                    &callback_mode,
                    custom_redirect_uri.as_deref(),
                    &scopes,
                )
                .await
            }
            ServiceCommand::OauthPaste {
                vault,
                service,
                state,
                redirect_url,
                remote,
            } => {
                remote::service_oauth_paste(
                    &remote.config()?,
                    &vault,
                    &service,
                    &state,
                    &redirect_url,
                )
                .await
            }
            ServiceCommand::SyncTools {
                vault,
                service,
                remote,
            } => remote::service_sync_tools(&remote.config()?, &vault, &service).await,
        },
        Command::Agent { command } => match command {
            AgentCommand::List { remote } => remote::agent_list(&remote.config()?).await,
            AgentCommand::Create {
                slug,
                name,
                description,
                remote,
            } => remote::agent_create(&remote.config()?, &slug, &name, &description).await,
            AgentCommand::MintToken {
                agent,
                label,
                expires_days,
                remote,
            } => remote::agent_mint_token(&remote.config()?, &agent, &label, expires_days).await,
        },
        Command::Grant { command } => match command {
            GrantCommand::List { remote } => remote::grant_list(&remote.config()?).await,
            GrantCommand::Set {
                agent,
                vault,
                service,
                unknown,
                preset,
                destructive,
                new_only,
                sync,
                dry_run,
                plan_digest,
                rules,
                remote,
            } => {
                remote::grant_set(
                    &remote.config()?,
                    &remote::GrantSetArgs {
                        agent,
                        vault,
                        service,
                        unknown,
                        preset,
                        destructive,
                        new_only,
                        sync,
                        dry_run,
                        plan_digest,
                        rules,
                    },
                )
                .await
            }
            GrantCommand::Revoke {
                agent,
                vault,
                service,
                remote,
            } => remote::grant_revoke(&remote.config()?, &agent, &vault, &service).await,
        },
        Command::Bundle { command } => match command {
            BundleCommand::List { remote } => remote::bundle_list(&remote.config()?).await,
            BundleCommand::Create {
                slug,
                name,
                description,
                entries,
                remote,
            } => {
                remote::bundle_create(&remote.config()?, &slug, &name, &description, &entries).await
            }
        },
        Command::Apply {
            file,
            restore_revoked,
            dry_run,
            yes,
            remote,
        } => {
            let args = manifest::ApplyArgs {
                restore_revoked,
                dry_run,
                yes,
            };
            manifest::apply(&remote.config()?, &file, args).await
        }
        Command::Recovery { command } => match command {
            RecoveryCommand::Export {
                vault,
                storage,
                recipient_public_key,
                master_password_env,
                out_dir,
            } => {
                offline::recovery_export(offline::ExportArgs {
                    vault,
                    db: storage.db,
                    host_key: storage.host_key,
                    recipient_public_key,
                    master_password_env,
                    out_dir,
                })
                .await
            }
            RecoveryCommand::Restore {
                kit,
                secret_env,
                storage,
                new_master_password_env,
            } => {
                offline::recovery_restore(offline::RestoreArgs {
                    kit,
                    secret_env,
                    db: storage.db,
                    host_key: storage.host_key,
                    new_master_password_env,
                })
                .await
            }
        },
        Command::Mfa {
            command: MfaCommand::Disable { username, db },
        } => offline::mfa_disable(&db, &username).await,
        #[cfg(feature = "demo-upstream")]
        Command::DemoUpstream { bind, ntfy_bind } => demo_upstream(bind, ntfy_bind).await,
    };
    result.map(|()| ExitCode::SUCCESS)
}
