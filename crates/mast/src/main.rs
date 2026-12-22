//! `mast` — single binary for the MAST capability broker, vault, and MCP gateway.

mod offline;
mod remote;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use mast_broker::{MitmCa, MitmProxyServer};
use mast_server::state::OidcProviderConfig;
use mast_server::{AppState, ServerConfig};
use mast_store::SqliteStore;

#[derive(Parser)]
#[command(name = "mast", version, about = "MAST — MCP, Access & Secrets Trust")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args, Clone)]
struct StorageArgs {
    /// SQLite database path.
    #[arg(long, default_value = "./mast.db", env = "MAST_DB")]
    db: PathBuf,
    /// Host-sealed key file used to auto-unlock `auto_unlock` Vaults (created 0600 if missing).
    #[arg(long, default_value = "./mast-host.key", env = "MAST_HOST_KEY")]
    host_key: PathBuf,
}

#[derive(Args, Clone)]
struct RemoteArgs {
    /// Base URL of the running MAST instance.
    #[arg(long, default_value = "http://127.0.0.1:8443", env = "MAST_URL")]
    url: String,
    #[arg(long, env = "MAST_USERNAME")]
    username: String,
    /// Name of the environment variable holding the account password.
    #[arg(long, default_value = "MAST_PASSWORD")]
    password_env: String,
}

#[derive(Subcommand)]
enum Command {
    /// Run the HTTP API, MCP gateway, and embedded Web UI.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8443", env = "MAST_BIND")]
        bind: SocketAddr,
        #[command(flatten)]
        storage: StorageArgs,
        /// Externally visible origin (defaults to http://<bind>).
        #[arg(long, env = "MAST_PUBLIC_URL")]
        public_url: Option<String>,
        /// Seconds an `ask` tool call is held open waiting for an inline approval.
        #[arg(long, default_value_t = 60, env = "MAST_JIT_HOLD_SECS")]
        jit_hold_secs: u64,
        /// Optional explicit HTTPS CONNECT (MITM) proxy listener for `http_upstream`
        /// Services. Its in-memory Root CA is served at `GET /api/v1/ca/cert`.
        #[arg(long, env = "MAST_PROXY_BIND")]
        proxy_bind: Option<SocketAddr>,
        /// Directory holding the persistent MITM Root CA (`mast-proxy-ca.crt` +
        /// `mast-proxy-ca.key`, created on first run). Defaults to `<db dir>/ca`.
        #[arg(long, env = "MAST_CA_DIR")]
        ca_dir: Option<PathBuf>,
        /// Optional JSON file with an array of OIDC SSO provider configs.
        #[arg(long, env = "MAST_OIDC_CONFIG")]
        oidc_config: Option<PathBuf>,
    },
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
        /// Directory for the Recovery Kit and its one-time secret key (defaults to the db directory).
        #[arg(long)]
        recovery_dir: Option<PathBuf>,
    },
    /// Audit log commands.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Lock Vaults on a running MAST instance.
    Vault {
        #[command(subcommand)]
        command: VaultCommand,
    },
    /// Offline hybrid ML-KEM-768 + X25519 Recovery Kit export / restore.
    Recovery {
        #[command(subcommand)]
        command: RecoveryCommand,
    },
    /// Run the live-demo OAuth 2.1 MCP upstream and ntfy receiver.
    DemoUpstream {
        #[arg(long, default_value = "127.0.0.1:18444")]
        bind: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:18445")]
        ntfy_bind: SocketAddr,
    },
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Replay the SHA-512 audit hash chain; exits non-zero if it was tampered with.
    Verify {
        #[arg(long, default_value = "./mast.db", env = "MAST_DB")]
        db: PathBuf,
    },
}

#[derive(Subcommand)]
enum VaultCommand {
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

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,sqlx=warn"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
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
    public_url: Option<String>,
    jit_hold_secs: u64,
    proxy_bind: Option<SocketAddr>,
    ca_dir: Option<PathBuf>,
    oidc_config: Option<PathBuf>,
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
        public_url,
        jit_hold_secs,
        proxy_bind,
        ca_dir,
        oidc_config,
    } = args;
    mast_crypto::install_pq_crypto_provider().map_err(|e| e.to_string())?;
    let store = Arc::new(open_store(&storage.db).await?);
    let host_key =
        mast_crypto::load_or_create_host_key(&storage.host_key).map_err(|e| e.to_string())?;
    let default_public = if bind.ip().is_unspecified() {
        format!("http://localhost:{}", bind.port())
    } else {
        format!("http://{bind}")
    };
    let mut config = ServerConfig::new(public_url.unwrap_or(default_public));
    config.jit_hold = Duration::from_secs(jit_hold_secs);
    if let Some(path) = &oidc_config {
        config.oidc_providers = load_oidc_config(path)?;
    }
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
        tracing::info!(providers = oidc_count, "OIDC SSO enabled");
    }
    let unlocked = state
        .bootstrap_auto_unlock_vaults()
        .await
        .map_err(|e| e.to_string())?;
    let _sweeper = state.spawn_sweeper();
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| format!("could not bind {bind}: {e}"))?;
    tracing::info!(%bind, public_url = %public, auto_unlocked_vaults = unlocked, pq_tls = mast_crypto::pq_kex_groups_enabled(), "MAST listening");
    println!(
        "MAST listening on http://{bind} (public URL {public}); {unlocked} auto-unlock vault(s) unsealed"
    );
    axum_serve(listener, state).await
}

async fn axum_serve(listener: tokio::net::TcpListener, state: AppState) -> Result<(), String> {
    tokio::select! {
        result = mast_server::serve(listener, state) => result.map_err(|e| e.to_string()),
        _ = tokio::signal::ctrl_c() => {
            println!("shutting down; RAM-locked vault keys are discarded");
            Ok(())
        }
    }
}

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

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing();
    let result = match cli.command {
        Command::Serve {
            bind,
            storage,
            public_url,
            jit_hold_secs,
            proxy_bind,
            ca_dir,
            oidc_config,
        } => {
            serve(ServeArgs {
                bind,
                storage,
                public_url,
                jit_hold_secs,
                proxy_bind,
                ca_dir,
                oidc_config,
            })
            .await
        }
        Command::Init {
            username,
            display_name,
            email,
            password_env,
            storage,
            recovery_dir,
        } => {
            offline::init(offline::InitArgs {
                username,
                display_name,
                email,
                password_env,
                db: storage.db,
                host_key: storage.host_key,
                recovery_dir,
            })
            .await
        }
        Command::Audit {
            command: AuditCommand::Verify { db },
        } => match offline::audit_verify(&db).await {
            Ok(true) => Ok(()),
            Ok(false) => return ExitCode::from(2),
            Err(error) => Err(error),
        },
        Command::Vault { command } => match command {
            VaultCommand::Lock { vault, remote } => {
                remote::lock(
                    &remote.url,
                    &remote.username,
                    &remote.password_env,
                    Some(&vault),
                )
                .await
            }
            VaultCommand::PanicLock { remote } => {
                remote::lock(&remote.url, &remote.username, &remote.password_env, None).await
            }
        },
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
        Command::DemoUpstream { bind, ntfy_bind } => demo_upstream(bind, ntfy_bind).await,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
