use std::str::FromStr;
use std::time::Duration;

use mast_core::{MastError, MastResult};
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
};
use sqlx::{Sqlite, Transaction};

use crate::error::{map_migrate, map_sqlx};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

const BUSY_TIMEOUT: Duration = Duration::from_millis(5000);

/// SQLite-backed implementation of every MAST repository trait.
///
/// Cheap to clone: wraps an `Arc`-backed [`SqlitePool`].
#[derive(Clone, Debug)]
pub struct SqliteStore {
    pool: SqlitePool,
}

impl SqliteStore {
    /// Opens (creating if missing) a file-backed database in WAL mode and runs migrations.
    ///
    /// Accepts `sqlite://path/to/mast.db` style URLs or a bare filesystem path.
    pub async fn connect(database_url: &str) -> MastResult<Self> {
        if database_url.contains(":memory:") || database_url.contains("mode=memory") {
            return Err(MastError::Validation(
                "use SqliteStore::connect_in_memory for in-memory databases".to_string(),
            ));
        }
        let file_path = extract_sqlite_file_path(database_url);
        if let Some(path) = &file_path {
            ensure_private_sqlite_file(path)?;
        }
        let options = if database_url.starts_with("sqlite:") {
            SqliteConnectOptions::from_str(database_url).map_err(map_sqlx)?
        } else {
            SqliteConnectOptions::new().filename(database_url)
        };
        let options = base_options(options)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal);
        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(options)
            .await
            .map_err(map_sqlx)?;
        let store = Self::from_pool(pool).await?;
        if let Some(path) = &file_path {
            harden_sqlite_sidecars(path);
        }
        Ok(store)
    }

    /// Opens a private in-memory database (shared across this store's pooled connections).
    pub async fn connect_in_memory() -> MastResult<Self> {
        // `:memory:` yields a uniquely named shared-cache database per options instance.
        let options =
            base_options(SqliteConnectOptions::from_str("sqlite::memory:").map_err(map_sqlx)?);
        // The database lives only while a connection is open, so pin one forever.
        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(options)
            .await
            .map_err(map_sqlx)?;
        Self::from_pool(pool).await
    }

    async fn from_pool(pool: SqlitePool) -> MastResult<Self> {
        MIGRATOR.run(&pool).await.map_err(map_migrate)?;
        Ok(Self { pool })
    }

    pub(crate) fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Starts a write transaction that takes the RESERVED lock up front so
    /// read-then-write sequences serialize across connections.
    ///
    /// Runs in its own task, because sqlx 0.8 is not cancellation-safe here: a caller dropped
    /// (say, by a disconnecting client) just after SQLite ran a custom `BEGIN` would return the
    /// connection to the pool with the transaction still open, locking out every later writer.
    /// A finished task whose caller is gone drops the `Transaction` instead, which rolls back.
    pub(crate) async fn begin_immediate(&self) -> MastResult<Transaction<'static, Sqlite>> {
        let pool = self.pool.clone();
        tokio::spawn(async move { pool.begin_with("BEGIN IMMEDIATE").await })
            .await
            .map_err(|_| MastError::Storage("write transaction could not start".into()))?
            .map_err(map_sqlx)
    }

    /// Closes all pooled connections.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}

fn base_options(options: SqliteConnectOptions) -> SqliteConnectOptions {
    options
        .foreign_keys(true)
        .busy_timeout(BUSY_TIMEOUT)
        .synchronous(SqliteSynchronous::Normal)
}

fn extract_sqlite_file_path(database_url: &str) -> Option<std::path::PathBuf> {
    let raw = if let Some(rest) = database_url.strip_prefix("sqlite://") {
        rest
    } else if let Some(rest) = database_url.strip_prefix("sqlite:") {
        rest
    } else {
        database_url
    };
    let path_part = raw.split('?').next().unwrap_or(raw);
    if path_part.is_empty() || path_part == ":memory:" {
        None
    } else {
        Some(std::path::PathBuf::from(path_part))
    }
}

#[cfg(unix)]
fn ensure_private_sqlite_file(path: &std::path::Path) -> MastResult<()> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| MastError::Storage(format!("failed to create db dir: {e}")))?;
    }
    if !path.exists() {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| MastError::Storage(format!("failed to create private db file: {e}")))?;
    } else {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| MastError::Storage(format!("failed to harden db permissions: {e}")))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_sqlite_file(_path: &std::path::Path) -> MastResult<()> {
    Ok(())
}

#[cfg(unix)]
fn harden_sqlite_sidecars(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;

    for suffix in ["", "-wal", "-shm"] {
        let mut os = path.as_os_str().to_os_string();
        os.push(suffix);
        let p = std::path::PathBuf::from(os);
        if p.exists() {
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
        }
    }
}

#[cfg(not(unix))]
fn harden_sqlite_sidecars(_path: &std::path::Path) {}
