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
        Self::from_pool(pool).await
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
    pub(crate) async fn begin_immediate(&self) -> MastResult<Transaction<'static, Sqlite>> {
        self.pool
            .begin_with("BEGIN IMMEDIATE")
            .await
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
