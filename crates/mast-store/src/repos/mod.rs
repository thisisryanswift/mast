mod action_tokens;
mod agents;
mod approvals;
mod audit;
mod authority;
pub(crate) mod grants;
mod mfa;
mod notifications;
mod services;
mod shared_vaults;
mod slices34;
mod users;
mod vaults;

use mast_core::{MastError, MastResult};
use sqlx::sqlite::{SqliteQueryResult, SqliteRow};

use crate::error::map_sqlx;

fn map_opt<T>(
    row: Result<Option<SqliteRow>, sqlx::Error>,
    f: fn(&SqliteRow) -> MastResult<T>,
) -> MastResult<Option<T>> {
    row.map_err(map_sqlx)?.as_ref().map(f).transpose()
}

fn map_all<T>(
    rows: Result<Vec<SqliteRow>, sqlx::Error>,
    f: fn(&SqliteRow) -> MastResult<T>,
) -> MastResult<Vec<T>> {
    rows.map_err(map_sqlx)?.iter().map(f).collect()
}

fn exec_done(res: Result<SqliteQueryResult, sqlx::Error>) -> MastResult<()> {
    res.map(|_| ()).map_err(map_sqlx)
}

fn affected(res: Result<SqliteQueryResult, sqlx::Error>) -> MastResult<u64> {
    res.map(|r| r.rows_affected()).map_err(map_sqlx)
}

/// For updates addressed by primary key: zero affected rows means the target is gone.
fn require_one(res: Result<SqliteQueryResult, sqlx::Error>, what: &str) -> MastResult<()> {
    match affected(res)? {
        0 => Err(MastError::NotFound(format!("{what} not found"))),
        _ => Ok(()),
    }
}
