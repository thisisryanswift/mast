use mast_core::MastError;
use sqlx::error::ErrorKind;

/// Maps sqlx errors into domain errors without leaking bound values.
///
/// SQLite constraint messages name the table/column (e.g.
/// `UNIQUE constraint failed: users.username`) but never the offending value.
pub(crate) fn map_sqlx(err: sqlx::Error) -> MastError {
    match err {
        sqlx::Error::RowNotFound => MastError::NotFound("record not found".to_string()),
        sqlx::Error::Database(db) => match db.kind() {
            ErrorKind::UniqueViolation => MastError::Conflict(db.message().to_string()),
            ErrorKind::ForeignKeyViolation => MastError::Validation(db.message().to_string()),
            ErrorKind::CheckViolation | ErrorKind::NotNullViolation => {
                MastError::Validation(db.message().to_string())
            }
            _ => MastError::Storage(db.message().to_string()),
        },
        other => MastError::Storage(other.to_string()),
    }
}

pub(crate) fn map_migrate(err: sqlx::migrate::MigrateError) -> MastError {
    MastError::Storage(format!("migration failed: {err}"))
}

/// A stored value could not be decoded into its domain type (e.g. unknown enum string).
pub(crate) fn corrupt(column: &str, raw: &str) -> MastError {
    MastError::Storage(format!(
        "invalid stored value in column `{column}`: {raw:?}"
    ))
}

/// The caller's Service row is outdated: its `upstream_url` has since been replaced.
pub(crate) fn endpoint_changed() -> MastError {
    MastError::Conflict("service endpoint changed concurrently; retry".to_string())
}
