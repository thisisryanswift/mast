mod common;

use common::*;
use mast_core::*;
use mast_store::*;
use sqlx::Connection;
use sqlx::sqlite::SqliteConnection;

const TABLES: [&str; 17] = [
    "users",
    "user_passkeys",
    "user_sessions",
    "vaults",
    "vault_key_wrappers",
    "services",
    "credentials",
    "oauth_pending_flows",
    "agents",
    "agent_tokens",
    "grants",
    "policy_rules",
    "approval_requests",
    "ephemeral_leases",
    "notification_channels",
    "audit_events",
    "approval_action_tokens",
];

#[tokio::test]
async fn file_store_migrates_every_table_as_strict_in_wal_mode() {
    let db = TempDb::new();
    let s = SqliteStore::connect(&db.url()).await.unwrap();
    s.close().await;

    let mut conn = SqliteConnection::connect(&db.url()).await.unwrap();
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(mode, "wal");
    for table in TABLES {
        let strict: Option<i64> =
            sqlx::query_scalar("SELECT strict FROM pragma_table_list WHERE name = ?")
                .bind(table)
                .fetch_optional(&mut conn)
                .await
                .unwrap();
        assert_eq!(strict, Some(1), "table {table} must exist and be STRICT");
    }

    // STRICT rejects a TEXT value in an INTEGER column.
    let err = sqlx::query(
        "INSERT INTO users (id, username, display_name, role, created_at, updated_at) \
         VALUES ('u1', 'alice', 'Alice', 'member', 'not-a-number', 0)",
    )
    .execute(&mut conn)
    .await
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("cannot store TEXT value in INTEGER column")
    );
}

#[tokio::test]
async fn reconnecting_to_existing_file_is_idempotent_and_keeps_data() {
    let db = TempDb::new();
    let s = SqliteStore::connect(&db.url()).await.unwrap();
    s.create_user(&user("alice")).await.unwrap();
    s.close().await;

    let s = SqliteStore::connect(db.path.to_str().unwrap())
        .await
        .unwrap();
    assert_eq!(s.count_users().await.unwrap(), 1);
}

#[tokio::test]
async fn connect_rejects_memory_url() {
    let err = SqliteStore::connect("sqlite::memory:").await.unwrap_err();
    assert!(matches!(err, MastError::Validation(_)));
}

#[tokio::test]
async fn foreign_keys_are_enforced_and_map_to_validation() {
    let s = store().await;
    let err = s
        .create_vault(&vault(&UserId::new(), "orphan"))
        .await
        .unwrap_err();
    assert!(matches!(err, MastError::Validation(_)), "{err:?}");
}

#[tokio::test]
async fn unique_violations_map_to_conflict() {
    let s = store().await;
    s.create_user(&user("alice")).await.unwrap();
    let err = s.create_user(&user("alice")).await.unwrap_err();
    assert!(matches!(err, MastError::Conflict(_)), "{err:?}");
}

#[tokio::test]
async fn restrict_prevents_deleting_vault_owner_and_cascades_vault_children() {
    let db = TempDb::new();
    let s = SqliteStore::connect(&db.url()).await.unwrap();
    let f = fixture(&s, "alice").await;
    s.close().await;

    let mut conn = SqliteConnection::connect(&db.url()).await.unwrap();
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&mut conn)
        .await
        .unwrap();
    let err = sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(f.user.id.as_str())
        .execute(&mut conn)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("FOREIGN KEY"));
    conn.close().await.unwrap();

    let s = SqliteStore::connect(&db.url()).await.unwrap();
    assert!(s.delete_vault(&f.vault.id).await.unwrap());
    assert!(s.get_service_by_id(&f.service.id).await.unwrap().is_none());
    assert!(s.get_grant_by_id(&f.grant.id).await.unwrap().is_none());
}
