//! What a User may do, checked under the write lock: whatever the caller checked before may
//! predate a demotion, a removal or the account being disabled.

use mast_core::*;
use sqlx::SqliteConnection;

use crate::error::{corrupt, map_sqlx};

/// The role of an enabled User.
pub(super) async fn require_enabled(
    conn: &mut SqliteConnection,
    user: &UserId,
) -> MastResult<UserRole> {
    let role: Option<String> =
        sqlx::query_scalar("SELECT role FROM users WHERE id = ? AND disabled_at IS NULL")
            .bind(user.as_str())
            .fetch_optional(conn)
            .await
            .map_err(map_sqlx)?;
    let role = role.ok_or_else(|| MastError::Forbidden("Account is disabled".into()))?;
    UserRole::parse(&role).ok_or_else(|| corrupt("users.role", &role))
}

pub(super) async fn require_admin(conn: &mut SqliteConnection, actor: &UserId) -> MastResult<()> {
    match require_enabled(conn, actor).await? {
        UserRole::Admin => Ok(()),
        _ => Err(MastError::Forbidden("Administrator role required".into())),
    }
}

/// What an enabled User is in a Vault, if anything.
async fn vault_role(
    conn: &mut SqliteConnection,
    actor: &UserId,
    vault_id: &VaultId,
) -> MastResult<Option<(VaultMemberRole, UserRole)>> {
    let role = require_enabled(conn, actor).await?;
    let member: Option<String> =
        sqlx::query_scalar("SELECT role FROM vault_members WHERE vault_id = ? AND user_id = ?")
            .bind(vault_id.as_str())
            .bind(actor.as_str())
            .fetch_optional(conn)
            .await
            .map_err(map_sqlx)?;
    member
        .map(|raw| {
            VaultMemberRole::parse(&raw)
                .map(|member| (member, role))
                .ok_or_else(|| corrupt("vault_members.role", &raw))
        })
        .transpose()
}

/// Checks ADR 0006: only an `owner` changes a Vault's settings, members and keys.
pub(super) async fn require_owner(
    conn: &mut SqliteConnection,
    actor: &UserId,
    vault_id: &VaultId,
) -> MastResult<()> {
    match vault_role(conn, actor, vault_id).await? {
        Some((role, _)) if role.can_manage_members() => Ok(()),
        _ => Err(MastError::Forbidden("Vault owner role required".into())),
    }
}

/// Checks ADR 0006: `owner`/`editor` of the Vault edit its Services, and only an Admin sets
/// private or loopback egress.
pub(super) async fn require_editor(
    conn: &mut SqliteConnection,
    actor: &UserId,
    vault_id: &VaultId,
    requires_admin: bool,
) -> MastResult<()> {
    let role = vault_role(conn, actor, vault_id).await?;
    let Some((_, user_role)) = role.filter(|(role, _)| role.can_edit_services()) else {
        return Err(MastError::Forbidden(
            "Vault owner or editor role required".into(),
        ));
    };
    if requires_admin && user_role != UserRole::Admin {
        return Err(MastError::Forbidden(
            "Private or loopback egress overrides require an administrator".into(),
        ));
    }
    Ok(())
}
