//! SQLite WAL+STRICT persistence behind domain repository traits.
//!
//! All SQL in MAST lives in this crate. Callers depend on the async traits in
//! [`traits`] (re-exported at the crate root) and construct a [`SqliteStore`].
//!
//! Callers own ID generation and timestamps: create methods take fully formed
//! `mast_core` domain structs, and time-sensitive queries take an explicit
//! `now_ms` so behavior stays deterministic under test.

mod error;
mod repos;
mod rows;
mod store;
pub mod traits;

pub use store::SqliteStore;
pub use traits::{
    AgentRepo, ApprovalDecision, ApprovalOutcome, ApprovalRepo, AuditListFilter, AuditRepo,
    BundleRepo, CredentialRepo, GrantListFilter, GrantRepo, InboundOAuthRepo, InviteRepo,
    NotificationRepo, OAuthFlowRepo, OidcRepo, ReencryptedCredential, ServiceRepo, Store,
    UserPqKeyRepo, UserRepo, VaultMemberRepo, VaultRepo,
};

/// Single source of truth for ADR-0006 Grant entitlement: a Grant remains effective
/// ONLY while its granter (`grant.granted_by_user_id`) still holds a live membership
/// in `vault_members` entitling them to grant that Agent:
/// - `owner` or `editor`: may grant any Agent
/// - `member`: may grant only their own Agents (`agent.owner_user_id == granter`)
///
/// Removed or demoted founders/members immediately lose Grant authority.
pub async fn grant_granter_is_authorized<S: Store + ?Sized>(
    store: &S,
    vault: &mast_core::Vault,
    agent: &mast_core::Agent,
    grant: &mast_core::Grant,
) -> mast_core::MastResult<bool> {
    let Some(member) = store
        .get_vault_member(&vault.id, &grant.granted_by_user_id)
        .await?
    else {
        return Ok(false);
    };
    Ok(member.role.can_grant_any_agent() || agent.owner_user_id == grant.granted_by_user_id)
}
