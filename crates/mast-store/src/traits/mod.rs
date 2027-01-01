//! Async domain repository traits. No SQL types appear in these signatures.
//!
//! Conventions:
//! - `create_*` take a fully formed domain struct (caller assigns IDs/timestamps).
//!   Duplicate unique keys return `MastError::Conflict`; dangling references return
//!   `MastError::Validation`.
//! - `get_*` return `Ok(None)` when absent. Lookups never fall back to another row.
//! - `update_*` return `MastError::NotFound` when the target row does not exist.
//! - `delete_*` return `Ok(true)` if a row was removed.
//! - Rows are returned as stored; callers enforce revocation/expiry/disabled checks
//!   unless a method documents that it filters them.
//! - A change that is audited is stored with its Audit Event in one `BEGIN IMMEDIATE`
//!   transaction, or not at all. Most methods append the event themselves and say which. Where a
//!   method stores only the row, a `*_with_audit` method does both, and request handlers use
//!   that one. None of them is followed by [`AuditRepo::append_audit_event`].
//! - Audited writes to invites, Vaults and their members, Services, Grants, Agents, Bundles,
//!   Notification Channels, Passkeys, second factors and sessions also check again, in the same
//!   transaction, that the User who makes them is enabled, and has the role or owns what they
//!   change. Otherwise they are refused, changing nothing. This does not cover
//!   [`UserRepo::admin_update_user`] and [`UserRepo::admin_reset_user_mfa`], whose callers check
//!   the actor, nor accepting an invite, recording a wrong code, or recovery with `mast` on the
//!   server itself, which knows no User.

mod agents;
mod approvals;
mod audit;
mod bundles;
mod grants;
mod invites;
mod mfa;
mod notifications;
mod oauth;
mod services;
mod users;
mod vaults;

pub use mast_core::MfaFactor;
use mast_core::NewAuditEvent;

/// Makes the Audit Event about something that only the transaction itself finds out.
pub type EventFor<'a, T> = dyn Fn(&T) -> NewAuditEvent + Sync + 'a;

pub use agents::*;
pub use approvals::*;
pub use audit::*;
pub use bundles::*;
pub use grants::*;
pub use invites::*;
pub use mfa::*;
pub use notifications::*;
pub use oauth::*;
pub use services::*;
pub use users::*;
pub use vaults::*;

/// Every repository, for callers that want a single `Arc<dyn Store>`.
pub trait Store:
    UserRepo
    + MfaRepo
    + VaultRepo
    + VaultMemberRepo
    + UserPqKeyRepo
    + ServiceRepo
    + CredentialRepo
    + OAuthFlowRepo
    + AgentRepo
    + GrantRepo
    + ApprovalRepo
    + ApprovalActionTokenRepo
    + NotificationRepo
    + AuditRepo
    + InviteRepo
    + BundleRepo
    + InboundOAuthRepo
    + OidcRepo
{
}

impl<T> Store for T where
    T: UserRepo
        + MfaRepo
        + VaultRepo
        + VaultMemberRepo
        + UserPqKeyRepo
        + ServiceRepo
        + CredentialRepo
        + OAuthFlowRepo
        + AgentRepo
        + GrantRepo
        + ApprovalRepo
        + ApprovalActionTokenRepo
        + NotificationRepo
        + AuditRepo
        + InviteRepo
        + BundleRepo
        + InboundOAuthRepo
        + OidcRepo
{
}
