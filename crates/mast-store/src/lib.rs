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
    AgentRepo, ApprovalActionTokenRepo, ApprovalDecision, ApprovalOutcome, ApprovalRepo,
    AuditListFilter, AuditRepo, BundleRepo, CredentialInvalidation, CredentialRepo,
    GrantListFilter, GrantPolicyUpdate, GrantRepo, InboundOAuthRepo, InviteRepo, MfaRepo,
    NotificationRepo, OAuthFlowRepo, OidcRepo, PasswordChange, ReencryptedCredential, ServicePatch,
    ServiceRepo, Store, UserPqKeyRepo, UserRepo, VaultMemberRepo, VaultRepo,
};
