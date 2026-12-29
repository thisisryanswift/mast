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

pub use traits::{LeaseClaim, LeaseRef};

pub use repos::grants::resolve_rules;
pub use store::SqliteStore;
#[cfg(feature = "test-support")]
pub use traits::MfaTestSupport;
pub use traits::{
    AgentRepo, ApprovalActionTokenRepo, ApprovalDecision, ApprovalDisplay, ApprovalListFilter,
    ApprovalOutcome, ApprovalRepo, ApprovalSummary, AuditListFilter, AuditRepo, BundleRepo,
    CliSessionApproval, CliSessionOutcome, CredentialInvalidation, CredentialRepo,
    GrantExpectation, GrantListFilter, GrantRepo, GrantWrite, InboundOAuthRepo, InviteRepo,
    MAX_POLICY_BYTES, MfaRepo, NewGrant, NotificationRepo, OAuthFlowRepo, OidcRepo, PasswordChange,
    PendingOverview, ReencryptedCredential, ReviewedCall, RuleConstraints, RuleDraft, ServicePatch,
    ServiceRepo, Store, UserPqKeyRepo, UserRepo, VaultMemberRepo, VaultRepo,
};
