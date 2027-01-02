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
pub use traits::{
    AdminUserPatch, AgentPatch, AgentRepo, ApprovalActionTokenRepo, ApprovalDecision,
    ApprovalDisplay, ApprovalListFilter, ApprovalOutcome, ApprovalRepo, ApprovalSummary,
    AuditCutoff, AuditListFilter, AuditRepo, AuditSnapshot, BundleRepo, ChannelUpdate,
    ClaimedLease, CliSessionApproval, CliSessionOutcome, CredentialInvalidation, CredentialRepo,
    CredentialRotation, EventFor, GrantExpectation, GrantListFilter, GrantRepo, GrantWrite,
    InboundOAuthRepo, InviteRepo, LoginProof, MAX_POLICY_BYTES, MfaFactor, MfaRepo, NewChannel,
    NewGrant, NewService, NotificationRepo, OAuthFlowRepo, OidcRepo, PasskeyUse, PasswordChange,
    PendingOverview, ReencryptedCredential, ReviewedCall, RuleConstraints, RuleDraft,
    ServiceEditSnapshot, ServicePatch, ServiceRepo, Store, UserPqKeyRepo, UserRepo,
    VaultMemberRepo, VaultRepo, VerifiedCode,
};
#[cfg(feature = "test-support")]
pub use traits::{AuditTestSupport, HeldWrite, MfaTestSupport, UserChange, UserTestSupport};
