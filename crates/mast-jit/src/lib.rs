//! Slice 2 Hybrid wait-then-ticket JIT Approval coordinator, leases, cooldowns, and alert dispatchers,
//! and the capability decision that every brokered `ask` goes through.

pub mod capability;
pub mod coordinator;
pub mod full_args;
pub mod hook;
pub mod notify;
pub mod proof;

pub use capability::{
    AuthorizedCall, CapabilityCall, CapabilityDecision, CredentialUse, Denial, PreparedCredential,
    Unprepared, decide_capability,
};
pub use coordinator::{
    ApprovalBroadcastEvent, ApprovalStreamAction, ApprovalStreamEvent, DEFAULT_HOLD_WINDOW,
    DEFAULT_REQUEST_TTL, DecideInput, DecideOutput, DecisionAction, JitConfig, JitCoordinator,
    JitOutcome, JitRequestInput, MAX_LEASE_TTL_SECONDS, ONCE_LEASE_WINDOW_MS,
    PASSKEY_PROOF_WINDOW_MS, PendingApproval, VerifiedPasskeyApproval, review_path,
};
pub use full_args::{ExactCall, open_call, seal_call};
pub use hook::{JitApprovalHook, JitCallContext, JitResolution, RejectAskJitHook};
pub use mast_core::DecisionVia;
pub use notify::{
    ApprovalAlert, ChannelConfig, ChannelEgress, DeliveryResult, HttpNotificationDispatcher,
    MATRIX_ROOMS_PATH, NotificationDispatcher, QuickActionTokens, SIGNATURE_HEADER,
    decrypt_channel_config, encrypt_channel_config, hmac_sha512, is_quick_action_safe_url,
    parse_matrix_room_url, sign_webhook_body, test_channel,
};
pub use proof::{
    APPROVAL_PROOF_DOMAIN, APPROVAL_PROOF_HEADER, APPROVAL_PROOF_VERSION, ApprovalProofChallenge,
    ApprovalProofEnvelope, VerifiedApprovalProof, open_approval_proof, seal_approval_proof,
};
