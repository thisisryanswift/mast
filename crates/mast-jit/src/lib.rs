//! Slice 2 Hybrid wait-then-ticket JIT Approval coordinator, leases, cooldowns, and alert dispatchers.

pub mod coordinator;
pub mod full_args;
pub mod notify;

pub use coordinator::{
    ApprovalBroadcastEvent, ApprovalStreamAction, ApprovalStreamEvent, DEFAULT_HOLD_WINDOW,
    DEFAULT_REQUEST_TTL, DecideInput, DecideOutput, DecisionAction, DecisionVia, JitConfig,
    JitCoordinator, JitOutcome, JitRequestInput, MAX_LEASE_TTL_SECONDS, ONCE_LEASE_WINDOW_MS,
    review_path,
};
pub use full_args::{ExactArgs, MAX_FULL_ARGS_BYTES, open_full_args, seal_full_args};
pub use notify::{
    ApprovalAlert, ChannelConfig, ChannelEgress, DeliveryResult, HttpNotificationDispatcher,
    NotificationDispatcher, QuickActionTokens, SIGNATURE_HEADER, decrypt_channel_config,
    encrypt_channel_config, hmac_sha512, is_quick_action_safe_url, sign_webhook_body, test_channel,
};
