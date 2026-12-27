use serde::{Deserialize, Serialize};
use std::fmt;
use ulid::Ulid;

macro_rules! define_id {
    ($name:ident) => {
        #[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub fn new() -> Self {
                Self(Ulid::new().to_string())
            }

            pub fn from_string(value: impl Into<String>) -> Self {
                Self(value.into())
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl From<String> for $name {
            fn from(value: String) -> Self {
                Self(value)
            }
        }

        impl From<&str> for $name {
            fn from(value: &str) -> Self {
                Self(value.to_owned())
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }
    };
}

define_id!(UserId);
define_id!(PasskeyId);
define_id!(SessionId);
define_id!(VaultId);
define_id!(VaultKeyWrapperId);
define_id!(ServiceId);
define_id!(CredentialId);
define_id!(AgentId);
define_id!(AgentTokenId);
define_id!(GrantId);
define_id!(PolicyRuleId);
define_id!(ApprovalRequestId);
define_id!(LeaseId);
define_id!(ApprovalActionTokenId);
define_id!(NotificationChannelId);
define_id!(AuditEventId);
define_id!(UserInviteId);
define_id!(BundleId);
define_id!(BundleServiceId);
define_id!(InboundOAuthClientId);
define_id!(OidcIdentityId);
define_id!(MfaRecoveryCodeId);
