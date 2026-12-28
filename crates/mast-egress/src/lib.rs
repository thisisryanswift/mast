//! Shared outbound network guard for every MAST component that contacts a URL a User,
//! an upstream, or an authorization server can influence.
//!
//! [`EgressPolicy`] decides which addresses may be contacted. [`EgressClientPool`] hands
//! out HTTP clients that enforce it on the addresses they actually connect to, so a DNS
//! answer cannot change between the check and the connection.

mod client;
mod policy;

pub use client::{
    EgressClient, EgressClientPool, EgressTimeouts, GuardedRequest, GuardedResolver,
    SystemResolver, blocked_error,
};
pub use policy::{
    EgressPolicy, check_url_literal, embedded_ipv4, is_blocked_ip, validate_outbound_url,
};
