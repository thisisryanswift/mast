//! Slice 3 capability brokering: dual-mode HTTP proxy (reverse + HTTPS CONNECT MITM),
//! RFC 3986 path canonicalization, SSRF egress guard, OpenSSH CA, and generic secret brokering.

mod access;
mod credentials;
pub mod generic_secret;
pub mod http_proxy;
pub mod mitm;
pub mod ssh_ca;
pub mod ssrf;

pub use generic_secret::*;
pub use http_proxy::*;
pub use mitm::*;
pub use ssh_ca::*;
pub use ssrf::*;
