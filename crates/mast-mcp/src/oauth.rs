//! Upstream OAuth 2.1, in two modules:
//!
//! - [`upstream`] is a client of an authorization server: discovery, client identity, tokens.
//! - [`connection`] is what each Service has with one: enrollment and single-flight refresh.
//!
//! Encrypted storage is in [`mast_access::credential`]. Static secrets do not come here.

mod client_metadata;
mod connection;
mod upstream;

pub use client_metadata::ClientMetadataDocument;
pub use connection::{
    CompletedOAuthFlow, OAuthCallbackMode, OAuthConnections, OAuthFlowOptions, ScopeOptions,
    StartedOAuthFlow, enrollment_allowed_hosts,
};
pub use upstream::{
    DiscoveredOAuthMetadata, EgressPolicySource, OAuth21ClientSecretPayload, OAuth21TokenPayload,
    RegisteredClient, RegistrationKind, TokenGrant, TokenRequest, UpstreamOAuthClient,
};
