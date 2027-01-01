//! OAuth 2.1 towards upstreams and from MCP clients, and OpenID Connect logins.

use async_trait::async_trait;
use mast_core::*;

#[async_trait]
pub trait OAuthFlowRepo: Send + Sync {
    async fn create_oauth_flow(&self, flow: &OAuthPendingFlow) -> MastResult<()>;
    /// Read-only lookup of a pending OAuth flow without consuming it.
    async fn get_oauth_flow(&self, state: &str) -> MastResult<Option<OAuthPendingFlow>>;
    /// Atomically deletes and returns the flow for `state` (single use).
    ///
    /// An expired flow is still deleted but yields `Ok(None)`.
    async fn consume_oauth_flow(&self, state: &str) -> MastResult<Option<OAuthPendingFlow>>;
    async fn purge_expired_oauth_flows(&self, now_ms: i64) -> MastResult<u64>;
}

#[async_trait]
pub trait InboundOAuthRepo: Send + Sync {
    /// Registers a `dcr` client and appends `oauth.inbound_client_registered`, in one
    /// `BEGIN IMMEDIATE` transaction. Fails with `Validation` for a client of another kind.
    async fn create_inbound_oauth_client(&self, client: &InboundOAuthClient) -> MastResult<()>;
    /// Stores or refreshes a `cimd` client, keeping the original ID, creation time and
    /// outstanding authorization codes. Fails with `Conflict` rather than replace a
    /// client of another kind.
    async fn upsert_inbound_oauth_client(&self, client: &InboundOAuthClient) -> MastResult<()>;
    async fn get_inbound_oauth_client(
        &self,
        client_id: &str,
    ) -> MastResult<Option<InboundOAuthClient>>;
    /// Deletes `cimd` clients whose cached document expired at or before `expired_before`,
    /// unless an authorization code still refers to them.
    async fn purge_expired_inbound_oauth_clients(&self, expired_before: i64) -> MastResult<u64>;
    /// Creates a code for a registered client and appends `oauth.inbound_authorized`, in
    /// one `BEGIN IMMEDIATE` transaction.
    async fn create_inbound_oauth_code(&self, code: &InboundOAuthCode) -> MastResult<()>;
    /// Creates a code for a `cimd` client whether or not its document is cached. If it is
    /// not, the client row the code needs holds nothing but the `client_id`, with
    /// `cached_until = 0`. Appends `oauth.inbound_authorized` too.
    async fn create_inbound_oauth_document_code(&self, code: &InboundOAuthCode) -> MastResult<()>;
    /// Atomically deletes and returns the authorization code if unexpired. A client row
    /// that existed only for this code goes with it.
    async fn consume_inbound_oauth_code(
        &self,
        code_hash: &[u8],
        now_ms: i64,
    ) -> MastResult<Option<InboundOAuthCode>>;
    async fn purge_expired_inbound_oauth_codes(&self, now_ms: i64) -> MastResult<u64>;
}

#[async_trait]
pub trait OidcRepo: Send + Sync {
    async fn upsert_oidc_identity(&self, identity: &OidcIdentity) -> MastResult<()>;
    async fn get_oidc_identity(
        &self,
        provider_id: &str,
        subject: &str,
    ) -> MastResult<Option<OidcIdentity>>;
}
