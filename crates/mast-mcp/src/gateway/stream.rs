//! Policy filtering of the event streams an upstream may push to at any time.

use std::sync::Arc;

use bytes::Bytes;
use futures::StreamExt;
use mast_core::*;
use mast_crypto::VaultKeyRing;
use mast_store::Store;
use reqwest::Response;
use serde_json::Value;

use super::McpGateway;
use super::access::{CallAccess, current_grant};
use super::catalog::{filter_catalogs, has_catalog};
use crate::oauth::upstream;
use crate::sse::{self, BodyStream, SseEvent};

/// Checks each event against the access its Agent has when the event arrives. A stream can
/// stay open for hours, so what was true when it was opened does not count.
pub(super) struct EventFilter<S: Store + ?Sized> {
    store: Arc<S>,
    keyring: Arc<VaultKeyRing>,
    agent_id: AgentId,
    service_id: ServiceId,
    vault_id: VaultId,
    grant_id: GrantId,
}

impl<S: Store + ?Sized + 'static> EventFilter<S> {
    /// The event as the Agent may see it. Messages are written out again from the parsed
    /// value, so the Agent cannot read, say, duplicate keys differently than MAST did.
    pub(super) async fn apply(&self, event: SseEvent) -> MastResult<Bytes> {
        let Some(data) = event.data.as_deref() else {
            return Ok(event.into_raw());
        };
        let mut value: Value =
            serde_json::from_str(data).map_err(|_| upstream("Invalid upstream MCP SSE message"))?;
        if value.is_array() {
            return Err(upstream("Batched upstream MCP messages are unsupported"));
        }
        // Recognized by shape: a replayed response has no request here to match it to.
        if has_catalog(&value) {
            let now = now_ms();
            let grant = current_grant(&*self.store, &self.agent_id, &self.service_id, now)
                .await?
                .map(|(_, grant)| grant)
                .filter(|grant| grant.id == self.grant_id);
            let rules = self.store.list_policy_rules(&self.grant_id).await?;
            self.keyring.get(&self.vault_id)?;
            filter_catalogs(&mut value, grant.as_ref(), &rules, now)?;
        }
        Ok(event.with_data(&value.to_string()))
    }
}

impl<S: Store + ?Sized + 'static> McpGateway<S> {
    pub(super) fn event_filter(&self, access: &CallAccess) -> Arc<EventFilter<S>> {
        Arc::new(EventFilter {
            store: self.store.clone(),
            keyring: self.keyring.clone(),
            agent_id: access.agent.id.clone(),
            service_id: access.service.id.clone(),
            vault_id: access.vault.id.clone(),
            grant_id: access.grant.id.clone(),
        })
    }

    /// The body of a Streamable HTTP `GET`. It can replay any earlier response after a
    /// `Last-Event-ID`, including catalogs that were filtered when first sent.
    pub(super) fn filtered_events(&self, access: &CallAccess, response: Response) -> BodyStream {
        let filter = self.event_filter(access);
        Box::pin(
            sse::events(sse::response_stream(response)).then(move |event| {
                let filter = filter.clone();
                async move { filter.apply(event?).await }
            }),
        )
    }
}
