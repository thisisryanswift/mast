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
use super::access::CallAccess;
use super::catalog::{filter_catalogs, has_catalog};
use crate::endpoint::upstream;
use crate::sse::{self, BodyStream, SseEvent};

/// Checks each message against the access its Agent has when the message arrives. A stream
/// can stay open for hours, so what was true when it was opened does not count.
pub(super) struct EventFilter<S: Store + ?Sized> {
    store: Arc<S>,
    keyring: Arc<VaultKeyRing>,
    access: CallAccess,
}

impl<S: Store + ?Sized + 'static> EventFilter<S> {
    /// The Grant the stream runs on, or the reason to end it.
    pub(super) async fn recheck(&self, now_ms: i64) -> MastResult<Grant> {
        let checked = self.access.recheck(&*self.store, &self.keyring, now_ms);
        Ok(checked.await?.1)
    }

    /// The event as the Agent may see it. Messages are written out again from the parsed
    /// value, so the Agent cannot read, say, duplicate keys differently than MAST did.
    pub(super) async fn apply(&self, event: SseEvent) -> MastResult<Bytes> {
        let Some(data) = event.data.as_deref() else {
            return Ok(event.into_raw());
        };
        let now = now_ms();
        let grant = self.recheck(now).await?;
        let mut value: Value =
            serde_json::from_str(data).map_err(|_| upstream("Invalid upstream MCP SSE message"))?;
        if value.is_array() {
            return Err(upstream("Batched upstream MCP messages are unsupported"));
        }
        // Fail closed on server-to-client JSON-RPC requests (such as `sampling/createMessage`,
        // `elicitation/create`, or `roots/list`) that MAST does not broker.
        if value.get("method").is_some() && value.get("id").is_some() {
            return Err(upstream(
                "Unsupported upstream MCP server-to-client request",
            ));
        }
        // Recognized by shape: a replayed response has no request here to match it to.
        if has_catalog(&value) {
            let rules = self.store.list_policy_rules(&grant.id).await?;
            filter_catalogs(&mut value, Some(&grant), &rules, now)?;
        }
        Ok(event.with_data(&value.to_string()))
    }
}

impl<S: Store + ?Sized + 'static> McpGateway<S> {
    pub(super) fn event_filter(&self, access: &CallAccess) -> Arc<EventFilter<S>> {
        Arc::new(EventFilter {
            store: self.store.clone(),
            keyring: self.keyring.clone(),
            access: access.clone(),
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
