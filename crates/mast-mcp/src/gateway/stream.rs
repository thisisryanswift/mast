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
use crate::protocol::sanitize_upstream_rpc_message;
use crate::sse::{self, BodyStream, SseEvent};

/// Checks each message against the access its Agent has when the message arrives. A stream
/// can stay open for hours, so what was true when it was opened does not count.
pub(super) struct EventFilter<S: Store + ?Sized> {
    store: Arc<S>,
    keyring: Arc<VaultKeyRing>,
    access: CallAccess,
    method_hint: Option<String>,
    reply_version: Option<&'static str>,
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
        sanitize_upstream_rpc_message(&mut value, self.method_hint.as_deref(), self.reply_version)?;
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
        self.event_filter_with(access, None, None)
    }

    pub(super) fn event_filter_with(
        &self,
        access: &CallAccess,
        method_hint: Option<String>,
        reply_version: Option<&'static str>,
    ) -> Arc<EventFilter<S>> {
        Arc::new(EventFilter {
            store: self.store.clone(),
            keyring: self.keyring.clone(),
            access: access.clone(),
            method_hint,
            reply_version,
        })
    }

    /// The body of a Streamable HTTP `GET` or `POST` SSE response. It can replay or stream
    /// responses, notifications, and keep-alive `ping`s while blocking unbrokered server-to-client
    /// requests and `input_required` elicitation.
    pub(super) fn filtered_events_with(
        &self,
        access: &CallAccess,
        response: Response,
        method_hint: Option<String>,
        reply_version: Option<&'static str>,
    ) -> BodyStream {
        let filter = self.event_filter_with(access, method_hint, reply_version);
        Box::pin(
            sse::events(sse::response_stream(response)).then(move |event| {
                let filter = filter.clone();
                async move { filter.apply(event?).await }
            }),
        )
    }
}
