use bytes::{Bytes, BytesMut};
use futures::{Stream, StreamExt, stream};
use mast_core::{MastError, MastResult};
use serde_json::Value;
use std::pin::Pin;

use crate::endpoint::upstream;

const MAX_MESSAGE: usize = 4 * 1024 * 1024;

pub(crate) type BodyStream = Pin<Box<dyn Stream<Item = MastResult<Bytes>> + Send>>;

pub(crate) fn response_stream(response: reqwest::Response) -> BodyStream {
    Box::pin(
        response
            .bytes_stream()
            .map(|chunk| chunk.map_err(|_| upstream("Upstream MCP response was interrupted"))),
    )
}

pub(crate) fn is_sse(headers: &http::HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/event-stream"))
        })
}

pub(crate) async fn bounded_bytes(response: reqwest::Response) -> MastResult<Vec<u8>> {
    bounded_bytes_capped(response, MAX_MESSAGE).await
}

pub(crate) async fn bounded_bytes_capped(
    response: reqwest::Response,
    limit: usize,
) -> MastResult<Vec<u8>> {
    let mut stream = response_stream(response);
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if bytes.len().saturating_add(chunk.len()) > limit {
            return Err(upstream("Upstream response exceeds the message limit"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub(crate) struct SseEvent {
    pub event: Option<String>,
    pub data: Option<String>,
    /// The comments and known fields, as received.
    raw: String,
}

impl SseEvent {
    fn parse(raw: Bytes) -> MastResult<Self> {
        let text = std::str::from_utf8(&raw).map_err(|_| upstream("Invalid SSE event encoding"))?;
        // Clients drop one BOM at the start of a stream. Dropping every leading one here
        // leaves none for them to remove from a line that was not recognized below.
        let text = text.trim_start_matches('\u{feff}');
        let mut event = None;
        let mut data = Vec::new();
        let mut raw = String::with_capacity(text.len());
        for line in text.split(['\r', '\n']).filter(|line| !line.is_empty()) {
            let (field, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "event" => event = Some(value.to_owned()),
                "data" => data.push(value),
                "id" | "retry" | "" => {}
                // Clients ignore unknown fields. Forwarding one could hide data in it, for
                // example behind a BOM that a client strips once it comes first.
                _ => continue,
            }
            raw.push_str(line);
            raw.push('\n');
        }
        raw.push('\n');
        Ok(Self {
            event,
            // An empty data buffer dispatches nothing (WHATWG SSE). MCP 2025-11-25
            // servers open streams with such an event to prime `Last-Event-ID`.
            data: Some(data.join("\n")).filter(|data| !data.is_empty()),
            raw,
        })
    }

    /// Only for events without data; use [`Self::with_data`] for the others.
    pub fn into_raw(self) -> Bytes {
        self.raw.into()
    }

    pub fn with_data(&self, data: &str) -> Bytes {
        let mut out = String::new();
        for line in self.raw.lines().filter(|line| !line.is_empty()) {
            if !line.starts_with("data:") && line != "data" {
                out.push_str(line);
                out.push('\n');
            }
        }
        for line in data.split('\n') {
            out.push_str("data: ");
            out.push_str(line);
            out.push('\n');
        }
        out.push('\n');
        out.into()
    }
}

struct Parser {
    body: BodyStream,
    pending: Bytes,
    frame: BytesMut,
    line_len: usize,
    previous_cr: bool,
    eof: bool,
}

impl Parser {
    async fn next_event(&mut self) -> MastResult<Option<SseEvent>> {
        loop {
            if self.pending.is_empty() {
                if self.eof {
                    return Ok(None);
                }
                match self.body.next().await {
                    Some(chunk) => self.pending = chunk?,
                    None => {
                        self.eof = true;
                        return Ok(None);
                    }
                }
            }
            let mut processed = 0;
            let mut complete = false;
            for &byte in &self.pending {
                processed += 1;
                if self.previous_cr && byte == b'\n' {
                    self.previous_cr = false;
                    continue;
                }
                self.previous_cr = byte == b'\r';
                if matches!(byte, b'\r' | b'\n') {
                    self.frame.extend_from_slice(b"\n");
                    complete = self.line_len == 0;
                    self.line_len = 0;
                } else {
                    self.frame.extend_from_slice(&[byte]);
                    self.line_len += 1;
                }
                if self.frame.len() > MAX_MESSAGE {
                    return Err(upstream("Upstream SSE event exceeds the message limit"));
                }
                if complete {
                    break;
                }
            }
            self.pending = self.pending.slice(processed..);
            if complete {
                return SseEvent::parse(self.frame.split().freeze()).map(Some);
            }
        }
    }
}

pub(crate) fn events(body: BodyStream) -> Pin<Box<dyn Stream<Item = MastResult<SseEvent>> + Send>> {
    let parser = Parser {
        body,
        pending: Bytes::new(),
        frame: BytesMut::new(),
        line_len: 0,
        previous_cr: false,
        eof: false,
    };
    Box::pin(stream::try_unfold(parser, |mut parser| async move {
        Ok(parser.next_event().await?.map(|event| (event, parser)))
    }))
}

pub(crate) async fn matching_result(response: reqwest::Response, id: &Value) -> MastResult<Value> {
    if !is_sse(response.headers()) {
        let bytes = bounded_bytes(response).await?;
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|_| upstream("Invalid upstream JSON-RPC response"))?;
        if value.get("id") != Some(id) {
            return Err(upstream("Upstream JSON-RPC response ID mismatch"));
        }
        return Ok(value);
    }
    next_result(&mut events(response_stream(response)), id).await
}

pub(crate) async fn next_result(
    events: &mut (impl Stream<Item = MastResult<SseEvent>> + Unpin),
    id: &Value,
) -> MastResult<Value> {
    while let Some(event) = events.next().await {
        let event = event?;
        if let Some(data) = event.data {
            let response: Value = serde_json::from_str(&data)
                .map_err(|_| upstream("Invalid upstream JSON-RPC SSE event"))?;
            if response.is_array() {
                return Err(upstream("Batched upstream MCP messages are unsupported"));
            }
            if response.get("id") == Some(id) {
                return Ok(response);
            }
        }
    }
    Err(upstream(
        "Upstream SSE stream ended before the JSON-RPC response",
    ))
}

pub(crate) fn legacy_endpoint(base: &url::Url, data: &str) -> MastResult<url::Url> {
    let joined = base
        .join(data)
        .map_err(|_| upstream("Invalid legacy SSE endpoint"))?;
    let endpoint = crate::endpoint::endpoint_url(joined.as_str())?;
    if endpoint.origin() != base.origin() {
        return Err(upstream("Legacy SSE endpoint has a different origin"));
    }
    Ok(endpoint)
}

pub(crate) fn stream_error() -> MastError {
    upstream("Upstream MCP JSON-RPC response timed out")
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn parse(text: &str) -> Vec<SseEvent> {
        let body = Bytes::from(text.to_owned());
        let events = events(Box::pin(stream::iter([Ok(body)])));
        events.map(|event| event.unwrap()).collect().await
    }

    #[tokio::test]
    async fn a_leading_bom_never_hides_data() {
        for text in [
            "\u{feff}data: x\n\n",
            // A client would drop the second one if MAST forwarded it first.
            "\u{feff}\u{feff}data: x\n\n",
            "\u{feff}\ndata: x\n\n",
        ] {
            let parsed = parse(text).await;
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].data.as_deref(), Some("x"), "{text:?}");
            assert_eq!(parsed[0].with_data("y"), "data: y\n\n");
        }
    }

    #[tokio::test]
    async fn lines_that_are_not_known_fields_are_not_forwarded() {
        let parsed = parse("data: x\n\u{feff}data: hidden\nid: 1\n\n").await;
        assert_eq!(parsed[0].with_data("y"), "id: 1\ndata: y\n\n");
        let mut parsed = parse(": note\n\u{feff}data: hidden\nother: hidden\nretry: 5\n\n").await;
        assert_eq!(parsed.remove(0).into_raw(), ": note\nretry: 5\n\n");
    }
}
