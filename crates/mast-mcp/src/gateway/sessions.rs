//! MCP session IDs: the opaque ones Agents hold, and the upstream ones they map to.

use std::time::{Duration, Instant};

use http::{HeaderMap, HeaderValue, Method, StatusCode};
use mast_core::*;
use mast_crypto::generate_session_token;
use mast_store::Store;
use reqwest::Response;
use url::Url;

use super::access::CallAccess;
use super::transport::{Caller, Handshake, PROTOCOL_HEADER, Transport};
use super::{McpGateway, McpHttpRequest};
use crate::endpoint::{service_endpoint, upstream};
use crate::upstream_auth::UpstreamAuthHeader;

pub(super) const SESSION_HEADER: &str = "mcp-session-id";

pub(super) const SESSION_TTL: Duration = Duration::from_secs(60 * 60);

pub(super) type SessionKey = (AgentId, ServiceId, String);

pub(super) struct HttpSession {
    pub(super) upstream_id: Option<HeaderValue>,
    pub(super) upstream_protocol: Option<HeaderValue>,
    pub(super) endpoint: Url,
    pub(super) grant_id: GrantId,
    pub(super) last_used: Instant,
}

pub(super) type PooledKey = (AgentId, ServiceId);

/// Upstream MCP session MAST initialized on an Agent's behalf.
#[derive(Clone)]
pub(super) struct PooledSession {
    pub(super) upstream_id: Option<HeaderValue>,
    pub(super) protocol: HeaderValue,
    pub(super) endpoint: Url,
    pub(super) grant_id: GrantId,
    pub(super) last_used: Instant,
}

pub(super) struct ResolvedHttpSession {
    pub(super) key: Option<SessionKey>,
    pub(super) upstream_id: Option<HeaderValue>,
    pub(super) upstream_protocol: Option<HeaderValue>,
}

impl<S: Store + ?Sized + 'static> McpGateway<S> {
    pub(super) async fn http_session(
        &self,
        access: &CallAccess,
        endpoint: &Url,
        downstream: Option<&str>,
    ) -> MastResult<ResolvedHttpSession> {
        let mut sessions = self.sessions.write().await;
        sessions.retain(|_, session| session.last_used.elapsed() < SESSION_TTL);
        let Some(downstream) = downstream else {
            return Ok(ResolvedHttpSession {
                key: None,
                upstream_id: None,
                upstream_protocol: None,
            });
        };
        let key = (
            access.agent.id.clone(),
            access.service.id.clone(),
            downstream.to_owned(),
        );
        let session = sessions
            .get_mut(&key)
            .filter(|session| &session.endpoint == endpoint && session.grant_id == access.grant.id)
            .ok_or_else(unknown_session)?;
        session.last_used = Instant::now();
        Ok(ResolvedHttpSession {
            key: Some(key),
            upstream_id: session.upstream_id.clone(),
            upstream_protocol: session.upstream_protocol.clone(),
        })
    }

    pub(super) async fn map_response_session(
        &self,
        access: &CallAccess,
        key: Option<SessionKey>,
        response: &Response,
        initialize: bool,
    ) -> MastResult<Option<String>> {
        self.map_response_session_headers(access, key, response.headers(), None, initialize, false)
            .await
    }

    pub(super) async fn map_response_session_headers(
        &self,
        access: &CallAccess,
        key: Option<SessionKey>,
        response_headers: &HeaderMap,
        upstream_protocol: Option<HeaderValue>,
        initialize: bool,
        mint_stateless_bridge: bool,
    ) -> MastResult<Option<String>> {
        let mut sessions = self.sessions.write().await;
        if let Some(key) = key {
            let session = sessions.get(&key).ok_or_else(unknown_session)?;
            if response_session_headers(response_headers)?
                .is_some_and(|id| session.upstream_id.as_ref() != Some(&id))
            {
                return Err(upstream("Upstream MCP session ID changed"));
            }
            return Ok(Some(key.2));
        }
        let upstream_id = response_session_headers(response_headers)?;
        if upstream_id.is_none() && !mint_stateless_bridge {
            return Ok(None);
        }
        if !initialize {
            return Err(upstream(
                "Upstream MCP session was issued outside initialization",
            ));
        }
        if let Some(ref upstream_id) = upstream_id
            && sessions.iter().any(|(key, session)| {
                key.1 == access.service.id && session.upstream_id.as_ref() == Some(upstream_id)
            })
        {
            return Err(upstream("Upstream reused an active MCP session"));
        }
        let id = opaque_id();
        sessions.insert(
            (
                access.agent.id.clone(),
                access.service.id.clone(),
                id.clone(),
            ),
            HttpSession {
                upstream_id,
                upstream_protocol,
                endpoint: service_endpoint(&access.service)?,
                grant_id: access.grant.id.clone(),
                last_used: Instant::now(),
            },
        );
        Ok(Some(id))
    }

    /// Sends a POST either directly or through the pooled upstream session.
    pub(super) async fn send_post(
        &self,
        req: &McpHttpRequest,
        access: &CallAccess,
        transport: &Transport,
        auth: &UpstreamAuthHeader,
    ) -> MastResult<Response> {
        if !transport.pooled {
            return self.send(req, Caller::Agent(access), transport, auth).await;
        }
        let key = (access.agent.id.clone(), access.service.id.clone());
        let cached = {
            let mut sessions = self.pooled_sessions.lock().await;
            sessions.retain(|_, session| session.last_used.elapsed() < SESSION_TTL);
            sessions
                .get_mut(&key)
                .filter(|session| {
                    session.endpoint == transport.endpoint && session.grant_id == access.grant.id
                })
                .map(|session| {
                    session.last_used = Instant::now();
                    session.clone()
                })
        };
        let (session, reused) = match cached {
            Some(session) => (session, true),
            None => (
                self.open_pooled(req, access, transport, auth, &key).await?,
                false,
            ),
        };
        let response = self
            .send_in_session(req, access, transport, auth, &session)
            .await?;
        self.evict_refused(&key, &session, &response).await;
        // Only a 404 for a session the upstream issued says that the session is gone and the
        // call did not run. Without a session, a 404 is an answer to the call. A 400 may
        // follow a side effect, and a single-use Lease covers one execution.
        if !reused || session.upstream_id.is_none() || response.status() != StatusCode::NOT_FOUND {
            return Ok(response);
        }
        drop(response);
        let session = self.open_pooled(req, access, transport, auth, &key).await?;
        let response = self
            .send_in_session(req, access, transport, auth, &session)
            .await?;
        self.evict_refused(&key, &session, &response).await;
        Ok(response)
    }

    /// Forgets a pooled session after a 400 or 404, which some upstreams answer for a lost
    /// session. The next call then starts a new one instead of failing the same way.
    async fn evict_refused(&self, key: &PooledKey, session: &PooledSession, response: &Response) {
        if !matches!(
            response.status(),
            StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND
        ) {
            return;
        }
        let mut sessions = self.pooled_sessions.lock().await;
        // Another call may have replaced it already.
        if sessions
            .get(key)
            .is_some_and(|current| current.upstream_id == session.upstream_id)
        {
            sessions.remove(key);
        }
    }

    pub(super) async fn open_pooled(
        &self,
        req: &McpHttpRequest,
        access: &CallAccess,
        transport: &Transport,
        auth: &UpstreamAuthHeader,
        key: &PooledKey,
    ) -> MastResult<PooledSession> {
        let direct = Transport {
            endpoint: transport.endpoint.clone(),
            upstream_id: None,
            pooled: false,
        };
        let Handshake::Ready {
            upstream_id,
            protocol,
        } = self
            .handshake(Caller::Agent(access), &direct, auth, req.now_ms)
            .await?
        else {
            return Err(upstream("Upstream MCP initialization failed"));
        };
        let session = PooledSession {
            upstream_id,
            protocol,
            endpoint: transport.endpoint.clone(),
            grant_id: access.grant.id.clone(),
            last_used: Instant::now(),
        };
        self.pooled_sessions
            .lock()
            .await
            .insert(key.clone(), session.clone());
        Ok(session)
    }

    pub(super) async fn send_in_session(
        &self,
        req: &McpHttpRequest,
        access: &CallAccess,
        transport: &Transport,
        auth: &UpstreamAuthHeader,
        session: &PooledSession,
    ) -> MastResult<Response> {
        let mut headers = req.headers.clone();
        headers.insert(PROTOCOL_HEADER, session.protocol.clone());
        let session_req = McpHttpRequest {
            method: Method::POST,
            service_id: req.service_id.clone(),
            endpoint_path: req.endpoint_path.clone(),
            headers,
            body: req.body.clone(),
            now_ms: req.now_ms,
        };
        let session_transport = Transport {
            endpoint: transport.endpoint.clone(),
            upstream_id: session.upstream_id.clone(),
            pooled: false,
        };
        self.send(
            &session_req,
            Caller::Agent(access),
            &session_transport,
            auth,
        )
        .await
    }
}

pub(super) fn session_header(headers: &HeaderMap) -> MastResult<Option<&str>> {
    let mut values = headers.get_all(SESSION_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some()
        || value.as_bytes().is_empty()
        || value.as_bytes().len() > 1024
        || !value.as_bytes().iter().all(u8::is_ascii_graphic)
    {
        return Err(MastError::Validation("Invalid MCP session ID".into()));
    }
    value
        .to_str()
        .map(Some)
        .map_err(|_| MastError::Validation("Invalid MCP session ID".into()))
}

pub(super) fn response_session(response: &Response) -> MastResult<Option<HeaderValue>> {
    response_session_headers(response.headers())
}

pub(super) fn response_session_headers(headers: &HeaderMap) -> MastResult<Option<HeaderValue>> {
    session_header(headers).map_err(|_| upstream("Invalid upstream MCP session ID"))?;
    Ok(headers.get(SESSION_HEADER).cloned())
}

pub(super) fn set_session_header(headers: &mut HeaderMap, session: &str) -> MastResult<()> {
    headers.insert(
        SESSION_HEADER,
        HeaderValue::from_str(session)
            .map_err(|_| MastError::Internal("Invalid generated MCP session ID".into()))?,
    );
    Ok(())
}

pub(super) fn unknown_session() -> MastError {
    MastError::NotFound("MCP session".into())
}

pub(super) fn opaque_id() -> String {
    generate_session_token().0.expose_secret().to_owned()
}
