//! Every Agent-facing surface makes the same access decision: the Axum routes, the MCP
//! gateway called directly, the HTTP broker called directly, the CONNECT proxy
//! listener, and SSH signing. Each case changes one fact and is checked against all of them.

use std::sync::Arc;

use bytes::Bytes;
use http::header::AUTHORIZATION;
use http::{HeaderMap, Method, StatusCode};
use mast_broker::{BrokerHttpRequest, MitmCa, MitmProxyServer};
use mast_core::*;
use mast_crypto::{Key256, generate_agent_token};
use mast_mcp::McpHttpRequest;
use mast_server::{AppState, ServerConfig};
use mast_store::*;
use serde_json::json;

const SSH_PUBKEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFnVQvqpFyyoQOmbsFI4Oym0wkeuL70/J2ECo90BRdVL agent@example.test";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Allowed,
    Unauthenticated,
    Unauthorized,
}

impl Verdict {
    fn from_status(status: StatusCode) -> Self {
        match status.as_u16() {
            200 => Self::Allowed,
            401 | 407 => Self::Unauthenticated,
            403 | 404 => Self::Unauthorized,
            _ => panic!("unexpected status {status}"),
        }
    }

    fn from_result<T>(result: MastResult<(StatusCode, T)>) -> Self {
        match result {
            Ok((status, _)) => Self::from_status(status),
            Err(MastError::Unauthorized(_)) => Self::Unauthenticated,
            Err(
                MastError::Forbidden(_) | MastError::ServiceDisabled(_) | MastError::NotFound(_),
            ) => Self::Unauthorized,
            Err(error) => panic!("unexpected error {error:?}"),
        }
    }
}

/// The rows a request depends on, before they are stored. By default `alice` owns the
/// Agent, and `bob` owns the Vault and granted her Agent all of its Services.
struct Rows {
    alice: User,
    bob: User,
    /// Role of `alice` in the Vault, if any.
    alice_role: Option<VaultMemberRole>,
    /// Role of `carol`, who owns neither the Agent nor the Vault.
    carol: User,
    carol_role: Option<VaultMemberRole>,
    agent: Agent,
    token: AgentToken,
    vault: Vault,
    services: [Service; 3],
    grants: [Grant; 3],
    /// What the client presents.
    presented: String,
}

fn user(name: &str, now: i64) -> User {
    User {
        id: UserId::new(),
        username: name.into(),
        display_name: name.into(),
        email: None,
        password_hash: None,
        role: UserRole::Member,
        require_strong_auth: false,
        disabled_at: None,
        created_at: now,
        updated_at: now,
    }
}

impl Rows {
    fn new(upstream: &str) -> Self {
        let now = now_ms();
        let (alice, bob, carol) = (user("alice", now), user("bob", now), user("carol", now));
        let agent = Agent {
            id: AgentId::new(),
            owner_user_id: alice.id.clone(),
            slug: "bot".into(),
            display_name: "Bot".into(),
            description: String::new(),
            disabled_at: None,
            created_at: now,
            updated_at: now,
        };
        let generated = generate_agent_token();
        let vault = Vault {
            id: VaultId::new(),
            owner_user_id: bob.id.clone(),
            slug: "team".into(),
            display_name: "Team".into(),
            lock_policy: VaultLockPolicy::AutoUnlock,
            auto_lock_seconds: None,
            kek_version: 1,
            unmatched_host_policy: UnmatchedHostPolicy::Deny,
            created_at: now,
            updated_at: now,
        };
        let service = |slug: &str, kind, path: &str| Service {
            id: ServiceId::new(),
            vault_id: vault.id.clone(),
            slug: slug.into(),
            display_name: slug.into(),
            service_kind: kind,
            upstream_url: Some(format!("{upstream}{path}")),
            mcp_transport: None,
            auth_mode: AuthMode::None,
            config_json: json!({"allowed_hosts": ["api.widgets.test"], "allow_loopback": true})
                .to_string(),
            audit_redaction_mode: AuditRedactionMode::TruncatedScrubbed,
            discovered_tools_json: None,
            tools_synced_at: None,
            enabled: true,
            created_at: now,
            updated_at: now,
        };
        let services = [
            service("mcp", ServiceKind::McpRemote, "/mcp"),
            service("api", ServiceKind::HttpUpstream, ""),
            Service {
                auth_mode: AuthMode::SshCa,
                upstream_url: Some("ssh://bastion.example.test:22".into()),
                ..service("bastion", ServiceKind::SshTarget, "")
            },
        ];
        let grants = services.each_ref().map(|service| Grant {
            id: GrantId::new(),
            agent_id: agent.id.clone(),
            service_id: service.id.clone(),
            granted_by_user_id: bob.id.clone(),
            unknown_tool_action: UnknownToolAction::Deny,
            max_pending_approvals: 3,
            deny_cooldown_seconds: 0,
            expires_at: None,
            revoked_at: None,
            created_at: now,
            updated_at: now,
        });
        Self {
            token: AgentToken {
                id: AgentTokenId::new(),
                agent_id: agent.id.clone(),
                label: "test".into(),
                token_prefix: generated.prefix,
                token_hash: generated.hash,
                expires_at: None,
                revoked_at: None,
                last_used_at: None,
                created_at: now,
            },
            presented: generated.plaintext.expose_secret().into(),
            alice,
            bob,
            alice_role: None,
            carol,
            carol_role: None,
            agent,
            vault,
            services,
            grants,
        }
    }

    fn granted_by(&mut self, user: &UserId) {
        for grant in &mut self.grants {
            grant.granted_by_user_id = user.clone();
        }
    }

    async fn store(&self, store: &SqliteStore) {
        for user in [&self.alice, &self.bob, &self.carol] {
            store.create_user(user).await.unwrap();
        }
        store.create_vault(&self.vault).await.unwrap();
        for (user, role) in [
            (&self.alice, self.alice_role),
            (&self.carol, self.carol_role),
        ] {
            let Some(role) = role else { continue };
            store
                .upsert_vault_member(&VaultMember {
                    vault_id: self.vault.id.clone(),
                    user_id: user.id.clone(),
                    role,
                    added_by_user_id: None,
                    created_at: 0,
                    updated_at: 0,
                })
                .await
                .unwrap();
        }
        store.create_agent(&self.agent).await.unwrap();
        store.create_agent_token(&self.token).await.unwrap();
        let capabilities = ["GET /widgets", "GET /widgets", "ssh:sign"];
        for ((service, grant), capability) in
            self.services.iter().zip(&self.grants).zip(capabilities)
        {
            store.create_service(service).await.unwrap();
            store.create_grant(grant).await.unwrap();
            let rule = PolicyRule {
                id: PolicyRuleId::new(),
                grant_id: grant.id.clone(),
                capability: capability.into(),
                effect: PolicyEffect::Allow,
                approval_mode: ApprovalMode::Any,
                constraints_json: "{}".into(),
                priority: 0,
                created_at: 0,
                updated_at: 0,
            };
            store.append_policy_rule(&rule).await.unwrap();
        }
    }
}

/// Answers every request with `200`.
async fn upstream() -> String {
    let app = axum::Router::new()
        .fallback(|| async { axum::Json(json!({"jsonrpc": "2.0", "id": 1, "result": {}})) });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

/// Every surface, serving the same store.
struct Surfaces {
    state: AppState,
    base: String,
    proxy: String,
}

impl Surfaces {
    async fn serve(rows: &Rows) -> Self {
        let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
        rows.store(&store).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let state = AppState::new(store, Key256::generate(), ServerConfig::new(&base)).unwrap();
        state.keyring.unlock(&rows.vault, Key256::generate());
        let bastion = &rows.services[2];
        let guard = state.credentials.lock(&bastion.id).await;
        let ca = state
            .ssh_broker
            .generate_and_store_ca(&guard, bastion, now_ms());
        ca.await.unwrap();
        drop(guard);
        tokio::spawn(mast_server::serve(listener, state.clone()));
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = format!("http://{}", proxy_listener.local_addr().unwrap());
        let mitm = Arc::new(MitmProxyServer::new(
            state.http_broker.clone(),
            Arc::new(MitmCa::generate().unwrap()),
        ));
        tokio::spawn(mitm.serve(proxy_listener));
        Self { state, base, proxy }
    }
}

/// The decision of each surface for one stored set of rows.
async fn verdicts(rows: &Rows) -> Vec<(&'static str, Verdict)> {
    Surfaces::serve(rows).await.verdicts(rows).await
}

impl Surfaces {
    async fn verdicts(&self, rows: &Rows) -> Vec<(&'static str, Verdict)> {
        let Self { state, base, proxy } = self;
        let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string();
        let bearer = format!("Bearer {}", rows.presented);
        let client = reqwest::Client::new();
        let mcp_route = client
            .post(format!("{base}/mcp/u/bob/team/mcp"))
            .header(AUTHORIZATION, &bearer)
            .body(ping.clone())
            .send();
        let proxy_route = client
            .get(format!("{base}/proxy/u/bob/team/api/widgets"))
            .header(AUTHORIZATION, &bearer)
            .send();
        let ssh_route = client
            .post(format!(
                "{base}/api/v1/services/{}/ssh/sign",
                rows.services[2].id
            ))
            .header(AUTHORIZATION, &bearer)
            .json(&json!({ "public_key": SSH_PUBKEY, "principals": ["deploy"], "ttl_seconds": 60 }))
            .send();
        let proxied = reqwest::Client::builder()
            .proxy(
                reqwest::Proxy::http(proxy)
                    .unwrap()
                    .basic_auth(&rows.presented, "team"),
            )
            .build()
            .unwrap()
            .get("http://api.widgets.test/widgets")
            .send();

        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, bearer.parse().unwrap());
        let gateway = state.gateway.handle_streamable_http(McpHttpRequest {
            method: Method::POST,
            service_id: rows.services[0].id.clone(),
            endpoint_path: "/mcp/team/mcp".into(),
            headers,
            body: ping.into(),
            now_ms: now_ms(),
        });
        let broker = state.http_broker.broker_http_request(BrokerHttpRequest {
            agent_id: rows.agent.id.clone(),
            agent_token: None,
            service_id: rows.services[1].id.clone(),
            method: Method::GET,
            raw_path: "/widgets".into(),
            query: None,
            headers: HeaderMap::new(),
            body: Bytes::new(),
            now_ms: now_ms(),
        });
        vec![
            (
                "/mcp route",
                Verdict::from_status(mcp_route.await.unwrap().status()),
            ),
            (
                "/proxy route",
                Verdict::from_status(proxy_route.await.unwrap().status()),
            ),
            (
                "SSH signing",
                Verdict::from_status(ssh_route.await.unwrap().status()),
            ),
            (
                "CONNECT proxy",
                Verdict::from_status(proxied.await.unwrap().status()),
            ),
            (
                "MCP gateway",
                Verdict::from_result(gateway.await.map(|r| (r.status, ()))),
            ),
            // Authenticated by its caller, so it only decides Grants.
            (
                "HTTP broker",
                Verdict::from_result(broker.await.map(|r| (r.status, ()))),
            ),
        ]
    }
}

type Case = (&'static str, fn(&mut Rows));

async fn assert_all(expected: Verdict, cases: &[Case]) {
    let upstream = upstream().await;
    for (name, change) in cases {
        let mut rows = Rows::new(&upstream);
        change(&mut rows);
        for (surface, verdict) in verdicts(&rows).await {
            if expected == Verdict::Unauthenticated && surface == "HTTP broker" {
                continue;
            }
            assert_eq!(verdict, expected, "{name}: {surface}");
        }
    }
}

#[tokio::test]
async fn every_surface_allows_an_effective_grant() {
    assert_all(
        Verdict::Allowed,
        &[
            ("granted by the vault owner", |_| {}),
            ("token and grant expire later", |r| {
                r.token.expires_at = Some(now_ms() + 60_000);
                r.grants
                    .iter_mut()
                    .for_each(|g| g.expires_at = Some(now_ms() + 60_000));
            }),
            ("granted by an editor", |r| {
                r.carol_role = Some(VaultMemberRole::Editor);
                r.granted_by(&r.carol.id.clone());
            }),
            ("a member granted their own agent", |r| {
                r.alice_role = Some(VaultMemberRole::Member);
                r.granted_by(&r.alice.id.clone());
            }),
        ],
    )
    .await;
}

#[tokio::test]
async fn every_surface_refuses_an_unusable_token() {
    assert_all(
        Verdict::Unauthenticated,
        &[
            ("malformed", |r| r.presented = "not-a-token".into()),
            ("unknown", |r| {
                r.presented = generate_agent_token().plaintext.expose_secret().into();
            }),
            ("right prefix, wrong secret", |r| {
                let last = r.presented.pop().unwrap();
                r.presented.push(if last == 'A' { 'Q' } else { 'A' });
            }),
            ("revoked", |r| r.token.revoked_at = Some(now_ms() - 1)),
            ("expired", |r| r.token.expires_at = Some(now_ms() - 1)),
            ("agent disabled", |r| {
                r.agent.disabled_at = Some(now_ms() - 1)
            }),
        ],
    )
    .await;
}

#[tokio::test]
async fn every_surface_refuses_an_ineffective_grant() {
    assert_all(
        Verdict::Unauthorized,
        &[
            ("revoked", |r| {
                r.grants
                    .iter_mut()
                    .for_each(|g| g.revoked_at = Some(now_ms() - 1));
            }),
            ("expired", |r| {
                r.grants
                    .iter_mut()
                    .for_each(|g| g.expires_at = Some(now_ms() - 1));
            }),
            ("granter is no longer a vault member", |r| {
                r.granted_by(&r.carol.id.clone());
            }),
            ("granter was demoted below the grant", |r| {
                r.carol_role = Some(VaultMemberRole::Member);
                r.granted_by(&r.carol.id.clone());
            }),
            ("granting editor disabled", |r| {
                r.carol_role = Some(VaultMemberRole::Editor);
                r.carol.disabled_at = Some(now_ms() - 1);
                r.granted_by(&r.carol.id.clone());
            }),
            ("granting vault owner disabled", |r| {
                r.bob.disabled_at = Some(now_ms() - 1);
            }),
            ("agent owner granted themselves from outside", |r| {
                r.granted_by(&r.alice.id.clone());
            }),
            ("service disabled", |r| {
                r.services.iter_mut().for_each(|s| s.enabled = false);
            }),
        ],
    )
    .await;
}

/// Who has no Grant is not told more than that, and a foreign Service does not exist for them.
#[tokio::test]
async fn the_mcp_route_reports_a_disabled_service_only_to_a_granted_agent() {
    let upstream = upstream().await;
    for (granted, enabled, status, code) in [
        (true, false, 403, "service_disabled"),
        (false, false, 404, "not_found"),
        (false, true, 404, "not_found"),
    ] {
        let mut rows = Rows::new(&upstream);
        rows.services[0].enabled = enabled;
        if !granted {
            rows.grants[0].revoked_at = Some(now_ms() - 1);
        }
        let surfaces = Surfaces::serve(&rows).await;
        for path in ["/mcp/team/mcp", "/mcp/u/bob/team/mcp"] {
            let reply = reqwest::Client::new()
                .post(format!("{}{path}", surfaces.base))
                .bearer_auth(&rows.presented)
                .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
                .send()
                .await
                .unwrap();
            let context = format!("{path}, granted {granted}, enabled {enabled}");
            assert_eq!(reply.status(), status, "{context}");
            let body: serde_json::Value = reply.json().await.unwrap();
            assert_eq!(body["error"]["code"], code, "{context}");
        }
    }
}

/// The Agent's owner stays enabled and the granter stays an editor throughout.
#[tokio::test]
async fn every_surface_refuses_a_grant_while_its_granter_is_disabled() {
    let mut rows = Rows::new(&upstream().await);
    rows.carol_role = Some(VaultMemberRole::Editor);
    rows.granted_by(&rows.carol.id.clone());
    let surfaces = Surfaces::serve(&rows).await;
    let admin = User {
        role: UserRole::Admin,
        ..user("root", now_ms())
    };
    surfaces.state.store.create_user(&admin).await.unwrap();
    for (disabled, expected) in [
        (false, Verdict::Allowed),
        (true, Verdict::Unauthorized),
        (false, Verdict::Allowed),
    ] {
        let patch = AdminUserPatch {
            disabled: Some(disabled),
            ..Default::default()
        };
        let store = &surfaces.state.store;
        let updated = store.admin_update_user(&rows.carol.id, &admin.id, patch, now_ms());
        updated.await.unwrap();
        for (surface, verdict) in surfaces.verdicts(&rows).await {
            assert_eq!(
                verdict, expected,
                "granter disabled = {disabled}: {surface}"
            );
        }
    }
}

/// The broker trusts its caller's Agent ID, but not that the Agent is still enabled.
#[tokio::test]
async fn the_broker_refuses_an_agent_disabled_after_authentication() {
    let mut rows = Rows::new(&upstream().await);
    rows.agent.disabled_at = Some(now_ms() - 1);
    let broker = verdicts(&rows).await.pop().unwrap();
    assert_eq!(broker, ("HTTP broker", Verdict::Unauthorized));
}
