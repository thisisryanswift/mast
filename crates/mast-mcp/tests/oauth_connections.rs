//! `OAuthConnections` with real Credential slots, against a scripted authorization server.

mod common;

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use common::{Server, Wiring, serve};
use futures::future::{join, join_all};
use http::StatusCode;
use mast_core::*;
use mast_crypto::{Key256, VaultKeyRing};
use mast_mcp::*;
use mast_store::*;
use serde_json::{Value, json};
use url::Url;

const CLIENT: CredentialKind = CredentialKind::Oauth21Client;
const TOKENS: CredentialKind = CredentialKind::Oauth21Tokens;

type Answers = Arc<Mutex<VecDeque<(StatusCode, Value)>>>;
type Form = HashMap<String, String>;

struct Fixture {
    mast: Wiring,
    user: User,
    service: Service,
    /// What the token endpoint answers, in order. Any further request fails the test.
    answers: Answers,
    /// What it was sent.
    forms: Arc<Mutex<Vec<Form>>>,
    _server: Server,
}

impl Fixture {
    /// An enrolled Service, whose access token `old` has expired.
    async fn expired() -> Self {
        let fixture = Self::with_static_client().await;
        let expired = now_ms() - 1;
        let tokens = OAuth21TokenPayload {
            access_token: "old".into(),
            refresh_token: Some("refresh-1".into()),
            token_type: "Bearer".into(),
            scope: None,
            expires_at_ms: Some(expired),
        };
        fixture
            .mast
            .put(&fixture.service, TOKENS, &tokens, Some(expired), now_ms())
            .await
            .unwrap();
        fixture
    }

    async fn with_static_client() -> Self {
        let answers = Answers::default();
        let forms = Arc::new(Mutex::new(Vec::new()));
        let (script, log) = (answers.clone(), forms.clone());
        let app = Router::new().fallback(move |body: axum::Form<Form>| async move {
            log.lock().unwrap().push(body.0);
            let answer = script.lock().unwrap().pop_front();
            // Long enough for concurrent callers to overlap.
            tokio::time::sleep(Duration::from_millis(30)).await;
            answer.map_or_else(
                || StatusCode::IM_A_TEAPOT.into_response(),
                |(status, body)| -> Response { (status, Json(body)).into_response() },
            )
        });
        let (base, server) = serve(app).await;

        let store = Arc::new(SqliteStore::connect_in_memory().await.unwrap());
        let keyring = Arc::new(VaultKeyRing::new());
        let mast = Wiring::new(&store, &keyring);
        let user = User {
            id: UserId::new(),
            username: "owner".into(),
            display_name: "Owner".into(),
            email: None,
            password_hash: None,
            role: UserRole::Admin,
            require_strong_auth: false,
            disabled_at: None,
            created_at: 1,
            updated_at: 1,
        };
        store.create_user(&user).await.unwrap();
        let vault = Vault {
            id: VaultId::new(),
            owner_user_id: user.id.clone(),
            slug: "work".into(),
            display_name: "Work".into(),
            lock_policy: VaultLockPolicy::RamLocked,
            auto_lock_seconds: None,
            kek_version: 1,
            unmatched_host_policy: UnmatchedHostPolicy::Deny,
            created_at: 1,
            updated_at: 1,
        };
        store.create_vault(&vault).await.unwrap();
        keyring.unlock(&vault, Key256::generate());
        let service = Service {
            id: ServiceId::new(),
            vault_id: vault.id,
            slug: "mock".into(),
            display_name: "Mock".into(),
            service_kind: ServiceKind::McpRemote,
            upstream_url: Some(format!("{base}/mcp")),
            mcp_transport: Some(McpTransport::StreamableHttp),
            auth_mode: AuthMode::Oauth21,
            config_json: r#"{"allow_loopback":true}"#.into(),
            audit_redaction_mode: AuditRedactionMode::KeysOnly,
            discovered_tools_json: None,
            tools_synced_at: None,
            enabled: true,
            created_at: 1,
            updated_at: 1,
        };
        store.create_service(&service).await.unwrap();
        let client = OAuth21ClientSecretPayload {
            client_id: "static".into(),
            client_secret: None,
            authorization_endpoint: format!("{base}/authorize"),
            token_endpoint: format!("{base}/token"),
            issuer: None,
            scopes: vec![],
            basic_auth: false,
        };
        mast.put(&service, CLIENT, &client, None, now_ms())
            .await
            .unwrap();
        Self {
            mast,
            user,
            service,
            answers,
            forms,
            _server: server,
        }
    }

    fn answer(&self, status: StatusCode, body: Value) {
        self.answers.lock().unwrap().push_back((status, body));
    }

    fn grant(&self, access: &str, refresh: Option<&str>) {
        let tokens = json!({
            "access_token": access, "refresh_token": refresh,
            "token_type": "Bearer", "expires_in": 3600,
        });
        self.answer(StatusCode::OK, tokens);
    }

    async fn access_token(&self, now: i64) -> MastResult<String> {
        let (_, token) = self
            .mast
            .oauth
            .get_valid_access_token(&self.service, now)
            .await?;
        Ok(token.to_string())
    }

    async fn stored(&self, kind: CredentialKind) -> Option<Credential> {
        self.mast.slots.find(&self.service, kind).await.unwrap()
    }

    fn sent(&self, field: &str) -> Vec<String> {
        let forms = self.forms.lock().unwrap();
        forms.iter().map(|form| form[field].clone()).collect()
    }

    async fn start(&self) -> StartedOAuthFlow {
        let options = OAuthFlowOptions {
            callback_mode: OAuthCallbackMode::PasteRedirect,
            public_base_url: "",
            custom_redirect_uri: None,
            scopes: &[],
            prefer_dcr: false,
        };
        self.mast
            .oauth
            .start_oauth_flow(&self.service, &self.user.id, options)
            .await
            .unwrap()
    }

    async fn finish(&self, state: &str) -> MastResult<CompletedOAuthFlow> {
        self.mast
            .oauth
            .complete_oauth_callback(state, "code", None, now_ms())
            .await
    }
}

#[tokio::test]
async fn the_gateway_and_the_http_broker_share_one_refresh() {
    let f = Fixture::expired().await;
    f.grant("new", None);
    let oauth = &f.mast.oauth;
    let headers = (0..5).map(|_| oauth.auth_header(&f.service, now_ms()));
    let tokens = (0..5).map(|_| f.access_token(now_ms()));
    let (headers, tokens) = join(join_all(headers), join_all(tokens)).await;
    for header in headers {
        let (_, value) = header.unwrap().header.unwrap();
        assert_eq!(value, "Bearer new");
        assert!(value.is_sensitive());
    }
    for token in tokens {
        assert_eq!(token.unwrap(), "new");
    }
    assert_eq!(f.sent("refresh_token"), ["refresh-1"]);
}

/// The upstream rejects a token that has not expired, for several calls at once.
#[tokio::test]
async fn callers_that_were_rejected_with_the_same_token_share_one_refresh() {
    let f = Fixture::expired().await;
    f.grant("rejected", None);
    f.grant("new", None);
    let oauth = &f.mast.oauth;
    let rejected = oauth.auth_header(&f.service, now_ms()).await.unwrap();
    let retries = (0..5).map(|_| oauth.refresh_after_unauthorized(&f.service, &rejected, now_ms()));
    for retry in join_all(retries).await {
        assert_eq!(retry.unwrap().header.unwrap().1, "Bearer new");
    }
    assert_eq!(f.forms.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_rotated_refresh_token_replaces_the_previous_one() {
    let f = Fixture::expired().await;
    let id = f.stored(TOKENS).await.unwrap().id;
    f.grant("second", Some("refresh-2"));
    f.grant("third", None);
    f.grant("fourth", None);
    let hour = 3_700_000;
    for (step, expected) in [(0, "second"), (1, "third"), (2, "fourth")] {
        let token = f.access_token(now_ms() + step * hour).await;
        assert_eq!(token.unwrap(), expected);
    }
    // A server that returns none keeps the one it has.
    let sent = ["refresh-1", "refresh-2", "refresh-2"];
    assert_eq!(f.sent("refresh_token"), sent);
    assert_eq!(f.stored(TOKENS).await.unwrap().id, id);
}

#[tokio::test]
async fn a_failed_refresh_keeps_the_stored_tokens_and_releases_the_service() {
    let f = Fixture::expired().await;
    let before = f.stored(TOKENS).await.unwrap().ciphertext;
    f.answer(StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}));
    f.answer(StatusCode::SERVICE_UNAVAILABLE, json!({}));
    let refused = f.access_token(now_ms()).await;
    assert!(matches!(refused, Err(MastError::UpstreamAuth(_))));
    let outage = f.access_token(now_ms()).await;
    assert!(matches!(outage, Err(MastError::Upstream(_))));
    assert_eq!(f.stored(TOKENS).await.unwrap().ciphertext, before);

    f.grant("new", None);
    assert_eq!(f.access_token(now_ms()).await.unwrap(), "new");
    assert_eq!(f.sent("refresh_token"), ["refresh-1"; 3]);
}

#[tokio::test]
async fn no_token_is_served_for_a_locked_vault_or_a_service_without_oauth() {
    let mut f = Fixture::expired().await;
    f.service.auth_mode = AuthMode::StaticBearer;
    let header = f.mast.oauth.auth_header(&f.service, now_ms()).await;
    assert!(matches!(header, Err(MastError::Forbidden(_))));
    let token = f.access_token(now_ms()).await;
    assert!(matches!(token, Err(MastError::Forbidden(_))));

    f.service.auth_mode = AuthMode::Oauth21;
    f.mast.keyring.lock(&f.service.vault_id);
    let header = f.mast.oauth.auth_header(&f.service, now_ms()).await;
    assert!(matches!(header, Err(MastError::VaultLocked(_))));
    let token = f.access_token(now_ms()).await;
    assert!(matches!(token, Err(MastError::VaultLocked(_))));
    assert!(f.forms.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_enrollment_stores_tokens_only_if_its_code_was_accepted() {
    let f = Fixture::with_static_client().await;
    let refused = f.start().await;
    f.answer(StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}));
    let result = f.finish(&refused.state).await;
    assert!(matches!(result, Err(MastError::UpstreamAuth(_))));
    assert!(f.stored(TOKENS).await.is_none());
    // The state is spent, whatever came of it.
    let again = f.finish(&refused.state).await;
    assert!(matches!(again, Err(MastError::Unauthorized(_))));

    let accepted = f.start().await;
    f.grant("enrolled", Some("refresh-1"));
    let completed = f.finish(&accepted.state).await.unwrap();
    assert_eq!(completed.credential_id, f.stored(TOKENS).await.unwrap().id);
    assert_eq!(f.access_token(now_ms()).await.unwrap(), "enrolled");
    assert_eq!(f.sent("grant_type"), ["authorization_code"; 2]);

    // The verifier is the one whose challenge the User carried to the server.
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    let verifier = f.sent("code_verifier").pop().unwrap();
    let url = Url::parse(&accepted.authorize_url).unwrap();
    let challenge = url.query_pairs().find(|(name, _)| name == "code_challenge");
    let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier));
    assert_eq!(challenge.unwrap().1, expected);
}

#[tokio::test]
async fn an_enrollment_is_refused_if_the_static_client_changed_meanwhile() {
    let f = Fixture::with_static_client().await;
    let started = f.start().await;
    let mut client = f
        .mast
        .oauth
        .read_oauth_client(&f.service)
        .await
        .unwrap()
        .unwrap();
    client.client_secret = Some("added".into());
    let put = f.mast.put(&f.service, CLIENT, &client, None, now_ms());
    put.await.unwrap();
    let result = f.finish(&started.state).await;
    assert!(matches!(result, Err(MastError::Conflict(_))));
    assert!(f.forms.lock().unwrap().is_empty(), "the code was not sent");
    assert!(f.stored(TOKENS).await.is_none());
}
