//! `PATCH /api/v1/agents/{id}`: what it changes, whom it refuses, and what disabling ends.

use mast_core::*;
use mast_store::ApprovalRepo;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

mod common;
use common::agents::tool_call;
use common::upstreams::demo_servers;
use common::{Harness, id_of, spawn};

/// The metadata of every `agent.updated` event, oldest first.
async fn updates(h: &mut Harness) -> Vec<Value> {
    let audit = h.get("/audit?limit=1000").await;
    let audit = audit.expect_status(StatusCode::OK);
    let events = audit["events"].as_array().unwrap().iter().rev();
    events
        .filter(|event| event["event_type"] == "agent.updated")
        .map(|event| event["sanitized_meta"].clone())
        .collect()
}

#[tokio::test]
async fn an_agent_is_renamed_and_described_but_keeps_its_slug() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let id = h.create_agent("laptop").await;
    let path = format!("/agents/{id}");

    let edit = json!({ "display_name": "  Work laptop ", "description": " Runs builds " });
    let edited = h.patch(&path, edit).await.expect_status(StatusCode::OK);
    let listed = h.get("/agents").await.expect_status(StatusCode::OK);
    assert_eq!(listed["agents"], json!([edited["agent"]]));
    let agent = &edited["agent"];
    assert_eq!(agent["display_name"], "Work laptop");
    assert_eq!(agent["description"], "Runs builds");
    assert_eq!(agent["slug"], "laptop");
    assert_eq!(agent["disabled_at"], Value::Null);

    // An empty description clears it, and what is left out stays.
    let cleared = h.patch(&path, json!({ "description": "" })).await;
    let cleared = cleared.expect_status(StatusCode::OK);
    assert_eq!(cleared["agent"]["description"], "");
    assert_eq!(cleared["agent"]["display_name"], "Work laptop");

    let update = json!({ "agent_id": id, "slug": "laptop",
                         "disabled": false, "disabled_changed": false });
    assert_eq!(updates(&mut h).await, [update.clone(), update]);
    h.assert_audit_valid().await;
}

#[tokio::test]
async fn an_update_needs_a_step_up_the_owner_and_valid_fields() {
    let mut h = Harness::start().await;
    h.setup_admin().await;
    let id = h.create_agent("laptop").await;
    let path = format!("/agents/{id}");
    let before = h.get("/agents").await.body;

    for invalid in [
        json!({}),
        json!({ "slug": "other" }),
        json!({ "display_name": "Work laptop", "description": "Runs builds", "slug": "stolen" }),
        json!({ "display_name": "  " }),
        json!({ "display_name": "x".repeat(129) }),
        json!({ "display_name": "é".repeat(129) }),
        json!({ "description": "x".repeat(1025) }),
        json!({ "description": "é".repeat(1025) }),
        // One bad field stops the others.
        json!({ "disabled": true, "display_name": "" }),
    ] {
        let refused = h.patch(&path, invalid.clone()).await;
        assert_eq!(
            refused.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{invalid}"
        );
        assert_eq!(refused.body["error"]["code"], "validation_error");
    }

    assert_eq!(h.get("/agents").await.body, before);
    assert!(updates(&mut h).await.is_empty());

    // Character limits count Unicode scalar values, not UTF-8 bytes.
    let multibyte_name = "é".repeat(128);
    let multibyte_desc = "é".repeat(1024);
    let ok = h
        .patch(
            &path,
            json!({ "display_name": multibyte_name, "description": multibyte_desc }),
        )
        .await
        .expect_status(StatusCode::OK);
    assert_eq!(ok["agent"]["display_name"], multibyte_name);
    assert_eq!(ok["agent"]["description"], multibyte_desc);
    let before = h.get("/agents").await.body;
    let updates_so_far = updates(&mut h).await.len();
    assert_eq!(updates_so_far, 1);

    let (bob, ..) = h.invite_user("bob", "bob-password-123456").await;
    let alice = std::mem::replace(&mut h.cookie, bob);
    let disable = json!({ "disabled": true });
    h.patch(&path, disable.clone())
        .await
        .expect_status(StatusCode::NOT_FOUND);
    h.cookie = alice;

    h.set_step_up_age(24 * 60 * 60 * 1000).await;
    let stale = h.patch(&path, disable).await;
    let stale = stale.expect_status(StatusCode::FORBIDDEN);
    assert_eq!(stale["error"]["code"], "step_up_required");

    assert_eq!(h.get("/agents").await.body, before);
    assert_eq!(updates(&mut h).await.len(), updates_so_far);
}

#[tokio::test]
async fn disabling_an_agent_ends_its_access_and_enabling_it_restores_no_approval() {
    let mut h = Harness::start().await;
    let demo = demo_servers().await;
    let (_, personal) = h.setup_admin().await;
    let dns_id = h.connect_dns(&demo, &personal, "dns").await;
    let (agent_id, token) = h.agent_with_token("laptop").await;
    let rules = json!([{ "capability": "create_dns_record", "effect": "ask" }]);
    let grant = GrantId::from(id_of(&h.grant(&agent_id, &dns_id, rules).await).as_str());
    let mcp = "/mcp/personal/dns";
    let session = h.mcp_session(mcp, &token).await;
    let create = |h: &Harness, name: &str| {
        let record =
            json!({ "zone": "example.com", "type": "TXT", "name": name, "content": "test" });
        let call = tool_call(2, "create_dns_record", record);
        spawn(h.mcp_request(mcp, &token, call, Some(&session)))
    };
    let leases = async |h: &Harness| {
        let store = &h.state.store;
        let active = store.list_active_leases(&grant, "create_dns_record", now_ms());
        active.await.unwrap().len()
    };

    let leased = create(&h, "leased.example.com");
    let approval = h.wait_for_pending("dns").await;
    let lease = json!({ "decision": "approve_lease", "lease_ttl_seconds": 900 });
    h.decide(&id_of(&approval), lease)
        .await
        .expect_status(StatusCode::OK);
    leased.await.unwrap();
    assert_eq!(leases(&h).await, 1);
    // Beside the Lease, so that there is something of both kinds to end.
    let pending = ApprovalRequest {
        id: ApprovalRequestId::new(),
        status: ApprovalStatus::Pending,
        decision_scope: None,
        decided_by_user_id: None,
        decided_at: None,
        ..h.state
            .store
            .get_approval_request(&id_of(&approval).as_str().into())
            .await
            .unwrap()
            .unwrap()
    };
    assert!(pending.full_args_enc.is_some());
    let url = demo.upstream.mcp_url();
    h.state
        .store
        .create_approval_request(&pending, Some(&url))
        .await
        .unwrap();

    let path = format!("/agents/{agent_id}");
    let disabled = h.patch(&path, json!({ "disabled": true })).await;
    let disabled = disabled.expect_status(StatusCode::OK);
    assert!(disabled["agent"]["disabled_at"].is_i64());
    let refused = h
        .as_agent(
            Method::POST,
            mcp,
            &token,
            Some(tool_call(3, "x", json!({}))),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);

    let ended = async |h: &Harness| {
        let stored = h.state.store.get_approval_request(&pending.id).await;
        let stored = stored.unwrap().unwrap();
        assert_eq!(stored.status, ApprovalStatus::Expired);
        assert!(stored.full_args_enc.is_none());
        assert_eq!(leases(h).await, 0);
    };
    ended(&h).await;

    let enabled = h.patch(&path, json!({ "disabled": false })).await;
    let enabled = enabled.expect_status(StatusCode::OK);
    assert_eq!(enabled["agent"]["disabled_at"], Value::Null);
    ended(&h).await;

    // The token works again, but the call the Lease covered has to ask again.
    h.mcp_session(mcp, &token).await;
    let again = create(&h, "leased.example.com");
    let asked = h.wait_for_pending("dns").await;
    assert_ne!(id_of(&asked), id_of(&approval));
    again.abort();

    let changes = updates(&mut h).await;
    let changes: Vec<_> = changes
        .iter()
        .map(|meta| (&meta["disabled"], &meta["disabled_changed"]))
        .collect();
    let yes = json!(true);
    assert_eq!(changes, [(&yes, &yes), (&json!(false), &yes)]);
}
