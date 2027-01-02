//! An approval decision is one transaction: the status change, its Lease, a promoted
//! Policy Rule, and its Audit Events are stored together or not at all.

mod common;

use common::*;
use mast_core::*;
use mast_store::*;
use sqlx::Connection;
use sqlx::sqlite::SqliteConnection;

struct Pending {
    _db: TempDb,
    url: String,
    store: SqliteStore,
    user: User,
    grant: Grant,
    request: ApprovalRequest,
}

async fn pending() -> Pending {
    let db = TempDb::new();
    let store = SqliteStore::connect(&db.url()).await.unwrap();
    let user = user("alice");
    store.create_user(&user).await.unwrap();
    let vault = vault(&user.id, "personal");
    store.create_vault(&vault).await.unwrap();
    let service = service(&vault.id, "dns");
    store.create_service(&service).await.unwrap();
    let agent = agent(&user.id, "workstation");
    store.create_agent(&agent).await.unwrap();
    let grant = grant(&agent.id, &service.id, &user.id);
    store.create_grant(&grant).await.unwrap();
    let request = approval(&grant, &user.id, vec![1; 64]);
    store
        .create_approval_request(&request, service.upstream_url.as_deref())
        .await
        .unwrap();
    Pending {
        url: db.url(),
        _db: db,
        store,
        user,
        grant,
        request,
    }
}

impl Pending {
    /// An approval exercising every write: Lease, promoted rule, and two Audit Events.
    fn promote(&self) -> ApprovalDecision {
        let mut decision = approve(&self.request, &self.user.id, T0 + 1);
        let ApprovalOutcome::Approved {
            scope,
            promoted_rule,
            ..
        } = &mut decision.outcome
        else {
            unreachable!()
        };
        *scope = DecisionScope::PromoteAllow;
        *promoted_rule = Some(Box::new(PolicyRule {
            id: PolicyRuleId::new(),
            grant_id: self.grant.id.clone(),
            capability: self.request.capability.clone(),
            effect: PolicyEffect::Allow,
            approval_mode: ApprovalMode::Any,
            constraints_json: "{}".into(),
            priority: 0,
            created_at: T0,
            updated_at: T0,
        }));
        decision.audit_events = vec![audit_event("unlocked"), audit_event("decided")];
        decision
    }

    /// `(status, leases, rules, audit events)`
    async fn stored(&self) -> (ApprovalStatus, usize, usize, usize) {
        let request = self
            .store
            .get_approval_request(&self.request.id)
            .await
            .unwrap()
            .unwrap();
        let leases = self
            .store
            .list_active_leases(&self.grant.id, &self.request.capability, T0)
            .await
            .unwrap();
        let rules = self.store.list_policy_rules(&self.grant.id).await.unwrap();
        let events = self.store.list_all_audit_events_ordered().await.unwrap();
        assert_valid_chain(&events);
        (request.status, leases.len(), rules.len(), events.len())
    }
}

const UNTOUCHED: (ApprovalStatus, usize, usize, usize) = (ApprovalStatus::Pending, 0, 0, 0);

#[tokio::test]
async fn a_storage_failure_at_any_write_leaves_the_request_undecided() {
    for (table, condition) in [
        ("ephemeral_leases", "1"),
        ("policy_rules", "1"),
        ("audit_events", "NEW.reason = 'unlocked'"),
        ("audit_events", "NEW.reason = 'decided'"),
    ] {
        let p = pending().await;
        let mut conn = SqliteConnection::connect(&p.url).await.unwrap();
        sqlx::query(&format!(
            "CREATE TRIGGER fault BEFORE INSERT ON {table} WHEN {condition} \
             BEGIN SELECT RAISE(ABORT, 'injected fault'); END"
        ))
        .execute(&mut conn)
        .await
        .unwrap();

        let failed = p.store.decide_approval_request(p.promote()).await;
        assert!(failed.is_err(), "{table}: {failed:?}");
        assert_eq!(p.stored().await, UNTOUCHED, "{table} {condition}");

        // Once the fault clears, the same request can still be decided.
        sqlx::query("DROP TRIGGER fault")
            .execute(&mut conn)
            .await
            .unwrap();
        let decided = p.store.decide_approval_request(p.promote()).await.unwrap();
        assert_eq!(decided.unwrap().status, ApprovalStatus::Approved);
        assert_eq!(p.stored().await, (ApprovalStatus::Approved, 1, 1, 2));
    }
}

#[tokio::test]
async fn a_denial_without_its_audit_event_is_rolled_back() {
    let p = pending().await;
    let mut decision = deny(&p.request, &p.user.id, T0 + 1);
    // The second append violates the unique event ID.
    decision.audit_events.push(decision.audit_events[0].clone());
    assert!(p.store.decide_approval_request(decision).await.is_err());
    assert_eq!(p.stored().await, UNTOUCHED);
}

#[tokio::test]
async fn an_approval_for_a_replaced_endpoint_is_rolled_back() {
    let p = pending().await;
    let mut decision = p.promote();
    let ApprovalOutcome::Approved { upstream_url, .. } = &mut decision.outcome else {
        unreachable!()
    };
    *upstream_url = Some("https://elsewhere.example.test/mcp".into());
    let stale = p.store.decide_approval_request(decision).await;
    assert!(matches!(stale, Err(MastError::Conflict(_))), "{stale:?}");
    assert_eq!(p.stored().await, UNTOUCHED);
}

#[tokio::test]
async fn a_lease_or_rule_for_something_else_is_rejected() {
    let p = pending().await;
    type Tamper = fn(&mut EphemeralLease, &mut PolicyRule);
    let tampers: [Tamper; 4] = [
        |lease, _| lease.approval_request_id = ApprovalRequestId::new(),
        |lease, _| lease.grant_id = GrantId::new(),
        |lease, _| lease.capability = "something_else".into(),
        |_, rule| rule.grant_id = GrantId::new(),
    ];
    for tamper in tampers {
        let mut decision = p.promote();
        let ApprovalOutcome::Approved {
            lease,
            promoted_rule: Some(rule),
            ..
        } = &mut decision.outcome
        else {
            unreachable!()
        };
        tamper(lease, rule);
        let rejected = p.store.decide_approval_request(decision).await;
        assert!(
            matches!(rejected, Err(MastError::Validation(_))),
            "{rejected:?}"
        );
        assert_eq!(p.stored().await, UNTOUCHED);
    }
}

#[tokio::test]
async fn promoting_an_already_allowed_capability_adds_no_duplicate_rule() {
    let p = pending().await;
    let existing = PolicyRule {
        id: PolicyRuleId::new(),
        grant_id: p.grant.id.clone(),
        capability: p.request.capability.clone(),
        effect: PolicyEffect::Allow,
        approval_mode: ApprovalMode::Any,
        constraints_json: "{}".into(),
        priority: 5,
        created_at: T0,
        updated_at: T0,
    };
    p.store.append_policy_rule(&existing).await.unwrap();
    p.store
        .decide_approval_request(p.promote())
        .await
        .unwrap()
        .unwrap();
    let rules = p.store.list_policy_rules(&p.grant.id).await.unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].id, existing.id);
}

/// A decision can wait for a password derivation, a key rotation, or the write lock after
/// its caller read the clock and the Grant.
#[tokio::test]
async fn an_approval_is_refused_once_its_grant_is_no_longer_active() {
    type Change = fn(&mut Grant);
    let changes: [(&str, Change); 2] = [
        ("revoked", |grant| grant.revoked_at = Some(now_ms() - 1)),
        // Active at the caller's stale `T0 + 1`, but not now.
        ("expired", |grant| grant.expires_at = Some(now_ms() - 1)),
    ];
    for (name, change) in changes {
        let p = pending().await;
        let mut grant = p.grant.clone();
        change(&mut grant);
        p.store.update_grant(&grant).await.unwrap();

        let refused = p.store.decide_approval_request(p.promote()).await;
        assert!(
            matches!(refused, Err(MastError::Forbidden(_))),
            "{name}: {refused:?}"
        );
        assert_eq!(p.stored().await, UNTOUCHED, "{name}");
        // Reactivating the Grant brings nothing to life.
        p.store.update_grant(&p.grant).await.unwrap();
        assert_eq!(p.stored().await, UNTOUCHED, "{name}");

        // Denying needs no Grant.
        p.store.update_grant(&grant).await.unwrap();
        let denied = p
            .store
            .decide_approval_request(deny(&p.request, &p.user.id, T0 + 1))
            .await
            .unwrap();
        assert_eq!(denied.unwrap().status, ApprovalStatus::Denied, "{name}");
    }
}

#[tokio::test]
async fn a_request_that_expired_while_the_decision_waited_is_not_decided() {
    let p = pending().await;
    let request = ApprovalRequest {
        id: ApprovalRequestId::new(),
        expires_at: now_ms() - 1,
        ..p.request.clone()
    };
    let url = service(&VaultId::new(), "any").upstream_url;
    p.store
        .create_approval_request(&request, url.as_deref())
        .await
        .unwrap();
    // The caller's clock reading predates the expiry.
    for decision in [
        approve(&request, &p.user.id, T0 + 1),
        deny(&request, &p.user.id, T0 + 1),
    ] {
        let decided = p.store.decide_approval_request(decision).await.unwrap();
        assert!(decided.is_none(), "{decided:?}");
    }
    assert_eq!(p.stored().await, UNTOUCHED);
}

#[tokio::test]
async fn sealed_arguments_survive_a_decision_and_are_purged_at_expiry() {
    let p = pending().await;
    let url = service(&VaultId::new(), "any").upstream_url;
    let sealed = SecretBytes::new(vec![9; 40]);
    let request = |expires_at| ApprovalRequest {
        id: ApprovalRequestId::new(),
        full_args_enc: Some(sealed.clone()),
        expires_at,
        ..p.request.clone()
    };
    let (early, late) = (request(FAR_FUTURE), request(FAR_FUTURE + 1));
    for request in [&early, &late] {
        p.store
            .create_approval_request(request, url.as_deref())
            .await
            .unwrap();
    }
    assert!(!format!("{early:?}").contains("9, 9"));
    assert!(!serde_json::to_string(&early).unwrap().contains("full_args"));

    let decided = p
        .store
        .decide_approval_request(deny(&early, &p.user.id, T0 + 1))
        .await
        .unwrap();
    assert_eq!(decided.unwrap().full_args_enc.as_ref(), Some(&sealed));

    let stored = async |id| {
        let row = p.store.get_approval_request(id).await.unwrap().unwrap();
        row.full_args_enc.is_some()
    };
    for (now, purged, left) in [
        (FAR_FUTURE - 1, 0, (true, true)),
        // Including the one every test starts with.
        (FAR_FUTURE, 2, (false, true)),
        (FAR_FUTURE, 0, (false, true)),
        (FAR_FUTURE + 1, 1, (false, false)),
    ] {
        assert_eq!(p.store.purge_expired_full_args(now).await.unwrap(), purged);
        assert_eq!((stored(&early.id).await, stored(&late.id).await), left);
    }
}

#[tokio::test]
async fn an_approval_counts_only_for_the_arguments_that_were_reviewed() {
    for (column, value) in [
        ("full_args_enc", "NULL"),
        ("full_args_enc", "x'00'"),
        ("call_hash", "x'00'"),
    ] {
        let p = pending().await;
        let mut conn = SqliteConnection::connect(&p.url).await.unwrap();
        // Changed after the approver verified them.
        sqlx::query(&format!("UPDATE approval_requests SET {column} = {value}"))
            .execute(&mut conn)
            .await
            .unwrap();
        let refused = p.store.decide_approval_request(p.promote()).await.unwrap();
        assert!(refused.is_none(), "{column} = {value}");
        assert_eq!(p.stored().await, UNTOUCHED);
        // Denying does not depend on them.
        let denied = p
            .store
            .decide_approval_request(deny(&p.request, &p.user.id, T0 + 1))
            .await
            .unwrap();
        assert_eq!(denied.unwrap().status, ApprovalStatus::Denied);
    }
}

#[tokio::test]
async fn lists_and_lookups_leave_the_sealed_arguments_where_they_are() {
    let p = pending().await;
    let url = service(&VaultId::new(), "any").upstream_url;
    let add = async |change: &dyn Fn(&mut ApprovalRequest)| {
        let mut request = p.request.clone();
        request.id = ApprovalRequestId::new();
        change(&mut request);
        p.store
            .create_approval_request(&request, url.as_deref())
            .await
            .unwrap();
        request.id
    };
    let first = p.request.id.clone();
    let bare = add(&|r| {
        r.full_args_enc = None;
        r.created_at = T0 + 1;
    })
    .await;
    let lapsed = add(&|r| {
        r.expires_at = T0 + 100;
        r.created_at = T0 + 2;
    })
    .await;
    let denied = add(&|r| {
        r.status = ApprovalStatus::Denied;
        r.decided_at = Some(T0 + 3);
        r.created_at = T0 + 3;
    })
    .await;

    let list = async |status, before: Option<&ApprovalRequestId>, limit| {
        let filter = ApprovalListFilter {
            status,
            now_ms: T0 + 100,
            before: before.cloned(),
            limit,
        };
        let listed = p
            .store
            .list_approvals_for_approver(&p.user.id, &filter)
            .await;
        let listed = listed.unwrap();
        assert!(listed.iter().all(|s| s.request.full_args_enc.is_none()));
        listed.into_iter().map(|s| s.request.id).collect::<Vec<_>>()
    };
    let all = [&denied, &lapsed, &bare, &first].map(Clone::clone);
    assert_eq!(list(None, None, 10).await, all);
    // Pages continue where the last one ended.
    assert_eq!(list(None, None, 2).await, all[..2]);
    assert_eq!(list(None, Some(&all[1]), 2).await, all[2..]);
    assert!(list(None, Some(&all[3]), 2).await.is_empty());
    // By the status each one has by now.
    let pending = Some(ApprovalStatus::Pending);
    assert_eq!(list(pending, None, 10).await, all[2..]);
    assert_eq!(
        list(Some(ApprovalStatus::Expired), None, 10).await,
        all[1..2]
    );
    assert_eq!(list(Some(ApprovalStatus::Denied), None, 10).await, all[..1]);

    let overview = async |user: &UserId, now| {
        let overview = p.store.pending_approvals_overview(user, now).await;
        let overview = overview.unwrap();
        (overview.count, overview.earliest_expires_at)
    };
    assert_eq!(overview(&p.user.id, T0).await, (3, Some(T0 + 100)));
    assert_eq!(overview(&p.user.id, T0 + 100).await, (2, Some(FAR_FUTURE)));
    assert_eq!(overview(&UserId::new(), T0).await, (0, None));

    for (id, sealed_bytes) in [(&first, Some(32)), (&bare, None)] {
        let summary = p.store.get_approval_summary(id).await.unwrap().unwrap();
        assert_eq!(summary.sealed_bytes, sealed_bytes);
        assert_eq!(summary.display.agent_slug, "workstation");
        assert_eq!(summary.display.service_slug, "dns");
        assert_eq!(summary.display.vault_slug, "personal");
        assert!(summary.request.full_args_enc.is_none());
    }
    // A retry only joins a request that can still be approved.
    let found = async |hash: &[u8], now| {
        p.store
            .find_pending_approval(&p.grant.id, hash, now)
            .await
            .unwrap()
            .map(|summary| summary.request.id)
    };
    assert_eq!(found(&[1; 64], T0 + 100).await, Some(first));
    assert_eq!(found(&[1; 64], FAR_FUTURE).await, None);
    assert_eq!(found(&[2; 64], T0).await, None);
}

#[tokio::test]
async fn a_lease_for_a_resource_matches_its_uri_without_storing_it() {
    const URI: &str = "resource:https://example.com/private/report.pdf?token=secret123";
    let p = pending().await;
    let mut decision = approve(&p.request, &p.user.id, T0 + 1);
    let ApprovalOutcome::Approved {
        reviewed, lease, ..
    } = &mut decision.outcome
    else {
        unreachable!()
    };
    reviewed.capability = URI.into();
    lease.capability = URI.into();
    lease.expires_at = FAR_FUTURE;
    let decided = p.store.decide_approval_request(decision).await.unwrap();
    assert!(decided.is_some());

    let mut conn = SqliteConnection::connect(&p.url).await.unwrap();
    let stored: String = sqlx::query_scalar("SELECT capability FROM ephemeral_leases")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert!(stored.starts_with("resource:sha512:"), "{stored}");

    let grant = &p.grant.id;
    let listed = p.store.list_active_leases(grant, URI, T0).await.unwrap();
    let leases = [lease_ref(&listed[0])];
    let token_id = new_token(&p.store, &p.grant.agent_id, None).await;
    let service = p.store.get_service_by_id(&p.grant.service_id).await;
    let service = service.unwrap().unwrap();
    let claim = async |capability: &str| {
        let claim = LeaseClaim {
            leases: &leases,
            token_id: &token_id,
            grant: &p.grant,
            service: &service,
            rules: &[],
            capability,
            call_hash: &[1; 64],
            now_ms: T0,
        };
        p.store.claim_lease(claim).await.unwrap()
    };
    for other in [
        stored.as_str(),
        "resource:https://example.com/private/report.pdf",
    ] {
        let listed = p.store.list_active_leases(grant, other, T0).await.unwrap();
        assert!(listed.is_empty());
        let claimed = claim(other).await;
        assert!(claimed.is_none());
    }
    let listed = p.store.list_active_leases(grant, URI, T0).await.unwrap();
    assert_eq!(listed[0].capability, URI);
    let claimed = claim(URI).await;
    assert_eq!(claimed.unwrap().capability, URI);
}

#[tokio::test]
async fn migration_0010_enforces_approval_mode_constraints_and_expected_rules_guard() {
    let p = pending().await;
    let mut conn = SqliteConnection::connect(&p.url).await.unwrap();

    // Non-ask rule with non-any approval_mode is rejected by SQLite CHECK constraint.
    let bad_effect = sqlx::query(
        "INSERT INTO policy_rules (id, grant_id, capability, effect, approval_mode, constraints_json, priority, created_at, updated_at) \
         VALUES ('r_bad_1', ?, 'delete_dns', 'allow', 'once', '{}', 100, 0, 0)",
    )
    .bind(p.grant.id.as_str())
    .execute(&mut conn)
    .await;
    assert!(bad_effect.is_err(), "allow + once must fail SQLite CHECK");

    // Unknown approval_mode value is rejected by SQLite CHECK constraint.
    let bad_mode = sqlx::query(
        "INSERT INTO policy_rules (id, grant_id, capability, effect, approval_mode, constraints_json, priority, created_at, updated_at) \
         VALUES ('r_bad_2', ?, 'delete_dns', 'ask', 'always', '{}', 100, 0, 0)",
    )
    .bind(p.grant.id.as_str())
    .execute(&mut conn)
    .await;
    assert!(
        bad_mode.is_err(),
        "unknown approval_mode must fail SQLite CHECK"
    );

    // Valid once_passkey rule round-trips through GrantRepo; concurrent rule mutation trips expected_rules.
    let mut strict_rule = rule(&p.grant.id, "delete_dns", PolicyEffect::Ask, 10);
    strict_rule.approval_mode = ApprovalMode::OncePasskey;
    p.store.append_policy_rule(&strict_rule).await.unwrap();
    let stored_rules = p.store.list_policy_rules(&p.grant.id).await.unwrap();
    assert_eq!(stored_rules[0].approval_mode, ApprovalMode::OncePasskey);

    // Decision expecting empty rules fails with Conflict because strict_rule was added concurrently.
    let mut stale_decision = approve(&p.request, &p.user.id, T0 + 1);
    if let ApprovalOutcome::Approved { expected_rules, .. } = &mut stale_decision.outcome {
        *expected_rules = Some(vec![]);
    }
    let err = p.store.decide_approval_request(stale_decision).await;
    assert!(matches!(err, Err(MastError::Conflict(_))), "{err:?}");
    assert_eq!(p.stored().await, (ApprovalStatus::Pending, 0, 1, 0));
}

#[tokio::test]
async fn ephemeral_approval_proof_is_returned_once_on_lease_claim_and_cleared_at_rest() {
    let p = pending().await;
    let proof_ciphertext = vec![0xA5; 72];
    let mut decision = approve(&p.request, &p.user.id, T0 + 1);
    if let ApprovalOutcome::Approved {
        lease,
        approval_proof_enc,
        ..
    } = &mut decision.outcome
    {
        lease.call_hash = Some(vec![1; 64]);
        lease.remaining_uses = Some(1);
        lease.expires_at = FAR_FUTURE;
        *approval_proof_enc = Some(SecretBytes::new(proof_ciphertext.clone()));
    }
    let decided = p
        .store
        .decide_approval_request(decision)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decided.status, ApprovalStatus::Approved);
    assert!(decided.approval_proof_enc.is_some());

    let leases = p
        .store
        .list_active_leases(&p.grant.id, &p.request.capability, T0)
        .await
        .unwrap();
    let refs = [lease_ref(&leases[0])];
    let token_id = new_token(&p.store, &p.grant.agent_id, None).await;
    let service = p
        .store
        .get_service_by_id(&p.grant.service_id)
        .await
        .unwrap()
        .unwrap();
    let rules = p.store.list_policy_rules(&p.grant.id).await.unwrap();

    let claimed = p
        .store
        .claim_lease_with_audit(
            LeaseClaim {
                leases: &refs,
                token_id: &token_id,
                grant: &p.grant,
                service: &service,
                rules: &rules,
                capability: &p.request.capability,
                call_hash: &[1; 64],
                now_ms: T0 + 2,
            },
            &|_| audit_event("consumed_with_proof"),
        )
        .await
        .unwrap()
        .expect("single-use lease claimed");
    assert_eq!(
        claimed
            .approval_proof_enc
            .as_ref()
            .map(SecretBytes::expose_secret),
        Some(proof_ciphertext.as_slice())
    );

    // Proof column MUST be NULL at rest immediately after single-use consumption.
    let reloaded = p
        .store
        .get_approval_request(&p.request.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reloaded.status, ApprovalStatus::Consumed);
    assert!(reloaded.approval_proof_enc.is_none());

    let mut conn = SqliteConnection::connect(&p.url).await.unwrap();
    let raw_blob: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT approval_proof_enc FROM approval_requests WHERE id = ?")
            .bind(p.request.id.as_str())
            .fetch_one(&mut conn)
            .await
            .unwrap();
    assert!(
        raw_blob.is_none(),
        "approval_proof_enc must be NULL in SQLite"
    );
}

#[tokio::test]
async fn expiry_and_panic_lock_purge_unconsumed_ephemeral_approval_proofs() {
    // 1. Expiry sweep clears approval_proof_enc even if the single-use Lease was never consumed.
    let p1 = pending().await;
    let mut d1 = approve(&p1.request, &p1.user.id, T0 + 1);
    if let ApprovalOutcome::Approved {
        approval_proof_enc, ..
    } = &mut d1.outcome
    {
        *approval_proof_enc = Some(SecretBytes::new(vec![0x77; 48]));
    }
    p1.store.decide_approval_request(d1).await.unwrap().unwrap();
    p1.store
        .purge_expired_full_args(FAR_FUTURE + 1)
        .await
        .unwrap();
    let after_expiry = p1
        .store
        .get_approval_request(&p1.request.id)
        .await
        .unwrap()
        .unwrap();
    assert!(after_expiry.approval_proof_enc.is_none());

    // 2. Panic Lock revokes Leases and purges unconsumed approval_proof_enc immediately.
    let p2 = pending().await;
    let mut d2 = approve(&p2.request, &p2.user.id, T0 + 1);
    if let ApprovalOutcome::Approved {
        approval_proof_enc, ..
    } = &mut d2.outcome
    {
        *approval_proof_enc = Some(SecretBytes::new(vec![0x88; 48]));
    }
    p2.store.decide_approval_request(d2).await.unwrap().unwrap();
    let svc = p2
        .store
        .get_service_by_id(&p2.grant.service_id)
        .await
        .unwrap()
        .unwrap();
    p2.store
        .revoke_leases_for_panic_lock(
            std::slice::from_ref(&svc.vault_id),
            std::slice::from_ref(&svc.vault_id),
            &p2.user.id,
            T0 + 5,
        )
        .await
        .unwrap();
    let after_panic = p2
        .store
        .get_approval_request(&p2.request.id)
        .await
        .unwrap()
        .unwrap();
    assert!(after_panic.approval_proof_enc.is_none());
}

#[tokio::test]
async fn an_approval_is_refused_in_transaction_when_service_agent_or_granter_is_disabled() {
    // 1. Service disabled between pre-checks and BEGIN IMMEDIATE write transaction.
    {
        let p = pending().await;
        let mut svc = p
            .store
            .get_service_by_id(&p.grant.service_id)
            .await
            .unwrap()
            .unwrap();
        svc.enabled = false;
        p.store.update_service(&svc).await.unwrap();

        let refused = p.store.decide_approval_request(p.promote()).await;
        assert!(matches!(refused, Err(MastError::Forbidden(_))));
        assert_eq!(p.stored().await, UNTOUCHED);

        // Denying still succeeds on a disabled Service.
        let denied = p
            .store
            .decide_approval_request(deny(&p.request, &p.user.id, T0 + 1))
            .await
            .unwrap();
        assert_eq!(denied.unwrap().status, ApprovalStatus::Denied);
    }

    // 2. Agent disabled (`disabled_at IS NOT NULL`) between pre-checks and BEGIN IMMEDIATE write transaction.
    {
        let p = pending().await;
        let mut conn = SqliteConnection::connect(&p.url).await.unwrap();
        sqlx::query("UPDATE agents SET disabled_at = ? WHERE id = ?")
            .bind(T0 + 1)
            .bind(p.grant.agent_id.as_str())
            .execute(&mut conn)
            .await
            .unwrap();

        let refused = p.store.decide_approval_request(p.promote()).await;
        assert!(matches!(refused, Err(MastError::Forbidden(_))));
        assert_eq!(p.stored().await, UNTOUCHED);
    }

    // 3. Granter User (distinct from the approving Vault owner) disabled between pre-checks and
    //    BEGIN IMMEDIATE write transaction.
    {
        let p = pending().await;
        let bob = user("bob");
        p.store.create_user(&bob).await.unwrap();
        let svc = p
            .store
            .get_service_by_id(&p.grant.service_id)
            .await
            .unwrap()
            .unwrap();
        p.store
            .upsert_vault_member(&VaultMember {
                vault_id: svc.vault_id.clone(),
                user_id: bob.id.clone(),
                role: VaultMemberRole::Editor,
                added_by_user_id: Some(p.user.id.clone()),
                created_at: T0,
                updated_at: T0,
            })
            .await
            .unwrap();
        let mut conn = SqliteConnection::connect(&p.url).await.unwrap();
        sqlx::query("UPDATE grants SET granted_by_user_id = ? WHERE id = ?")
            .bind(bob.id.as_str())
            .bind(p.grant.id.as_str())
            .execute(&mut conn)
            .await
            .unwrap();
        sqlx::query("UPDATE users SET disabled_at = ? WHERE id = ?")
            .bind(T0 + 1)
            .bind(bob.id.as_str())
            .execute(&mut conn)
            .await
            .unwrap();

        let refused = p.store.decide_approval_request(p.promote()).await;
        assert!(matches!(refused, Err(MastError::Forbidden(_))));
        assert_eq!(p.stored().await, UNTOUCHED);
    }
}

#[tokio::test]
async fn late_approval_proof_survives_request_expiry_until_lease_expires_and_missing_proof_fails_closed()
 {
    // Part A: Request approved right before `request.expires_at` keeps `approval_proof_enc` alive
    // while its 60s single-use Lease is still unexpired, even as `full_args_enc` is purged.
    let p = pending().await;
    let svc = p
        .store
        .get_service_by_id(&p.grant.service_id)
        .await
        .unwrap()
        .unwrap();
    let req_expiry = now_ms() + 1_000;
    let lease_expiry = req_expiry + 60_000;
    let late_req = ApprovalRequest {
        id: ApprovalRequestId::new(),
        approval_mode: ApprovalMode::OncePasskey,
        expires_at: req_expiry,
        ..p.request.clone()
    };
    p.store
        .create_approval_request(&late_req, svc.upstream_url.as_deref())
        .await
        .unwrap();

    let mut d = approve(&late_req, &p.user.id, T0 + 1);
    if let ApprovalOutcome::Approved {
        lease,
        approval_proof_enc,
        ..
    } = &mut d.outcome
    {
        lease.call_hash = Some(vec![1; 64]);
        lease.remaining_uses = Some(1);
        lease.expires_at = lease_expiry;
        *approval_proof_enc = Some(SecretBytes::new(vec![0x5A; 64]));
    }
    p.store.decide_approval_request(d).await.unwrap().unwrap();

    // Sweep runs AFTER `req_expiry` while `lease_expiry` is still in the future.
    p.store
        .purge_expired_full_args(req_expiry + 500)
        .await
        .unwrap();
    let mid = p
        .store
        .get_approval_request(&late_req.id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        mid.full_args_enc.is_none(),
        "expired request full_args_enc must still be purged"
    );
    assert!(
        mid.approval_proof_enc.is_some(),
        "approval_proof_enc must survive while the single-use Lease is still active"
    );

    // Once the single-use Lease itself expires, the sweep purges `approval_proof_enc`.
    p.store.purge_expired_full_args(lease_expiry).await.unwrap();
    let after_lease = p
        .store
        .get_approval_request(&late_req.id)
        .await
        .unwrap()
        .unwrap();
    assert!(after_lease.approval_proof_enc.is_none());

    // Part B: If a proof-required request ever lacks `approval_proof_enc` at claim time,
    // `claim_lease_with_audit` MUST fail closed (`Forbidden`) without consuming or auditing Allow.
    let p2 = pending().await;
    let svc2 = p2
        .store
        .get_service_by_id(&p2.grant.service_id)
        .await
        .unwrap()
        .unwrap();
    let strict_req = ApprovalRequest {
        id: ApprovalRequestId::new(),
        approval_mode: ApprovalMode::OncePasskey,
        expires_at: FAR_FUTURE,
        ..p2.request.clone()
    };
    p2.store
        .create_approval_request(&strict_req, svc2.upstream_url.as_deref())
        .await
        .unwrap();
    let mut d2 = approve(&strict_req, &p2.user.id, T0 + 1);
    if let ApprovalOutcome::Approved {
        lease,
        approval_proof_enc,
        ..
    } = &mut d2.outcome
    {
        lease.call_hash = Some(vec![1; 64]);
        lease.remaining_uses = Some(1);
        lease.expires_at = FAR_FUTURE;
        *approval_proof_enc = Some(SecretBytes::new(vec![0x33; 48]));
    }
    p2.store.decide_approval_request(d2).await.unwrap().unwrap();

    // Corrupt/clear `approval_proof_enc` directly in SQLite while the Lease is still active.
    let mut conn = SqliteConnection::connect(&p2.url).await.unwrap();
    sqlx::query("UPDATE approval_requests SET approval_proof_enc = NULL WHERE id = ?")
        .bind(strict_req.id.as_str())
        .execute(&mut conn)
        .await
        .unwrap();

    let leases = p2
        .store
        .list_active_leases(&p2.grant.id, &strict_req.capability, T0)
        .await
        .unwrap();
    let refs = [lease_ref(&leases[0])];
    let token_id = new_token(&p2.store, &p2.grant.agent_id, None).await;
    let rules = p2.store.list_policy_rules(&p2.grant.id).await.unwrap();
    let events_before = p2
        .store
        .list_all_audit_events_ordered()
        .await
        .unwrap()
        .len();

    let claim_res = p2
        .store
        .claim_lease_with_audit(
            LeaseClaim {
                leases: &refs,
                token_id: &token_id,
                grant: &p2.grant,
                service: &svc2,
                rules: &rules,
                capability: &strict_req.capability,
                call_hash: &[1; 64],
                now_ms: T0 + 5,
            },
            &|_| audit_event("must_not_commit"),
        )
        .await;
    assert!(matches!(claim_res, Err(MastError::Forbidden(_))));
    let events_after = p2
        .store
        .list_all_audit_events_ordered()
        .await
        .unwrap()
        .len();
    assert_eq!(events_after, events_before);

    // Part C: Corrupt `approval_mode` value in SQLite fails closed with `MastError::Storage`
    // rather than falling back to `ApprovalMode::Any`.
    let p3 = pending().await;
    let mut d3 = approve(&p3.request, &p3.user.id, T0 + 1);
    if let ApprovalOutcome::Approved { lease, .. } = &mut d3.outcome {
        lease.expires_at = FAR_FUTURE;
    }
    p3.store.decide_approval_request(d3).await.unwrap().unwrap();
    let svc3 = p3
        .store
        .get_service_by_id(&p3.grant.service_id)
        .await
        .unwrap()
        .unwrap();
    let leases3 = p3
        .store
        .list_active_leases(&p3.grant.id, &p3.request.capability, T0)
        .await
        .unwrap();
    let refs3 = [lease_ref(&leases3[0])];
    let token3 = new_token(&p3.store, &p3.grant.agent_id, None).await;
    let mut conn3 = SqliteConnection::connect(&p3.url).await.unwrap();
    sqlx::query("PRAGMA ignore_check_constraints = ON")
        .execute(&mut conn3)
        .await
        .unwrap();
    sqlx::query("UPDATE approval_requests SET approval_mode = 'corrupt_mode' WHERE id = ?")
        .bind(p3.request.id.as_str())
        .execute(&mut conn3)
        .await
        .unwrap();
    let corrupt_claim = p3
        .store
        .claim_lease_with_audit(
            LeaseClaim {
                leases: &refs3,
                token_id: &token3,
                grant: &p3.grant,
                service: &svc3,
                rules: &[],
                capability: &p3.request.capability,
                call_hash: &[1; 64],
                now_ms: T0 + 5,
            },
            &|_| audit_event("must_not_commit"),
        )
        .await;
    assert!(matches!(corrupt_claim, Err(MastError::Storage(_))));
}
