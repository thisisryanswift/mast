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
        *promoted_rule = Some(PolicyRule {
            id: PolicyRuleId::new(),
            grant_id: self.grant.id.clone(),
            capability: self.request.capability.clone(),
            effect: PolicyEffect::Allow,
            constraints_json: "{}".into(),
            priority: 0,
            created_at: T0,
            updated_at: T0,
        });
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
        (FAR_FUTURE, 1, (false, true)),
        (FAR_FUTURE, 0, (false, true)),
        (FAR_FUTURE + 1, 1, (false, false)),
    ] {
        assert_eq!(p.store.purge_expired_full_args(now).await.unwrap(), purged);
        assert_eq!((stored(&early.id).await, stored(&late.id).await), left);
    }
}
