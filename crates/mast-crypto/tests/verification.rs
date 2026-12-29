use mast_core::{
    AUDIT_GENESIS_PREV_HASH, ActorKind, AuditDecision, AuditEvent, NewAuditEvent,
    compute_audit_event_hash,
};
use mast_crypto::*;
use sha2::{Digest, Sha512};

#[test]
fn opaque_tokens_use_strict_format_and_sha512_digests() {
    let agent = generate_agent_token();
    let token = agent.plaintext.expose_secret();
    assert_eq!(
        parse_agent_token_prefix(token).as_deref(),
        Some(agent.prefix.as_str())
    );
    assert_eq!(agent.hash.as_slice(), &Sha512::digest(token)[..]);
    assert!(verify_agent_token(token, &agent.hash));
    let mut wrong = agent.hash.clone();
    wrong[63] ^= 1;
    assert!(!verify_agent_token(token, &wrong));
    assert!(!verify_agent_token(token, &wrong[..63]));
    let malformed = format!("{token}=");
    assert!(!verify_agent_token(&malformed, &Sha512::digest(&malformed)));
    assert!(parse_agent_token_prefix("mast_ag_000000000000_short").is_none());

    let (session, hash) = generate_session_token();
    let session = session.expose_secret();
    assert_eq!(session.len(), 43);
    assert_eq!(hash.as_slice(), &Sha512::digest(session)[..]);
}

fn event(seq: i64, prev_hash: &[u8]) -> AuditEvent {
    let input = NewAuditEvent {
        id: format!("event-{seq}").into(),
        occurred_at: seq,
        event_type: "vault.lock".into(),
        actor_kind: ActorKind::Agent,
        actor_id: None,
        owner_user_id: None,
        vault_id: None,
        service_id: None,
        credential_id: None,
        capability: None,
        decision: AuditDecision::Allow,
        reason: "lock requested".into(),
        sanitized_meta_json: "{}".into(),
    };
    let event_hash = compute_audit_event_hash(seq, prev_hash, &input);
    AuditEvent {
        seq,
        id: input.id,
        occurred_at: input.occurred_at,
        event_type: input.event_type,
        actor_kind: input.actor_kind,
        actor_id: None,
        owner_user_id: None,
        vault_id: None,
        service_id: None,
        credential_id: None,
        capability: None,
        decision: input.decision,
        reason: input.reason,
        sanitized_meta_json: input.sanitized_meta_json,
        prev_hash: prev_hash.to_vec(),
        event_hash,
    }
}

#[test]
fn audit_chain_checks_the_start_linkage_sequence_and_payload() {
    let first = event(1, &AUDIT_GENESIS_PREV_HASH);
    let second = event(2, &first.event_hash);
    let third = event(3, &second.event_hash);
    let events = [first, second, third];

    let empty = verify_audit_chain(&[]);
    assert!(empty.valid);
    assert_eq!(empty.checked_count, 0);
    assert!(empty.head_hash_hex.is_none());

    let good = verify_audit_chain(&events);
    assert!(good.valid);
    assert_eq!(good.checked_count, 3);
    assert_eq!(good.head_hash_hex, Some(hex::encode(&events[2].event_hash)));

    let mut modified = events.clone();
    modified[1].reason = "modified".into();
    let bad = verify_audit_chain(&modified);
    assert!(!bad.valid);
    assert_eq!(bad.first_invalid_seq, Some(2));
    assert_eq!(bad.checked_count, 2);
    assert_eq!(bad.head_hash_hex, Some(hex::encode(&events[0].event_hash)));

    assert!(!verify_audit_chain(&[events[0].clone(), events[2].clone()]).valid);
    assert!(!verify_audit_chain(&events[1..]).valid);
    assert!(!verify_audit_chain(&[events[1].clone(), events[0].clone()]).valid);
    let unrelated = event(2, &AUDIT_GENESIS_PREV_HASH);
    assert!(!verify_audit_chain(&[events[0].clone(), unrelated]).valid);
}

#[test]
fn tls_config_and_installed_provider_offer_hybrid_key_exchange() {
    let config = pq_tls_client_config_with_roots(rustls::RootCertStore::empty()).unwrap();
    assert!(
        config
            .crypto_provider()
            .kx_groups
            .iter()
            .any(|group| group.name() == rustls::NamedGroup::X25519MLKEM768)
    );
    install_pq_crypto_provider().unwrap();
    install_pq_crypto_provider().unwrap();
    assert!(pq_kex_groups_enabled());
}
