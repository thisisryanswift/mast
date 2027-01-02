//! Canonical JSONL for offline Audit Event segments. Only the sanitized,
//! hash-covered fields go into the file. Parsing errors never echo input.
use std::io::BufRead;

use mast_core::{
    AUDIT_GENESIS_PREV_HASH, AuditEvent, MastError, MastResult, canonical_json_string,
};
use serde::{Serialize, Serializer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::AuditChainVerifier;

#[derive(Serialize)]
pub struct AuditArchiveSummary {
    pub from_seq: i64,
    pub to_seq: i64,
    pub archived_count: i64,
    #[serde(rename = "checkpoint_hash_hex", serialize_with = "as_hex")]
    pub event_hash: Vec<u8>,
    #[serde(rename = "archive_sha256_hex", serialize_with = "as_hex")]
    pub archive_sha256: Vec<u8>,
}

impl AuditArchiveSummary {
    /// A valid prefix can still be incomplete. Compare against trusted values saved at archival.
    pub fn check_completion(&self, sha256: Option<&str>, end_seq: Option<i64>) -> MastResult<()> {
        if sha256.is_some_and(|hash| !hex::encode(&self.archive_sha256).eq_ignore_ascii_case(hash))
        {
            return Err(MastError::Validation("archive SHA-256 mismatch".into()));
        }
        if end_seq.is_some_and(|seq| seq != self.to_seq) {
            return Err(MastError::Validation(
                "archive end sequence mismatch".into(),
            ));
        }
        Ok(())
    }
}

fn as_hex<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&hex::encode(bytes))
}

/// Verifies the segment and fingerprints exactly the lines emitted by `push`.
pub struct AuditArchive {
    chain: AuditChainVerifier,
    from_seq: i64,
    to_seq: i64,
    digest: Sha256,
}

impl AuditArchive {
    pub fn new(after_seq: i64, previous: Vec<u8>) -> MastResult<Self> {
        if after_seq == 0 && previous != AUDIT_GENESIS_PREV_HASH {
            return Err(invalid_archive());
        }
        Ok(Self {
            chain: AuditChainVerifier::from_checkpoint(after_seq, previous)?,
            from_seq: after_seq + 1,
            to_seq: after_seq,
            digest: Sha256::new(),
        })
    }

    pub fn push(&mut self, event: &AuditEvent) -> MastResult<String> {
        if !self.chain.push(event) {
            return Err(MastError::Validation(format!(
                "invalid Audit Event at sequence {}",
                event.seq
            )));
        }
        let mut record = json!({
            "seq": event.seq,
            "id": event.id,
            "occurred_at": event.occurred_at,
            "event_type": event.event_type,
            "actor_kind": event.actor_kind,
            "actor_id": event.actor_id,
            "owner_user_id": event.owner_user_id,
            "vault_id": event.vault_id,
            "service_id": event.service_id,
            "credential_id": event.credential_id,
            "capability": event.capability,
            "decision": event.decision,
            "reason": event.reason,
            "sanitized_meta_json": event.sanitized_meta_json,
            "prev_hash_hex": hex::encode(&event.prev_hash),
            "event_hash_hex": hex::encode(&event.event_hash),
        });
        if let Some(obj) = record.as_object_mut() {
            if let Some(id) = &event.agent_token_id {
                obj.insert("agent_token_id".into(), json!(id));
            }
            if let Some(prefix) = &event.agent_token_prefix {
                obj.insert("agent_token_prefix".into(), json!(prefix));
            }
            if let Some(label) = &event.agent_token_label {
                obj.insert("agent_token_label".into(), json!(label));
            }
        }
        let mut line = canonical_json_string(&record);
        line.push('\n');
        self.digest.update(line.as_bytes());
        self.to_seq = event.seq;
        Ok(line)
    }

    pub fn finish(self) -> MastResult<AuditArchiveSummary> {
        if self.to_seq < self.from_seq || self.chain.first_invalid_seq.is_some() {
            return Err(invalid_archive());
        }
        Ok(AuditArchiveSummary {
            from_seq: self.from_seq,
            to_seq: self.to_seq,
            archived_count: self.to_seq - self.from_seq + 1,
            event_hash: self.chain.previous,
            archive_sha256: self.digest.finalize().to_vec(),
        })
    }
}

fn invalid_archive() -> MastError {
    MastError::Validation("invalid or empty audit archive".into())
}

fn decode(line: &str) -> MastResult<AuditEvent> {
    let mut value: Value = serde_json::from_str(line).map_err(|_| invalid_archive())?;
    let fields = value.as_object_mut().ok_or_else(invalid_archive)?;
    for key in ["prev_hash", "event_hash"] {
        let raw = fields
            .remove(&format!("{key}_hex"))
            .ok_or_else(invalid_archive)?;
        let bytes = hex::decode(raw.as_str().ok_or_else(invalid_archive)?)
            .map_err(|_| invalid_archive())?;
        fields.insert(key.to_owned(), json!(bytes));
    }
    serde_json::from_value(value).map_err(|_| invalid_archive())
}

/// A later segment can be checked independently. Supply the trusted previous
/// hash and start sequence to also prove adjacency to the preceding segment.
pub fn verify_audit_archive(
    mut reader: impl BufRead,
    expected_prev_hash: Option<&str>,
    expected_start_seq: Option<i64>,
) -> MastResult<AuditArchiveSummary> {
    let mut line = String::new();
    let mut archive: Option<AuditArchive> = None;
    while reader.read_line(&mut line).map_err(|_| invalid_archive())? != 0 {
        let event = decode(&line)?;
        let segment = match &mut archive {
            Some(segment) => segment,
            None => {
                let start = expected_start_seq.unwrap_or(event.seq);
                let prev = match expected_prev_hash {
                    Some(hash) => hex::decode(hash).map_err(|_| invalid_archive())?,
                    None => event.prev_hash.clone(),
                };
                archive.insert(AuditArchive::new(
                    start.checked_sub(1).ok_or_else(invalid_archive)?,
                    prev,
                )?)
            }
        };
        // This byte comparison also rejects duplicate, missing or extra keys,
        // noncanonical encodings, and a torn last line.
        if segment.push(&event)? != line {
            return Err(invalid_archive());
        }
        line.clear();
    }
    archive.ok_or_else(invalid_archive)?.finish()
}
