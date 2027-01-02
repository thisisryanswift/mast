-- Hybrid Ed25519 + ML-DSA-65 signature metadata for archived and live Audit Log checkpoints.
-- Pre-0011 archive checkpoint rows preserve NULL signature columns for backwards compatibility.
ALTER TABLE audit_checkpoints ADD COLUMN suite_id TEXT;
ALTER TABLE audit_checkpoints ADD COLUMN key_id TEXT;
ALTER TABLE audit_checkpoints ADD COLUMN public_key TEXT;
ALTER TABLE audit_checkpoints ADD COLUMN signature BLOB;
ALTER TABLE audit_checkpoints ADD COLUMN signed_at INTEGER;

CREATE TABLE audit_live_checkpoints (
    seq             INTEGER PRIMARY KEY CHECK (seq > 0),
    event_hash      BLOB NOT NULL CHECK (length(event_hash) = 64),
    suite_id        TEXT NOT NULL CHECK (length(suite_id) > 0),
    key_id          TEXT NOT NULL CHECK (length(key_id) = 64),
    public_key      TEXT NOT NULL CHECK (length(public_key) > 0),
    signature       BLOB NOT NULL CHECK (length(signature) > 0),
    signed_at       INTEGER NOT NULL
) STRICT;
