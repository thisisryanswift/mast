CREATE INDEX idx_audit_event_type ON audit_events (event_type, seq);

CREATE TABLE audit_checkpoints (
    seq             INTEGER PRIMARY KEY,
    event_hash      BLOB NOT NULL,
    archived_count  INTEGER NOT NULL,
    archive_sha256  BLOB NOT NULL,
    archived_at     INTEGER NOT NULL
) STRICT;
