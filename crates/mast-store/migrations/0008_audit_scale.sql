CREATE INDEX idx_audit_event_type ON audit_events (event_type, seq);

CREATE TABLE audit_checkpoints (
    seq             INTEGER PRIMARY KEY CHECK (seq > 0),
    event_hash      BLOB NOT NULL CHECK (length(event_hash) = 64),
    archived_count  INTEGER NOT NULL CHECK (archived_count > 0),
    archive_sha256  BLOB NOT NULL CHECK (length(archive_sha256) = 32),
    archived_at     INTEGER NOT NULL
) STRICT;
