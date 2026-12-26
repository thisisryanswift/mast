-- Single-use bearer tokens behind opt-in ntfy quick actions (`allow_quick_actions`).
-- Only the SHA-512 digest of the opaque `mast_act_...` token is ever stored.

CREATE TABLE approval_action_tokens (
    id                  TEXT PRIMARY KEY,
    token_hash          BLOB NOT NULL UNIQUE,
    approval_request_id TEXT NOT NULL REFERENCES approval_requests(id) ON DELETE CASCADE,
    user_id             TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    action              TEXT NOT NULL CHECK (action IN ('approve_once', 'deny')),
    call_hash           BLOB NOT NULL,
    expires_at          INTEGER NOT NULL,
    used_at             INTEGER,
    created_at          INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_approval_action_tokens_request ON approval_action_tokens(approval_request_id);
CREATE INDEX idx_approval_action_tokens_expires ON approval_action_tokens(expires_at);
