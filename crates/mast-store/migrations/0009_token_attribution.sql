-- Per-token attribution on brokered Audit Events and Approval Requests.
-- Nullable without foreign-key cascades so historical attribution survives token revocation
-- and deletion, and pre-0009 Audit Events keep their existing SHA-512 hash chain intact.
ALTER TABLE audit_events ADD COLUMN agent_token_id TEXT;
ALTER TABLE audit_events ADD COLUMN agent_token_prefix TEXT;
ALTER TABLE audit_events ADD COLUMN agent_token_label TEXT;

CREATE INDEX idx_audit_agent_token ON audit_events (agent_token_id, seq);

ALTER TABLE approval_requests ADD COLUMN agent_token_id TEXT;
ALTER TABLE approval_requests ADD COLUMN agent_token_prefix TEXT;
ALTER TABLE approval_requests ADD COLUMN agent_token_label TEXT;
