-- Exact capability and canonical arguments of a JIT-approved call, so the approver sees all of
-- what they approve. A versioned envelope sealed with the host key and bound to the request's id and
-- call_hash. NULL for older rows, and again once the request's expires_at has passed.
ALTER TABLE approval_requests ADD COLUMN full_args_enc BLOB;

-- Nobody can review the exact arguments of requests made before, so they end here, with the
-- notification buttons that could still approve them. Decided requests stay as they are.
UPDATE approval_action_tokens SET used_at = unixepoch() * 1000 WHERE used_at IS NULL;
UPDATE approval_requests SET status = 'expired' WHERE status = 'pending';

-- Older versions kept short arguments and whole resource URIs in plain text. What was asked and
-- decided stays, but not what it contained.
UPDATE approval_requests SET sanitized_args_json = '{}';
UPDATE approval_requests SET capability = 'resource:[redacted]' WHERE capability LIKE 'resource:%';

-- call_hash now tells 0, 0.0 and -0.0 apart (mast-call-v2), and Leases for resources store a
-- digest instead of the URI. Older ones match no call anymore.
UPDATE ephemeral_leases SET revoked_at = unixepoch() * 1000
WHERE revoked_at IS NULL AND (call_hash IS NOT NULL OR capability LIKE 'resource:%');
UPDATE ephemeral_leases SET capability = 'resource:[redacted]' WHERE capability LIKE 'resource:%';
