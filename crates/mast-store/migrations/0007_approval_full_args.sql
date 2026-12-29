-- Exact canonical arguments of a JIT-approved call, so the approver sees all of what they
-- approve. A versioned envelope sealed with the host key and bound to the request's id and
-- call_hash. NULL for older rows, and again once the request's expires_at has passed.
ALTER TABLE approval_requests ADD COLUMN full_args_enc BLOB;

-- Nobody can review the exact arguments of requests made before, so they end here, with the
-- notification buttons that could still approve them. Decided requests stay as they are.
UPDATE approval_action_tokens SET used_at = unixepoch() * 1000 WHERE used_at IS NULL;
UPDATE approval_requests SET status = 'expired' WHERE status = 'pending';

-- call_hash now tells 0, 0.0 and -0.0 apart (mast-call-v2). A Lease bound to an older hash
-- matches no call anymore.
UPDATE ephemeral_leases SET revoked_at = unixepoch() * 1000
WHERE call_hash IS NOT NULL AND revoked_at IS NULL;
