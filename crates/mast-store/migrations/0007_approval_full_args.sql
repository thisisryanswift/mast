-- Exact canonical arguments of a JIT-approved call, so the approver sees all of what they
-- approve. A versioned envelope sealed with the host key and bound to the request's id and
-- call_hash. NULL for older rows, and again once the request's expires_at has passed.
ALTER TABLE approval_requests ADD COLUMN full_args_enc BLOB;
