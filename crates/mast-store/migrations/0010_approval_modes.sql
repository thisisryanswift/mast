-- Per-rule approval modes (`any` | `once` | `once_passkey`) and ephemeral single-use
-- WebAuthn Passkey approval proofs (`X-MAST-Approval-Proof`).
--
-- Non-`any` approval modes apply only to `ask` Policy Rules.
ALTER TABLE policy_rules ADD COLUMN approval_mode TEXT NOT NULL DEFAULT 'any'
    CHECK (approval_mode IN ('any', 'once', 'once_passkey') AND (effect = 'ask' OR approval_mode = 'any'));

-- Snapshots the effective `approval_mode` at request creation time; decisions enforce the
-- stricter of this snapshot and the Grant's current matching Policy Rule (`once_passkey > once > any`).
ALTER TABLE approval_requests ADD COLUMN approval_mode TEXT NOT NULL DEFAULT 'any'
    CHECK (approval_mode IN ('any', 'once', 'once_passkey'));

-- Marks requests whose Lease claim MUST carry a non-expired `approval_proof_enc` (set when
-- `approval_mode == 'once_passkey'` or when approved via `/passkey-approve/finish`).
ALTER TABLE approval_requests ADD COLUMN approval_proof_required INTEGER NOT NULL DEFAULT 0
    CHECK (approval_proof_required IN (0, 1));

-- Ephemeral WebAuthn Passkey approval proof (`X-MAST-Approval-Proof`), sealed with the host key
-- and bound via AAD to `(approval_id, call_hash)`. Populated only on `once_passkey` (or
-- `passkey-approve`) decisions and cleared to NULL immediately upon single-use Lease consumption,
-- Lease revocation, or Lease expiry — never retained at rest.
ALTER TABLE approval_requests ADD COLUMN approval_proof_enc BLOB;
