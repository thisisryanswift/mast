# ADR-0006: Shared / Team Vaults with Per-Member Post-Quantum Key Wrapping

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

Slices 1–4 isolate every `Vault` to a single owning `User`, with opt-in cross-user sharing modeled at the `Agent` → `Service` `Grant` boundary. While ideal for personal credentials, teams and households also need shared `Vault` boundaries (e.g., `engineering`, `ops`, `homelab`) where multiple `Users` can manage `Services`, rotate `Credentials`, grant their own `Agents`, and act as co-approvers for JIT `Approval Requests` without a single-user bottleneck or shared master passwords.

## Decision

### 1. Explicit Vault Membership Roles (`vault_members`)
Every `Vault` has an explicit membership table (`vault_members`, `STRICT` SQLite) mapping `(vault_id, user_id) -> role`, backfilled with the existing `owner_user_id` as `owner` for all legacy vaults:

| Role | Services & Credentials | Grants | JIT Approvals | Vault Lifecycle & Members |
| --- | --- | --- | --- | --- |
| **`owner`** | Full CRUD & rotation | Manage all Grants | Receive & decide | Manage members, edit/delete Vault, export `Recovery Kit`, rotate `Vault Key` |
| **`editor`** | Full CRUD & rotation | Manage all Grants | Receive & decide | Unlock Vault, view Audit |
| **`member`** | View Service catalog (never raw secrets) | Create/manage Grants for **own Agents** only | View own Agent requests (cannot self-approve) | Unlock Vault (if `ram_locked`) |

**Invariants:**
- A `Vault` MUST always retain at least one `owner` (removing or demoting the last `owner` is rejected with `409 Conflict`).
- Only `owner` and `editor` roles can rotate `Credentials`, grant other `Users'` `Agents`, or decide `Approval Requests`.
- `member` can never grant another `User`'s `Agent` or approve `ask` requests on the `Vault`.

### 2. Per-Member Post-Quantum Key Wrapping (`ML-KEM-768 + X25519`)
- Every `User` receives a personal hybrid post-quantum keypair (`user_pq_keys`):
  - `public_key` (`ML-KEM-768 + X25519`, versioned `suite_id`) stored in plaintext.
  - `encrypted_secret_key` sealed under the `User`'s `Argon2id` password-derived KEK (`argon2id-xchacha20poly1305-v1`) with AAD binding `(user_id, key_version, suite_id)`.
- **`auto_unlock` Shared Vaults:** Continue using a single `HostSealed` `VaultKeyWrapper`; access is enforced strictly by `vault_members` RBAC.
- **`ram_locked` Shared Vaults:** Each member receives an individual `UserPqWrapped` row in `vault_key_wrappers` (`user_id`, `suite_id = mlkem768-xchacha20poly1305-v1` / `mlkem768-x25519-xchacha20poly1305-v1`) sealing the 256-bit `Vault Key` (`VK`) to that member's PQ public key:
  - Adding a member to an unlocked `ram_locked` `Vault` wraps `VK` to the new member's public key—**no shared vault passwords are ever created or exchanged**.
  - Any member unlocks the `ram_locked` `Vault` with their own account password, which unwraps their personal PQ secret key in memory, decapsulates `VK`, caches `VK` in `VaultKeyRing`, and zeroizes both the PQ secret key and shared secret on drop.
  - Removing a member deletes their `vault_members` and `vault_key_wrappers` rows and marks the `Vault` as needing `Vault Key` rotation (`POST /api/v1/vaults/:id/rotate-key` re-wraps a fresh `VK` for remaining members and re-encrypts all `Credentials` in a single transaction).

### 3. Multi-Approver JIT Fan-Out
- When an `ask` `Policy Rule` triggers on a `Service` inside a Shared `Vault`:
  - `JitCoordinator` fans out alerts to enabled notification channels belonging to every `owner` and `editor` of that `Vault`.
  - All `owner` and `editor` members see the pending `Approval Request` in their Inbox and may decide it after step-up authentication.
  - The first valid decision commits atomically in SQLite `BEGIN IMMEDIATE`; subsequent attempts receive `409 Conflict`, and `decided_by` is permanently recorded in the `SHA-512` `Audit Event` chain.
  - If the Shared `Vault` is `ram_locked` and locked, any `owner` or `editor` may complete one-step **Unlock & Approve** using their own account password.

## Consequences
- Zero changes to `Credential` envelope encryption (`XChaCha20-Poly1305` under the single 256-bit `VK`).
- Eliminates shared vault passwords completely while maintaining post-quantum key confidentiality at rest.
- Requires password-change flows (`POST /api/v1/auth/password`, future) to re-wrap `user_pq_keys.encrypted_secret_key` alongside the password hash.
