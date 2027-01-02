# Security Policy

## Supported Versions

Security fixes are maintained for the current `1.x` release line:

| Version | Supported |
| ------- | --------- |
| `1.x`   | Yes       |
| `< 1.0` | No        |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Security Advisories:
[Report a vulnerability](https://github.com/thisisryanswift/mast/security/advisories/new)

When reporting, include:
- A description of the issue and the affected component (e.g., `mast-server`, `mast-mcp`, `mast-broker`, `mast-crypto`, `web/apps/ui`).
- Steps to reproduce or a minimal proof of concept.
- The impact and any assumptions about attacker position (unauthenticated, Agent token holder, Vault member, etc.).

You can expect an initial acknowledgement within **72 hours** and a remediation timeline once the issue is reproduced. Coordinated disclosure is appreciated so self-hosted operators have time to upgrade.

## Cryptographic Posture

MAST versions every encrypted envelope so its cryptography can be replaced (see [`docs/architecture.md`](docs/architecture.md)):
- **At-rest Vault envelopes:** 256-bit `XChaCha20-Poly1305` with AAD bound to `(vault_id, service_id, credential_kind, suite_id, kek_version)` and versioned `suite_id` headers.
- **Key derivation & wrapping:** `Argon2id` for User passwords and `ram_locked` Vault master passwords; hybrid `ML-KEM-768 + X25519` (`MlKem768X25519XChaCha20Poly1305V1`) for per-User keypairs (Shared Vaults) and offline Recovery Kits.
- **Transport TLS:** `rustls` + `aws-lc-rs` with post-quantum hybrid key exchange (`X25519MLKEM768`).
- **Agent tokens & audit chain:** 256-bit opaque revocable tokens stored hashed (`SHA-512` + constant-time comparison); monotonic `SHA-512` hash-chained Audit Events with `BEGIN IMMEDIATE` serialization, checkpointed offline JSONL archival, and hybrid `Ed25519 + ML-DSA-65` (`Ed25519MlDsa65V1`, FIPS 204) signed live checkpoints and detached archive manifests verified via a fail-closed AND-combiner (authenticating history up through `signed_checkpoint.seq`, while uncheckpointed trailing events rely on the unkeyed `SHA-512` chain until checkpointed).

## Threat Model & Boundaries

### In Scope
- Isolating upstream Credentials from Agents during normal brokered operations (zero secret leakage in Agent responses, errors, Audit Events, or UI DTOs; streaming proxy secret-echo scrubbing). The sole exception is the strictly opt-in break-glass `generic_secret` checkout capability ([`docs/api-contract.md`](docs/api-contract.md)), where an explicitly opted-in Credential (`allow_break_glass_checkout: true`) with an active Grant / JIT approval releases the plaintext Credential to the Agent; revoking the Grant afterward prevents future checkouts but cannot recall a password that was already disclosed.
- Enforcing fail-closed policy (`allow` / `ask` / `deny`), exact-call-hash JIT approvals, single-use Leases, SSRF egress guards, and RFC 3986 path canonicalization.
- Cross-User and Vault-role isolation (`owner` / `editor` / `member`), step-up authentication, CSRF guards, and Vault lock boundaries (`ram_locked` + Panic Lock).

### Operator Responsibilities (Out of Scope)
- **First-run setup:** Until the first admin User exists, anyone who can reach MAST can claim it. Keep MAST on loopback until setup finishes, or start it with `--require-setup-token` (`MAST_REQUIRE_SETUP_TOKEN=true` or `MAST_SETUP_TOKEN`).
- **Host compromise & off-host audit pinning:** Root/kernel compromise on the machine running MAST can read process memory (including unlocked Vault Keys), the `auto_unlock` host key (`mast-host.key`), or the Audit Log signing key (`mast-audit-signing.key`). Unpinned `mast audit verify` checks self-consistency against in-band public keys only; export the public audit verifying key (`mast audit export-key` or `GET /api/v1/audit/verifying-key`) and pin signed checkpoint receipts off-host (`mast audit verify --verifying-key ... --expect-checkpoint ...`, checkpointing again after archiving) to detect SQLite chain rewrites, checkpoint rollbacks, and wipe-and-resign attacks up through the pinned `(seq, event_hash_hex)`. Use `ram_locked` Vaults with Panic Lock for high-value secrets, and restrict host access.
- **TLS termination & network placement:** MAST binds to loopback by default and expects a TLS-terminating reverse proxy (Caddy, Traefik, nginx) or private tailnet ingress with `MAST_PUBLIC_URL=https://...` so Passkeys and `Secure` session cookies work properly.
- **Upstream compromise & MITM CA trust:** If an upstream server is malicious, MAST only sends the Credential bound to that Service and enforces the Service's egress policy. Operators enabling the optional CONNECT MITM proxy (`--proxy-bind`) must safeguard `ca/mast-proxy-ca.key` (`0600`) and back it up with the database and offline Recovery Kits.
- **Notification quick-action topics:** Opt-in `ntfy` one-tap `Approve Once` / `Deny` buttons grant decision authority to anyone who can read that ntfy topic. Only enable quick actions on HTTPS, access-controlled private topics.
