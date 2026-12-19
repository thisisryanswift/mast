---
status: accepted
date: 2026-12-19
---

# Post-Quantum Cryptographic Posture and Per-Vault Lock Policies

MAST will enforce a post-quantum-resistant, crypto-agile cryptographic design from Day 1—combining 256-bit symmetric envelope encryption, hybrid post-quantum TLS (`X25519MLKEM768`) and offline recovery (`ML-KEM-768 + X25519` / `age1pq1`), `SHA-512` audit chaining, and opaque 256-bit agent tokens—paired with per-Vault lock policies that support both unattended 24/7 operation and Bitwarden/1Password-style RAM-only vault locking.

## Considered Options

- **Per-Vault lock policies with PQ-ready envelope encryption (chosen):** Each Vault owns its own 256-bit Vault Key wrapping per-record 256-bit DEKs (`XChaCha20-Poly1305` with AAD binding). Each Vault independently chooses **Auto-Unlock** (sealed host keyfile / `systemd-creds`, surviving unattended server reboots for 24/7 agents) or **RAM-Locked** (Argon2id master-password / Passkey-unlocked key zeroized on idle timeout, restart, Panic Lock, or optional desktop screen-lock hook). Every encrypted envelope, key wrapper, recovery kit, and signed checkpoint carries an explicit `suite_id` version tag.
- **Single global instance lock policy:** Forces an unacceptable trade-off between breaking 24/7 background agents on every server reboot (manual unseal) or leaving high-sensitivity personal/admin vaults permanently unlocked on disk (auto-unseal only).
- **Classical-only asymmetric primitives (`X25519`/`ECDSA`/`RSA` without hybrid PQ):** Exposes offline recovery kits, encrypted backups, and recorded TLS traffic to Harvest-Now-Decrypt-Later (HNDL) attacks.

## Consequences

- **Symmetric margin:** 256-bit DEKs/KEKs (`XChaCha20-Poly1305`), `Argon2id` → 256-bit KEK derivation, `SHA-512` audit hash chains, and 256-bit random opaque agent Bearer tokens maintain >= 128–256 bits of post-quantum security against Grover's algorithm and zero exposure to Shor's algorithm.
- **Transport & HNDL defense:** All MAST Rust TLS legs (outbound MCP/HTTP clients, optional direct HTTPS listener, and Slice 3 CONNECT MITM listener) standardize on `rustls` + `aws-lc-rs` with `X25519MLKEM768` (FIPS 203 hybrid) enabled by default. Offline Recovery Kits and encrypted vault exports use hybrid `ML-KEM-768 + X25519` (`age1pq1`-compatible) wrapping.
- **MAST-owned signatures vs. external standards:** MAST-owned signed artifacts (e.g., signed audit checkpoints, recovery manifests) use crypto-agile versioned signing traits targeting hybrid `Ed25519 + ML-DSA-65` (FIPS 204). External protocol boundaries constrained by current ecosystems—browser WebAuthn/Passkeys (classical COSE keys) and Slice 3 OpenSSH CA certs (`ssh-ed25519`)—store opaque algorithm/key descriptors for seamless future PQ upgrades, never derive long-term vault encryption keys from classical asymmetric signatures, and mitigate SSH signature risk through 5–15 minute ephemeral cert lifetimes.
- **Locked-vault UX:** When an Agent targets a RAM-Locked Vault that is currently locked, MAST fails closed (or triggers a Slice 2 Unlock + Approve flow if permitted by policy) rather than silently reading disk material.
