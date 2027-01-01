# MAST Architecture Specification

**Status:** Accepted (Slices 1–4 implemented)\
**Date:** 2026-12-19\
**Working Name:** `mast` — **M**anaged **A**ccess, **S**ecrets, and **T**rust\
**Vocabulary:** See [`GLOSSARY.md`](../GLOSSARY.md)\
**Decision Records:** [`docs/adr/0001`–`0006`](./adr/)

This began as the pre-implementation blueprint. For exact requests and responses, [`api-contract.md`](./api-contract.md) is authoritative; for the exact schema, `crates/mast-store/migrations/`. These design targets are **not implemented yet**: MAST-owned `Ed25519 + ML-DSA-65` signatures and signed audit checkpoints, continuous JSONL audit export, a direct TLS listener, `systemd-creds` sealing, Passkey PRF unlock, `age1pq1`-compatible Recovery Kit encoding (kits use MAST's own `mast-pq1-` key format), the lock-only token, and the SSH agent / command execution broker.

---

## 1. System Overview & Trust Boundaries

MAST is a self-hosted capability broker, encrypted secret vault, and central MCP OAuth 2.1 gateway packaged as a single Rust binary (`mast`) with an embedded TypeScript SPA (`rust-embed`) and a single SQLite (WAL + `STRICT`) database behind a repository trait ([ADR 0001](./adr/0001-sqlite-single-binary-architecture.md)).

```mermaid
flowchart LR
    subgraph Clients["Untrusted / Scoped Agent Contexts"]
        H1["Coding Harnesses\n(MCP Streamable HTTP / SSE)"]
        H2["Unattended Workers\n(MCP / HTTP Proxy / SSH)"]
    end

    subgraph Humans["Human Operators"]
        UI["MAST Mobile / Desktop PWA\n(Local + Passkey / Biometric Step-Up)"]
        NTFY["Alert Dispatchers\n(ntfy, Matrix, Slack, Webhook)"]
    end

    subgraph MAST["MAST Single Binary (mast serve)"]
        AUTH["Fail-Closed Auth Plane\n(Opaque Agent Tokens / WebAuthn)"]
        POL["3-State Policy Engine\n(allow / ask / deny)"]
        JIT["JIT Approval Coordinator\n(Wait-Then-Ticket + Leases)"]
        MCP["MCP OAuth 2.1 Gateway\n(/mcp/:vault/:service)"]
        HTTP["Dual-Mode HTTP & SSH Broker\n(Slice 3)"]
        VAULT["Vault & PQ Crypto Engine\n(Per-Vault Keys + Lock State)"]
        STORE["SQLite WAL + STRICT\n(Repository Trait + SHA-512 Audit Chain)"]
    end

    subgraph Upstreams["External Upstream Providers"]
        UMCP["Remote MCP Servers\n(OAuth 2.1 DCR / Static Keys)"]
        UAPI["HTTP APIs & SSH Hosts"]
    end

    H1 -->|"Bearer Token (TLS X25519MLKEM768)"| AUTH
    H2 -->|"Bearer Token"| AUTH
    AUTH --> POL
    POL -->|"allow"| MCP
    POL -->|"allow"| HTTP
    POL -->|"ask"| JIT
    JIT -->|"Fire-and-forget deep link"| NTFY
    UI -->|"Passkey Step-Up Approve / Unlock"| JIT
    UI -->|"Manage Vaults / Policies / OAuth"| AUTH
    MCP --> VAULT
    HTTP --> VAULT
    VAULT --> STORE
    POL --> STORE
    MCP -->|"Upstream OAuth / API Key\n(rustls + X25519MLKEM768)"| UMCP
    HTTP -->|"Injected Header / Ephemeral SSH Cert"| UAPI
```

### Non-Negotiable Security Invariants

1. **Capability brokering over raw secrets:** Agents never receive raw upstream OAuth refresh tokens, static API keys, SSH private keys, or passwords (except explicit break-glass JIT checkout in Slice 3 if enabled on a specific item).
2. **Fail-closed everywhere:** Missing, invalid, revoked, expired, or mismatched credentials always reject (`401`/`403`/`404`). Never pass through client `Authorization` headers to upstreams and never fall back to an implicit default user, vault, or policy.
3. **Default-deny authorization:** Unknown tools, unmatched HTTP verbs/paths, and ungranted cross-user targets are rejected by default.
4. **No secret material in logs, audit rows, UI responses, or error strings:** Secret wrappers implement `Zeroize` / `ZeroizeOnDrop` and custom redacted `Debug` implementations. The sole narrow UI identifier exception is `ServiceDto.credential_hint`: a RAM-only masked suffix (`••••last4`) computed while a Vault is unlocked for static bearer/header values of 16+ characters (excluding `Basic` auth, passwords, OAuth tokens, and SSH keys) and never persisted or logged.
5. **Post-quantum readiness & crypto-agility from commit 1:** Every cryptographic envelope, key wrapper, recovery bundle, and signed checkpoint carries an explicit `suite_id` version tag.

---

## 2. Cryptographic & Post-Quantum Architecture

See [ADR 0002](./adr/0002-post-quantum-cryptography-and-vault-locking.md). MAST separates **Harvest-Now-Decrypt-Later (HNDL)** confidentiality defenses from real-time signature boundaries:

### 2.1 Primitive Selection & `suite_id` Registry

| Layer | Algorithm / Construction | PQ Security Margin | Notes |
| --- | --- | --- | --- |
| Record AEAD (`DEK`) | `XChaCha20-Poly1305` (256-bit key, 192-bit random nonce) | 128-bit (Grover) | Bound via AAD: `(schema_v, suite_id, vault_id, credential_id, key_version, field)` |
| Vault Key (`VK`) | 256-bit random symmetric key per Vault | 128-bit (Grover) | Wrapped per configured unseal mechanism in `vault_key_wrappers` |
| Password KDF | `Argon2id` (memory-hard, tuned params stored per wrapper) → 256-bit KEK | 128-bit (Grover) | Used for RAM-Locked Vaults and user password hashing |
| Key Derivation | `HKDF-SHA-512` (domain-separated 256-bit subkeys) | 128–256-bit | Distinct info labels per purpose |
| Audit Hash Chain | `SHA-512` over canonical JSON + `prev_hash` | 256-bit | Live verification via `mast audit verify`, offline JSONL via `mast audit verify-archive` |
| Agent Bearer Tokens | 256-bit CSPRNG opaque token (`mast_ag_<prefix>_<secret>`), stored as `SHA-512` digest | 256-bit (Shor-immune) | Constant-time lookup by prefix + digest verification |
| Transport TLS | `rustls` + `aws-lc-rs` with `X25519MLKEM768` (FIPS 203 hybrid) | Hybrid PQ KEX | Mandatory default for outbound MCP/HTTP clients, optional direct TLS, and Slice 3 CONNECT MITM |
| Offline Recovery Kit & Exports | Hybrid `ML-KEM-768 + X25519` (`mast-pq1-` keys; `age1pq1` compatibility is a design target) wrapping 256-bit Vault Keys | Hybrid PQ KEM (HNDL-safe) | Protects offline backups and recovery kits against future quantum decryption |
| MAST-Owned Signatures | Versioned signing trait targeting hybrid `Ed25519 + ML-DSA-65` (FIPS 204) | Hybrid PQ Sig | Planned for signed audit checkpoints and recovery manifests |
| WebAuthn / Passkeys | Opaque COSE `alg` + public key blob (`webauthn-rs`) | Agile (ecosystem-bound) | Never derives long-term vault encryption keys from classical signatures; ready for COSE `ML-DSA` |
| OpenSSH CA (Slice 3) | Ephemeral 5–15 min certs behind crypto-agile CA trait | Short TTL defeats HNDL | OpenSSH 10+ uses `mlkem768x25519-sha256` KEX; cert lifetime minimizes real-time Shor exposure |

Every encrypted blob stored in SQLite uses a versioned binary/JSON envelope:
`{ "v": 1, "suite_id": "xchacha20poly1305-v1", "kek_version": 1, "nonce": "...", "ciphertext": "..." }`

### 2.2 Key Hierarchy & Per-Vault Lock State Machine

```mermaid
flowchart TD
    HK["Host Sealed Keyfile / systemd-creds\n(Auto-Unlock Vaults)"] -->|"Wraps VK"| VK1["Vault Key (256-bit)\nAuto-Unlock Vault"]
    MP["User Master Password (Argon2id)\n+ Optional Passkey PRF"] -->|"Wraps VK (RAM-only)"| VK2["Vault Key (256-bit)\nRAM-Locked Vault"]
    RK["Offline Hybrid PQ Recovery Kit\n(ML-KEM-768 + X25519 / mast-pq1)"] -->|"Backup Wrapper for VK"| VK1
    RK -->|"Backup Wrapper for VK"| VK2
    VK1 -->|"Wraps Per-Record DEK"| DEK1["Credential DEK (256-bit)"]
    VK2 -->|"Wraps Per-Record DEK"| DEK2["Credential DEK (256-bit)"]
    DEK1 -->|"XChaCha20-Poly1305 + AAD"| C1["Encrypted OAuth / API Key / SSH Key"]
    DEK2 -->|"XChaCha20-Poly1305 + AAD"| C2["Encrypted High-Sensitivity Credential"]
```

- **Per-Vault Lock Policies (`vaults.lock_policy`):**
  - `auto_unlock`: Unsealed automatically at server startup from the sealed host keyfile (`systemd-creds` / mode-`0400` file descriptor) for 24/7 unattended agents.
  - `ram_locked`: Vault Key is never unsealed on boot. Unlocked into a zeroizing in-memory `VaultKeyRing` via master password (or Passkey step-up where supported), and automatically evicted + zeroized on:
    1. Configurable idle timeout (`auto_lock_seconds`),
    2. Server restart / shutdown,
    3. Explicit User **Lock Vault** or global **Panic Lock**,
    4. Optional workstation screen-lock webhook/CLI call (`POST /api/v1/vaults/{id}/lock` using a dedicated lock-only token).
- **KEK Rotation:** `vault_key_wrappers.kek_version` supports rolling re-wrap of Vault Keys without re-encrypting every individual Credential, and individual Credential re-keying increments `credentials.key_version`.

### 2.3 Tamper-Resistant Audit Chain

Every `audit_events` row has a monotonic `seq` assigned inside a `BEGIN IMMEDIATE` SQLite transaction and commits:

```text
event_hash = SHA-512(
    "mast-audit-v1\0" || seq || "\0" || prev_hash || "\0" || canonical_event_json
)
```

- Genesis row uses 64 zero bytes (`0x00 * 64`) as `prev_hash`.
- Argument logging is configurable per Service (`redaction_mode`: `keys_only` | `truncated_scrubbed`) and stores only the safe summary described in §6.

#### Offline archival and verification

`mast audit archive` verifies and writes a contiguous prefix as canonical JSONL. It always retains the live head. A time cutoff stops at the first recent Audit Event even if later timestamps go backwards. A sequence cutoff is exclusive. The writer syncs a private partial file, publishes it by hard link without overwriting, removes the partial name and syncs the directory on Unix. A crash can leave a partial file or a complete file without a committed checkpoint. Check the database before retrying.

One `BEGIN IMMEDIATE` transaction checks the previous checkpoint's live archive event, the new range, the row count and the hashes at the boundary. It inserts the checkpoint, deletes the prefix and appends a System `audit.archived` Audit Event to the live head. Its metadata contains `from_seq`, `to_seq`, `archived_count`, `checkpoint_hash_hex` and `archive_sha256_hex`. Failure rolls back all three writes. Optional `--vacuum` runs after commit and truncates the WAL.

`mast audit verify` and `POST /api/v1/audit/verify` read one snapshot in bounded pages. Verification starts at genesis or at the latest checkpoint's SHA-512 boundary. It checks every live link, including the matching archive event. A checkpoint with no live rows fails verification and blocks appends. Archived files must be checked separately. Use `mast audit verify-archive` with the trusted file digest and end sequence. For consecutive files, also pass the preceding boundary hash and next sequence.

The checkpoint is unsigned. Changing only the checkpoint or deleting a prefix and inserting a checkpoint cannot preserve a valid live chain without a matching archive event. The hashes are unkeyed. A database writer can rewrite the chain, and a valid suffix can be removed without breaking earlier links. Keep trusted live heads, sequence numbers and archive summaries outside the database to detect such changes.

---

## 3. SQLite (`WAL` + `STRICT`) Schema Blueprint

All tables use `STRICT` mode, explicit foreign keys (`PRAGMA foreign_keys = ON`), `PRAGMA journal_mode = WAL`, `PRAGMA busy_timeout = 5000`, and UTC ISO-8601 / Unix-ms integer timestamps. The schema is multi-user and cross-user ready from Slice 1.

The blueprint below covers the core tables. Later migrations add `user_invites`, `bundles`, `bundle_services`, `inbound_oauth_clients`, `inbound_oauth_codes` and `oidc_identities` (`0002`, `0006`), `vault_members` and `user_pq_keys` (`0003`), and `approval_action_tokens` (`0004`).

```sql
-- 1. Human Principals & Authentication
CREATE TABLE users (
    id              TEXT PRIMARY KEY,              -- ULID / UUIDv7
    username        TEXT NOT NULL UNIQUE,          -- lowercase slug
    display_name    TEXT NOT NULL,
    email           TEXT UNIQUE,
    password_hash   TEXT,                          -- Argon2id PHC string
    role            TEXT NOT NULL DEFAULT 'member' -- 'admin' | 'member'
                    CHECK (role IN ('admin', 'member')),
    disabled_at     INTEGER,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
) STRICT;

CREATE TABLE user_passkeys (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label           TEXT NOT NULL,
    credential_id   BLOB NOT NULL UNIQUE,
    cose_alg        INTEGER NOT NULL,              -- agile COSE algorithm ID
    passkey_json    TEXT NOT NULL,                 -- webauthn-rs serialized Passkey
    last_used_at    INTEGER,
    created_at      INTEGER NOT NULL
) STRICT;

CREATE TABLE user_sessions (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash      BLOB NOT NULL UNIQUE,          -- SHA-512 of session cookie
    step_up_at      INTEGER,                       -- last WebAuthn/TOTP/password re-verification
    step_up_method  TEXT,                          -- 'password' | 'totp' | 'recovery_code' | 'passkey' | 'oidc'
    expires_at      INTEGER NOT NULL,
    created_at      INTEGER NOT NULL
) STRICT;

-- 1b. User 2FA / MFA (migration 0005_user_mfa.sql)
CREATE TABLE user_totp (
    user_id          TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    suite_id         TEXT NOT NULL,                -- XChaCha20-Poly1305 suite ID
    secret_enc       BLOB NOT NULL,                -- host-key encrypted 160-bit TOTP seed (User-bound AAD)
    enabled          INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    last_used_step   INTEGER,                      -- monotonic 30s counter (replay guard)
    setup_session_id TEXT,                         -- binds pending setup to initiating session
    failed_attempts  INTEGER NOT NULL DEFAULT 0,   -- progressive lockout counter (reset on success)
    locked_until     INTEGER,                      -- temporary TOTP/recovery lockout timestamp (ms)
    created_at       INTEGER NOT NULL,
    enabled_at       INTEGER
) STRICT;

CREATE TABLE user_mfa_recovery_codes (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash       BLOB NOT NULL,                 -- domain-separated SHA-512 hash
    used_at         INTEGER,                       -- single-use consumption timestamp
    created_at      INTEGER NOT NULL,
    UNIQUE (user_id, code_hash)
) STRICT;

-- 2. Vaults & Envelope Key Wrappers
CREATE TABLE vaults (
    id                TEXT PRIMARY KEY,
    owner_user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    slug              TEXT NOT NULL,               -- URL segment in /mcp/<vault>/<service>
    display_name      TEXT NOT NULL,
    lock_policy       TEXT NOT NULL DEFAULT 'auto_unlock'
                      CHECK (lock_policy IN ('auto_unlock', 'ram_locked')),
    auto_lock_seconds INTEGER,                     -- NULL = manual/restart only
    kek_version       INTEGER NOT NULL DEFAULT 1,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    UNIQUE (owner_user_id, slug)
) STRICT;

CREATE TABLE vault_key_wrappers (
    id              TEXT PRIMARY KEY,
    vault_id        TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    wrapper_kind    TEXT NOT NULL
                    CHECK (wrapper_kind IN ('host_sealed', 'master_password', 'pq_recovery', 'user_pq_wrapped')),
    user_id         TEXT REFERENCES users(id) ON DELETE CASCADE, -- 'user_pq_wrapped' only (migration 0003)
    suite_id        TEXT NOT NULL,                 -- e.g. 'argon2id-xchacha20poly1305-v1'
    kek_version     INTEGER NOT NULL,
    kdf_params_json TEXT,                          -- Argon2id salt/m/t/p or recipient fingerprint
    wrapped_vk      BLOB NOT NULL,
    created_at      INTEGER NOT NULL
) STRICT;

-- 3. Services, Credentials & Upstream OAuth State
CREATE TABLE services (
    id                      TEXT PRIMARY KEY,
    vault_id                TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    slug                    TEXT NOT NULL,         -- URL segment in /mcp/<vault>/<service>
    display_name            TEXT NOT NULL,
    service_kind            TEXT NOT NULL
                            CHECK (service_kind IN ('mcp_remote', 'http_upstream', 'ssh_target', 'generic_secret')),
    upstream_url            TEXT,                  -- e.g. https://mcp.example.com/mcp
    mcp_transport           TEXT                   -- 'streamable_http' | 'legacy_sse' | 'auto'
                            CHECK (mcp_transport IS NULL OR mcp_transport IN ('streamable_http', 'legacy_sse', 'auto')),
    auth_mode               TEXT NOT NULL
                            CHECK (auth_mode IN ('oauth21', 'static_bearer', 'static_header', 'http_basic', 'ssh_ca', 'none')),
    config_json             TEXT NOT NULL DEFAULT '{}', -- transport timeouts, header names, custom OAuth overrides
    audit_redaction_mode    TEXT NOT NULL DEFAULT 'truncated_scrubbed'
                            CHECK (audit_redaction_mode IN ('keys_only', 'truncated_scrubbed')),
    discovered_tools_json   TEXT,                  -- cached upstream tools/list metadata
    tools_synced_at         INTEGER,
    enabled                 INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL,
    UNIQUE (vault_id, slug)
) STRICT;

CREATE TABLE credentials (
    id                  TEXT PRIMARY KEY,
    vault_id            TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    service_id          TEXT NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    credential_kind     TEXT NOT NULL
                        CHECK (credential_kind IN ('oauth21_tokens', 'oauth21_client', 'static_secret', 'ssh_ca_key', 'generic_login')),
    suite_id            TEXT NOT NULL,             -- e.g. 'xchacha20poly1305-v1'
    key_version         INTEGER NOT NULL DEFAULT 1,
    wrapped_dek         BLOB NOT NULL,             -- DEK wrapped by Vault Key
    ciphertext          BLOB NOT NULL,             -- AEAD encrypted JSON payload with AAD
    expires_at          INTEGER,                   -- advisory expiry (e.g. OAuth access_token)
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
) STRICT;

CREATE TABLE oauth_pending_flows (
    state               TEXT PRIMARY KEY,
    service_id          TEXT NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    initiated_by_user   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    pkce_verifier_enc   BLOB NOT NULL,             -- encrypted under Vault Key
    redirect_uri        TEXT NOT NULL,
    issuer              TEXT,
    token_endpoint      TEXT NOT NULL,
    client_id           TEXT NOT NULL,
    client_secret_enc   BLOB,
    expires_at          INTEGER NOT NULL,
    created_at          INTEGER NOT NULL
) STRICT;

-- 4. Agents, Opaque Tokens, Grants & 3-State Policy Rules
CREATE TABLE agents (
    id              TEXT PRIMARY KEY,
    owner_user_id   TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    slug            TEXT NOT NULL,                 -- e.g. 'workstation-work', 'worker-unattended'
    display_name    TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    disabled_at     INTEGER,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    UNIQUE (owner_user_id, slug)
) STRICT;

CREATE TABLE agent_tokens (
    id              TEXT PRIMARY KEY,
    agent_id        TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    label           TEXT NOT NULL,
    token_prefix    TEXT NOT NULL UNIQUE,          -- first 12 chars for indexed lookup & UI display
    token_hash      BLOB NOT NULL UNIQUE,          -- SHA-512 of full opaque token
    expires_at      INTEGER,
    revoked_at      INTEGER,
    last_used_at    INTEGER,
    created_at      INTEGER NOT NULL
) STRICT;

CREATE TABLE grants (
    id                      TEXT PRIMARY KEY,
    agent_id                TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    service_id              TEXT NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    granted_by_user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    unknown_tool_action     TEXT NOT NULL DEFAULT 'deny'
                            CHECK (unknown_tool_action IN ('deny', 'ask')),
    max_pending_approvals   INTEGER NOT NULL DEFAULT 3,
    deny_cooldown_seconds   INTEGER NOT NULL DEFAULT 300,
    expires_at              INTEGER,
    revoked_at              INTEGER,
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL,
    UNIQUE (agent_id, service_id)
) STRICT;

CREATE TABLE policy_rules (
    id              TEXT PRIMARY KEY,
    grant_id        TEXT NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
    capability      TEXT NOT NULL,                 -- MCP tool name/glob, HTTP method+path, SSH command
    effect          TEXT NOT NULL CHECK (effect IN ('allow', 'ask', 'deny')),
    constraints_json TEXT NOT NULL DEFAULT '{}',   -- optional arg/verb/path/host constraints
    priority        INTEGER NOT NULL DEFAULT 100,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
) STRICT;

-- 5. JIT Approvals, Ephemeral Leases & Notification Channels (Slice 2)
CREATE TABLE approval_requests (
    id                      TEXT PRIMARY KEY,
    grant_id                TEXT NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
    agent_id                TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    service_id              TEXT NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    approver_user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    capability              TEXT NOT NULL,
    call_hash               BLOB NOT NULL,         -- SHA-512(agent_id, service_id, capability, canonical_args)
    sanitized_args_json     TEXT NOT NULL,
    full_args_enc           BLOB,                  -- exact capability and args, sealed; NULL once expires_at has passed
    status                  TEXT NOT NULL
                            CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'consumed')),
    decision_scope          TEXT                   -- 'once' | 'lease' | 'promote_allow'
                            CHECK (decision_scope IS NULL OR decision_scope IN ('once', 'lease', 'promote_allow')),
    decided_by_user_id      TEXT REFERENCES users(id),
    decided_at              INTEGER,
    consumed_at             INTEGER,
    expires_at              INTEGER NOT NULL,
    created_at              INTEGER NOT NULL
) STRICT;

CREATE TABLE ephemeral_leases (
    id                  TEXT PRIMARY KEY,
    approval_request_id TEXT NOT NULL REFERENCES approval_requests(id) ON DELETE CASCADE,
    grant_id            TEXT NOT NULL REFERENCES grants(id) ON DELETE CASCADE,
    capability          TEXT NOT NULL,
    call_hash           BLOB,                      -- non-NULL for exact single-use lease; NULL for TTL tool lease
    remaining_uses      INTEGER,                   -- 1 for one-off; NULL for unlimited within TTL
    expires_at          INTEGER NOT NULL,
    revoked_at          INTEGER,
    created_at          INTEGER NOT NULL
) STRICT;

CREATE TABLE notification_channels (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind            TEXT NOT NULL CHECK (kind IN ('ntfy', 'matrix', 'slack', 'webhook')),
    display_name    TEXT NOT NULL,
    config_enc      BLOB NOT NULL,                 -- encrypted target URL / auth headers
    enabled         INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
) STRICT;

-- 6. Live Audit Events and archived boundaries
CREATE TABLE audit_events (
    seq                 INTEGER PRIMARY KEY AUTOINCREMENT,
    id                  TEXT NOT NULL UNIQUE,
    occurred_at         INTEGER NOT NULL,
    event_type          TEXT NOT NULL,             -- 'mcp.tool_call', 'auth.denied', 'approval.decided', 'vault.locked', ...
    actor_kind          TEXT NOT NULL CHECK (actor_kind IN ('user', 'agent', 'system')),
    actor_id            TEXT,
    owner_user_id       TEXT,
    vault_id            TEXT,
    service_id          TEXT,
    credential_id       TEXT,
    capability          TEXT,
    decision            TEXT NOT NULL CHECK (decision IN ('allow', 'ask', 'deny', 'error', 'info')),
    reason              TEXT NOT NULL,
    sanitized_meta_json TEXT NOT NULL DEFAULT '{}',
    prev_hash           BLOB NOT NULL,             -- 64 bytes (SHA-512)
    event_hash          BLOB NOT NULL UNIQUE       -- 64 bytes (SHA-512)
) STRICT;

CREATE TABLE audit_checkpoints (
    seq             INTEGER PRIMARY KEY CHECK (seq > 0),
    event_hash      BLOB NOT NULL CHECK (length(event_hash) = 64),
    archived_count  INTEGER NOT NULL CHECK (archived_count > 0),
    archive_sha256  BLOB NOT NULL CHECK (length(archive_sha256) = 32),
    archived_at     INTEGER NOT NULL
) STRICT;
```

*Repository Trait Boundary:* All SQLite access is encapsulated in `crates/mast-store` behind async domain traits (`UserRepo`, `MfaRepo`, `VaultRepo`, `ServiceRepo`, `GrantRepo`, `ApprovalRepo`, `AuditRepo`, etc.). No SQL leaks into HTTP, MCP, or crypto crates.

---

## 4. Auth Plane & 3-State Policy Engine

See [ADR 0003](./adr/0003-auth-plane-and-fail-closed-policy.md).

### 4.1 Human Auth & Step-Up
- **Bootstrap:** First-run CLI (`mast init`) or setup flow creates the initial admin `User` with an Argon2id password and guides Passkey registration + offline hybrid PQ Recovery Kit generation.
- **Sessions:** `HttpOnly`, `Secure`, `SameSite=Lax` session cookies hashed with `SHA-512` in `user_sessions`. CSRF protection via origin/fetch-metadata verification plus double-submit/custom header checks on state-mutating API calls. The CLI uses the same sessions: `mast login --browser` holds a PKCE verifier, and a User with a fresh step-up approves the login at `/cli-login`. The approval is bound to the User and browser session it was shown to, and the new session is created from that live session in one transaction with its Audit Event. The CLI sends credentials and sessions only over `https://`, or to loopback addresses (API contract §15).
- **Step-Up Authentication:** Sensitive operations—approving a JIT Approval Request, unlocking a RAM-Locked Vault, editing/rotating Credentials, modifying Grants, or exporting Recovery Kits—require a recent WebAuthn Passkey assertion (biometric tap on mobile/desktop), 6-digit TOTP code, or master-password verification within a short step-up window (e.g., 60s for JIT approvals). Once TOTP 2FA or `require_strong_auth` is enabled, password-only step-up is disabled and mutating local auth factors requires strong local-factor proof. Offline break-glass recovery is available via `mast mfa disable --db <path> <username>`.

### 4.2 Agent Auth
- Each Agent receives one or more revocable opaque tokens (`mast_ag_<12-char-prefix>_<43-char-random>`).
- Requests authenticate via `Authorization: Bearer <token>`.
- Lookup resolves `token_prefix`, verifies constant-time `SHA-512` equality against `token_hash`, checks `revoked_at IS NULL`, `expires_at`, `agents.disabled_at IS NULL`, and that the User who owns the Agent has `users.disabled_at IS NULL`. Any failure returns `401 Unauthorized` and writes a refusal `AuditEvent`.

### 4.3 Deterministic Policy Evaluation

Given `(agent_id, service_id, capability, canonical_args)`:

1. Verify active `Grant` for `(agent_id, service_id)`. If missing, revoked, or expired → **`deny`** (`403`/`404`, zero notifications, especially for cross-user paths).
2. Verify active non-expired `ephemeral_leases` matching `(grant_id, capability)` (either exact `call_hash` with `remaining_uses > 0` atomically decremented, or active TTL lease) → **`allow`** (if matched).
3. Collect all `policy_rules` on `grant_id` whose `capability` pattern and `constraints_json` match the request:
   - If **any** matching rule has `effect = 'deny'` → **`deny`** (explicit deny always wins).
   - Else if **any** matching rule has `effect = 'allow'` → **`allow`**.
   - Else if **any** matching rule has `effect = 'ask'` → **`ask`**.
4. If no rule matched:
   - Use `grants.unknown_tool_action` (`deny` by default; opt-in `ask`). Never silently `allow`.

---

## 5. Slice 1 MCP Gateway Protocol Specification

See [ADR 0005](./adr/0005-dual-mode-http-and-ssh-brokering.md).

### 5.1 Endpoint Routing & Multi-Account Isolation
- **Primary route:** `/mcp/<vault-slug>/<service-slug>` (or `/mcp/u/<username>/<vault-slug>/<service-slug>` when disambiguating multi-user vaults with identical slugs; single-user/unique slugs resolve cleanly at `/mcp/<vault-slug>/<service-slug>`).
- Multiple accounts against the same upstream URL (e.g., two separate accounts on one SaaS MCP endpoint) are separate `Service` rows inside distinct Vaults (or distinct service slugs), each with its own `Credential`, `oauth_pending_flows`, upstream `Mcp-Session-Id` table, and `discovered_tools_json` cache.

### 5.2 Upstream Transports
- **Streamable HTTP (`POST` / `GET` / `DELETE`):**
  - MAST maps downstream client `Mcp-Session-Id` headers to isolated upstream sessions keyed by `(agent_id, service_id, downstream_session_id)`—never sharing upstream session state across Agents.
  - Long-lived `text/event-stream` responses stream chunk-by-chunk with no server read/write timeout (only the upstream connect phase is bounded).
- **Legacy SSE (`GET /sse` + `POST /messages`):**
  - MAST proxies the upstream SSE stream and rewrites the upstream `event: endpoint` URL so all client JSON-RPC `POST` calls route back through MAST's authenticated `/mcp/<vault>/<service>/...` endpoint.

### 5.3 Upstream OAuth 2.1 Discovery, Client Identity & Singleflight Rotation
1. **Discovery:** Supports RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource`), RFC 8414 Authorization Server Metadata, RFC 7591 Dynamic Client Registration (DCR), PKCE (`S256`), and RFC 9207 `iss` validation—plus manual static OAuth client credentials and static Bearer/header API keys for non-DCR upstreams.
   - **Client identity** follows the MCP 2025-11-25 order: a static client, then MAST's own Client ID Metadata Document (CIMD, `/oauth/client-metadata.json`), then DCR. CIMD shares one `client_id` across authorization servers, so it is used only with those that send `iss`, which the callback then requires. It also needs a public HTTPS URL that the authorization server can reach, so `prefer_dcr` opts out per enrollment. The encrypted token record keeps how the client was enrolled. A CIMD `client_id` contains MAST's public URL, so changing that URL requires connecting those Services again.
2. **Headless Server Ergonomics:** Enrollment supports both:
   - Direct HTTPS reverse-proxy callback (`https://<mast-host>/oauth/callback`), and
   - **Paste-redirect fallback:** for strict RFC 7591 providers restricting redirect URIs to `http://127.0.0.1:<port>/callback`, MAST displays the authorize URL and accepts the pasted redirect URL in the Web UI/CLI to complete the PKCE code exchange server-side.
3. **Singleflight Refresh Rotation:** Concurrent Agent requests hitting an expiring upstream OAuth access token coalesce behind an in-process per-`service_id` `tokio::sync::Mutex` / singleflight guard, performing exactly one refresh exchange inside an atomic credential update so rotating refresh tokens are never invalidated by races.

### 5.4 MCP Message Inspection (`tools/list` & `tools/call`)
- **`tools/list`:** MAST fetches (or reads short-TTL private per-`service_id` cache) the upstream tool catalog and **filters the returned tool list** for the calling Agent:
  - `allow` tools appear normally.
  - `ask` tools appear annotated (e.g., description suffix noting human approval required) so the Agent knows it can request them when needed.
  - `deny` tools (including unapproved newly discovered tools when `unknown_tool_action = 'deny'`) are **stripped** from `tools/list`.
- **`tools/call`:** MAST parses the JSON-RPC `params.name` and `params.arguments`, runs the Policy Engine, logs the `AuditEvent`, and:
  - On `allow`: injects upstream credentials and forwards to the upstream MCP.
  - On `deny`: returns a structured MCP tool error (`isError: true`) explicitly distinguishing a MAST policy refusal from an empty upstream result.
  - On `ask`: invokes the Slice 2 JIT Approval Coordinator (in Slice 1, returns a structured `approval_required` policy refusal stub so the wire contract is ready from Day 1).

---

## 6. Slice 2 JIT Approval Protocol & Notification Dispatchers

See [ADR 0004](./adr/0004-jit-hybrid-approvals-and-pwa-surface.md).

```mermaid
sequenceDiagram
    participant Agent as Agent Harness
    participant MAST as MAST Gateway
    participant Ntfy as ntfy / Alert Dispatcher
    participant Human as Human (MAST PWA + Passkey)
    participant Up as Upstream MCP

    Agent->>MAST: tools/call (hits 'ask' policy)
    MAST->>MAST: Compute SHA-512 call_hash + check cooldown/caps
    MAST->>Ntfy: Fire-and-forget alert + deep link (/approve/:id)
    Note over MAST: Hold connection open (60s by default, --jit-hold-secs)
    alt Approved within hold window
        Human->>MAST: Passkey step-up (+ Unlock Vault if RAM-locked)
        MAST->>Up: Execute single approved call with owner credential
        Up-->>MAST: Scoped tool result
        MAST-->>Agent: Return real tool result (1 turn, zero secret exposure)
    else Hold window expires while still pending
        MAST-->>Agent: Structured pending_approval ticket (approval_id + retry guidance)
        Human->>MAST: Passkey step-up Approve (once / TTL lease / promote)
        Agent->>MAST: Idempotent retry with identical call_hash
        MAST->>Up: Execute approved call (consumes one-off lease)
        Up-->>MAST: Scoped tool result
        MAST-->>Agent: Return real tool result
    end
```

### Guardrails & Abuse Prevention
- **Canonical Call-Hash Binding:** `call_hash = SHA-512("mast-call-v2" || agent_id || service_id || capability || canonical-JSON(args))`, with keys sorted as in RFC 8785 but numbers exactly as they are forwarded, so that `0`, `0.0` and `-0.0` are different calls. One-off approval consumes atomically (`remaining_uses: 1 -> 0`); any argument change fails closed.
- **Exact Arguments for the Approver:** nobody can judge an email from a summary, so the exact capability and canonical arguments behind `call_hash` are stored too, in `approval_requests.full_args_enc`:
  - Sealed with the **host key** (`XChaCha20-Poly1305`, versioned envelope with `suite_id`), with an AAD made of the domain `mast.approval_full_args.v2`, the request's ID and its `call_hash`. The host key is deliberate: with the Vault Key, the approver of a `ram_locked` Vault would have to unlock it before seeing what for.
  - The capability is sealed as well because `resource:<uri>` holds the whole URI. The `capability` column, like every history and summary, only has its safe form. Decisions use the exact one from the sealed call. Leases for resources store a digest of it, and only a Policy Rule that a User explicitly promotes keeps the URI.
  - On every read MAST recomputes `call_hash` from the decrypted call. An approval needs arguments that passed this check, and its transaction only succeeds if the row still holds exactly the hash and envelope that were checked. Without them, a request can only be denied.
  - Not returned from the request's `expires_at` on (10 minutes by default, even if it is decided earlier), and erased by the next periodic sweep. Moving a Service cancels its pending requests and erases theirs at once.
  - They go only to Users who may decide the request. For a break-glass checkout the approver sees the Agent's reason, while everything else gets its length.
  - Calls beyond 2 MiB, 64 levels or 50,000 values are refused, because they could not be reviewed. They have no `call_hash`: writing the canonical form stops at the limit.
- **Safe Summaries:** what is kept for good or leaves MAST (`sanitized_args_json`, `capability`, Audit Events, alerts) never holds content, because the Agent chooses both names and values, and a single word can be a document title or an opaque token. `mast-policy::scrub_arguments` redacts sensitive fields first, shows only flags, small counts, HTTP methods and DNS zones under well-known names, describes other well-known fields by type and size, and only counts the rest. `safe_capability` reduces resource URIs to scheme and host and keeps tool and prompt names only if they are formed as MCP recommends and do not look like a credential. Policy Rules, Leases and `call_hash` always use the exact call. Stored summaries and capabilities go through the same rules again when they are read. Migration 0007 clears those of older Approval Requests and Leases, which could hold content, but keeps what was decided. It does not rewrite Audit Events (the chain is append-only) or Policy Rules, and like any change in SQLite it does not promise to erase backups or freed pages. MAST's own credential prefixes are kept in one list, `mast_core::CREDENTIAL_PREFIXES`.
- **Hidden Text:** `mast-policy::inspect_call` finds bidirectional controls, every default-ignorable character, control characters, unusual whitespace and long runs of blank lines in the capability and in every key and string. The Web UI finds the same ones (both are tested against one fixture covering all of Unicode), warns about them, marks each one inline and isolates text direction.
- **Large Arguments in the UI:** the Inbox lists summaries page by page, and a card loads its exact call when it comes near the visible part of the page, at most four at a time. Long texts and lists are rendered in parts, so that no call can make the page unresponsive. Whatever is not shown yet is announced with its size, and with a warning if it contains hidden characters; texts with hidden characters start unfolded, up to the first part. Copying always gives the complete JSON. If the arguments cannot be loaded, verified or displayed, all approvals are disabled and denying keeps working.
- **Decisions Are Completed:** storing a decision, publishing the Vault Key of an Unlock & Approve, and waking held calls run in one task that a disconnecting client cannot interrupt. A held call checks the stored decision before it falls back to a ticket, and is never held beyond the expiry of its request.
- **Anti-Spam Controls:** Per-grant cap on concurrent pending requests (`max_pending_approvals`, default 3) and automatic cooldown (`deny_cooldown_seconds`, default 300s) after a User taps **Deny** on a `(grant_id, call_hash)` pair.
- **Locked Vault Handling:** A Vault is locked when its key is not in memory, whatever its policy. An `auto_unlock` Vault that was locked by hand has to be unlocked before approving. If the target Vault is `ram_locked` and currently locked, the PWA approval card surfaces an **Unlock & Approve** flow requiring the User's master password/Passkey in one step, unlocking the Vault Key into memory (or just-in-time for that single execution if the User selects single-call unlock) and executing the call without returning any credential to the Agent.
- **Notification Dispatchers:** Pluggable `NotificationDispatcher` trait shipping with **`ntfy`** (first-class, supporting auth tokens, priority, tags, and click URLs), Matrix webhook/bot push, Slack webhook, and generic signed JSON webhook. Dispatchers carry **no approval authority**—only sanitized summaries (at most 200 characters of arguments) and deep links to the PWA. The opt-in ntfy `Approve Once` button is the exception, and it is left out whenever the Vault is locked (by policy or by hand), the summary is not the exact call, or the call contains hidden characters.

---

## 7. Slice 3 & Slice 4 Extension Seams

### Slice 3 — Outbound HTTP Proxy, SSH & Generic Credentials
- **Dual-Mode Outbound HTTP Proxy:**
  - **Reverse-Proxy Mode (`/proxy/<vault>/<service>/*`):** Zero custom CA required; MAST matches `(method, canonical_path)`, injects configured headers/Bearer/Basic/query credentials, and forwards via `rustls` (`X25519MLKEM768`).
  - **Optional Explicit HTTPS CONNECT MITM Listener:** Dedicated opt-in listener with a locally generated MAST CA and ephemeral in-memory leaf certs (`rustls` + `aws-lc-rs`). Replaces legacy forward proxies for unmodified SDKs/CLIs while enforcing:
    1. Real **HTTP verb allowlisting** (e.g., `GET`/`HEAD`-only for read-only Grants),
    2. Strict **RFC 3986 path canonicalization** (resolving dot-segments and percent-encoding before policy matching),
    3. Default-deny **SSRF / private-IP egress blocklist** (rejecting loopback, RFC 1918, link-local, CGNAT, and metadata IPs unless explicitly allowlisted per Service),
    4. Exact placeholder substitution & cookie/header injection.
- **SSH Brokering:** Built-in OpenSSH Certificate Authority (`ssh_ca_key` stored encrypted in Vault) minting short-lived **5–15 minute** user certificates scoped to explicit principals, target hosts, and optional `force-command` restrictions—plus an optional policy-gated SSH agent / command execution broker.
- **Generic Passwords & Logins:** Stored encrypted in Vaults like a personal password manager; brokered to Agents via HTTP Basic/header/form injection first. Raw secret checkout is disabled by default and requires explicit item opt-in plus a JIT Approval Request.
- **Expanded Auth:** Optional OIDC SSO for Users and optional inbound OAuth 2.1 PKCE (issuing opaque tokens introspected by MAST) for OAuth-only Agent harnesses. Harnesses register (DCR) or present a CIMD URL. MAST fetches a CIMD document only for a signed-in User, through `mast-egress` with no exceptions, caches it in `inbound_oauth_clients` only if its cache headers allow, and signs the identity and redirect URI that were shown into the consent form.

### Slice 4 — Multi-User Sharing & Curated Bundles
- **Strictly Opt-In Cross-User Grants:** A User can explicitly create a `Grant` binding another User's Agent to one of their Services (typically with `ask` policy rules for cross-user one-off delegation). Ungranted cross-user paths return `403`/`404` with zero owner notifications.
- **Curated MCP Bundles (`/mcp/bundles/<bundle-slug>`):** Aggregates selected allow/ask tools from multiple granted Services under deterministic `<service>__<tool>` prefixes for harnesses that prefer a single MCP endpoint.

---

## 8. Monorepo Layout, Rust Workspace & TypeScript SPA

```text
mast/
├── Cargo.toml                     # Rust workspace root
├── crates/
│   ├── mast-core/                 # Domain types, IDs, errors, zeroizing secrets, canonical JSON
│   ├── mast-crypto/               # PQ envelope AEAD, Argon2id, VaultKeyRing, mast-pq1 recovery, SHA-512 audit hash
│   ├── mast-store/                # Repository traits + SQLite (sqlx, WAL, STRICT) migrations & impl
│   ├── mast-policy/               # Deterministic 3-state policy engine + arg scrubber + matcher
│   ├── mast-access/               # Shared Agent token / Grant / Service authorization + Vault unlock
│   ├── mast-egress/               # Shared SSRF guard: egress policy, DNS-pinned HTTP client pool
│   ├── mast-mcp/                  # Streamable HTTP + legacy SSE proxy, OAuth 2.1 DCR/PKCE, singleflight refresh
│   ├── mast-jit/                  # Slice 2: Wait-then-ticket coordinator, Leases, cooldowns, ntfy/webhook dispatchers
│   ├── mast-broker/               # Slice 3: Dual-mode HTTP proxy, OpenSSH CA, generic credential brokering
│   ├── mast-server/               # Axum HTTP router, WebAuthn/Passkeys, admin API, rust-embed SPA, rustls/aws-lc-rs
│   └── mast/                      # Single CLI + server binary (see CLI Surface below)
├── web/                           # pnpm workspace
│   ├── package.json
│   ├── apps/
│   │   └── ui/                    # React + Vite + TypeScript + Tailwind (embedded into mast-server)
│   └── packages/
│       └── sdk/                   # @mast/sdk: zero-dependency TypeScript client
├── docs/
│   ├── api-contract.md
│   ├── architecture.md
│   └── adr/
├── GLOSSARY.md
└── README.md
```

### CLI Surface (`mast`)
- `mast serve` — Run the HTTP/MCP gateway + embedded Web UI (plus optional Slice 3 CONNECT proxy listener).
- `mast init` — Bootstrap initial admin User, host sealed keyfile, and offline hybrid PQ Recovery Kit.
- `mast login` / `mast logout` / `mast whoami` — Keep a User session for later commands in a `0600` file. `--browser` has it approved in the Web UI over a PKCE-bound handoff, for Passkeys, SSO and headless machines.
- `mast audit verify` — Verify the live SHA-512 chain and report the latest archive checkpoint.
- `mast audit archive --out FILE (--older-than-days D | --before-seq N) [--vacuum]` — Archive a verified prefix offline.
- `mast audit verify-archive FILE [--expected-sha256 HEX] [--expected-end-seq N] [--expected-prev-hash HEX] [--expected-start-seq N]` — Check one file against trusted archive values.
- `mast vault list | create | unlock | lock | panic-lock` — Manage and lock Vaults on a running MAST instance.
- `mast service` / `mast agent` / `mast bundle` — Manage Services and OAuth 2.1 enrollments, Agents and their tokens, and curated MCP Bundles.
- `mast grant set` — Create or replace a Grant, optionally from a Grant Preset (`--preset`, `--new-only` for uncovered MCP tools). `--dry-run` prints the effective decision per tool, the changes and a plan digest. A plan that allows calls, drops rules or restores a revoked Grant is confirmed on the terminal, or applied unattended with `--plan-digest <digest>`, which aborts if planning again gives anything else.
- `mast apply -f <manifest>` — Reconcile a manifest. A revoked Grant stops the run unless `--restore-revoked` is given.
- `mast recovery export` / `mast recovery restore` — Export/restore Vault Keys using hybrid `ML-KEM-768 + X25519`.
- `mast mfa disable` — Offline break-glass 2FA reset on the SQLite database.

### Web UI Routes (`web/apps/ui`)
- `/login` & `/setup` — Password (with 2FA), Passkey and OIDC SSO login, and first-run onboarding.
- `/register` — Account creation from a single-use invite.
- `/cli-login` — Approval page for `mast login --browser`.
- `/vaults` — Vault list with lock status badges, one-tap Lock/Unlock, Panic Lock, and Recovery Kit management.
- `/vaults/:slug/services` — Service catalog, OAuth 2.1 connect (HTTPS callback + paste-redirect modal), discovered tools viewer.
- `/agents` — Agent list, opaque Bearer token minting/rotation/revocation, Grant & 3-state Policy Rule editor.
- `/approvals` & `/approve/:id` — Mobile-first PWA JIT Approval inbox and single-tap Passkey step-up approval card (Slice 2).
- `/audit` — Filterable allow + refusal audit log viewer with chain verification status.
- `/bundles` — Curated MCP Bundle editor.
- `/users` — User list and invites (Admin).
- `/account` — Passkeys, 2FA and recovery codes, and password change.

### Verification Strategy
- **Unit & property tests:** `mast-crypto` (envelope AAD tamper tests, zeroize/lock state tests, PQ recovery round-trip), `mast-policy` (precedence matrix, fail-closed unknown tools), `mast-broker` (RFC 3986 path canonicalization, SSRF guard), `mast-store` (in-memory SQLite migration & audit chain tamper detection).
- **Protocol integration tests:** Mock upstream MCP servers (Streamable HTTP, legacy SSE, rotating OAuth 2.1 DCR + PKCE + concurrent singleflight refresh race test, multi-account isolation test, fail-closed auth & refusal audit tests).
- **Frontend checks:** TypeScript strict mode, Vitest unit and component tests (jsdom) for auth, OAuth enrollment, policy editor, and the approval card.

---

## 9. Phased Delivery Cutline

### Slice 1 — Clean Core + Central MCP OAuth 2.1 Gateway
- SQLite (`WAL` + `STRICT`) multi-user schema + repository trait layer (`mast-store`).
- PQ-ready envelope encryption, `VaultKeyRing`, `auto_unlock` & `ram_locked` lock/unlock + Panic Lock, hybrid PQ Recovery Kit export (`mast-crypto`).
- Human local password + WebAuthn/Passkey auth; Agent opaque 256-bit Bearer tokens (`mast-server`).
- Full remote MCP Gateway (`/mcp/<vault>/<service>`): Streamable HTTP (`Mcp-Session-Id` mapping + streaming), legacy SSE rewrite, upstream OAuth 2.1 (RFC 9728/8414/7591 DCR + PKCE + RFC 9207 + static keys + singleflight refresh), HTTPS callback + paste-redirect fallback (`mast-mcp`).
- 3-state Policy Engine (`allow`/`deny` enforced, `ask` returning structured refusal stub), `tools/list` filtering, `tools/call` enforcement, `SHA-512` hash-chained audit log + `mast audit verify`.
- Embedded React + Vite + Tailwind SPA covering setup, vaults/locking, services/OAuth enrollment, tool policy editor, agents/tokens, and audit viewer.

### Slice 2 — JIT One-Off Human Approvals & Mobile PWA Step-Up
- Hybrid wait-then-ticket approval coordinator (`mast-jit`), `SHA-512` canonical call-hash binding, one-off & short-TTL Leases, promote-to-allow, per-agent pending caps & denial cooldowns, and one-step Unlock + Approve for locked vaults.
- Pluggable alert dispatchers with first-class `ntfy`, plus Matrix, Slack, and generic webhook support.
- Mobile-friendly PWA approval cards with Passkey biometric step-up.

### Slice 3 — Outbound HTTP Proxy, SSH & Generic Credentials
- Dual-mode outbound HTTP brokering (reverse-proxy + optional HTTPS CONNECT MITM with verb allowlisting, RFC 3986 path canonicalization, and SSRF private-IP blocklist).
- OpenSSH CA ephemeral certificate minting (+ optional SSH-agent/exec broker) and injection-first generic login/password items with break-glass JIT checkout.
- Optional OIDC SSO for Users and optional inbound OAuth 2.1 PKCE for OAuth-only harnesses.

### Slice 4 — Multi-User Delegation & Curated Bundles
- Multi-user invites and strictly opt-in cross-user Grants + cross-user JIT approval flows.
- Curated MCP Bundle endpoints (`/mcp/bundles/<bundle-slug>`).
