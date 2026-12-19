-- MAST initial schema (docs/architecture.md §3).
-- All tables are STRICT; foreign keys are enforced per-connection via PRAGMA foreign_keys = ON.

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
    step_up_at      INTEGER,                       -- last WebAuthn/password re-verification
    expires_at      INTEGER NOT NULL,
    created_at      INTEGER NOT NULL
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
                    CHECK (wrapper_kind IN ('host_sealed', 'master_password', 'pq_recovery')),
    suite_id        TEXT NOT NULL,                 -- e.g. 'argon2id-xchacha20poly1305-v1', 'age1pq1-v1'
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

-- 6. Tamper-Resistant Append-Only Audit Log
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

-- 7. Lookup indexes
CREATE UNIQUE INDEX idx_vaults_owner_slug ON vaults (owner_user_id, slug);
CREATE INDEX idx_vaults_slug ON vaults (slug);
CREATE UNIQUE INDEX idx_services_vault_slug ON services (vault_id, slug);
-- One credential row per (service, kind): enables atomic upsert.
CREATE UNIQUE INDEX idx_credentials_service ON credentials (service_id, credential_kind);
CREATE INDEX idx_user_passkeys_user ON user_passkeys (user_id);
CREATE INDEX idx_user_sessions_expires ON user_sessions (expires_at);
CREATE INDEX idx_oauth_flows_expires ON oauth_pending_flows (expires_at);
CREATE UNIQUE INDEX idx_agent_tokens_prefix ON agent_tokens (token_prefix);
CREATE INDEX idx_agent_tokens_agent ON agent_tokens (agent_id);
CREATE UNIQUE INDEX idx_grants_agent_service ON grants (agent_id, service_id);
CREATE INDEX idx_grants_service ON grants (service_id);
CREATE INDEX idx_policy_rules_grant ON policy_rules (grant_id, priority);
CREATE INDEX idx_approvals_status_grant ON approval_requests (status, grant_id);
CREATE INDEX idx_approvals_approver_status ON approval_requests (approver_user_id, status);
CREATE INDEX idx_leases_grant_cap ON ephemeral_leases (grant_id, capability, expires_at);
CREATE INDEX idx_notification_channels_user ON notification_channels (user_id);
CREATE INDEX idx_audit_occurred ON audit_events (occurred_at);
CREATE INDEX idx_audit_service ON audit_events (service_id, seq);
CREATE INDEX idx_audit_actor ON audit_events (actor_id, seq);
CREATE INDEX idx_audit_owner ON audit_events (owner_user_id, seq);
