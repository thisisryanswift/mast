-- v0.1 Release Wave: Shared / Team Vaults (ADR-0006), per-User PQ keypairs,
-- per-Vault proxy unmatched_host_policy, and per-User scoped Bundle slugs.

ALTER TABLE vaults
    ADD COLUMN unmatched_host_policy TEXT NOT NULL DEFAULT 'deny'
    CHECK (unmatched_host_policy IN ('deny', 'passthrough'));

-- Rebuild vault_key_wrappers to add user_id and allow 'user_pq_wrapped'.
-- No child table references vault_key_wrappers, so table replacement is FK-safe.
CREATE TABLE vault_key_wrappers_new (
    id              TEXT PRIMARY KEY,
    vault_id        TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    user_id         TEXT REFERENCES users(id) ON DELETE CASCADE,
    wrapper_kind    TEXT NOT NULL
                    CHECK (wrapper_kind IN ('host_sealed', 'master_password', 'pq_recovery', 'user_pq_wrapped')),
    suite_id        TEXT NOT NULL,
    kek_version     INTEGER NOT NULL,
    kdf_params_json TEXT,
    wrapped_vk      BLOB NOT NULL,
    created_at      INTEGER NOT NULL
) STRICT;

INSERT INTO vault_key_wrappers_new (
    id, vault_id, user_id, wrapper_kind, suite_id, kek_version, kdf_params_json, wrapped_vk, created_at
)
SELECT
    id, vault_id, NULL, wrapper_kind, suite_id, kek_version, kdf_params_json, wrapped_vk, created_at
FROM vault_key_wrappers;

DROP TABLE vault_key_wrappers;
ALTER TABLE vault_key_wrappers_new RENAME TO vault_key_wrappers;

CREATE INDEX idx_vault_key_wrappers_vault ON vault_key_wrappers(vault_id, kek_version);
CREATE INDEX idx_vault_key_wrappers_user ON vault_key_wrappers(vault_id, user_id);

-- Explicit Vault Memberships (ADR-0006).
CREATE TABLE vault_members (
    vault_id         TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
    user_id          TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role             TEXT NOT NULL CHECK (role IN ('owner', 'editor', 'member')),
    added_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    PRIMARY KEY (vault_id, user_id)
) STRICT;

CREATE INDEX idx_vault_members_user ON vault_members(user_id);

-- Backfill existing Vault owners into vault_members.
INSERT OR IGNORE INTO vault_members (vault_id, user_id, role, added_by_user_id, created_at, updated_at)
SELECT id, owner_user_id, 'owner', owner_user_id, created_at, updated_at FROM vaults;

-- Per-User hybrid ML-KEM-768 + X25519 keypair for ram_locked Shared Vaults.
CREATE TABLE user_pq_keys (
    user_id              TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    key_version          INTEGER NOT NULL DEFAULT 1,
    suite_id             TEXT NOT NULL,
    public_key           TEXT NOT NULL,
    kdf_params_json      TEXT NOT NULL,
    encrypted_secret_key BLOB NOT NULL,
    created_at           INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL
) STRICT;

-- Rebuild bundles + bundle_services so Bundle slugs are unique per owner_user_id
-- instead of globally unique (preventing cross-user slug squatting).
CREATE TABLE bundles_new (
    id              TEXT PRIMARY KEY,
    owner_user_id   TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    slug            TEXT NOT NULL,
    display_name    TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    UNIQUE (owner_user_id, slug)
) STRICT;

INSERT INTO bundles_new (id, owner_user_id, slug, display_name, description, created_at, updated_at)
SELECT id, owner_user_id, slug, display_name, description, created_at, updated_at FROM bundles;

CREATE TABLE bundle_services_new (
    id          TEXT PRIMARY KEY,
    bundle_id   TEXT NOT NULL REFERENCES bundles_new(id) ON DELETE CASCADE,
    service_id  TEXT NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    tool_prefix TEXT NOT NULL,
    position    INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL,
    UNIQUE (bundle_id, service_id),
    UNIQUE (bundle_id, tool_prefix)
) STRICT;

INSERT INTO bundle_services_new (id, bundle_id, service_id, tool_prefix, position, created_at)
SELECT id, bundle_id, service_id, tool_prefix, position, created_at FROM bundle_services;

DROP TABLE bundle_services;
DROP TABLE bundles;
ALTER TABLE bundles_new RENAME TO bundles;
ALTER TABLE bundle_services_new RENAME TO bundle_services;

CREATE INDEX idx_bundles_owner ON bundles(owner_user_id);
CREATE INDEX idx_bundles_slug ON bundles(slug);
CREATE INDEX idx_bundle_services_bundle ON bundle_services(bundle_id, position);
