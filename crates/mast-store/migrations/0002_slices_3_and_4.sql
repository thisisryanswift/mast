-- Slice 3 & Slice 4: Multi-user invites, curated MCP bundles, inbound OAuth 2.1 AS, and OIDC identities.

CREATE TABLE user_invites (
    id                  TEXT PRIMARY KEY,
    email               TEXT,
    role                TEXT NOT NULL DEFAULT 'member'
                        CHECK (role IN ('admin', 'member')),
    token_hash          BLOB NOT NULL UNIQUE,
    created_by_user_id  TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    accepted_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    expires_at          INTEGER NOT NULL,
    accepted_at         INTEGER,
    created_at          INTEGER NOT NULL
) STRICT;

CREATE TABLE bundles (
    id              TEXT PRIMARY KEY,
    owner_user_id   TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    slug            TEXT NOT NULL UNIQUE,
    display_name    TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
) STRICT;

CREATE TABLE bundle_services (
    id          TEXT PRIMARY KEY,
    bundle_id   TEXT NOT NULL REFERENCES bundles(id) ON DELETE CASCADE,
    service_id  TEXT NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    tool_prefix TEXT NOT NULL,
    position    INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL,
    UNIQUE (bundle_id, service_id),
    UNIQUE (bundle_id, tool_prefix)
) STRICT;

CREATE TABLE inbound_oauth_clients (
    id                  TEXT PRIMARY KEY,
    client_id           TEXT NOT NULL UNIQUE,
    client_name         TEXT NOT NULL,
    redirect_uris_json  TEXT NOT NULL,
    created_at          INTEGER NOT NULL
) STRICT;

CREATE TABLE inbound_oauth_codes (
    code_hash       BLOB PRIMARY KEY,
    client_id       TEXT NOT NULL REFERENCES inbound_oauth_clients(client_id) ON DELETE CASCADE,
    agent_id        TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    redirect_uri    TEXT NOT NULL,
    code_challenge  TEXT NOT NULL,
    expires_at      INTEGER NOT NULL,
    created_at      INTEGER NOT NULL
) STRICT;

CREATE TABLE oidc_identities (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider_id TEXT NOT NULL,
    subject     TEXT NOT NULL,
    email       TEXT,
    created_at  INTEGER NOT NULL,
    UNIQUE (provider_id, subject)
) STRICT;

CREATE INDEX idx_user_invites_hash ON user_invites(token_hash);
CREATE INDEX idx_bundles_owner ON bundles(owner_user_id);
CREATE INDEX idx_bundle_services_bundle ON bundle_services(bundle_id, position);
CREATE INDEX idx_inbound_oauth_codes_expires ON inbound_oauth_codes(expires_at);
CREATE INDEX idx_oidc_identities_user ON oidc_identities(user_id);
