-- User 2FA/MFA: encrypted RFC 6238 TOTP secret + single-use SHA-512 hashed recovery codes.

CREATE TABLE user_totp (
    user_id         TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    suite_id        TEXT NOT NULL,
    secret_enc      BLOB NOT NULL,
    enabled         INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    last_used_step  INTEGER,
    created_at      INTEGER NOT NULL,
    enabled_at      INTEGER
) STRICT;

CREATE TABLE user_mfa_recovery_codes (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash       BLOB NOT NULL,
    used_at         INTEGER,
    created_at      INTEGER NOT NULL,
    UNIQUE (user_id, code_hash)
) STRICT;

CREATE INDEX idx_mfa_recovery_user ON user_mfa_recovery_codes (user_id, used_at);
