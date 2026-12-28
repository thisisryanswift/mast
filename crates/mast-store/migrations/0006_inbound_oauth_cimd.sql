-- Inbound OAuth clients identified by an https:// Client ID Metadata Document (CIMD).
-- `cached_until` is NULL for registered (`dcr`) clients, which never expire. An expired
-- `cimd` row stays, because authorization codes refer to it.
ALTER TABLE inbound_oauth_clients
    ADD COLUMN client_kind TEXT NOT NULL DEFAULT 'dcr' CHECK (client_kind IN ('dcr', 'cimd'));
ALTER TABLE inbound_oauth_clients ADD COLUMN cached_until INTEGER;
