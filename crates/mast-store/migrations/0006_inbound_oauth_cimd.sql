-- Inbound OAuth clients identified by an https:// Client ID Metadata Document (CIMD).
-- `cached_until` is NULL for registered (`dcr`) clients, which never expire. An expired
-- `cimd` row stays, because authorization codes refer to it.
ALTER TABLE inbound_oauth_clients
    ADD COLUMN client_kind TEXT NOT NULL DEFAULT 'dcr' CHECK (client_kind IN ('dcr', 'cimd'));
ALTER TABLE inbound_oauth_clients ADD COLUMN cached_until INTEGER;

-- The client name the User approved. A `cimd` client's own name can change afterwards.
ALTER TABLE inbound_oauth_codes ADD COLUMN client_name TEXT NOT NULL DEFAULT '';
UPDATE inbound_oauth_codes SET client_name = (
    SELECT client_name FROM inbound_oauth_clients
    WHERE inbound_oauth_clients.client_id = inbound_oauth_codes.client_id
);
