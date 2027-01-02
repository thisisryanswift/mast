# MAST HTTP API Contract

Authoritative REST + WebAuthn + MCP + Broker contract shared by `crates/mast-server`, `web/apps/ui`, and `web/packages/sdk`.

## Conventions
- **Base path (management UI/API):** `/api/v1`
- **Content type:** `application/json`
- **Timestamps:** Unix milliseconds (`number`, UTC)
- **IDs:** ULID strings (`string`)
- **Human session auth:** `HttpOnly`, `SameSite=Lax` cookie `mast_session`. State-mutating requests (`POST`, `PATCH`, `PUT`, `DELETE`) MUST include header `X-MAST-CSRF: 1` (plus `Origin`/`Sec-Fetch-Site` check server-side).
- **Error envelope:**
  ```json
  {
    "error": {
      "code": "unauthorized | forbidden | service_disabled | egress_forbidden | step_up_required | vault_locked | not_found | conflict | validation_error | rate_limited | upstream_auth_failed | internal_error",
      "message": "Human-readable message (never contains secret values)",
      "details": {}
    }
  }
  ```
  - `502 upstream_auth_failed`: MAST could not authenticate to an upstream, because its Credential is missing, expired, unusable or was refused. It is never `401`: a `401` is always about the caller's own session or token, except on `/proxy/...`, which passes upstream statuses on.
  - Other upstream failures are `502 internal_error`.
  - `WWW-Authenticate: Bearer realm="mast"` is sent only when Agent authentication fails. An upstream's challenge is never passed on by `/mcp/...` or `/proxy/...`.

---

## 1. Health & Auth

- `GET /api/v1/health` → `200 OK`
  `{ "status": "ok", "version": "1.0.1", "pq_tls_enabled": true }`

- `GET /api/v1/auth/status` → `200 OK`
  `{ "initialized": boolean, "authenticated": boolean, "user": UserDto | null, "step_up_valid_until": number | null, "setup_token_required": boolean }`
  `setup_token_required` is `true` only while `initialized` is `false` and the server was started with a setup token. The server does not start with one that is empty or has whitespace around it, so a client may strip that from what a User pastes.

- `POST /api/v1/auth/setup` (only when `initialized == false`)
  Body: `{ "username": string, "display_name": string, "email"?: string, "password": string, "setup_token"?: string }`
  Response `201 Created`: `{ "user": UserDto, "default_vault": VaultDto }` (sets `mast_session` cookie with fresh step-up)
  - Creates the first admin User, their default Vault and its key wrapper, and writes an `auth.setup` Audit Event, all in one transaction. Of several requests at once, one succeeds.
  - While `setup_token_required` is `true`, `setup_token` has to be the server's setup token: `403 forbidden` if it is missing or wrong, and `429 rate_limited` after 20 attempts per minute from all clients together, right ones included. Otherwise it is ignored.
  - `409 conflict`: MAST is already initialized. A setup token is then good for nothing.

- `POST /api/v1/auth/login`
  Body: `{ "username": string, "password": string }`
  Response `200 OK`: either `{ "user": UserDto, "step_up_valid_until": number }` (sets `mast_session` cookie) or, when TOTP 2FA is enabled or `require_strong_auth` is enabled with registered Passkeys, `{ "mfa_required": true, "mfa_challenge_id": string, "methods": ("totp" | "recovery_code" | "passkey")[] }` with **no** session cookie (see §14). Returns `403 forbidden` only if `require_strong_auth` is enabled with no TOTP and no registered Passkeys.

- `POST /api/v1/auth/logout` → `204 No Content` (clears session cookie & deletes DB session)

- `POST /api/v1/auth/cli/start` | `/inspect` | `/approve` | `/deny` | `/poll` — browser-approved CLI login (see §15)

- `GET /api/v1/auth/me` → `200 OK` `{ "user": UserDto, "passkeys": PasskeyDto[], "mfa": { "totp_enabled": boolean, "recovery_codes_remaining": number, "require_strong_auth": boolean }, "step_up_valid_until": number | null }`

- `POST /api/v1/auth/step-up/password`
  Body: `{ "password": string }`
  Response `200 OK`: `{ "step_up_valid_until": number }`
  Returns `403 forbidden` when TOTP 2FA or `require_strong_auth` is enabled (use `/auth/step-up/totp` or Passkey step-up instead).

- **WebAuthn / Passkeys:**
  - `POST /api/v1/auth/passkeys/register/start` (step-up required) Body: `{ "label": string }` → `{ "challenge_id": string, "publicKey": PublicKeyCredentialCreationOptions }`
  - `POST /api/v1/auth/passkeys/register/finish` (step-up required) Body: `{ "challenge_id": string, "label": string, "credential": object }` → `201 Created` `{ "passkey": PasskeyDto }`
  - `DELETE /api/v1/auth/passkeys/:id` (step-up required) → `204 No Content`
  - `POST /api/v1/auth/passkeys/login/start` Body: `{ "username": string }` → `{ "challenge_id": string, "publicKey": PublicKeyCredentialRequestOptions }`
  - `POST /api/v1/auth/passkeys/login/finish` Body: `{ "challenge_id": string, "credential": object }` → `200 OK` `{ "user": UserDto, "step_up_valid_until": number }`
  - `POST /api/v1/auth/step-up/passkey/start` (auth required) → `{ "challenge_id": string, "publicKey": PublicKeyCredentialRequestOptions }`
  - `POST /api/v1/auth/step-up/passkey/finish` Body: `{ "challenge_id": string, "credential": object }` → `200 OK` `{ "step_up_valid_until": number }`

### DTOs
```ts
type UserDto = {
  id: string;
  username: string;
  display_name: string;
  email: string | null;
  role: "admin" | "member";
  disabled_at: number | null; // while set, the User cannot sign in and their Agents are refused
  // Only from the admin endpoints of §10
  mfa_enabled?: boolean; // totp_enabled || require_strong_auth
  totp_enabled?: boolean;
  require_strong_auth?: boolean;
  created_at: number;
};

type PasskeyDto = {
  id: string;
  label: string;
  cose_alg: number;
  /** Unpadded base64url WebAuthn credential ID, matching `credential_id` in `X-MAST-Approval-Proof` (§16). */
  credential_id: string;
  /** MAST's configured WebAuthn Relying Party ID (whose SHA-256 equals `authenticatorData[0..32]`). */
  rp_id: string;
  /** RFC 7468 X.509 `SubjectPublicKeyInfo` (SPKI) PEM public key for independent offline verification (§16),
      or `null` if the stored COSE key cannot be encoded as SPKI PEM. */
  public_key_pem: string | null;
  last_used_at: number | null;
  created_at: number;
};
```

---

## 2. Vaults, Lock Policies & Post-Quantum Recovery

- `GET /api/v1/vaults` → `{ "vaults": VaultDto[] }`
- `POST /api/v1/vaults` (step-up required)
  Body: `{ "slug": string, "display_name": string, "lock_policy": "auto_unlock" | "ram_locked", "auto_lock_seconds"?: number | null, "master_password"?: string }`
  Response `201 Created`: `{ "vault": VaultDto }`
  (Vault slugs `u` and `bundles` are reserved for `/mcp/u/...` and `/mcp/bundles/...` routing and rejected with `422 validation_error`.)
- `PATCH /api/v1/vaults/:id` (step-up required)
  Body: `{ "display_name"?: string, "auto_lock_seconds"?: number | null, "unmatched_host_policy"?: "deny" | "passthrough" }` → `{ "vault": VaultDto }`
  - JSON object with at least one field; unknown fields, non-object bodies, and explicit `null` on `display_name` or `unmatched_host_policy` are refused with `422 validation_error` (`auto_lock_seconds: null` clears the idle timer).
- `DELETE /api/v1/vaults/:id` (step-up required) → `204 No Content`
- `POST /api/v1/vaults/:id/lock` → `{ "vault": VaultDto }`
- `POST /api/v1/vaults/:id/unlock`
  Body: `{ "master_password"?: string }` (for `ram_locked`; `auto_unlock` unlocks via host sealed key)
  Response `200 OK`: `{ "vault": VaultDto }`
- `POST /api/v1/vaults/panic-lock` → `{ "locked_vault_ids": string[] }`
- `POST /api/v1/vaults/:id/recovery-kit` (step-up required; vault must be unlocked)
  Body: `{ "recipient_public_key"?: string }` (if omitted, MAST generates a fresh hybrid `ML-KEM-768 + X25519` keypair and returns the one-time offline secret key + armored recovery kit!)
  Response `200 OK`: `{ "suite_id": "mlkem768-x25519-xchacha20poly1305-v1", "recipient_public_key": string, "recovery_secret_key"?: string, "armored_kit": string, "created_at": number }`

```ts
type VaultDto = {
  id: string;
  owner_user_id: string;
  slug: string;
  display_name: string;
  lock_policy: "auto_unlock" | "ram_locked";
  auto_lock_seconds: number | null;
  unlocked: boolean;
  service_count: number;
  kek_version: number;
  created_at: number;
};
```

---

## 3. Services, Credentials & Upstream OAuth 2.1

- `GET /api/v1/vaults/:vaultId/services` → `{ "services": ServiceDto[] }`
- `POST /api/v1/vaults/:vaultId/services` (step-up required)
  Body:
  ```json
  {
    "slug": "cloudflare-work",
    "display_name": "Cloudflare Work",
    "service_kind": "mcp_remote",
    "upstream_url": "https://mcp.example.com/mcp",
    "mcp_transport": "auto",
    "auth_mode": "oauth21",
    "audit_redaction_mode": "truncated_scrubbed",
    "static_secret"?: { "header_name"?: string, "value": string },
    "oauth_client"?: { "client_id": string, "client_secret"?: string, "scopes"?: string[], "authorize_url"?: string, "token_url"?: string },
    // HTTP proxy, generic login, and SSH CA (§8):
    "proxy_config"?: {
      "header_prefix"?: string,      // alias: "inject_prefix"
      "inject_header"?: string,
      "inject_suffix"?: string,
      "cookie_name"?: string,
      "placeholder"?: string,
      "allowed_cidrs"?: string[],    // alias: "allow_cidrs"
      "allowed_hosts"?: string[],
      "allow_loopback"?: boolean,
      "allow_set_cookie"?: boolean
    },
    "generic_login"?: { "username": string, "password": string, "url"?: string, "notes"?: string, "custom_fields"?: Record<string, string>, "allow_break_glass_checkout"?: boolean },
    "generate_ssh_ca"?: boolean
  }
  ```
  Response `201 Created`: `{ "service": ServiceDto, "ssh_ca_public_key"?: string }`

  Service configuration rules:
  - `upstream_url` is required for `mcp_remote` and `http_upstream` (HTTPS, or HTTP on a loopback host) and optional for `ssh_target` (`ssh://host[:port]`) and `generic_secret`.
  - Supported `auth_mode` per `service_kind`: `mcp_remote` → `oauth21` | `static_bearer` | `static_header` | `none`; `http_upstream` → `static_bearer` | `static_header` | `http_basic` | `oauth21` | `none`; `ssh_target` → `ssh_ca` | `none`; `generic_secret` → `http_basic` | `none`. `http_basic` requires `generic_login`.
  - `proxy_config` for `http_upstream` / `generic_secret` is persisted as the Service's HTTP broker config: `header_prefix` → `inject_prefix`, `allowed_cidrs` → `allow_cidrs`, `static_secret.header_name` (or `proxy_config.inject_header`) → `inject_header`, `generic_login.allow_break_glass_checkout` → `allow_break_glass_checkout`. `allow_loopback` defaults to `true` only when `upstream_url` is an explicit loopback host (`127.0.0.1`, `::1`, `localhost`), else `false`. Private CIDRs and loopback require an Admin (`403`). `allowed_hosts` defaults to the `upstream_url` host and is matched against CONNECT hosts on the MITM proxy.
  - **`mcp_remote` egress:** MCP requests and every OAuth 2.1 request made for a Service (discovery, client registration, token exchange, refresh) reach public addresses only, checked against the addresses actually connected to. `mcp_remote` accepts `proxy_config` with `allowed_cidrs` / `allow_loopback` only (`422` for any other member), on create and `PATCH`, with the same Admin requirement and `allow_loopback` default. The settings also cover the authorization server, which gets no other exception. A blocked request fails with `403` (`error.code = "egress_forbidden"`).
  - **Endpoints under egress exceptions:** while a Service of any kind has `allowed_cidrs` or `allow_loopback`, only an Admin may change its `upstream_url` or the `authorize_url`, `token_url` or `issuer` of its `oauth_client` (`403`, before any request is sent). An editor may still replace the client's ID, secret or scopes by repeating the saved endpoints; omitting them would run discovery and is refused.
  - An `allowed_cidrs` entry that covers an IPv4-in-IPv6 range (such as NAT64 `64:ff9b::/96`) does not allow private IPv4 addresses inside it; list those too. For local NAT64 (`64:ff9b:1::/48`), list the translator's own prefix, because its length (48, 56, 64 or 96) says where the IPv4 address is.
  - `generic_login` is accepted for `generic_secret` and `http_upstream`; `generate_ssh_ca: true` only for `ssh_target` (the Ed25519 CA private key never leaves the Vault; only `ssh_ca_public_key` is returned).
  - `oauth_client.scopes`, on create and `PATCH`, is stored as one scope per entry, without duplicates. An entry may be a space-separated group. Blank or invalid scopes, or more than `oauth/start` accepts, get `422`.
  - Storing any initial Credential (`static_secret`, `oauth_client`, `generic_login`, `generate_ssh_ca`) requires an unlocked Vault (`423 vault_locked`).
- `GET /api/v1/services/:id` → `{ "service": ServiceDto }`
- `PATCH /api/v1/services/:id` (step-up required) → `{ "service": ServiceDto }`. Changing `upstream_url` atomically deletes all stored Credentials (including any static `oauth21_client`), clears pending OAuth flows, expires pending Approval Requests, and revokes Leases. Widening `allowed_hosts` or replacing `oauth_client` atomically deletes active tokens/static secrets and pending OAuth flows (preserving any static `oauth21_client` on host-only widening). Any other change to the list of `allowed_hosts` clears pending OAuth flows only. `ServiceDto` exposes `has_oauth_client: boolean`, `has_refresh_token?: boolean` (for unlocked OAuth 2.1 Services with stored tokens), and (when unlocked) non-secret `oauth_client` metadata (`client_id`, `has_client_secret`, `scopes`, `authorize_url`, `token_url`, `issuer`, `token_auth_method` — never `client_secret`). `PATCH` also accepts `oauth_client.preserve_client_secret: true` to keep an existing secret when updating non-secret OAuth fields.
  - `expected_service_revision?: string`: `409 conflict`, and nothing is saved, unless it is still the Service's `service_revision`. Send the one of the Service the User was shown, so that an edit made for one endpoint is never applied to another.
  - OAuth discovery can take long, so the transaction that saves checks again that the revision is the expected one (`409`), and that the User is enabled, still has the Vault `owner` or `editor` role, and is still an Admin if the edit needs one (`403`). Otherwise nothing is saved and no `service.updated` Audit Event is written.
- `POST /api/v1/services/:id/edit-preview` → `ServiceEditPreviewResponse`
  Body: the body of `PATCH /api/v1/services/:id`
  ```ts
  {
    service_revision: string;           // of the Service as it is
    hosts_widened: boolean;             // it could reach a host it cannot reach now
    credentials_invalidated: boolean;   // a stored Credential would be deleted, and not replaced
    invalidated_credential_kinds:       // which ones, each once, sorted by name
      ("generic_login" | "oauth21_client" | "oauth21_tokens" | "ssh_ca_key" | "static_secret")[];
    oauth_client_cleared: boolean;      // the static OAuth client is among them
    oauth_client_secret_cleared: boolean; // the static OAuth client has a secret, and its replacement none
    oauth_flows_cleared: boolean;       // OAuth enrollments under way would have to start again
    discovered_tools_cleared: boolean;  // there is a cached tool catalog, and it would be dropped
    active_leases_revoked: number;      // Leases that could still be used
    pending_approvals_expired: number;  // Approval Requests that could still be decided
  }
  ```
  - What `PATCH` would cost if it were sent now. Both use the same decision, so the preview needs the same Vault `owner` or `editor` role (`403` for a plain `member`, `404` for others) and the same Admin rights for private and loopback egress, and refuses the same bodies with the same error (`409`, `422`, and `423` for an `oauth_client` while the Vault is locked).
  - Saves nothing, writes no Audit Event, contacts no upstream and needs no step-up. `PATCH` discovers `oauth_client` endpoints that were left out, so it can still fail with `403` (`error.code = "egress_forbidden"`) or `502`, or with `422` if a preserved secret belongs to another `token_url`.
  - Clients need not send a new client secret to a preview, and SHOULD NOT: `oauth_client.client_secret_withheld: true` says that the `PATCH` will have a `client_secret`. Creating or changing a Service with it, whatever its value, is refused with `422`, and so is a preview that sets it and also has a `client_secret`, even an empty one or `null`.
  - `hosts_widened` is about both ways out of a Service. An `allowed_hosts` entry counts unless the same entry, or the implied `upstream_url` host, was there before. So does a new `upstream_url` host, to which the reverse proxy sends whatever `allowed_hosts` says, unless it and the previous one were both listed. A wildcard that already covered a host does not count as listing it.
  - `oauth_flows_cleared` covers any change to the `allowed_hosts` list but its order, spelling in upper or lower case, and duplicates: an enrollment is bound to that list. Narrowing it, or spelling out the implied host, clears flows and nothing else.
  - `oauth_client_secret_cleared` is never `true` together with `oauth_client_cleared`, which is about the whole client. Neither `client_secret_withheld` nor a preserved secret clears one.
  - The preview is a snapshot: the revision and everything reported with it were read at one moment. `service_revision` does not cover Leases, Approval Requests, stored Credentials or OAuth flows: what is added after the preview (a completed enrollment, a rotated Credential) is revoked, expired or deleted too, without a `409`.
  - Clients MUST compare the `service_revision` they get with the one of the Service the User was shown, or send that as `expected_service_revision` here as well. If it differs they MUST NOT save, and have to load the Service again: adopting the new revision would apply the edit to a Service nobody looked at.
  - Clients MUST take the cost of an edit from here, never work it out from the fields that changed, and MUST NOT save as if there were none when a preview fails or its answer is incomplete. They MUST show `hosts_widened` even if nothing would be deleted.
- `DELETE /api/v1/services/:id` (step-up required) → `204 No Content`
- `GET /api/v1/services/:id/oauth/metadata` → `OAuthMetadataResponse`
  ```ts
  {
    scopes_supported: string[];   // what the provider advertises
    configured_scopes: string[];  // scopes of the static OAuth client, if any
    configured_scopes_truncated: boolean; // configured_scopes is incomplete
    sensitive_scopes: string[];   // subset of scopes_supported
    discovery_error?: string;     // why scopes_supported is unknown
  }
  ```
  - The scopes a User can choose from before `oauth/start`. Vault `owner` or `editor` only (`403` for a plain `member`, `404` for others), without step-up. Saves nothing. `422` unless `auth_mode` is `oauth21`, `403` for a disabled Service, `409` if its endpoint or static OAuth client changes meanwhile (the answer would not describe what `oauth/start` does; load the Service and this again), `423` while the Vault is locked.
  - `scopes_supported` comes from the Protected Resource Metadata (RFC 9728) if it lists any scope, else from the Authorization Server Metadata (RFC 8414). Order is kept; duplicates and invalid scopes are dropped; the list ends at the limits given for `oauth/start`.
  - `configured_scopes_truncated` is `true` if a client stored before `oauth_client.scopes` was validated has scopes that are invalid, blank or beyond the limits. They are left out of `configured_scopes`, but omitting `scopes` still requests them. Clients must not present the list or its length as complete.
  - Discovery follows the Service's egress policy, read again before each of its requests, so an Admin's change applies to the rest of a discovery already under way. If discovery fails, is blocked or takes over 20 seconds, the answer is still `200`, with empty `scopes_supported` and a `discovery_error` that never quotes the upstream. Scopes can then be requested by name. A provider that lists no scopes is not an error.
  - `sensitive_scopes` is **guidance for the UI, never an enforcement boundary**. It matches whole words in the scope's name, their plurals and numbered variants, across punctuation and case: every `sensitive_name` word of `GET /services/:id/presets`, plus agent, ask, pay, payment, payout, purchase, billing, wallet, transfer, delete, destroy, remove, admin, administrator, impersonate, sudo, write, readwrite, manage and management. An unflagged scope is not known to be safe. `offline_access` is deliberately not flagged, so the UI selects it when a provider advertises it: MAST is a long-running broker that relies on refresh tokens, and without one the Service's Credential expires, often within the hour, until a User enrolls again. Grants and Policy Rules decide what an Agent may do.
- `POST /api/v1/services/:id/oauth/start` (step-up required)
  Body: `{ "callback_mode": "server_callback" | "paste_redirect", "custom_redirect_uri"?: string, "scopes"?: string[], "prefer_dcr"?: boolean }`
  Response `200 OK`: `{ "state": string, "authorize_url": string, "redirect_uri": string, "callback_mode": "server_callback" | "paste_redirect", "registration_method": "static" | "cimd" | "dcr", "expires_at": number }`
  - `scopes` is requested exactly as given, in dynamic client registration and in the authorization request. Omit it for the static OAuth client's configured scopes or, without any, the provider's default (no `scope` parameter). Older static clients whose entries are all blank get `422`.
  - `422` if `scopes` is `null` or empty, because the default may be everything, or if any entry is invalid. An entry is trimmed and must then be a single RFC 6749 scope: 1 to 256 visible ASCII characters without spaces, `"` or `\`. At most 256 entries, and 8192 bytes for the distinct scopes with one space between each two. Duplicates are sent once.
  - The CLI sends one entry per `--scope`. It also splits a space-separated group in one flag, and refuses a blank flag.
  - The client is, in order: the Service's `oauth_client` (`static`); MAST's Client ID Metadata Document (`cimd`), if the authorization server advertises `client_id_metadata_document_supported` and `authorization_response_iss_parameter_supported` and lists `none` in `token_endpoint_auth_methods_supported`, the mode is `server_callback`, and MAST's public URL is HTTPS and not loopback; else Dynamic Client Registration (`dcr`).
  - `prefer_dcr: true` skips `cimd`. Use it when the authorization server cannot reach MAST (a Tailnet or LAN address): MAST cannot detect this, and the failure appears only on the authorization server's page.
  - A `cimd` callback must carry the exact `iss` of the authorization server (RFC 9700 §4.4), because every server knows MAST by the same `client_id`.
  - Metadata documents must be JSON objects served with `200`. Discovery fails with `502` unless the authorization server's metadata lists `S256` in `code_challenge_methods_supported`.
- `GET /oauth/client-metadata.json` (public, no session) → MAST's Client ID Metadata Document: `client_id` (this URL), `client_name`, `client_uri`, `redirect_uris` (`/oauth/callback` only), `grant_types`, `response_types`, `token_endpoint_auth_method: "none"`. `404` unless MAST's public URL is HTTPS and not loopback.
- `POST /api/v1/services/:id/oauth/paste-redirect` (step-up required)
  Body: `{ "state": string, "pasted_redirect_url": string }`
  Response `200 OK`: `{ "service": ServiceDto, "oauth_connected": true, "tools_discovered": number }`
- `GET /oauth/callback?code=...&state=...&iss=...` → Completes PKCE exchange, stores encrypted OAuth tokens, redirects browser to `/vaults/:vaultSlug/services?oauth=connected&service=:serviceSlug` (or `/vaults/:vaultSlug/services?oauth=error&reason=:code` / `/vaults?oauth=error&reason=:code` on failure).
- `POST /api/v1/services/:id/tools/sync` → `{ "service": ServiceDto, "tools": DiscoveredToolDto[], "changes": ToolCatalogChanges }`
  - `changes` compares the new catalog with the cached one and is recorded in the `service.tools_synced` Audit Event. A Policy Rule for a changed tool still applies.
  - `409 conflict` if, while the tools were being fetched, the Service's configuration changed (they may be another endpoint's) or another sync finished (they may be older). The cached catalog is left alone; sync again. `403` with `error.code = "service_disabled"` for a disabled Service.
  - `502 upstream_auth_failed` if the Service has no usable Credential or the upstream refuses it.
  - `502` if a tool name repeats on any page, or the catalog exceeds 2000 tools or 16 MiB. The cached catalog is then kept.
- `GET /api/v1/services/:id/presets` (optional `?preset=...&destructive=deny|ask&grant_id=...`) → `ServicePresetsResponse`
  - What each Grant Preset suggests for this Service. Any Vault member may read it. It uses the cached tool catalog only: it works on a locked Vault, never contacts the upstream and saves nothing. Save the rules with `POST /grants` or `PUT /grants/:id/rules`.
  - `preset` (`read_only`, `read_ask`, `ask_all`, `github`, `slack`, `google_workspace` or `todoist`) refuses with `422 validation_error` on any unknown name or if the Service does not support it. `http_upstream` supports only `read_only`, because HTTP Services have no approvals yet and refuse every `ask`.
  - `destructive` (`deny` default, or `ask`) controls how `read_ask` and curated Service presets (`github`, `slack`, `google_workspace`, `todoist`) treat destructive tools (`ToolCategory::Destructive`, or high-risk delete/sharing/repository-settings tools in curated presets). Unknown values, `destructive=ask` on non-`mcp_remote` Services, and `destructive=ask` combined with `preset=read_only` or `preset=ask_all` are refused with `422 validation_error`.
  - Curated Service presets (`github`, `slack`, `google_workspace`, `todoist`) recognize common read patterns (`allow`), keep routine state-change and collaboration updates at `ask` even when the upstream marks them `destructiveHint: true` (such as Todoist task edits/completions or Slack canvas/list/todo updates and unpins), and default high-risk deletes, sharing changes and repository/workspace settings mutations to `deny` (or `ask` when `destructive=ask`). Like every Grant Preset, they keep `unknown_tool_action: "deny"` and only emit explicit escaped Policy Rules for discovered tools — never blind wildcards.
  - `grant_id` adds the saved policy's `access` to every tool, its `rules`, and `grant_revision`. For either kind of Service, the caller must be able to manage that Grant (`403`), and it must be on this Service (`404`).
  - `422` for `ssh_target` and `generic_secret`, and when the cached catalog is unreadable. An empty `tools` means there is nothing to apply; sync tools first.
  - Send the returned `service_revision` as `expected_service_revision` when saving, so rules reviewed for one endpoint and catalog are never saved for another.
  - `sensitive_name` matches whole words, their plurals and numbered variants, across punctuation, case and acronyms: secret, token, credential, password, passphrase, key, OAuth, PAN, CVV, CVC, card, x402 and agentic. Such reads are `deny` in `read_only` and `ask` in `read_ask` and curated Service presets, whatever the annotations say; only a User's own rule allows them.
  - A destructive or write verb leading any `:` `.` `/` segment outweighs `readOnlyHint: true` (`delete_repo:get`), as does one after `and`, `or` or `then`. `issue` and `comment` count as nouns only as a whole namespace (`issue:list`) or in a two-word name (`issue_read`), so `issue_invoice:get` is a write.
- `POST /api/v1/services/:id/policy-preview` → `PolicyPreviewResponse`
  Body: `{ "grant_id"?: string, "unknown_tool_action"?: "deny" | "ask", "rules": PolicyRuleInput[] }`
  - Evaluates a complete draft with the real policy engine and compares it to the saved policy of `grant_id` (or to no Grant). Saves nothing, needs no step-up, works on a locked Vault, and checks `grant_id` like `GET .../presets`. Works for every kind of Service: without a readable tool catalog, rules are still compared.
  - Limits, shared with `GET .../presets`: a policy and catalog that would take too much matching, or a response over 8 MiB, are refused with `422 validation_error` before the result is built. Many patterns or conditional rules across many tools cause this; exact rules, as presets write them, do not. A few evaluations run at a time; `429 rate_limited` if none of those slots frees up within 5 seconds.
  - Constraint values never appear in the response, only whether a rule is `conditional`.
  - Clients MUST take which rule wins from here or from `GET .../presets?grant_id=`, never from their own matching, and SHOULD ask for confirmation before saving a draft that `loosens`.

```ts
type DiscoveredToolDto = {
  name: string;
  /** Policy Rule capability matching exactly this tool: `name` with glob characters
      escaped, so a tool named `*` is `\*`. Send it verbatim; never escape it again. */
  capability: string;
  description: string | null;
  /** False if the name starts with `prompt:` or `resource:`. MAST never calls the tool, and
      Policy Rules for that capability are about the MCP prompt or resource instead. */
  callable: boolean;
  /** As the upstream sent it, normally a JSON Schema object. Not validated. */
  input_schema?: unknown;
  /** Booleans the upstream claims, each present only if it sent one. Untrusted: they inform
      Grant Presets and are never consulted by `tools/list` or `tools/call`. */
  annotations?: {
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
    idempotentHint?: boolean;
    openWorldHint?: boolean;
  };
};

/** Tool names. Each list is cut at 200 names, and `truncated` is then true. */
type ToolCatalogChanges = { added: string[]; removed: string[]; changed: string[]; truncated: boolean };

type GrantPreset =
  | "read_only"
  | "read_ask"
  | "ask_all"
  | "github"
  | "slack"
  | "google_workspace"
  | "todoist";

type DestructiveMode = "deny" | "ask";

type ToolPresetDto = {
  name: string;
  capability: string;
  description: string | null;
  callable: boolean;
  annotations?: DiscoveredToolDto["annotations"];
  category: "read" | "write" | "destructive" | "unknown";
  /** What decided the category: an annotation, the tool's name, or neither. */
  source: "annotation" | "heuristic" | "unannotated";
  flags: (
    | "annotation_conflict"     // hints contradict each other or the name; stricter reading used
    | "sensitive_name"          // secrets, card data or payments: never allowed by a preset
    | "destructive_unspecified" // readOnlyHint: false without a destructiveHint
    | "unsupported_name"        // surrounding whitespace, invisible characters, or > 256 bytes escaped
    | "reserved_namespace"      // starts with prompt: or resource:
  )[];
  /** False for the last two flags: presets write no rule for the tool. A reserved name is
      never called; otherwise existing patterns apply, then `unknown_tool_action`. */
  supported: boolean;
  effects: Record<GrantPreset, "allow" | "ask" | "deny" | null>;
  access?: ToolAccess; // with `grant_id` only
};

type RuleRef = {
  capability: string;
  effect: "allow" | "ask" | "deny";
  approval_mode?: "once" | "once_passkey"; // omitted when "any"
  priority: number;
  conditional: boolean; // applies only to some arguments
  pattern: boolean;     // can match more than one name
};

/** What a policy does with one tool, as if the Grant were active. Rules are given as
    positions in the `rules` array of the same response. */
type ToolAccess = {
  covered: boolean;               // any rule addresses the tool, whatever its constraints
  effect: "allow" | "ask" | "deny"; // when no conditional rule matches
  decided_by: number | null;      // the unconditional rule behind `effect`; null: the fallback
  conditional: number[];          // up to 3 rules that change the outcome for the arguments they
                                  // match, leaving out those a stronger rule always overrides
  conditional_count: number;      // how many there are in all
  possible: ("allow" | "ask" | "deny")[]; // outcomes some call may get, least permissive first;
                                  // an upper bound where several conditions interact
  empty_args_effect: "allow" | "ask" | "deny"; // example: a call without arguments
  refused: boolean;               // never called, because the name is reserved
};

type ServicePresetsResponse = {
  service_revision: string;
  grant_revision?: string; // with `grant_id` only
  tools_synced_at: number | null;
  unknown_tool_action: "deny"; // what every preset uses
} & (
  | {
      service_kind: "mcp_remote";
      destructive: DestructiveMode; // "deny" (default) or "ask"
      has_annotations: boolean; // false for catalogs cached before annotations were stored
      supported_presets: GrantPreset[];
      tools: ToolPresetDto[];
      rules?: RuleRef[]; // with `grant_id` only
    }
  | {
      service_kind: "http_upstream";
      has_annotations: false;
      supported_presets: ["read_only"];
      tools: [];
      read_only: { capability: string; effect: "allow" }[]; // `GET /**`, `HEAD /**`
    }
);

type PolicyPreviewResponse = {
  service_revision: string;
  grant_revision: string | null;
  grant_status: "active" | "expired" | "revoked" | null; // null: a new Grant
  catalog: "ready" | "missing" | "unreadable";
  tools: {
    name: string;
    capability: string;
    before: ToolAccess | null; // null: no saved Grant, so every call is refused
    after: ToolAccess;
    /** `looser`: some call gets more than before. `tighter`: none does. `changed`: conditions
        moved and more access could not be ruled out, so treat it as looser. */
    change: "same" | "looser" | "tighter" | "changed";
  }[];
  /** Every rule of either policy. A changed constraint or priority is one rule removed and one
      added. `loosens` looks at every capability an exact rule addresses (an escaped Deny
      addresses two: its name and its own spelling) and is conservative for patterns, which
      also reach prompts, resources, HTTP paths and tools the upstream adds later. */
  rules: (RuleRef & { change: "kept" | "added" | "removed"; loosens: boolean })[];
  fallback_before: "deny" | "ask" | null;
  fallback_after: "deny" | "ask";
  newly_allowed: string[]; // tools some call of which would no longer need approval
  possibly_newly_allowed: string[]; // the same, where interacting conditions leave it open
  loosens: boolean;
};

type ServiceDto = {
  id: string;
  vault_id: string;
  vault_slug: string;
  slug: string;
  display_name: string;
  service_kind: "mcp_remote" | "http_upstream" | "ssh_target" | "generic_secret";
  upstream_url: string | null;
  mcp_transport: "streamable_http" | "legacy_sse" | "auto" | null;
  auth_mode: "oauth21" | "static_bearer" | "static_header" | "http_basic" | "ssh_ca" | "none";
  audit_redaction_mode: "keys_only" | "truncated_scrubbed";
  has_credential: boolean;
  has_oauth_client?: boolean;
  oauth_client?: {
    client_id: string;
    has_client_secret: boolean;
    scopes: string[];
    authorize_url: string;
    token_url: string;
    issuer: string | null;
    token_auth_method: "post" | "basic";
  };
  /** Present for unlocked OAuth 2.1 Services with stored tokens; true only when refresh token + client material are both stored. */
  has_refresh_token?: boolean;
  /** RAM-only masked suffix (`••••last4`) for an unlocked static API value of 16+ characters with an ASCII graphic tail; never persisted or emitted for Basic auth, passwords, OAuth tokens, SSH keys, or locked Vaults. */
  credential_hint?: string;
  credential_expires_at: number | null;
  /** Last write or re-encryption timestamp (ms) of the Service's active Credential slot, or null when none is stored. */
  credential_updated_at: number | null;
  allowed_cidrs: string[]; // Admin-set egress exceptions
  allow_loopback: boolean;
  /** `/mcp/<vault>/<service>` when the caller owns the Vault, or `/mcp/u/<owner>/<vault>/<service>` for shared/foreign Vaults (`vault.owner_user_id != caller`). Vault slugs `u` and `bundles` are reserved. */
  mcp_endpoint_path: string;
  discovered_tools: DiscoveredToolDto[];
  tools_synced_at: number | null;
  /** Opaque. Changes with the endpoint, configuration, static OAuth client identity, enabled
      state or tool catalog, but not with a rename or a sync that found the same tools. */
  service_revision: string;
  enabled: boolean;
  created_at: number;
};
```

---

## 4. Agents, Opaque Tokens, Grants & 3-State Policy Rules

- `GET /api/v1/agents` → `{ "agents": AgentDto[] }`
- `POST /api/v1/agents`
  Body: `{ "slug": string, "display_name": string, "description"?: string }` → `201 Created` `{ "agent": AgentDto }`
- `PATCH /api/v1/agents/:id` (step-up required)
  Body: `{ "display_name"?: string, "description"?: string, "disabled"?: boolean }` → `{ "agent": AgentDto }`
  - JSON object changing only the fields sent, at least one (`422`); unknown fields, non-object bodies, and explicit `null` values are refused with `422 validation_error`. `display_name` has 1-128 characters and `description` at most 1024; an empty one clears it. The `slug` cannot be changed.
  - `"disabled": true` refuses the Agent's tokens from then on (`401`), and in the same transaction expires its pending Approval Requests, deletes their stored arguments and revokes its Leases. Disabling it again keeps the first `disabled_at`.
  - `"disabled": false` makes its unrevoked, unexpired tokens and its Grants work again, but restores no Approval Request or Lease.
  - Another User's Agent is `404`. Writes an `agent.updated` Audit Event.
- `DELETE /api/v1/agents/:id` (step-up required) → `204 No Content`
- `POST /api/v1/agents/:id/tokens` (step-up required)
  Body: `{ "label": string, "expires_at"?: number | null }`
  Response `201 Created`: `{ "token": AgentTokenDto, "plaintext_token": string }` *(returned once only!)*
- `DELETE /api/v1/agents/:id/tokens/:tokenId` (step-up required) → `204 No Content`
- `GET /api/v1/grants` (optional `?agent_id=...&service_id=...`) → `{ "grants": GrantDto[] }`
  - Grants on Vaults the caller owns or edits, plus every Grant of the caller's own Agents. A plain `member` does not see the Policy Rules of other Users' Agents.
- `POST /api/v1/grants` (step-up required)
  Body: `{ "agent_id": string, "service_id": string, "unknown_tool_action"?: "deny" | "ask", "max_pending_approvals"?: number, "deny_cooldown_seconds"?: number, "rules"?: PolicyRuleInput[], "expected_service_revision"?: string }`
  Response `201 Created`: `{ "grant": GrantDto }`
- `PATCH /api/v1/grants/:id` (step-up required)
  Body: `{ "unknown_tool_action"?: "deny" | "ask", "max_pending_approvals"?: number, "deny_cooldown_seconds"?: number, "revoked"?: boolean, "expected_grant_revision"?: string, "expected_service_revision"?: string }` → `{ "grant": GrantDto }`
  - JSON object changing only the fields sent; unknown fields, non-object bodies, and explicit `null` values are refused with `422 validation_error`. `"revoked": false` restores the Grant and requires both expected revisions (`422` without them): the saved rules come back exactly as reviewed, on the endpoint and tools they were reviewed for. `"revoked": true` needs none and always works.
- `PUT /api/v1/grants/:id/rules` (step-up required)
  Body: `{ "rules": PolicyRuleInput[], "unknown_tool_action"?: "deny" | "ask", "max_pending_approvals"?: number, "deny_cooldown_seconds"?: number, "expected_grant_revision"?: string, "expected_service_revision"?: string, "expected_rule_ids"?: string[], "require_active"?: boolean, "restore"?: boolean }` → `{ "grant": GrantDto }`
  - Replaces the complete rule set and any supplied settings in one transaction. Omitted settings keep their value.
  - A revoked Grant stays revoked unless `"restore": true` is sent with both the `expected_grant_revision` of that revoked state and `expected_service_revision` (`422` without them). `"require_active": true` refuses a Grant that is revoked or expired at the moment of saving. The two exclude each other.
- All three writes check, under the database write lock, the caller's current Vault role and Agent ownership and every expectation sent. They write one Audit Event describing the committed state, and revoke every active Lease on the Grant. A write that changes nothing keeps rule IDs and Leases and is not audited.
- Expectations (`409 conflict` on mismatch, and nothing is saved). Clients that read, edit and write back SHOULD send both revisions, and reload on `409`:
  - `expected_grant_revision`: `GrantDto.grant_revision`. Covers settings, revocation, expiry and rules, including an empty rule set.
  - `expected_service_revision`: from `ServiceDto`, the presets or the policy preview.
  - `expected_rule_ids`: the rule IDs the edit started from, in any order. Kept for compatibility; it misses changed settings.
- Rule limits (`422 validation_error`; for a single rule, naming it and setting `details.rule_index`): at most 2000 rules, and 1 MiB (1048576 bytes) of capabilities and constraints in total, counting every copy made by `constraints_from`; `capability` 1-256 bytes with no surrounding whitespace; `priority` within ±(2^53 - 1); constraints may only use `arg_equals`, `arg_prefix`, `arg_allowed_values` and `forbidden_keys`, and only exactly comparable numbers (below). `max_pending_approvals` is 1-100 (default 3) and `deny_cooldown_seconds` 0-86400 (default 300).
- **Numbers in constraints.** Numbers written without a fraction or exponent are 64-bit integers and compare exactly (`-0` is refused with `422` because JSON decoders represent it as float `-0.0`; write `0` or `-0.0` explicitly). All others are double-precision and must be below 2^53 in magnitude, where neighbouring integers would start to share one value. `9007199254740993.0`, `9007199254740993e0` and integers beyond 64 bits are refused with `422`, naming the field (`arg_equals.id`), instead of being rounded to a different identifier. Other fractions round to the nearest double, in the rule and in the call alike. An integer and a decimal are different values: a rule for `1` does not match a call sending `1.0`, so guard identifiers with an Allow for the expected values rather than a Deny for one.
- `DELETE /api/v1/grants/:id` (step-up required) → `204 No Content`

```ts
type AgentTokenDto = {
  id: string;
  label: string;
  token_prefix: string;
  expires_at: number | null;
  revoked_at: number | null;
  last_used_at: number | null;
  created_at: number;
};

type AgentDto = {
  id: string;
  owner_user_id: string;
  slug: string;
  display_name: string;
  description: string;
  disabled_at: number | null;
  tokens: AgentTokenDto[];
  created_at: number;
};

type ApprovalMode = "any" | "once" | "once_passkey";

type PolicyRuleInput = {
  capability: string;
  effect: "allow" | "ask" | "deny";
  /** Allowed only on `ask` rules (default `"any"` when omitted). Explicit `null`, non-`"any"` on
      `allow` or `deny`, or any unknown value is refused with `422 validation_error`. */
  approval_mode?: ApprovalMode;
  /** At most one of the three. */
  constraints?: Record<string, unknown>;
  /** The same object as JSON text. Use it for constraints a User edited: a JavaScript number
      rounds integers above 2^53, and a rounded Deny protects the wrong value. */
  constraints_json?: string;
  /** ID of a rule currently on this Grant whose stored constraints are kept verbatim. `PUT`
      only, together with `expected_grant_revision` or `expected_rule_ids`. */
  constraints_from?: string;
  priority?: number; // default 100
};

type PolicyRuleDto = {
  id: string;
  capability: string;
  effect: "allow" | "ask" | "deny";
  approval_mode: ApprovalMode; // always "any" on allow and deny rules
  constraints: Record<string, unknown>;
  constraints_json: string; // exactly as stored
  priority: number;
};

type GrantDto = {
  id: string;
  agent_id: string;
  agent_slug: string;
  service_id: string;
  service_slug: string;
  vault_slug: string;
  unknown_tool_action: "deny" | "ask";
  max_pending_approvals: number;
  deny_cooldown_seconds: number;
  revoked_at: number | null;
  expires_at: number | null;
  status: "active" | "expired" | "revoked"; // only an active Grant permits anything
  manageable: boolean; // whether the caller may change this Grant
  grant_revision: string; // opaque
  rules: PolicyRuleDto[];
  /** Cached tools no Policy Rule covers, so `unknown_tool_action` decides them. Only on
      `mcp_remote` Grants the caller can manage (never inbound ones), and absent when the
      Service has no usable tool catalog. 0 on revoked and expired Grants. Tools the upstream
      added since `tools_synced_at` are not counted. */
  unreviewed_tool_count?: number;
  unreviewed_tools?: string[];
  created_at: number;
};
```

**Precedence:** an explicit `deny` beats `allow`, which beats `ask`, whatever the priority or how specific the pattern is. `priority` only breaks ties within one effect; among equal-priority `ask` rules, a stricter `approval_mode` wins (`once_passkey > once > any`), then rule `id`. Adding an exact `allow` next to a `*` = `ask` rule therefore loosens the Grant, an exact `ask` next to a `*` = `allow` rule has no effect, and relaxing an `ask` rule's `approval_mode` (`once_passkey → once` or `once → any`) is flagged as `loosens: true` by `policy-preview`.

**Patterns:** `*` stops at `/` and `**` does not. `GET /*` matches `GET /v1` but not `GET /v1/items`; use `GET /**`.

---

## 5. JIT Approvals & Notification Channels

- `GET /api/v1/approvals` (optional `?status=pending|approved|denied|expired|consumed&view=full|summary&limit=200&before=<id>`) → `{ "approvals": ApprovalRequestDto[], "next_before": string | null, "total_pending": number, "earliest_pending_expires_at": number | null }`
  Newest first, at most `limit` (1 to 500, default 200) requests. `next_before` is the `before` of the next page. `view=summary` leaves out all exact arguments. `total_pending` counts every unexpired pending request the User may decide, whatever the list contains, and `earliest_pending_expires_at` (Unix ms) is when the first of them expires. No event announces an expiry, so ask again then.
- `GET /api/v1/approvals/:id` → `{ "approval": ApprovalRequestDto }`
- `POST /api/v1/approvals/:id/decide` (step-up required for `approve_once`, `approve_lease`, and `promote_allow`; `deny` requires session + CSRF + Vault approver RBAC only)
  Body:
  ```json
  {
    "decision": "approve_once | approve_lease | promote_allow | deny",
    "lease_ttl_seconds"?: 900,
    "vault_master_password"?: "..."
  }
  ```
  Response `200 OK`: `{ "approval": ApprovalRequestDto, "lease_id"?: string, "vault_unlocked"?: boolean }`
  - Enforces the **stricter** of the `ApprovalRequest`'s snapshotted `approval_mode` and the current matching `Policy Rule`'s `approval_mode` (`once_passkey > once > any`, rechecked under `BEGIN IMMEDIATE`).
  - When the effective mode is `once` or `once_passkey`, `approve_lease` and `promote_allow` are refused with `403 forbidden`.
  - When the effective mode is `once_passkey`, `approve_once` on `/decide` (the 60-second session step-up path) is also refused with `403 forbidden`; use `/passkey-approve/start` and `/passkey-approve/finish` below. `deny` always remains available without step-up.
- `POST /api/v1/approvals/:id/passkey-approve/start` (authenticated session + CSRF + Vault approver RBAC)
  Response `200 OK` (`Cache-Control: private, no-store`):
  `{ "challenge_id": string, "publicKey": PublicKeyCredentialRequestOptions, "proof_challenge": ApprovalProofChallengeDto }`
  - Builds a single-use WebAuthn assertion request (`userVerification: "required"`) whose `publicKey.challenge` is the unpadded base64url `SHA-256` of the canonical `mast.approval-proof.v1` JSON (§16).
  - Errors: `409 conflict` (already decided/expired, or exact arguments unavailable), `403 forbidden` (Grant inactive or `service_disabled`), `422 validation_error` (no Passkeys registered for the approving User).
- `POST /api/v1/approvals/:id/passkey-approve/finish` (authenticated session + CSRF + Vault approver RBAC)
  Body: `{ "challenge_id": string, "credential": PublicKeyCredential, "vault_master_password"?: string }`
  Response `200 OK` (`Cache-Control: private, no-store`): `{ "approval": ApprovalRequestDto, "lease_id": string, "vault_unlocked"?: boolean }`
  - Directly verifies the WebAuthn assertion (`type == "webauthn.get"`, deterministic challenge match, exact allowed `origin`, `rpIdHash`, `UP=1`, `UV=1`, registered credential belonging to the approving User, monotonic `signCount`, and COSE cryptographic signature), seals the `X-MAST-Approval-Proof` wire envelope ephemerally under the host key, and commits the Passkey counter update, single-use `Lease`, and `approval.decided` (`via: "passkey_proof"`) `Audit Event` in one `BEGIN IMMEDIATE` transaction (see §16).
  - Errors: `401 unauthorized` (invalid/expired/replayed `challenge_id`, missing `UV=1`, origin/RP/challenge/signature mismatch, or deleted/concurrently-used Passkey), `423 vault_locked` / `403 forbidden` (locked Vault without valid `vault_master_password`), `409 conflict` (concurrently decided/expired or Service/rule revision changed).
- **Exact arguments (`call_args`):** only an `owner` / `editor` of the Service's Vault can read an Approval Request, and so its arguments. All of these responses carry `Cache-Control: private, no-store`.
  - Returned by `GET /api/v1/approvals/:id`, by `decide`, and for `pending` requests in `GET /api/v1/approvals` unless `view=summary`. One list opens at most 15 MB of sealed data (about 4 MiB of arguments), counting requests that fail their check; further requests have `call_args: null` with `full_args_available: true`, and can be read one by one.
  - `capability` is part of the exact call, too: a resource is read by its whole URI. It is exact whenever `call_args` is there. Otherwise, and always in `safe_capability`, it has the safe form of §12, which is all that is stored outside of the encrypted call.
  - They are stored encrypted from the request until `expires_at`, whatever the decision, and readable while the Vault is locked. From `expires_at` on they are not returned anymore, even if the periodic sweep has not erased them yet: `call_args`, `call_args_canonical_json` and `args_warnings` are `null`, `full_args_available` is `false`, and only `sanitized_args` and `safe_capability` are left.
  - The server recomputes the call hash from them on every read. If it differs, or they do not decrypt, the request has `integrity_error: true` and no arguments. Other requests in the same list are unaffected.
  - **Without verified exact arguments a request can only be denied.** Any approval, from the UI or a button, is then refused with `409 conflict`. Requests that were pending before this feature are expired by its migration, which also clears the older `sanitized_args` and resource URIs of all others.
  - `call_args_canonical_json` is the text the call hash covers and the authoritative form: `JSON.parse` rounds integers above `2^53` and does not tell `0`, `0.0` and `-0.0` apart, which are different calls.
  - A call whose canonical arguments exceed 2 MiB, 64 levels or 50,000 values is refused as `policy_denied`, audited as `approval.args_too_large`, and creates no Approval Request.
- **`sanitized_args`** and the arguments in Audit Events are a summary that is safe to keep. It shows only values that cannot be content or a token: `true`, `false` and `null`, whole numbers up to 1,000,000 in count fields (`limit`, `page`, `count`, `offset`, ...), HTTP methods in `method`, and DNS names in `zone`. Fields with a sensitive name and anything that looks like a credential are `"[REDACTED]"`, before any other rule. Other well-known fields are described by type and size, such as `"[string: 42 chars]"`, and fields with unknown names are only counted, under `"[other fields]"`. With `audit_redaction_mode: "keys_only"` every value is `"[REDACTED]"`.
- **Locked Vaults:** approving needs the Vault Key, whatever the lock policy. For a `ram_locked` Vault, send `vault_master_password`. An `auto_unlock` Vault that was locked by hand has no password: unlock it with `POST /api/v1/vaults/:id/unlock` first, or approving is refused with `423 vault_locked`.
- `GET /api/v1/notifications/channels` → `{ "channels": NotificationChannelDto[] }`
- `POST /api/v1/notifications/channels` (step-up required)
  Body: `{ "kind": "ntfy" | "matrix" | "slack" | "webhook", "display_name": string, "config": Record<string, unknown>, "enabled"?: boolean }`
  Response `201 Created`: `{ "channel": NotificationChannelDto }`
  `config` also accepts `allowed_cidrs?: string[]` (alias `allow_cidrs`) and `allow_loopback?: boolean` for every kind. Channels reach public addresses only unless these allow more, and only an Admin may set them (`403`). A private or loopback IP literal they do not allow is refused with `403` (`error.code = "egress_forbidden"`); a hostname is checked on each delivery and `/test`, against the addresses it resolves to.
  These exceptions hold only while the channel's owner is an enabled Admin, which MAST checks again before each delivery and `/test`. After a demotion the channel stays as it is and still delivers to public addresses, but private and loopback ones are refused (`delivered: false` from `/test`, a `notification.delivery_failed` Audit Event for an alert).
- `PATCH /api/v1/notifications/channels/:id` (step-up required)
  Body: `{ "display_name"?: string, "enabled"?: boolean, "config"?: Record<string, unknown> }` (at least one field required; unknown top-level or `config` fields rejected with `422`).
  Response `200 OK`: `{ "channel": NotificationChannelDto }`
  Updates an owned Notification Channel in place without deleting or recreating it (`409 conflict` on concurrent modification). `NotificationChannelDto.config` uses a write-only secret projection across `GET`, `POST`, and `PATCH`:
  - `ntfy`: `config` returns only non-secret fields (`server_url` when a clean origin, optional `priority`, `tags`); `topic` and optional `access_token` / `bearer_token` are write-only and never returned.
  - `matrix`: `config` returns `homeserver_url` (when a clean origin) and `room_id` for standard Matrix room URLs, and `{}` for custom Matrix webhook URLs (`access_token` and custom `webhook_url` are write-only).
  - `slack` and `webhook`: `config` returns `{}` (URLs and `hmac_secret` / `signing_secret` are write-only; redacted origin is in `target_preview`).
  Omitting any write-only field in `PATCH` preserves the stored encrypted value; optional auth/signing secrets can be replaced with a non-empty value or explicitly removed with `config.clear_secret: true` (refused for Slack). Changing the target server origin while a stored secret exists requires re-entering or clearing the secret (`422`) so credentials are never forwarded to a different host. Only an Admin may change `allowed_cidrs`/`allow_loopback` or change the delivery target (including `ntfy` `topic`) of a channel that has non-default egress overrides (`403`). Records `notification.channel_updated`.
- `DELETE /api/v1/notifications/channels/:id` (step-up required) → `204 No Content`
- `POST /api/v1/notifications/channels/:id/test` → `{ "delivered": boolean, "detail": string }`
- **Approval alert & webhook attribution:**
  - `ntfy`, Matrix, and Slack alerts format the acting `Agent` as `<agent_slug> (<token_label>)` when the initiating `AgentToken` carries a non-empty label, `<agent_slug> (<token_prefix>)` when unlabeled, and `<agent_slug>` when unattributed (`agent_token_label` and `agent_token_prefix` strip control, bidirectional, zero-width, and line-break characters).
  - Signed and unsigned `webhook` channels deliver `{ "type": "approval.requested", "approval": { ... } }` where `approval` includes optional `agent_token_id?: string`, `agent_token_prefix?: string`, and `agent_token_label?: string` (each omitted from the JSON object when absent — e.g., `agent_token_label` is omitted for unlabeled tokens and all three are omitted on unattributed requests — whereas HTTP DTOs `ApprovalRequestDto` and `AuditEventDto` serialize absent values as `null`) alongside `approval_id`, `agent_slug`, `vault_slug`, `service_slug`, `capability`, `sanitized_args_preview`, `preview_truncated`, `has_hidden_chars`, `call_hash_short`, `vault_locked`, `review_url`, and `expires_at`.

```ts
type ApprovalRequestDto = {
  id: string;
  grant_id: string;
  agent_id: string;
  agent_slug: string;
  agent_token_id: string | null; // snapshot of the AgentToken that initiated the call (null on legacy rows)
  agent_token_prefix: string | null;
  agent_token_label: string | null;
  service_id: string;
  service_slug: string;
  vault_id: string;
  vault_slug: string;
  vault_locked: boolean;
  vault_lock_policy: "auto_unlock" | "ram_locked";
  capability: string; // exact if call_args is, else safe_capability
  safe_capability: string;
  call_hash_hex: string;
  sanitized_args: Record<string, unknown>; // a safe summary, see above
  call_args: Record<string, unknown> | null; // exact and verified, see above
  call_args_canonical_json: string | null;
  full_args_available: boolean; // GET /approvals/:id returns them
  integrity_error: boolean; // stored, but not what the call hash covers
  args_warnings: ArgsInspectionDto | null; // null whenever call_args is
  /** Effective approval mode for pending requests (`max(snapshot_mode, current_rule_mode)`, and at
      least `"once"` whenever any Ask rule covering the capability forbids broader Leases/promotion);
      stored snapshot on decided/expired requests. */
  approval_mode: "any" | "once" | "once_passkey";
  status: "pending" | "approved" | "denied" | "expired" | "consumed";
  decision_scope: "once" | "lease" | "promote_allow" | null;
  expires_at: number;
  created_at: number;
  decided_at: number | null;
};

// Hidden or misleading content, counted over the capability and every key and string value of
// call_args. Covers all of Unicode's Default_Ignorable_Code_Point.
type ArgsInspectionDto = {
  has_warnings: boolean;
  right_to_left_overrides: number;
  bidi_controls: number; // other embeddings, overrides, isolates and marks
  zero_width_chars: number;
  zero_width_joiners: number; // U+200D, normal inside joined emoji
  variation_selectors: number; // normal after some emoji
  tag_chars: number; // U+E0000..U+E007F
  invisible_chars: number; // soft hyphens, fillers, reserved ignorable characters, ...
  control_chars: number; // except tab and newlines in call_args; includes U+2028 and U+2029
  ideographic_spaces: number; // U+3000, normal in Chinese and Japanese text
  unusual_spaces: number;
  blank_line_runs: number; // of 4 or more line breaks with nothing visible between them
  longest_blank_line_run: number;
  summary: string[]; // e.g. "2 right-to-left overrides", "14 consecutive blank lines"
};

type NotificationChannelDto = {
  id: string;
  kind: "ntfy" | "matrix" | "slack" | "webhook";
  display_name: string;
  target_preview: string; // redacted URL / topic without auth secrets
  enabled: boolean;
  allow_quick_actions: boolean; // ntfy only (§12); always false for other kinds
  allowed_cidrs: string[]; // Admin-set egress exceptions
  allow_loopback: boolean;
  has_secret: boolean; // true when a token, HMAC secret, or Slack webhook URL is stored
  config: Record<string, unknown>; // non-secret projection only ({} for slack, webhook, and custom Matrix URLs; ntfy topic is write-only)
  created_at: number;
  updated_at: number;
};
```

---

## 6. Audit Log

- `GET /api/v1/audit` (optional `?limit=100&before_seq=...&decision=allow|ask|deny|error|info&service_id=...&agent_id=...&agent_token_id=...`)
  Response `200 OK`: `{ "events": AuditEventDto[], "next_before_seq": number | null }`
  Optional `agent_token_id` filters by the `AgentToken` that authenticated a brokered `Agent` call (1–128 non-whitespace printable ASCII characters `0x21..=0x7E`, spaces/whitespace excluded; omit `agent_token_id` for all tokens; an explicit empty `?agent_token_id=`, whitespace, control characters, >128 characters, or `mast_ag_...` bearer secrets return `422 validation_error`). Non-`admin` `User`s remain scoped to their own `Audit Event`s and only match `agent_token_id` on `Audit Event`s produced by `Agent`s they own (querying another `User`'s `Agent` token returns an empty list with no existence oracle); on `Audit Event`s in a non-`admin` `User`'s `Vault` where the acting `Agent` belongs to another `User`, `agent_token_id`, `agent_token_prefix`, and `agent_token_label` are projected as `null` (while `admin` `User`s see full attribution). Once an `Agent` is deleted, its historical `Audit Event`s project `null` token attribution (and no longer match `agent_token_id`) for non-`admin` `User`s, while `admin` `User`s and the stored `SHA-512` hash-covered database rows retain full attribution.
  Optional `event_type` includes exact matches and `exclude_event_types` removes matches before pagination.
  Each is a comma-separated list of 1–32 names matching `[a-z0-9._-]{1,128}`.
  Empty items or invalid lists return `422 validation_error`. All filters apply together, so exclusions win.
- `GET /api/v1/audit/verifying-key` (authenticated User)
  Response `200 OK`: `AuditVerifyingKeyResponse`
  Returns the instance's public hybrid `Ed25519 + ML-DSA-65` (`ed25519-mldsa65-v1`) verifying key and its SHA-256 `key_id` fingerprint so operators can store it off-host and detect full-chain SQLite rewrites offline. Private key material lives outside SQLite in `mast-audit-signing.key` (`0600`) and is never exposed over HTTP.
- `POST /api/v1/audit/checkpoint` (Admin User + CSRF)
  Response `200 OK`: `{ "checkpoint": AuditSignedCheckpointDto }`
  Verifies the current Audit Log and stored checkpoints against `mast-audit-signing.key`, then atomically persists a live hybrid `Ed25519 + ML-DSA-65` checkpoint at the current live head `seq` and appends an `audit.checkpoint_signed` Audit Event (`seq + 1`) attributed to the Admin User in one `BEGIN IMMEDIATE` transaction (`403 forbidden` for non-admin `member` Users; `409 conflict` if the Audit Log is empty, fails verification, or already has a checkpoint at `seq`). Offline `mast audit checkpoint` performs the same pre-sign verification against a stopped database and signs the head directly without appending a trailing event.
- `POST /api/v1/audit/verify` (also accepted via `GET /api/v1/audit/verify`; authenticated User)
  Returns `200 OK` with the following fields even when verification detects a broken chain or invalid checkpoint signature.

```ts
type AuditSignatureSuiteId = "ed25519-mldsa65-v1";
type AuditCheckpointKind = "live" | "archive";

type AuditVerifyingKeyResponse = {
  v: 1;
  suite_id: AuditSignatureSuiteId;
  key_id: string;     // 64-char lowercase SHA-256 hex fingerprint
  public_key: string; // "mast-vk1-..."
};

type AuditSignedCheckpointDto = {
  seq: number;
  event_hash_hex: string;
  kind: AuditCheckpointKind;
  archive_sha256_hex: string | null;
  suite_id: AuditSignatureSuiteId;
  key_id: string;
  public_key: string;
  signature: string;  // unpadded base64url hybrid Ed25519 + ML-DSA-65 signature
  signed_at: number;  // Unix milliseconds
};

type AuditSignedCheckpointSummaryDto = {
  seq: number;
  event_hash_hex: string;
  kind: AuditCheckpointKind;
  suite_id: AuditSignatureSuiteId;
  key_id: string;
  signed_at: number;
};

type AuditVerifyResponse = {
  valid: boolean;
  checked_count: number;
  first_invalid_seq: number | null;
  head_hash_hex: string | null;
  checkpoint_seq: number | null;
  checkpoint_hash_hex: string | null;
  archive_sha256_hex: string | null;
  archived_at: number | null; // Unix milliseconds
  checkpoint_signed: boolean | null;
  signature_valid: boolean | null;
  signed_checkpoint: AuditSignedCheckpointSummaryDto | null;
};
```

Verification reads the instance-wide live segment and stored checkpoints in one SQLite snapshot, independent of list filters.
Without an archive checkpoint, `checkpoint_seq`, `checkpoint_hash_hex`, `archive_sha256_hex`, `archived_at`, and `checkpoint_signed` are `null` and chain verification starts at genesis.
Otherwise the latest row in `audit_checkpoints` supplies the last archived sequence and its SHA-512 hash,
the SHA-256 of the entire JSONL file, and the time of archival (`checkpoint_signed` is `true` only when **every** row in `audit_checkpoints` carries a signature, and `false` if any earlier or latest archive row is unsigned).
The first live sequence must follow that checkpoint, and a matching System `audit.archived` Audit Event must be present in the verified live chain.

When any signed checkpoint exists (across **all** rows in `audit_checkpoints` and `audit_live_checkpoints`), verification checks **both** the Ed25519 signature and the FIPS 204 ML-DSA-65 signature on every signed row against the server's `mast-audit-signing.key` (and confirms every live checkpoint's `(seq, event_hash)` is present in the live chain), setting `signature_valid` (`true` or `false`) and `signed_checkpoint` (the highest-sequence signed checkpoint). Pre-`0011` databases without signed checkpoints return `signature_valid: null` and `signed_checkpoint: null`.

`checked_count` includes the first broken link, if any. `head_hash_hex` is the last successfully checked
live hash or null. A missing archive event or empty live segment after a checkpoint gives `valid: false`
and `first_invalid_seq: checkpoint_seq + 1` unless a specific link or signature failure was found first.

Checkpoint signatures authenticate history only up through `signed_checkpoint.seq`; events appended after the newest signed checkpoint are protected only by the unkeyed `SHA-512` hash chain until the next checkpoint is signed.
Export and store the public verifying key and signed checkpoint receipts off-host (`GET /api/v1/audit/verifying-key` + `POST /api/v1/audit/checkpoint`, or offline `mast audit export-key --out audit-vk.json` + `mast audit checkpoint --out audit-cp.json`).
Unpinned `mast audit verify` (without `--verifying-key`) only checks self-consistency against public keys stored inside SQLite; passing `--verifying-key audit-vk.json` authenticates the signer through the retained signed checkpoint's `seq` (failing closed if no signed checkpoint exists, if any earlier or latest archive checkpoint is unsigned or signed by another key, or if `audit_events` was rewritten up through that retained checkpoint without `mast-audit-signing.key`), while `--expect-checkpoint` is required to detect rollback to an older signed checkpoint or full wipe-and-resign.
To detect rollback to an older signed checkpoint or full wipe-and-resign, pin the latest off-host receipt with `mast audit verify --verifying-key audit-vk.json --expect-checkpoint audit-cp.json` (which verifies the receipt's hybrid signature and requires `(seq, event_hash_hex)` to match either a replayed live event or the latest archive replay boundary; receipts whose `seq` falls below a newer archive boundary fail closed, so operators must record a fresh checkpoint receipt after archiving).
Offline `mast audit archive` verifies the full stored chain before signing the archive checkpoint and writing a detached signed manifest (`<out>.manifest.json`), which `mast audit verify-archive FILE --verifying-key audit-vk.json` verifies alongside the JSONL chain and SHA-256 digest.

```ts
type AuditEventDto = {
  seq: number;
  id: string;
  occurred_at: number;
  event_type: string;
  actor_kind: "user" | "agent" | "system";
  actor_id: string | null;
  agent_token_id: string | null;
  agent_token_prefix: string | null;
  agent_token_label: string | null;
  vault_id: string | null;
  service_id: string | null;
  credential_id: string | null;
  capability: string | null;
  decision: "allow" | "ask" | "deny" | "error" | "info";
  reason: string;
  sanitized_meta: Record<string, unknown>;
  event_hash_hex: string;
};
```

---

## 7. MCP Gateway Routes (Agent Plane)

Authenticated strictly via `Authorization: Bearer mast_ag_...` (fail-closed `401` on missing/invalid/revoked token):
- `POST | GET | DELETE /mcp/:vault/:service` (Streamable HTTP)
- `GET /mcp/:vault/:service/sse` & `POST /mcp/:vault/:service/messages` (legacy SSE)
- `POST | GET | DELETE /mcp/u/:username/:vault/:service`, with `GET .../sse` and `POST .../messages` (explicit multi-user disambiguation)
- **Protocol versions & stateless/stateful negotiation:** both single-Service (`/mcp/:vault/:service`) and Bundle (`/mcp/bundles/:bundle`) endpoints support MCP `2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26` and `2024-11-05`:
  - **Stateless `2026-07-28` (`server/discover`):** clients may call `server/discover` directly without `initialize` or `Mcp-Session-Id`. MAST returns `DiscoverResult` (`resultType: "complete"`, `supportedVersions`, `capabilities`, `ttlMs: 0`, `cacheScope: "private"`, `_meta["io.modelcontextprotocol/serverInfo"]`), emits `_meta["io.modelcontextprotocol/clientCapabilities"]: {}` on outbound `2026-07-28` calls, stamps `resultType: "complete"` on all `2026-07-28` success results (and `cacheScope: "private"`, `ttlMs: 0` on all list/read/discover results so policy-filtered catalogs are never cached publicly), and bridges transparently across stateless `2026-07-28` upstreams, dual-era upstreams, and session-based `<= 2025-11-25` upstreams.
  - **Legacy `initialize` (`<= 2025-11-25`):** `initialize` is a stateful legacy handshake capped at `2025-11-25`. Clients sending `initialize` with `2025-11-25` or a newer revision (including `2026-07-28`) negotiate down to `2025-11-25` (or the requested `2025-06-18` / `2025-03-26` / `2024-11-05` revision) with `MCP-Protocol-Version` on `2xx` HTTP responses, and MAST forwards upstream `initialize` cleanly without `2026-07-28` headers or `_meta`.
  - **Headers, `_meta`, `x-mcp-header`, & version errors:** `MCP-Protocol-Version` (and `_meta["io.modelcontextprotocol/protocolVersion"]`) is validated on every request; unsupported versions return HTTP `400` with JSON-RPC error `-32022` (`data.supported`). When the effective request version is `2026-07-28`, `MCP-Protocol-Version`, `Mcp-Method`, and (on `tools/call`, `prompts/get`, and `resources/read`) `Mcp-Name` (including `=?base64?<utf8>?=` encoding for non-ASCII names) are mandatory and verified against the JSON-RPC body before policy evaluation (`400` / `-32020` when missing or mismatched), and matching `params._meta["io.modelcontextprotocol/protocolVersion"]` plus an object-valued `params._meta["io.modelcontextprotocol/clientCapabilities"]` are required (`400` / `-32602` when omitted or non-object; pre-`2026-07-28` requests may omit `Mcp-Method`, `Mcp-Name`, and `_meta`). For `2026-07-28` `tools/call` requests on tools whose cached `inputSchema` declares valid `x-mcp-header` property annotations (recursively across nested object `properties`, strictly typed as `string`, `boolean`, or safe `integer` — never floating `number` — with unique RFC 9110 token suffixes excluding reserved/auth/control headers; malformed annotated tool definitions are excluded when listing tools), MAST requires and validates incoming `Mcp-Param-<Name>` headers against the inspected arguments (`400` / `-32020` on missing, undeclared, or mismatched headers) and derives clean outbound `Mcp-Param-<Name>` headers upstream. Stateless `GET` and `DELETE` requests with `MCP-Protocol-Version: 2026-07-28` and no `Mcp-Session-Id` return `405 Method Not Allowed` (`Allow: POST`).
  - **Tool metadata & fail-closed capabilities:** `tools/list` and `tools/call` preserve `title`, `annotations`, `outputSchema`, `icons` and `structuredContent` across single-Service and Bundle gateways. Unsupported or unsafe capabilities — `tasks` (`params.task` / `tasks/*`), client `elicitation` / `sampling` / `roots` (including unbrokered server-to-client SSE requests on `POST` and `GET`/legacy SSE streams, and `2026-07-28` Multi Round-Trip `resultType: "input_required"` / `params.inputResponses` / `params.requestState`) — are stripped from capability advertisements and rejected fail-closed across Streamable HTTP, Bundle, and legacy `/messages` transports, while upstream `ping` keep-alive requests pass through without interrupting open streams or sessions.
- **Capabilities:** a tool's capability is its name, a prompt's is `prompt:<name>` and a resource's is `resource:<uri>`. Tools whose own name starts with `prompt:` or `resource:` are left out of `tools/list` and refused by `tools/call`, so a rule for a prompt or resource can never authorize a tool.
- **Disabled Services:** an Agent with an active Grant on a disabled MCP Service gets `403` with `error.code = "service_disabled"`, and an open event stream ends. Without an active Grant, the answer is the same as for an enabled Service: `403 forbidden` in a Vault of the Agent's owner, `404` in any other. A Service that is no `mcp_remote` is `404`. Bundles leave disabled Services out of `tools/list` and refuse their tools like unknown ones. A call that was waiting for approval when its Service was disabled is refused with `403 forbidden`.
- **Upstream responses:** `2xx` bodies are passed on. For anything else the upstream's body is discarded, because error pages can repeat the injected Credential:
  - `401`, `403` and `407` (after one refresh and retry for OAuth) → `502 upstream_auth_failed`; `3xx` → `502 internal_error`. Redirects are never followed.
  - Other `4xx` and `5xx` keep their status with a generic JSON error, including `404` for a lost session and `405` for an unsupported `GET` or `DELETE`. A `Retry-After` in seconds is kept on `429` and `503`.
  - MAST asks for `Accept-Encoding: identity` and refuses any other `Content-Encoding` with `502`.
- **Event streams** (`GET`, Streamable HTTP and legacy SSE): tools, resources, resource templates and prompts the Agent may not use are removed from every message, using the Policy Rules in effect when it arrives. Before every message, MAST checks again that the token the stream was opened with is valid, that the Grant and Service are active and unchanged, and that the Vault is unlocked; otherwise the stream ends. Messages on a stream do not postpone the Vault's auto-lock. A batched or unreadable message ends the stream, and a `GET` answered with another content type is a `502`.
- **Bundles** repeat a call in a new upstream session only after a `404` for a session the upstream issued, never after `400` or without a session, so a call cannot run twice.
- **Approval proof header isolation (`X-MAST-Approval-Proof`):** MAST unconditionally strips any downstream Agent-supplied `X-MAST-Approval-Proof` header at gateway entry (and across `/proxy/...` and the CONNECT MITM proxy in §8). When a single-use `Lease` created via `passkey-approve/finish` is consumed, MAST attaches `X-MAST-Approval-Proof` on that single logical upstream MCP execution (`tools/call`, `resources/read`, or `prompts/get` — never on `initialize`, `notifications/initialized`, `tools/list`, or subsequent calls, though it may be re-sent on that single execution's internal 401 OAuth token-refresh retry or stale pooled Bundle session reconnect) after verifying `proof.aud` matches the upstream's RFC 6454 ASCII origin and `proof.expires_at > now_ms` (§16).

---

## 8. Credential Rotation, Outbound HTTP Proxy, SSH CA & Generic Secrets

- `PUT /api/v1/services/:id/credential` (step-up required)
  Body:
  ```json
  {
    "static_secret"?: { "header_name"?: string, "value": string },
    "generic_login"?: { "username": string, "password": string, "url"?: string, "notes"?: string, "custom_fields"?: Record<string, string>, "allow_break_glass_checkout"?: boolean },
    "generate_ssh_ca"?: boolean,
    "expected_service_revision"?: string
  }
  ```
  Response `200 OK`: `{ "service": ServiceDto, "ssh_ca_public_key"?: string }`

  Returns `409 conflict` without storing anything if `expected_service_revision` does not match the current `service_revision` or if the Service's `upstream_url` changes while the request is in progress.

- `GET /api/v1/ca/cert` → `200 OK` (`application/x-pem-file`, MAST's local MITM Proxy Root CA certificate PEM when `--proxy-bind` is enabled, or `404` when MITM proxy is disabled).

- **Outbound HTTP Reverse-Proxy (Agent Plane, `Authorization: Bearer mast_ag_...`):**
  - `ANY /proxy/:vault/:service/*path` and `/proxy/u/:username/:vault/:service/*path`
  - Evaluates policy capability `"<METHOD> <canonical_path>"` (e.g. `"GET /v1/conversations"`), enforces RFC 3986 path canonicalization + SSRF private-IP egress blocklist (with optional explicit allowlist in `service.config_json`), injects configured header/Bearer/Basic/Cookie/placeholder credential, and logs `AuditEvent` (`http.proxy_call`).

- **Explicit HTTPS CONNECT MITM Proxy (Optional listener via `--proxy-bind`):**
  - Authenticates via `Proxy-Authorization: Basic <base64(agent_token:vault_slug)>`, mints ephemeral in-memory leaf cert signed by MAST local CA over `rustls` + `aws-lc-rs` (`X25519MLKEM768`), enforces identical HTTP verb/path policy + RFC 3986 canonicalization + SSRF egress guard + header/cookie/placeholder substitution.

- **SSH Certificate Authority:**
  - `GET /api/v1/services/:id/ssh/ca-pubkey` (human auth OR granted Agent Bearer) → `{ "service_id": string, "ca_public_key": string }`
  - `POST /api/v1/services/:id/ssh/sign` (Agent Bearer auth; policy capability `"ssh:sign"` with optional `arg_equals`/`arg_allowed_values` constraints on `principals`, `force_command`, `ttl_seconds`)
    Body: `{ "public_key": string, "principals": string[], "ttl_seconds"?: number, "force_command"?: string, "source_address"?: string }`
    Response `200 OK`: `{ "certificate": string, "ca_public_key": string, "serial": number, "valid_after": number, "valid_before": number, "principals": string[] }` *(TTL strictly clamped to `60..=900` seconds, default `300`)*

- **Generic Login / Password Break-Glass Checkout:**
  - `POST /api/v1/services/:id/secret/checkout` (Agent Bearer auth; disabled unless `service.config_json.allow_break_glass_checkout == true` AND policy capability `"secret:checkout"` resolves to `allow` or approved JIT `ask`)
    Body: `{ "reason": string }`
    Response `200 OK`: `{ "username": string, "password": string, "url": string | null, "custom_fields": Record<string, string> }`
    Response `202 Accepted` *(when policy is `ask` and inline hold expires without approval)*: `{ "status": "pending_approval", "approval_id": string, "review_path": string, "expires_at": number, "retry_hint": string }`

---

## 9. Optional OIDC SSO & Inbound OAuth 2.1 AS

- **OIDC SSO (Human Plane):**
  - `GET /api/v1/auth/oidc/providers` → `{ "providers": [{ "id": string, "display_name": string }] }`
  - `GET /api/v1/auth/oidc/login?provider=<id>` → `302` redirect to external OIDC IdP with PKCE + state + nonce
    - The `redirect_uri` to register is `<public_base_url>/api/v1/auth/oidc/callback`. If the public URL is a loopback address such as `http://127.0.0.1:8443`, its host is `localhost` instead, like that of every page opened in a browser, because cookies do not carry over between the two. A login started on the numeric address is redirected to `localhost` first. An OAuth consent page opened on the numeric address is not resumed after such a login, so set `--public-url http://localhost:<port>` to combine the two. `mast serve` logs the callback URL at startup.
  - `GET /api/v1/auth/oidc/callback?code=...&state=...` → verifies state/PKCE/ID-token or userinfo, links existing User by subject (or by verified email when the provider sets `allow_email_linking: true`), sets `mast_session` cookie, redirects to `/vaults`

- **Inbound OAuth 2.1 AS (Agent Plane for OAuth-only MCP clients):**
  - `GET /.well-known/oauth-authorization-server` → RFC 8414 metadata (`issuer`, `authorization_endpoint`, `token_endpoint`, `registration_endpoint`, `code_challenge_methods_supported: ["S256"]`, `client_id_metadata_document_supported: true`, `authorization_response_iss_parameter_supported: true`)
  - `GET /.well-known/oauth-protected-resource` → RFC 9728 metadata pointing at MAST's AS
  - `POST /oauth2/register` → RFC 7591 DCR returning `{ "client_id", "client_name", "redirect_uris", "token_endpoint_auth_method": "none" }`
  - `GET /oauth2/authorize` & `POST /oauth2/authorize` (human session + CSRF) → consent screen/approval binding the OAuth client to a chosen Agent and issuing a single-use PKCE `S256` authorization code
    - `client_id` is an ID from `/oauth2/register` or the `https://` URL of a Client ID Metadata Document. Such a URL must be in canonical form (lowercase host, no default port, no dot segments, well-formed percent-escapes), needs a path, and may not have user information, a fragment, or encoded dots or separators.
    - Without a session, `GET` checks only the syntax of the request (`400`), then redirects to `/login`. It never looks up the client or sends an outbound request.
    - The document is fetched from public addresses only: no redirects, `200` only, at most 5 KiB, 10 seconds, and 20 fetches per User and minute (`429`). It must repeat the exact `client_id`, have a `client_name` of 1-128 characters, list 1-10 valid `redirect_uris`, and have no secret. If present, `token_endpoint_auth_method` and every entry of `token_endpoint_auth_methods_supported` must be `none`, `grant_types` must include `authorization_code`, and `response_types` must include `code`. Anything else is `400 invalid_client`. Valid documents are reused for their `max-age` less `Age`, at most 60 minutes (5 minutes without a `max-age`; never with `no-store`, `no-cache`, `private` or an invalid `max-age`); failures are never cached. A document that may not be reused is not cached: approving it keeps only a temporary client row with its `client_id` until the authorization code is used or expires (the authorization code and `oauth.inbound_authorized` Audit Event also retain the approved `client_name`). Expired documents are deleted once no code refers to them.
    - `redirect_uri` must match exactly, except that `http://127.0.0.1` and `http://[::1]` match on any port (RFC 8252 §7.3). `localhost` does not.
    - The consent page shows the host of a metadata document `client_id`. Its `csrf_token` signs the session, `client_id`, `client_name`, `redirect_uri`, `code_challenge` and `consent_expires_at` (one hour), all of which the form carries, with a key derived from the host key for this purpose alone (HKDF-SHA512). `POST` relies on them alone for a metadata document client, never fetches the document again, and returns `403` if they differ or have expired. JSON callers with `X-MAST-CSRF: 1` may omit the token for registered clients only.
    - The redirect carries `code`, `state` and `iss` (MAST's issuer, RFC 9207).
  - `POST /oauth2/token` (`grant_type=authorization_code`) → verifies PKCE `code_verifier`, mints a real revocable opaque 256-bit `mast_ag_...` token stored hashed in `agent_tokens` and labelled with the client name the User approved, and returns `{ "access_token", "token_type": "Bearer", "expires_in": 86400 }`. Clients are public: a request with an `Authorization` header (`401`), `client_secret`, `client_assertion` or `client_assertion_type` (`400`) fails with `invalid_client` and does not use up the code.

---

## 10. Multi-User Invites, Opt-In Cross-User Grants & Curated MCP Bundles

- **Users & Invites:**
  - `GET /api/v1/users` (admin) → `{ "users": UserDto[] }`
  - `PATCH /api/v1/users/:id` (authenticated + step-up for own profile; admin + step-up for other Users or `role`/`disabled`)
    Body: `{ "display_name"?: string, "email"?: string | null, "role"?: "admin" | "member", "disabled"?: boolean }` → `200 OK` `{ "user": UserDto }`
    - Any authenticated User (with fresh step-up) may edit their own `display_name` and `email`. Editing another User requires Admin (`403 forbidden`), and `role` and `disabled` require Admin (`403 forbidden` for non-admins) and cannot be changed on one's own account (`409 conflict`).
    - Changes only the fields sent, at least one. No field, an unknown one, an explicit `null` for `display_name`/`role`/`disabled`, an invalid `display_name`/`email`/`role`, or a body that is no object is `422 validation_error` and changes nothing. Sending `"email": null` or `""` clears the stored email.
    - `"disabled": true` ends the User's sessions and refuses every login from then on. It also blocks the User's Agents: every Agent endpoint and the forward proxy refuse their tokens (`401`, or `407` from the forward proxy), and `POST /oauth2/token` issues them none (`invalid_grant`). No surface accepts a Grant the User made, whoever owns the Agent. The same transaction expires those Agents' pending Approval Requests, deletes the stored arguments and revokes their Leases. Disabling again keeps the first `disabled_at`.
    - `"disabled": false` lets the User sign in again, and makes the unrevoked, unexpired tokens and the Grants of their enabled Agents, and the Grants they made, work again. It restores no session, Approval Request or Lease.
    - `409 conflict`: `:id` is the caller and `role` or `disabled` was sent, no enabled admin would be left, or `email` is already used by another User. `404`: no such User. Neither changes anything.
    - Writes a `user.updated` Audit Event in the same transaction (`profile_changed`, `role_changed`, `disabled_changed`; no raw email/display name).
  - `POST /api/v1/users/:id/reset-mfa` (admin + step-up), for a User who lost their second factor → `200 OK` `{ "user": UserDto, "changed": boolean }`
    - Deletes the User's TOTP secret, recovery codes and sessions and clears `require_strong_auth`, all in one transaction. The password and Passkeys stay. `changed` is `false` if there was neither a TOTP secret nor the policy; sessions end regardless.
    - `409 conflict`: `:id` is the caller, who uses §14 instead. `404`: no such User.
    - Writes an `mfa.reset_by_admin` Audit Event in the same transaction.
  - `GET /api/v1/users/directory` (authenticated) → `{ "users": [{ "id": string, "username": string, "display_name": string }], "agents": [{ "id": string, "slug": string, "display_name": string, "owner_username": string }] }` *(minimal directory for creating opt-in cross-user Grants)*
  - `GET /api/v1/users/invites` (admin) → `{ "invites": UserInviteDto[] }`
  - `POST /api/v1/users/invites` (admin + step-up)
    Body: `{ "email"?: string, "role"?: "admin" | "member", "expires_in_hours"?: number }`
    Response `201 Created`: `{ "invite": UserInviteDto, "invite_token": string }` *(token returned once!)*
  - `DELETE /api/v1/users/invites/:id` (admin + step-up) → `204 No Content`
  - `POST /api/v1/auth/register` (public, requires valid single-use `invite_token`)
    Body: `{ "invite_token": string, "username": string, "display_name": string, "email"?: string, "password": string }`
    Response `201 Created`: `{ "user": UserDto, "default_vault": VaultDto }`

- **Curated MCP Bundles:**
  - `GET /api/v1/bundles` → `{ "bundles": BundleDto[] }`
  - `POST /api/v1/bundles` (step-up)
    Body: `{ "slug": string, "display_name": string, "description"?: string, "services": [{ "service_id": string, "tool_prefix": string }] }`
    Response `201 Created`: `{ "bundle": BundleDto }`
  - `PATCH /api/v1/bundles/:id` (step-up) → `{ "bundle": BundleDto }` (JSON object with at least one field; unknown fields, non-object bodies, empty `{}` and explicit `null` values are refused with `422 validation_error`)
  - `DELETE /api/v1/bundles/:id` (step-up) → `204 No Content`
  - **Agent Plane:** `POST /mcp/bundles/:bundle` and `POST /mcp/u/:username/bundles/:bundle` (Streamable HTTP JSON-RPC supporting MCP `2026-07-28` stateless `server/discover` and legacy `initialize` capped at `2025-11-25` back to `2024-11-05`; aggregates filtered `tools/list` as `<tool_prefix>__<tool>` across bundled Services the Agent has active Grants for with `cacheScope: "private"` and `ttlMs: 0`, preserving tool `title`, `annotations`, `outputSchema` and `icons`, and dispatches `tools/call` to the matching Service with full `2026-07-28` header validation, `x-mcp-header` -> `Mcp-Param-*` derivation, response sanitization, policy, JIT approval, and audit enforcement). `GET` and `DELETE` return `405 Method Not Allowed` (`Allow: POST`).

```ts
type UserInviteDto = {
  id: string;
  email: string | null;
  role: "admin" | "member";
  created_by_user_id: string;
  accepted_by_user_id: string | null;
  expires_at: number;
  accepted_at: number | null;
  created_at: number;
};

type BundleServiceDto = {
  service_id: string;
  vault_slug: string;
  service_slug: string;
  tool_prefix: string;
};

type BundleDto = {
  id: string;
  owner_user_id: string;
  slug: string;
  display_name: string;
  description: string;
  mcp_endpoint_path: string; // /mcp/bundles/<slug>
  services: BundleServiceDto[];
  created_at: number;
};
```

---

## 11. Shared / Team Vaults (ADR-0006), Live SSE, Passkey Hints & Proxy Parity

- **Vault Extensions (`VaultDto` & Vault lifecycle):**
  - `VaultDto` adds:
    - `unmatched_host_policy: "deny" | "passthrough"` (default `"deny"`; applies to explicit HTTP/CONNECT proxy traffic)
    - `my_role: "owner" | "editor" | "member"` (the caller's membership role on this Vault)
    - `member_count: number`
  - `POST /api/v1/vaults` and `PATCH /api/v1/vaults/:id` accept optional `unmatched_host_policy?: "deny" | "passthrough"`.
  - `GET /api/v1/vaults` returns all Vaults where the caller holds a Vault Membership (`owner`, `editor`, or `member`).

- **Vault Memberships & Per-Member PQ Key Wrapping (ADR-0006):**
  - `GET /api/v1/vaults/:id/members` (any member of `:id`) → `{ "members": VaultMemberDto[] }`
  - `POST /api/v1/vaults/:id/members` (`owner` + step-up; Vault must be unlocked if `ram_locked` so `VK` can be PQ-wrapped to the new member's `ML-KEM-768 + X25519` public key!)
    Body: `{ "user_id": string, "role": "owner" | "editor" | "member" }`
    Response `201 Created`: `{ "member": VaultMemberDto }`
  - `PATCH /api/v1/vaults/:id/members/:user_id` (`owner` + step-up; refuses demoting the last `owner` with `409 conflict`; JSON object only — unknown fields and non-object bodies are refused with `422 validation_error`)
    Body: `{ "role": "owner" | "editor" | "member" }`
    Response `200 OK`: `{ "member": VaultMemberDto }`
  - `DELETE /api/v1/vaults/:id/members/:user_id` (`owner` + step-up; removes membership + user's `user_pq_wrapped` key wrapper; refuses removing the last `owner` with `409 conflict`) → `204 No Content`
  - `POST /api/v1/vaults/:id/rotate-key` (`owner` + step-up + unlocked Vault; generates a fresh 256-bit `VK`, increments `kek_version`, re-wraps for host key / remaining members' PQ public keys, and re-encrypts all Credentials atomically)
    Response `200 OK`: `{ "vault": VaultDto, "kek_version": number, "reencrypted_credentials": number }`
  - `POST /api/v1/vaults/:id/unlock`: `409 conflict` if the Vault Key was rotated while the unlock was in progress (retry); any member of a `ram_locked` Vault unlocks it using **their own account password** (unwrapping their `user_pq_wrapped` wrapper via `user_pq_keys`) OR (for legacy personal vaults) the vault master password.
    The password travels in the existing `master_password` field. The same rules, including the `409`, apply to `vault_master_password` on `POST /api/v1/approvals/:id/decide` (Unlock & Approve), which then leaves the request undecided. A member with their own wrapper cannot use the master password unless they are the Vault's `owner_user_id`.
  - Every User receives a hybrid PQ keypair on `auth/setup`, `auth/register`, `mast init`, or (lazily) their next password `auth/login`, which writes an `auth.pq_key_created` Audit Event in the same transaction. A `ram_locked` Vault created by a User with a PQ key gets a `user_pq_wrapped` wrapper for them, so `master_password` becomes optional on `POST /api/v1/vaults`.
  - `POST /api/v1/vaults/:id/members` → `404` unknown/disabled user, `409 conflict` if already a member (use `PATCH`), `423 vault_locked` if a `ram_locked` Vault is locked, `422 validation_error` if the target has no PQ key yet.
  - `rotate-key` returns `409 conflict` and changes nothing if a Credential changed while it ran (for example an OAuth token refresh); retry it.
  - `rotate-key` on a `ram_locked` Vault re-wraps for every current member with a PQ key (`422` if none); legacy master-password wrappers and Recovery Kits are bound to the old `kek_version` and stop working — export a new Recovery Kit afterwards.
  - **Role matrix (ADR-0006):** non-members always get a silent `404`; members lacking the role get `403 forbidden`.
    - `owner`: `PATCH`/`DELETE /vaults/:id`, `recovery-kit`, `members` (write), `rotate-key`.
    - `owner` | `editor`: create/patch/delete Services, Credentials, OAuth enrollment, tool sync, `POST /vaults/:id/lock`, Grants for **any** Agent, viewing/deciding Approval Requests.
    - any member: `GET /vaults`, `GET /vaults/:id/members`, `GET /vaults/:id/services`, `GET /services/:id`, `POST /vaults/:id/unlock`, and Grants for **their own** Agents only.
    - A Grant stays effective only while its granter is enabled and still holds a role entitling them to it.

- **Real-Time Approvals SSE Stream & Live Hold Metadata:**
  - `GET /api/v1/approvals/stream` (authenticated human session; `text/event-stream`):
    - On connect emits a snapshot `event: pending_changed` with `{ "pending_count": number, "action": "sync" }` (also re-sent after the server drops lagged events).
    - Emits `event: pending_changed` with JSON `{ "pending_count": number, "approval_id"?: string, "action": "created" | "decided" }` whenever an `ApprovalRequest` relevant to the User (owned Vault or Shared Vault where User is `owner`/`editor`) is created or decided (expiry emits no event; clients use `expires_at`), plus `: keepalive` comments every 15 s.
  - `ApprovalRequestDto` adds optional `hold_until?: number | null` (Unix ms until the Agent's inline HTTP hold expires, so the UI can show a live *"Agent waiting"* countdown vs ticket mode).

- **Passkey Registration Key-Type Picker:**
  - `POST /api/v1/auth/passkeys/register/start` accepts optional `authenticator_type?: "any" | "security_key" | "platform"`:
    - `"security_key"` sets WebAuthn `authenticatorAttachment: "cross-platform"` and `hints: ["security-key"]` so hardware keys (YubiKeys) bypass password-manager extension interception.
    - `"platform"` sets `authenticatorAttachment: "platform"` and `hints: ["client-device"]`.

- **Inbound Cross-User Grants & Per-User Bundles:**
  - `GrantDto` adds:
    - `owner_username: string` (owner of the target Vault)
    - `direction: "outgoing" | "inbound" | "self"` (relative to the authenticated caller)
    - `mcp_endpoint_path: string` (`/mcp/<vault>/<service>` when the Agent owner owns the Vault, `/mcp/u/<owner_username>/<vault>/<service>` for a shared/foreign Vault; `ServiceDto.mcp_endpoint_path` similarly emits `/mcp/u/<owner>/<vault>/<service>` whenever the viewing caller does not own the Vault, and Vault slugs `u` and `bundles` are reserved)
  - `direction` is `"self"` when the caller owns the Agent and is a member of the Vault, `"inbound"` when the caller owns the Agent without any membership on the Vault, otherwise `"outgoing"`. `mcp_endpoint_path` uses `/proxy/...` for `http_upstream` Services and is `""` for other non-MCP kinds. `GET /api/v1/grants` lists Grants on Vaults the caller owns or edits plus inbound Grants on the caller's own Agents.
  - `Bundle` slugs are unique per `(owner_user_id, slug)`; `/mcp/u/:username/bundles/:bundle` resolves explicitly and `/mcp/bundles/:bundle` resolves owned first, then uniquely granted foreign Bundle.

- **Proxy Parity & SSH Serial Precision:**
  - `ProxyConfigInput` adds optional `path_prefix?: string` (empty, or `/`-rooted with an optional trailing `*`; at most 256 characters, no `..`; longest literal prefix wins when multiple Services share a host in the same Vault). Persisted in `service.config_json`.
  - `StaticSecretInput` adds optional `cookie_value?: string` (`http_upstream` only; a separate value injected under `proxy_config.cookie_name` alongside a header/placeholder secret). It is stored **inside the encrypted Credential**, never in `config_json`, and is never returned. Supplying it for other `service_kind`s → `422 validation_error`.
  - `http_upstream` Services support `auth_mode: "oauth21"` (auto-refreshing OAuth access tokens before header/placeholder injection).
  - Proxy refusals include `X-MAST-Proxy-Error: true` and return `403` with `error.code = "service_disabled"` when a disabled Service matches, or `403` with `error.code = "egress_forbidden"` when blocked by the SSRF egress policy.
  - `SshSignResponse` adds `serial_str: string` alongside `serial: number` for safe JS precision above `2^53`.

```ts
type VaultMemberRole = "owner" | "editor" | "member";
type UnmatchedHostPolicy = "deny" | "passthrough";
type PasskeyAuthenticatorType = "any" | "security_key" | "platform";

type VaultMemberDto = {
  vault_id: string;
  user_id: string;
  username: string;
  display_name: string;
  role: VaultMemberRole;
  has_pq_wrapper: boolean;
  created_at: number;
};
```

---

## 12. One-Tap ntfy Quick Actions, Session TTL & Password Change

- **Opt-in quick actions (`allow_quick_actions`):**
  - `POST /api/v1/notifications/channels` with `kind: "ntfy"` accepts `config.allow_quick_actions?: boolean` (a JSON boolean inside `config`, default `false`; ignored for other kinds). It is stored inside the encrypted channel config and returned as the top-level `NotificationChannelDto.allow_quick_actions`.
  - When enabled, each Approval Request alert on that channel carries an ntfy `Actions` header:
    - Vault unlocked, `approval_mode` is `any` or `once`, and the whole call shown: `Approve Once`, `Deny`, and an `Inspect` link to the review page.
    - Effective `approval_mode == "once_passkey"`, or the alert does not show the whole call (`preview_truncated`), or the call has hidden characters (`has_hidden_chars`): `Deny` and `Inspect` only. No `approve_once` token is minted.
    - Vault locked, by its policy or by hand: `Deny` and an `Unlock & Approve` link only. No `approve_once` token is minted.
  - Alerts of every kind describe the call with at most 200 characters of its `sanitized_args` and a safe form of its capability: resources are reduced to `resource:<scheme>://<host>/[redacted]` (only the scheme unless it is `http` or `https` with a valid host of at most 100 characters), names that look like a credential are `[REDACTED]`, and names that are longer than 128 characters or contain anything but letters, digits and `_-./:` become `[unusual name: 23 chars]`. Audit Events use the same form. No alert is sent for a request that expired before it could go out. `preview_truncated` is `true` whenever this differs from the exact call in any way. ntfy, Slack and Matrix alerts say so if `preview_truncated` or `has_hidden_chars` is set; webhooks receive both as booleans in `approval`.
  - `approve_lease` and `promote_allow` are never available as quick actions. `POST /api/v1/notifications/channels/:id/test` never sends action buttons.
  - Each button holds its own opaque `mast_act_<base64url>` token (256-bit, stored only as a SHA-512 digest) bound to one Approval Request, `call_hash`, recipient User, and action. It expires with the Approval Request and works once.
  - **Transport & trust requirements:** enabling `allow_quick_actions` requires HTTPS (or loopback `http://127.0.0.1` / `localhost` / `[::1]` for local testing) on both the ntfy server URL and MAST's `public_base_url`; otherwise creation returns `422 validation_error` and delivery refuses to send action tokens. A button skips Passkey / password step-up: anyone who can read the ntfy topic, including the ntfy server operator, can use it. Enable this only for a private, access-controlled topic. Deleting a channel does not revoke tokens already sent; they end when their Approval Request is decided or expires.

- `POST /api/v1/approvals/quick-decide` (`Authorization: Bearer mast_act_...`; no session cookie or `X-MAST-CSRF`; the request body is ignored)
  Response `200 OK`: `{ "approval": DecisionReceiptDto, "lease_id"?: string }` (`lease_id` only for `approve_once`)
  `DecisionReceiptDto` has only `id`, `grant_id`, `agent_id`, `service_id`, `status`, `decision_scope`, `expires_at`, `created_at` and `decided_at`: anyone who can read the alert can redeem its tokens, and learns nothing more about the call.
  - `401 unauthorized`: missing, malformed, unknown, used, invalidated, or expired token, or its User is disabled.
  - `403 forbidden`: the User is no longer an `owner` / `editor` of the Vault, the Grant is no longer active, or `approve_once` targets an Approval Request whose effective `approval_mode` is `once_passkey`.
  - `409 conflict`: the Approval Request was already decided or expired, or `approve_once` on one without verified exact arguments.
  - `423 vault_locked`: `approve_once` on a Vault that was locked after the alert was sent.
  - A token is spent on its first use even if the decision is then refused; the review page (and, after `423`, the `Deny` button) still works.
  - Any decision, from the UI or a button, invalidates every other token of that Approval Request in the same transaction.
  - Audit: refusals are `approval.quick_decide_denied`. `approval.decided` metadata now includes `"via": "session" | "quick_action" | "passkey_proof"`.

- `POST /api/v1/auth/change-password` (session + CSRF + step-up required)
  Body: `{ "current_password": string, "new_password": string }`
  Response `200 OK`: `{ "changed": true }`
  - Re-seals the User's existing `ML-KEM-768 + X25519` keypair under the new password (or creates one if missing), so Vaults wrapped to it stay accessible, now with the new password. Legacy Vault master passwords do not change.
  - Signs out every other session of the User and keeps the calling one. The password hash, keypair, sessions, and `auth.password_changed` Audit Event change in one transaction.
  - `422 validation_error`: empty `current_password`, or `new_password` shorter than 12 characters. `403 forbidden`: wrong `current_password` (also for Users without a password), or `step_up_required`. `409 conflict`: the password or keypair changed concurrently; nothing was changed. `429 rate_limited`: too many attempts.

- **Browser session TTL:** `mast serve --session-ttl-hours <1..=720>` (`MAST_SESSION_TTL_HOURS`, default `168` = 7 days; other values refuse to start) sets the `mast_session` lifetime for new sessions. Step-up windows are unaffected: 5 minutes for management actions and 60 seconds for granting decisions (`approve_once`, `approve_lease`, `promote_allow`) on `POST /api/v1/approvals/:id/decide` (`deny` skips step-up).

---

## 13. Streaming HTTP Proxy, Wildcard Host Routing, Path Placeholders & Static OAuth 2.0/2.1 Clients

- **Streaming HTTP proxy & configurable timeout:**
  - Both `/proxy/...` and the explicit HTTP/HTTPS CONNECT (MITM) listener stream upstream responses incrementally (supporting SSE / LLM token streams and responses larger than 16 MiB) while scanning across chunk boundaries so injected Credential material never crosses the wire even when split across chunks.
  - `mast serve --proxy-timeout-secs <5..=3600>` (`MAST_PROXY_TIMEOUT_SECS`, default `120`) configures the upstream idle-read timeout; active streaming responses stay open as long as chunks arrive within the read timeout.

- **Wildcard & multi-host routing (`proxy_config.allowed_hosts`):**
  - `proxy_config.allowed_hosts` accepts exact DNS hostnames, IP literals, or `*.<domain.tld>` wildcards (at least two DNS labels after `*.`; `*`, `*.com`, ports, schemes, and paths are rejected with `422 validation_error`).
  - When a CONNECT / HTTP proxy request matches a Service whose `upstream_url` host belongs to (or is the apex of) `allowed_hosts`, MAST forwards to the matched request host with full SSRF egress DNS validation and pinning.
  - Routing precedence inside a Vault: exact host match beats wildcard host match; ties break by longest literal `path_prefix`; identical specificity remains fail-closed (`403`).
  - `ServiceDto` exposes `allowed_hosts: string[]` and `path_prefix: string | null`.

- **URL path placeholder substitution:**
  - When `proxy_config.placeholder` appears in the canonicalized request path, MAST evaluates Policy Rules and records the Audit Event against the placeholder path first, then substitutes the secret into the upstream path before dispatch.
  - Secrets containing path-breaking characters (`/`, `?`, `#`, `%`, whitespace, control chars, or `.`/`..` segments) are rejected (`422`) before contacting the upstream.

- **Static OAuth 2.0 / 2.1 clients & `PATCH /api/v1/services/:id`:**
  - `oauth_client` (on `POST /api/v1/vaults/:id/services` and `PATCH /api/v1/services/:id`) adds optional `issuer?: string` and `token_auth_method?: "post" | "basic"` (default `"post"`; `"basic"` requires `client_secret` and authenticates to the token endpoint with HTTP Basic).
  - For `http_upstream` Services, OAuth 2.1 flows omit the MCP-specific RFC 8707 `resource` parameter, preserve non-reserved query parameters on `authorize_url` (e.g. `?access_type=offline&prompt=consent`), and accept unsolicited RFC 9207 `iss` callback parameters when `oauth_client.issuer` is omitted (strict equality still applies whenever `issuer` is set or discovered via DCR).
  - `PATCH /api/v1/services/:id` accepts optional `proxy_config` (partial merge for `http_upstream` Services, and the egress settings of `mcp_remote` Services; private CIDRs / loopback still require Admin) and `oauth_client` (for `auth_mode = oauth21`, requiring an unlocked Vault).
  - `mast apply` and `mast service add` support `allowed_hosts` (`--allowed-host`) and static OAuth client fields (`oauth_client_id_env`, `oauth_client_secret_env`, `oauth_scopes`, `oauth_authorize_url`, `oauth_token_url`, `oauth_issuer`, `oauth_token_auth_method`).
  - `mast apply` asks `edit-preview` about every existing Service it would change before it saves anything, and stops if one cannot be previewed. It warns about what the edits cost and about new hosts they reach, and on a terminal asks first unless `--yes` is given; without a terminal it warns and goes on. Each edit is previewed and saved with the `service_revision` the Service was listed with, and refused if it changed since. `--dry-run` prints which Services would be created or changed, with the impact of each change, and saves nothing; with `--json`: `{ "dry_run": true, "services": { "service": string, "action": "create" | "update" | "none", "changes"?: string[], "impact"?: ServiceEditPreviewResponse }[] }`.

---

## 14. 2FA / MFA (TOTP, Recovery Codes & Strong-Auth Policy)

- **Enforced second factor on password login (`POST /api/v1/auth/login`):**
  - When a User has TOTP 2FA enabled, or has `require_strong_auth` enabled with at least one registered Passkey, `POST /api/v1/auth/login` verifies the password, issues **no** `mast_session` cookie, and returns `200 OK`:
    ```json
    {
      "mfa_required": true,
      "mfa_challenge_id": "<opaque-token>",
      "methods": ["totp", "recovery_code", "passkey"]
    }
    ```
    (`methods` includes `"totp"` and `"recovery_code"` when TOTP is enabled, and `"passkey"` when the User has registered Passkeys; a Passkey-only `require_strong_auth` account returns `methods: ["passkey"]`.)
  - When `require_strong_auth` is enabled with neither TOTP nor Passkeys, `POST /api/v1/auth/login` rejects with `403 forbidden`.
  - Challenges expire after 5 minutes, serialize concurrent verification (`409 conflict` if in-flight), are single-use on success, burn after 5 failed attempts, and fail closed if the User's password changes or the account is disabled before completion.
  - Consecutive failed TOTP/recovery verifications trigger persistent progressive lockout on `user_totp` (5 failures → 30s, 6 → 60s, 7 → 5m, 8+ → 15m; returns `429 rate_limited` and emits `mfa.lockout`). Passkey login and Passkey second-factor assertions are unaffected by TOTP lockout.
  - **OIDC SSO note:** Linked OIDC logins establish an `"oidc"` session directly; however, when TOTP or `require_strong_auth` is enabled, mutating local authentication factors (registering/deleting Passkeys, changing password, regenerating recovery codes, disabling 2FA, or turning off `require_strong_auth`) still requires local strong-factor proof (TOTP, recovery code, or Passkey).
- `POST /api/v1/auth/mfa/verify` (CSRF required)
  Body: `{ "challenge_id": string, "code": string }` (accepts a 6-digit RFC 6238 TOTP code or a `XXXX-XXXX-XXXX` single-use recovery code)
  Response `200 OK` + `Set-Cookie: mast_session=...`: `{ "user": UserDto, "step_up_valid_until": number, "recovery_codes_remaining": number }`
  - `401 unauthorized`: invalid/replayed TOTP code, invalid/reused recovery code, expired/burned challenge, or password changed concurrently.
  - `409 conflict`: concurrent verification already in progress for the same challenge.
  - `429 rate_limited`: rate limit exceeded or progressive lockout active.
- `POST /api/v1/auth/mfa/passkey/start` (CSRF required)
  Body: `{ "challenge_id": string }` (`mfa_challenge_id` from `/auth/login`)
  Response `200 OK`: `{ "webauthn_challenge_id": string, "publicKey": PublicKeyCredentialRequestOptions }`
  - Peeks the active MFA challenge without consuming attempts so cancelling a browser prompt allows retry. Uses a separate start rate-limiter bucket (`429 rate_limited` if exceeded or pending challenge cap reached); returns `401 unauthorized` (`details.challenge_expired: true`) when the MFA challenge is invalid/expired/burned, credentials changed, or no usable Passkeys exist.
- `POST /api/v1/auth/mfa/passkey/finish` (CSRF required)
  Body: `{ "challenge_id": string, "webauthn_challenge_id": string, "credential": PublicKeyCredential }`
  Response `200 OK` + `Set-Cookie: mast_session=...`: `{ "user": UserDto, "step_up_valid_until": number }`
  - Consumes `webauthn_challenge_id` single-use first, verifies the WebAuthn assertion bound to `challenge_id` + User, consumes `challenge_id` single-use, and then atomically commits the Passkey usage update (optimistically checked against the row's prior state) together with inserting the `step_up_method = "passkey"` session in a single `BEGIN IMMEDIATE` transaction. Emits `mfa.verified` (`factor: "passkey"`) + `auth.login` (`method: "password+passkey"`).
  - Errors: `401 unauthorized` (invalid/mismatched/expired WebAuthn challenge, invalid signature, deleted Passkey, or terminal MFA challenge with `details.challenge_expired: true` after 5 failed attempts / expiry / credential change), `409 conflict` (concurrent verification in progress for the same MFA challenge), `429 rate_limited`.
- `POST /api/v1/auth/mfa/totp/setup` (session + CSRF + step-up required; strong local step-up if `require_strong_auth`)
  Response `200 OK` (`Cache-Control: no-store`): `{ "secret_base32": string, "otpauth_uri": string, "issuer": "MAST", "account": string, "digits": 6, "period": 30 }`
  - Generates a 160-bit TOTP secret encrypted at rest under the host key (`XChaCha20-Poly1305` + User-bound AAD + `suite_id`), bound to the initiating session with a 15-minute TTL. Returns `409 conflict` if TOTP is already enabled.
- `POST /api/v1/auth/mfa/totp/confirm` (session + CSRF + step-up required)
  Body: `{ "code": string }`
  Response `200 OK` (`Cache-Control: no-store`): `{ "totp_enabled": true, "recovery_codes": string[] }` (10 single-use codes shown once, stored only as domain-separated SHA-512 hashes; confirming TOTP step is recorded, all other sessions for the User are revoked atomically, and the confirming session's step-up is upgraded to `totp`).
  - Errors: `404 not_found` (no pending setup), `409 conflict` (already enabled, expired, or replaced/started in another session), `422 validation_error` (invalid 6-digit code).
- `POST /api/v1/auth/mfa/totp/disable` (session + CSRF required)
  Body: `{ "code": string }` (requires a valid current TOTP or recovery code directly)
  Response `200 OK`: `{ "totp_enabled": false }` (deletes TOTP secret and all recovery codes).
  - Errors: `403 forbidden` (invalid/replayed code — never `401`, so the session stays intact), `409 conflict` (blocked by `require_strong_auth` with no Passkeys, or concurrent TOTP swap), `429 rate_limited`.
- `POST /api/v1/auth/mfa/recovery-codes/regenerate` (session + CSRF required)
  Body: `{ "code": string }` (requires a valid current TOTP or recovery code directly)
  Response `200 OK` (`Cache-Control: no-store`): `{ "recovery_codes": string[] }` (replaces all existing recovery codes atomically).
  - Errors: `403 forbidden` (invalid/replayed code), `409 conflict` (not enabled or changed concurrently), `429 rate_limited`.
- `POST /api/v1/auth/mfa/policy` (session + CSRF + step-up required; strong local step-up required to turn off or when already protected)
  Body: `{ "require_strong_auth": boolean }`
  Response `200 OK`: `{ "require_strong_auth": boolean }` (enabling requires at least one Passkey or enabled TOTP and revokes other sessions; `422 validation_error` otherwise).
- `POST /api/v1/auth/step-up/totp` (session + CSRF required)
  Body: `{ "code": string }` (6-digit TOTP code only; replay-protected)
  Response `200 OK`: `{ "step_up_valid_until": number }`
  - Errors: `403 forbidden` (invalid/replayed code), `429 rate_limited`.
- **DTO, CLI & offline recovery updates:**
  - `GET /api/v1/auth/me` includes `"mfa": { "totp_enabled": boolean, "recovery_codes_remaining": number, "require_strong_auth": boolean }`.
  - `GET /api/v1/users`, admin `PATCH /api/v1/users/:id` and `POST /api/v1/users/:id/reset-mfa` (§10) include `"mfa_enabled": boolean`, `"totp_enabled": boolean`, and `"require_strong_auth": boolean` on each User.
  - `mast` CLI automatically handles `mfa_required: true` via `MAST_TOTP_CODE` (single command; configurable via `--totp-code-env`) or a no-echo `/dev/tty` prompt, and skips redundant password step-up after fresh login. Accounts whose only second factor is a Passkey use `mast login --browser` (see §15).
  - An admin can reset the second factors of another User with `POST /api/v1/users/:id/reset-mfa` (§10).
  - Offline break-glass recovery: `mast mfa disable --db <path> <username>` disables TOTP, removes recovery codes, clears `require_strong_auth`, and appends a tamper-evident `mfa.disabled_offline` audit event.
  - Audit events: `mfa.enrolled`, `mfa.verified`, `mfa.recovery_code_used`, `mfa.recovery_codes_regenerated`, `mfa.failed`, `mfa.lockout`, `mfa.policy_updated`, `mfa.disabled`, `mfa.disabled_offline`, `mfa.reset_by_admin`, and `auth.step_up` (`method: "totp"`). Secrets and codes are never logged.

---

## 15. CLI Login (`mast login`, `mast logout`, `mast whoami`)

`mast login --browser` gets a session by having a signed-in User approve it in the Web UI, so it works with Passkeys and OIDC SSO, and from a machine without a browser. The CLI keeps a random 256-bit PKCE `code_verifier` and sends only its SHA-256. Pending logins live in memory (at most 256) and a restart cancels them. Each ends 5 minutes after `start`; approving and collecting both have to happen by then, and nothing extends it. All five endpoints need `X-MAST-CSRF: 1` and accept bodies of at most 4 KiB (`422` otherwise).

- `POST /api/v1/auth/cli/start` (unauthenticated)
  Body: `{ "code_challenge": string, "label"?: string }` (unpadded base64url SHA-256 of the `code_verifier`; `label` names the computer, at most 64 printable characters)
  Response `200 OK` (`Cache-Control: no-store`): `{ "login_id": string, "user_code": "XXXX-XXXX", "authorize_url": string, "expires_in": 300, "poll_interval": 2 }`
  - `authorize_url` is `<public_base_url>/cli-login?id=<login_id>&code=<user_code>` and nothing more. If the public URL is a loopback address such as `http://127.0.0.1:8443`, the page is on `localhost` instead, because Passkeys do not work on numeric addresses. OIDC SSO uses `localhost` in that case too (§9).
  - Errors: `422 validation_error` (malformed challenge or label), `429 rate_limited` (20 per minute and client address, or 256 logins pending).
- `POST /api/v1/auth/cli/inspect` (session required)
  Body: `{ "login_id": string, "user_code": string }`
  Response `200 OK` (`Cache-Control: no-store`): `{ "status": "pending", "label": string | null, "expires_in": number, "user": { "id": string, "username": string, "role": "admin" | "member" }, "consent_token": string }`
  - Everything the approval page shows comes from here, never from its URL. `label` is whatever the CLI claimed; the page says so. `user` is the User who would approve.
  - `consent_token` ties a decision to this login, this User and this browser session. It survives a step-up, but not signing in again.
  - Errors: `404 not_found` (unknown or used login, or the code belongs to another one), `409 conflict` (already approved or denied), `410` with code `not_found` (expired), `429 rate_limited` (20 per minute and User).
- `POST /api/v1/auth/cli/approve` (session + step-up required)
  Body: `{ "login_id": string, "user_code": string, "consent_token": string }`
  Response `200 OK`: `{ "status": "approved" }`
  - If the User or session is not the one `consent_token` was issued to: `409 conflict` with `details.consent_changed: true`, before any step-up is asked for. Clients MUST then inspect again, show the result, and wait for a new confirmation.
  - Creates a new session for the approving User. It inherits the approving session's step-up time and method: approving neither extends a step-up nor makes it stronger. For the CLI to get a useful one, the step-up must be from the JIT approval window (60 seconds by default); otherwise `403 step_up_required`.
  - The session and its `cli_login_approved` Audit Event (label, session ID, step-up method) are written in one transaction, which reads the clock once it holds the write lock and then checks that the login has not expired, the User is enabled, the approving session is live, and its step-up is unchanged, fresh and of a kind the account still accepts. Enrolling TOTP meanwhile, for instance, yields `403 step_up_required`.
  - Other errors as for `inspect`.
- `POST /api/v1/auth/cli/deny` (session required)
  Body and errors as for `approve`, but no step-up is needed.
  Response `200 OK`: `{ "status": "denied" }`. Emits `cli_login_denied`. If that event cannot be written the answer is `500`; the login stays denied, and the request can be repeated, which records the original event and its actor whoever repeats it.
- `POST /api/v1/auth/cli/poll` (unauthenticated)
  Body: `{ "login_id": string, "code_verifier": string }` (32 bytes in unpadded base64url, 43 characters)
  Response `200 OK` (`Cache-Control: no-store`): `{ "status": "pending" }`, or once approved `{ "status": "approved", "user": { "id": string, "username": string, "role": "admin" | "member" }, "expires_at": number }` with `Set-Cookie: mast_session=...`, whose `Max-Age` ends at `expires_at`
  - The session is handed out once; the login is then forgotten. It lasts the normal session lifetime counted from the approval. Until it is collected it lasts only as long as the login, so one that nobody collects ends by itself.
  - One transaction checks that the session is live and its User enabled, and gives it its full lifetime. That uses the login up, even if the response is then lost. After a `5xx`, the session is still available to the next poll.
  - Errors: `422 validation_error` (malformed `code_verifier`), `401 unauthorized` (wrong `code_verifier`; the login is unaffected), `403 forbidden` (denied), `404 not_found` (unknown or already collected), `410` with code `not_found` (expired, or the session was revoked before pickup), `429 rate_limited` (240 per minute and client address; poll more slowly).
- Client addresses are those of the TCP connection, by /64 for IPv6. Forwarding headers are not trusted, so clients behind one reverse proxy share these limits. At most 4096 addresses are tracked at once; further ones get `429` until an older one expires.

**CLI behavior**
- `mast login` signs in with a password (and 2FA code) if `--username` or `MAST_USERNAME` is set, and otherwise, or with `--browser`, in a browser. If a username is given and another User approves, the new session is ended and the cached one stays. `mast whoami` shows the User, role, server and step-up. `mast logout` ends the session on the server and forgets it, even if the server does not answer.
- **Addresses.** The server URL must be `https://`. `http://` is accepted only for `localhost` and loopback addresses, and never carries a session whose cookie the server marked `Secure`: if the server's public URL is `https://`, use that. The approval page is opened automatically only if it is on the server that was named (`localhost` and loopback addresses count as the same host); an address that is not the approval page of this login is refused.
- **Session file.** Sessions are kept per server URL in `$XDG_STATE_HOME/mast/sessions.json` (default `~/.local/state/mast/sessions.json`; `MAST_SESSION_FILE` overrides the path), with mode `0600` in a `0700` directory. For reading and for writing, `mast` refuses a file or directory that is a symbolic link, belongs to someone else, or that others can access. No earlier part of the path may be a symbolic link either, except those root placed directly in `/`, or a directory in which anyone can replace entries.
- **Which session.** Remote commands use, in this order: the session in `MAST_SESSION_COOKIE`; the cached session for the URL; a login with `MAST_USERNAME` and `MAST_PASSWORD` that lasts for one command. `--fresh-login` goes straight to the last. `MAST_SESSION_COOKIE` needs `MAST_SESSION_URL`, the server it is for, and is an error for any other (a trailing slash makes no difference). If a username is given, a session of another User is never used. A selection that is set but blank or malformed is an error, never treated as absent.
- **Renewal.** A reused session is not logged out. If its step-up has expired, `mast` asks for the TOTP code or password (or takes it from the environment), or says which `mast login` to run. If the server no longer accepts it at the start of a command, `mast` forgets it and falls back to the username and password, if given. If it ends during a command, `mast` forgets it and stops without repeating anything.

---

## 16. Per-Rule Approval Modes, Unfold-to-Approve & Offline-Verifiable Passkey Approval Proofs (`X-MAST-Approval-Proof`)

### Approval Modes (`any` | `once` | `once_passkey`)
- Every `ask` `Policy Rule` carries `approval_mode: "any" | "once" | "once_passkey"` (default `"any"`). Supplying a non-`"any"` mode on an `allow` or `deny` rule, or an unrecognized mode string, fails closed with `422 validation_error`.
- CLI flags & manifests: `mast grant set --rule '<cap>=ask:once'` / `'<cap>=ask:once_passkey'` and `approval_mode: once | once_passkey` on `ask` rule entries in `mast apply` manifests.
- At `Approval Request` creation, MAST snapshots the matching rule's `approval_mode`. For pending requests, `GET /api/v1/approvals` and `GET /api/v1/approvals/:id` report the effective `approval_mode` (`max(snapshot_mode, current_rule_mode)`, and at least `"once"` when any `ask` rule covering the capability forbids broader scope). At decision time, MAST enforces `max(snapshot_mode, current_rule_mode)` (`once_passkey > once > any`) inside the `BEGIN IMMEDIATE` decision transaction (also verifying `grant_authorizes` — active Grant, enabled Service, enabled Agent, and active granter authority):
  - `any`: permits `approve_once`, `approve_lease`, `promote_allow`, and `deny` (unless another constrained `ask` rule covering the same capability has `once` or `once_passkey`, in which case capability-wide `approve_lease` and `promote_allow` are refused with `403 forbidden` and capability-wide `Lease`s never satisfy `once` / `once_passkey` rules).
  - `once`: permits `approve_once` and `deny` only (`approve_lease` and `promote_allow` return `403 forbidden`; the Web UI omits Lease, Promote, and mobile `More` controls).
  - `once_passkey`: permits `deny` and fresh per-request WebAuthn Passkey approval (`/passkey-approve/start` → `/passkey-approve/finish`) only. Completing `/passkey-approve/finish` authorizes only that single `Approval Request` and does not grant or extend a browser session step-up window. Suppresses `approve_once` quick-action tokens, refuses `quick-decide` approvals (`403 forbidden`), and refuses the 60-second session step-up window on `/decide` (`403 forbidden`).
- **Web UI Unfold-to-Approve Gate:** Whenever any portion of an `Approval Request`'s exact arguments (`call_args`) is folded in `ApprovalArgsView` (long strings, closed nested objects/arrays, paginated arrays, or multi-part text/JSON), all granting actions (`Approve Once`, `Approve with Passkey`, `Lease`, `Promote to Allow`) remain disabled with an inline status banner and an **Expand all** control (`>= 44px` mobile touch target), while **Deny** remains enabled at all times.

### Canonical `call_hash` Construction (`mast-call-v2`)
For an MCP call on a `Service` (`tools/call` with `capability = "<tool_name>"`, `resources/read` with `capability = "resource:<uri>"`, or `prompts/get` with `capability = "prompt:<name>"`), `call_hash` is the 128-character lowercase hexadecimal `SHA-512` digest of:
```text
"mast-call-v2\0" || utf8(agent_id) || "\0" || utf8(service_id) || "\0" || utf8(capability) || "\0" || utf8(canonical_call_args_json)
```
where `canonical_call_args_json` serializes the JSON arguments object (defaulting to `"{}"` when `arguments` is omitted on `tools/call` or `prompts/get`, and `{"uri":"<uri>"}` on `resources/read`, where `<uri>` is covered both in `capability` as `"resource:<uri>"` and as the single `uri` field in `call_args`) with:
- Object keys sorted lexicographically by **UTF-16 code units (RFC 8785 §3.2.3)** — NOT UTF-8 byte order (for example, `U+1F600` (`0xD83D 0xDE00`) sorts before `U+E000` (`0xE000`)), with no insignificant whitespace;
- Strings escaped per RFC 8259 (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, and lowercase `\u00xx` for other control characters `< U+0020`);
- Number tokens copied verbatim as parsed from the received JSON-RPC request body (preserving exact 64-bit integer digits and exact distinction between integer `0`, positive float `0.0`, and negative float `-0.0`, so `-0.0` serializes as `"-0.0"` rather than `"0"`).

### Deterministic WebAuthn Challenge (`mast.approval-proof.v1`)
`POST /api/v1/approvals/:id/passkey-approve/start` constructs the canonical challenge JSON object with keys in exact RFC 8785 (UTF-16 code-unit) sorted order and no whitespace:
```json
{"approval_id":"<ulid>","aud":"<upstream_origin>","call_hash":"<sha512_hex>","capability":"<capability>","domain":"mast.approval-proof.v1","expires_at":<unix_ms>,"v":1}
```
- `aud` is the `Service`'s `upstream_url` RFC 6454 ASCII origin (`scheme://host` or `scheme://host:non_default_port`, e.g. `https://dns-mcp.example.com` or `https://treasury.example.com:8444`), preventing cross-service or cross-host forwarding.
- `expires_at` is a short-lived Unix millisecond timestamp (`now_ms + 60_000`), shared by both the proof and its paired single-use `Lease`, bounding single-use execution and retry windows.
- The 32-byte WebAuthn challenge passed to `navigator.credentials.get` is `SHA-256(utf8(canonical_challenge_json))`, appearing as unpadded base64url in `clientDataJSON.challenge`.

### Ephemeral Lifecycle & `X-MAST-Approval-Proof` Wire Header
- Upon `POST /api/v1/approvals/:id/passkey-approve/finish`, MAST encrypts the verified proof envelope under the in-memory 256-bit host key (`XChaCha20-Poly1305`, `suite_id = "xchacha20poly1305-v1"`, AAD bound to `approval_id` + `call_hash`) in `approval_requests.approval_proof_enc`.
- When the Agent's held request (or immediate retry within `60s`) claims the single-use `Lease` inside `claim_lease_with_audit` (`BEGIN IMMEDIATE`), MAST verifies `approval_proof_enc` is present and unexpired under the post-lock clock (failing closed if missing or expired so a proof-required call never executes without `X-MAST-Approval-Proof`), and clears `approval_requests.approval_proof_enc = NULL` atomically in the same transaction (also clearing any unconsumed proof on Lease revocation, Panic Lock, Service endpoint edit, Agent disable, or once the single-use Lease expires). Proofs are never retained at rest.
- MAST attaches `X-MAST-Approval-Proof: <base64url_no_pad(utf8(envelope_json))>` on that single logical upstream MCP execution (`tools/call`, `resources/read`, or `prompts/get`; re-sent only if that single execution performs an internal 401 OAuth token-refresh retry or reconnects a stale pooled Bundle session), where `envelope_json` carries:
```ts
type ApprovalProofEnvelope = {
  v: 1;
  domain: "mast.approval-proof.v1";
  aud: string;
  approval_id: string;
  expires_at: number;
  capability: string;
  call_hash: string;          // 128-char lowercase hex SHA-512
  credential_id: string;      // unpadded base64url
  authenticator_data: string; // unpadded base64url raw WebAuthn authenticatorData bytes
  client_data_json: string;   // unpadded base64url raw WebAuthn clientDataJSON UTF-8 bytes
  signature: string;          // unpadded base64url signature over authenticatorData || SHA-256(clientDataJSON)
};
```

### Independent Offline Upstream Verification Algorithm
An upstream MCP server configured with trusted `(credential_id, rp_id, allowed_mast_origins, public_key_pem)` exported from `GET /api/v1/auth/me` (or `/account` → **Passkeys → Verification key**) verifies an incoming MCP request (`tools/call`, `resources/read`, or `prompts/get`) completely offline without contacting MAST:
1. Base64url-decode `X-MAST-Approval-Proof` and parse the JSON envelope. Reject unless `v === 1` and `domain === "mast.approval-proof.v1"`.
2. Check `aud === expected_upstream_origin`, `now_ms < expires_at`, and `capability` matches the invoked capability (`rpc.params.name` for `tools/call`, `"resource:" + rpc.params.uri` for `resources/read`, or `"prompt:" + rpc.params.name` for `prompts/get`).
3. Recompute `call_hash` from `(agent_id, service_id, capability, canonical_call_args_json)` using RFC 8785 UTF-16 code-unit key sorting (`"{}"` when `arguments` is omitted on `tools/call` or `prompts/get`, and `{"uri":"<rpc.params.uri>"}` for `resources/read`) and require exact match with `proof.call_hash`.
4. Rebuild the RFC 8785 canonical challenge JSON string `{"approval_id":...,"aud":...,"call_hash":...,"capability":...,"domain":"mast.approval-proof.v1","expires_at":...,"v":1}` and compute `expected_challenge = base64url_no_pad(SHA-256(utf8(canonical_challenge_json)))`.
5. Base64url-decode `client_data_json`, parse as UTF-8 JSON, and require `type === "webauthn.get"`, `crossOrigin !== true`, `origin` in `allowed_mast_origins`, and `challenge === expected_challenge`.
6. Base64url-decode `authenticator_data` (must be `>= 37` bytes), require `authenticator_data[0..32] === SHA-256(utf8(rp_id))`, require `(authenticator_data[32] & 0x01) !== 0` (`UP=1`), and require `(authenticator_data[32] & 0x04) !== 0` (`UV=1`).
7. Look up the registered SPKI PEM `public_key_pem` for `proof.credential_id` and verify `base64url_decode(signature)` over `authenticator_data || SHA-256(client_data_json_bytes)` (e.g., ECDSA P-256 SHA-256 ASN.1 DER for COSE `alg: -7`).
8. Record `proof.approval_id` in a bounded replay cache until `proof.expires_at` and reject any duplicate `approval_id`.

### Concrete Test Vectors

#### Test Vector 1 — Standard MCP Tool Call (`delete_dns_record`)
- **Passkey Verification Parameters (`/api/v1/auth/me`):**
  - `rp_id`: `mast.example.com`
  - Allowed MAST WebAuthn `origin`: `https://mast.example.com`
  - `credential_id`: `bWFzdC1kb2MtdmVjdG9yLWNyZWQtMDE`
  - `public_key_pem`:
    ```pem
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEI5mHlPTAf7Qbetm2JwLrUDctXhso
    H4hzdJ9qD+6noDLZ+wrTXMlJYiSRkpTXSYt4o/9tRqvDoxFrwp564VjgMw==
    -----END PUBLIC KEY-----
    ```
- **Exact Call Inputs:**
  - `agent_id`: `01J8Z4K7R0AGENT00000000001`
  - `service_id`: `01J8Z4K7R0SERVC00000000001`
  - `approval_id`: `01J8Z4K7R0APPRV00000000001`
  - `aud`: `https://dns-mcp.example.com`
  - `expires_at`: `1767225660000`
  - `capability`: `delete_dns_record`
  - `canonical_call_args_json`: `{"dry_run":false,"record_id":42,"zone":"example.com"}`
- **Derived Digests & Challenge:**
  - `call_hash`: `a6b37ea4e055d8a75b249f06faee05749b60d1a39353f001a2576b8c31908a703cbe286b9f084e96e5d8828ef4b11b26e2cb2faa0299c87e158fe1e1b73cd8d6`
  - Canonical challenge JSON:
    `{"approval_id":"01J8Z4K7R0APPRV00000000001","aud":"https://dns-mcp.example.com","call_hash":"a6b37ea4e055d8a75b249f06faee05749b60d1a39353f001a2576b8c31908a703cbe286b9f084e96e5d8828ef4b11b26e2cb2faa0299c87e158fe1e1b73cd8d6","capability":"delete_dns_record","domain":"mast.approval-proof.v1","expires_at":1767225660000,"v":1}`
  - WebAuthn `challenge` (base64url `SHA-256`): `GPbogvaSSOYDLG4M5SJOYmJTVfuuLXK4f9Jn9SxVa_g`
- **`X-MAST-Approval-Proof` Header Value** *(wrapped across lines for readability; concatenate without whitespace)*:
  ```text
  eyJhcHByb3ZhbF9pZCI6IjAxSjhaNEs3UjBBUFBSVjAwMDAwMDAwMDAxIiwiYXVkIjoiaHR0cHM6
  Ly9kbnMtbWNwLmV4YW1wbGUuY29tIiwiYXV0aGVudGljYXRvcl9kYXRhIjoiUHBlWHRwLU55STJz
  V3hFTmhEOGF3QS1KM3NKYlBEVlczeVZlVWEzMVh1Y0ZBQUFBQnciLCJjYWxsX2hhc2giOiJhNmIz
  N2VhNGUwNTVkOGE3NWIyNDlmMDZmYWVlMDU3NDliNjBkMWEzOTM1M2YwMDFhMjU3NmI4YzMxOTA4
  YTcwM2NiZTI4NmI5ZjA4NGU5NmU1ZDg4MjhlZjRiMTFiMjZlMmNiMmZhYTAyOTljODdlMTU4ZmUx
  ZTFiNzNjZDhkNiIsImNhcGFiaWxpdHkiOiJkZWxldGVfZG5zX3JlY29yZCIsImNsaWVudF9kYXRh
  X2pzb24iOiJleUowZVhCbElqb2lkMlZpWVhWMGFHNHVaMlYwSWl3aVkyaGhiR3hsYm1kbElqb2lS
  MUJpYjJkMllWTlRUMWxFVEVjMFRUVlRTazlaYlVwVVZtWjFkVXhZU3pSbU9VcHVPVk40Vm1GZlp5
  SXNJbTl5YVdkcGJpSTZJbWgwZEhCek9pOHZiV0Z6ZEM1bGVHRnRjR3hsTG1OdmJTSXNJbU55YjNO
  elQzSnBaMmx1SWpwbVlXeHpaWDAiLCJjcmVkZW50aWFsX2lkIjoiYldGemRDMWtiMk10ZG1WamRH
  OXlMV055WldRdE1ERSIsImRvbWFpbiI6Im1hc3QuYXBwcm92YWwtcHJvb2YudjEiLCJleHBpcmVz
  X2F0IjoxNzY3MjI1NjYwMDAwLCJzaWduYXR1cmUiOiJNRVVDSVFESTVCZXAwYlpHUzdfbnhicU9r
  cUVlazlLTW9fT01Ub25vNjNfak1fV1QzZ0lnQVkwOTd6MmRhTTBWRHloOElyOFh1UWR2bmptZlk5
  aHZ4VktHUENYRHdBcyIsInYiOjF9
  ```

#### Test Vector 2 — Nested Arguments, `-0.0` Preservation & Non-Default Port Origin (`wire_transfer`)
- **Passkey Verification Parameters (`/api/v1/auth/me`):**
  - `rp_id`: `localhost`
  - Allowed MAST WebAuthn `origin`: `http://localhost:8443`
  - `credential_id`: `bWFzdC1kb2MtdmVjdG9yLWNyZWQtMDI`
  - `public_key_pem`:
    ```pem
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE9sVUHAQfGpFZ0wUR3La6wy/P+fIY
    e55v2KF5+jpzD8ZEk1uV0APaS/zoA+oNgx4qteFm2TZqIgQDBosoeU5KGQ==
    -----END PUBLIC KEY-----
    ```
- **Exact Call Inputs:**
  - `agent_id`: `01J8Z4K7R0AGENT00000000002`
  - `service_id`: `01J8Z4K7R0SERVC00000000002`
  - `approval_id`: `01J8Z4K7R0APPRV00000000002`
  - `aud`: `https://treasury.example.com:8444`
  - `expires_at`: `1767225720000`
  - `capability`: `wire_transfer`
  - `canonical_call_args_json`: `{"amount_cents":250000,"currency":"USD","memo":"Q1 invoice #104","recipients":[{"account":"acct_99","share":-0.0}]}`
- **Derived Digests & Challenge:**
  - `call_hash`: `f91c55b14f9bbaa4b70496e11aa17e28b969d41d644d6a055c834f465c3e278db5bc489dd3692a73e7da336dcb71b0ba254a0f6904c3cccbec72eee517335aa3`
  - Canonical challenge JSON:
    `{"approval_id":"01J8Z4K7R0APPRV00000000002","aud":"https://treasury.example.com:8444","call_hash":"f91c55b14f9bbaa4b70496e11aa17e28b969d41d644d6a055c834f465c3e278db5bc489dd3692a73e7da336dcb71b0ba254a0f6904c3cccbec72eee517335aa3","capability":"wire_transfer","domain":"mast.approval-proof.v1","expires_at":1767225720000,"v":1}`
  - WebAuthn `challenge` (base64url `SHA-256`): `iUHMps8o4oAt7oUs4G0u7QEBSNkLuOO1_eV_Gwz6Z68`
- **`X-MAST-Approval-Proof` Header Value** *(wrapped across lines for readability; concatenate without whitespace)*:
  ```text
  eyJhcHByb3ZhbF9pZCI6IjAxSjhaNEs3UjBBUFBSVjAwMDAwMDAwMDAyIiwiYXVkIjoiaHR0cHM6
  Ly90cmVhc3VyeS5leGFtcGxlLmNvbTo4NDQ0IiwiYXV0aGVudGljYXRvcl9kYXRhIjoiU1pZTjVZ
  Z09qR2gwTkJjUFpIWmdXNF9rcnJtaWhqTEhtVnp6dW9NZGwyTUZBQUFBQVEiLCJjYWxsX2hhc2gi
  OiJmOTFjNTViMTRmOWJiYWE0YjcwNDk2ZTExYWExN2UyOGI5NjlkNDFkNjQ0ZDZhMDU1YzgzNGY0
  NjVjM2UyNzhkYjViYzQ4OWRkMzY5MmE3M2U3ZGEzMzZkY2I3MWIwYmEyNTRhMGY2OTA0YzNjY2Ni
  ZWM3MmVlZTUxNzMzNWFhMyIsImNhcGFiaWxpdHkiOiJ3aXJlX3RyYW5zZmVyIiwiY2xpZW50X2Rh
  dGFfanNvbiI6ImV5SjBlWEJsSWpvaWQyVmlZWFYwYUc0dVoyVjBJaXdpWTJoaGJHeGxibWRsSWpv
  aWFWVklUWEJ6T0c4MGIwRjBOMjlWY3pSSE1IVTNVVVZDVTA1clRIVlBUekZmWlZaZlIzZDZObG8y
  T0NJc0ltOXlhV2RwYmlJNkltaDBkSEE2THk5c2IyTmhiR2h2YzNRNk9EUTBNeUlzSW1OeWIzTnpU
  M0pwWjJsdUlqcG1ZV3h6WlgwIiwiY3JlZGVudGlhbF9pZCI6ImJXRnpkQzFrYjJNdGRtVmpkRzl5
  TFdOeVpXUXRNREkiLCJkb21haW4iOiJtYXN0LmFwcHJvdmFsLXByb29mLnYxIiwiZXhwaXJlc19h
  dCI6MTc2NzIyNTcyMDAwMCwic2lnbmF0dXJlIjoiTUVVQ0lERE9qd2J2M2d5akp3NGJFQWhtSml2
  d29EMldFbnk5UE1XVTFQdmJ4Y1RlQWlFQWdGVWpwU2lQbTNTQ2VsNEhuM0RCX2MtNU5VOEZPdDBR
  TG9XdUM2VVFfb2ciLCJ2IjoxfQ
  ```
