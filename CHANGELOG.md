# Changelog

All notable changes to MAST are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.1] - 2027-01-01

Hardening release: setup token, atomic audited writes, release provenance, and mobile approval fixes. No SQLite schema migrations.

### Upgrade notes
- **In-flight OAuth consent pages:** Inbound OAuth 2.1 consent tokens now use an HKDF-SHA512 subkey instead of the host key directly; reopen any consent page started on `v1.0.0` before upgrading.
- **Strict `PATCH` bodies:** All eight `PATCH` endpoints now reject unknown fields, non-object bodies, and explicit `null` on non-nullable fields with `422 validation_error`.
- **CLI logs & demo subcommand:** CLI `tracing` logs now go to `stderr` instead of `stdout`, and release binaries and container images no longer include `mast demo-upstream`.

### Added
- **Optional first-run setup token (`--require-setup-token`, `MAST_REQUIRE_SETUP_TOKEN`, `MAST_SETUP_TOKEN`):** Protects `POST /api/v1/auth/setup` with a one-time token (generated and printed to `stderr` when `MAST_SETUP_TOKEN` is unset), rate-limited to `429` after 20 attempts per minute shared across all clients, with a masked Setup UI field.
- **Health checks (`mast health`):** Adds `mast health` (including `--json`, printing origin URLs without path prefixes) and wires `HEALTHCHECK` into `Containerfile`, `docker-compose.yml`, and `deploy/quadlet/mast.container`.
- **HTTP proxy audit metadata:** `http.proxy_call` and `http.proxy_passthrough` Audit Events record `method` and scrubbed `path` (Credential values and URL authority/userinfo are redacted, and the path is withheld when a refused request could not be checked for Credentials).
- **Release provenance & notices:** Release workflow pins all GitHub Actions by commit SHA and base images by multi-arch digest, generates `THIRD_PARTY_NOTICES.txt` via `cargo-about`, and signs SLSA build provenance attestations for release tarballs and container images.
- **Dev UI harness:** Adds dev-only `mast serve --ui-dir` (failing at startup if `index.html` is unreadable) and a Playwright UI audit harness (`pnpm --dir web ui-audit`).

### Changed
- **Atomic writes with Audit Events & in-transaction authority checks:** State mutations across `mast-store`, `mast-server`, `mast-jit`, and `mast-mcp` commit together with their `SHA-512` Audit Events inside `BEGIN IMMEDIATE` transactions, rechecking current enabled User, Admin role, Vault Membership, Grant, Agent, Service, and verified OIDC email state under the write lock before committing.
- **Inbound OAuth consent HMAC subkey separation:** Derives the inbound OAuth 2.1 consent HMAC key via HKDF-SHA512 instead of reusing the host key directly.
- **Strict `PATCH` JSON validation:** All eight `PATCH` endpoints require a JSON object, reject unknown fields and explicit `null` on non-nullable fields with `422 validation_error` without modifying state or writing Audit Events, and count Agent and Service string lengths by Unicode scalar values.
- **Approval Request deny without step-up:** `POST /api/v1/approvals/:id/decide` no longer requires a fresh step-up for `decision: "deny"`, while preserving session, CSRF, Vault Membership, and Audit Event checks and keeping step-up required for `approve_once`, `approve_lease`, and `promote_allow`.
- **Mobile PWA Approvals & navigation:**
  - Focused mobile `/approve/:id` detail sheet and single-row `Deny · More · Approve Once` decision bar (with an upward `More` menu for `Lease 15m`, `Lease 1h`, and `Promote to Allow…`) on both `/approve/:id` and the Inbox.
  - Mobile header reduced to `MAST` and `Panic Lock`, with a grouped `More` sheet (`History`, `Notification Channels`, `Access`, `Credentials & Log`, `Account & Security`, and `Log out`), plus an explicit `Log out` control on `/account`.
  - Clicking an Approval Request title in the Inbox opens `/approve/:id`; dialogs track `visualViewport` to stay visible above mobile soft keyboards.
- **Release binary & container hardening:** Gates `demo-upstream` behind a default Cargo feature excluded from release builds (`--no-default-features`), switches the container `USER` directive from `mast:mast` to numeric `1000:1000`, enables `[profile.release]` thin LTO and stripping, and routes CLI `tracing` logs to `stderr`.

### Fixed
- **`CONNECT` proxy token last-used time:** Authenticating to the `CONNECT` proxy now updates the Agent token's `last_used_at`. Tokens used only through the proxy previously stayed at `null`.
- **Disabled MCP Service status parity:** `/mcp` returns `403 service_disabled` when an Agent has an active Grant on a disabled Service while preserving `403 forbidden` / `404 not_found` anti-enumeration responses without an active Grant.
- **Notification Channel egress recheck:** Private/loopback egress overrides on Notification Channels recheck at delivery time that the User who owns the channel still holds the Admin role.
- **Recovery code atomicity:** Spending a recovery code for login, regeneration, or two-factor disable commits atomically with its target operation so a failed write cannot burn the User's last code.
- **Web UI correctness & mobile accessibility:**
  - `Approve Once` receipts now show the single-use confirmation instead of `"Approved with timed Lease"`.
  - Failed or offline `Log out` now keeps the User on the current page with a focused, retryable inline error instead of silently navigating away.
  - `Restore Grant` now keeps its dialog open for retry on transient errors (`5xx` / network failures).
  - Mobile Inbox decision buttons no longer paint above the bottom navigation bar (`z-index`), `Tabs` no longer show vertical scrollbars, long locked-Vault slugs wrap without horizontal overflow, and Login and Approvals controls meet the `44px` touch-target minimum below `768px`.

## [1.0.0] - 2026-12-31

First stable self-hosted release of **MAST — Managed Access, Secrets, and Trust**.

### Added

#### Vaults, Cryptography & Recovery
- Single-binary Rust server (`mast`) with embedded TypeScript React PWA (`web/apps/ui`) and SQLite (`WAL` + `STRICT`) storage.
- Versioned `suite_id` `XChaCha20-Poly1305` envelope encryption with AAD binding, `Argon2id` KEK derivation, and `ZeroizeOnDrop` memory handling.
- Per-Vault lock policies (`auto_unlock` host-sealed vs `ram_locked` master-password/PQ-wrapped with idle auto-lock) plus one-click **Panic Lock**.
- Hybrid post-quantum `ML-KEM-768 + X25519` offline Recovery Kits (`export` in Web UI, `mast recovery export`, and `mast recovery restore` offline restore).
- Shared / Team Vaults with `owner` / `editor` / `member` roles, per-User PQ keypairs (no shared vault passwords), and atomic Vault Key rotation (`POST /api/v1/vaults/:id/rotate-key`).

#### Capability Brokers & MCP Gateway
- Central **MCP OAuth 2.1 Gateway** (Streamable HTTP + legacy SSE) supporting RFC 9728 / RFC 8414 discovery, RFC 7591 DCR + PKCE + RFC 9207 `iss` validation, Client ID Metadata Documents (CIMD), static OAuth clients, static Bearer/header auth, singleflight refresh token rotation, and tool catalog sync with diff auditing.
- **Inbound OAuth 2.1 Authorization Server** (`/.well-known/oauth-authorization-server`, `/oauth2/register`, `/oauth2/authorize`, `/oauth2/token`) allowing OAuth-only MCP clients to authenticate directly to MAST via DCR/CIMD + PKCE with an Agent consent screen.
- **Curated MCP Bundles** (`/mcp/bundles/<slug>` and `/mcp/u/<username>/bundles/<slug>`) aggregating filtered `tools/list` and dispatching `tools/call` across granted Services with `<tool_prefix>__<tool>` namespacing.
- **Outbound HTTP Proxy** in two modes: reverse proxy (`/proxy/<vault>/<service>/*path`) and optional explicit HTTPS CONNECT MITM proxy (`--proxy-bind` with persistent Root CA), featuring RFC 3986 path canonicalization, SSRF private/loopback egress blocklist + Admin CIDR allowlists, header/cookie/placeholder injection, and streaming secret-echo scrubbing.
- **Ed25519 OpenSSH Certificate Authority** (`ssh_target`) issuing short-lived (60–900s) signed OpenSSH user certificates bound to Policy Rules and argument constraints.
- **Generic Login Vault Items** (`generic_secret`) with strictly opt-in break-glass checkout gated by Policy Rules and JIT approvals.

#### Policy Engine, JIT Approvals & Notifications
- Deterministic 3-state (`allow` / `ask` / `deny`) Policy Rules with glob matching, argument constraints, Grant Presets (`read_only`, `read_ask`, `ask_all`), dry-run policy preview, and revision-guarded atomic saves (`expected_service_revision`, `expected_grant_revision`).
- Hybrid wait-then-ticket **Just-in-Time (JIT) Approvals** bound to the exact canonical `SHA-512` call hash, with encrypted exact-argument inspection, hidden/bidi character warnings, single-use & TTL Leases, deny cooldowns, pending-approval rate limits, live SSE queue updates, and one-step **Unlock & Approve** for locked Vaults.
- Pluggable fire-and-forget **Notification Channels** (`ntfy`, Matrix, Slack, HMAC-SHA-512 webhooks) with full create/edit/test/delete management (`PATCH /api/v1/notifications/channels/:id`), secret-preserving updates, Admin-only private egress overrides, and opt-in `ntfy` one-tap `Approve Once` / `Deny` quick actions.

#### Auth, Multi-User, Audit & Tooling
- WebAuthn **Passkeys** (passwordless login, 2FA second factor, and step-up), TOTP 2FA + single-use recovery codes, optional **OIDC SSO** (`--oidc-config`), and browser-approved CLI sessions (`mast login --browser`).
- Admin user management (`PATCH /api/v1/users/:id`, MFA reset, single-use invite links, opt-in cross-user Grants).
- Tamper-evident `SHA-512` hash-chained **Audit Log** with indexed filtering, live chain verification, and checkpointed offline JSONL archival (`mast audit archive` / `mast audit verify-archive`).
- Zero-dependency TypeScript SDK (`web/packages/sdk`) covering both Agent-plane and Management APIs.
- Multi-arch container image (`Containerfile`), Docker Compose, rootless Podman Quadlet, native systemd unit, and automated GitHub Releases (`linux/amd64`, `linux/arm64`, `darwin/arm64`).
