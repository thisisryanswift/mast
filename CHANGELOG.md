# Changelog

All notable changes to MAST are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
