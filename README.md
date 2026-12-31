# MAST — Managed Access, Secrets, and Trust

A self-hosted **1Password / Bitwarden for AI agents** and central **MCP OAuth 2.1 gateway**, built in **Rust** (single binary with encrypted SQLite vault, post-quantum-agile cryptography, fail-closed policy engine, Streamable HTTP & legacy SSE MCP gateway, and hybrid JIT approvals) and **TypeScript** (embedded React + Vite + Tailwind mobile-first PWA).

*(Working name — easy to rename before publishing.)*

## Vision
- **Capability brokering over raw secrets:** Agents never hold long-lived API keys, OAuth refresh tokens, passwords, or SSH keys. MAST holds Credentials in an encrypted Vault and brokers MCP calls, HTTP API requests (dual-mode reverse proxy + optional HTTPS CONNECT MITM proxy with RFC 3986 canonicalization and SSRF egress guard), short-lived OpenSSH user certificates (Ed25519 CA), and opt-in break-glass generic logins.
- **Post-quantum-ready cryptography:** 256-bit `XChaCha20-Poly1305` envelope encryption with AAD binding, `Argon2id` KEKs, per-Vault lock policies (`auto_unlock` vs `ram_locked` + Panic Lock), hybrid `ML-KEM-768 + X25519` offline Recovery Kits, `SHA-512` hash-chained Audit Events, opaque 256-bit Agent tokens, and `rustls` + `aws-lc-rs` (`X25519MLKEM768`).
- **Central MCP OAuth 2.1 gateway & Inbound OAuth 2.1 AS:** Authenticate each remote MCP once (RFC 9728 / RFC 8414 / RFC 7591 DCR + PKCE + RFC 9207 `iss`, singleflight refresh rotation, multi-account isolation, and static-key MCPs), expose `/mcp/<vault>/<service>` and curated `/mcp/bundles/<slug>` endpoints with deterministic 3-state (`allow` / `ask` / `deny`) tool policies, and optionally let OAuth-only MCP clients authenticate to MAST via DCR + PKCE (`/.well-known/oauth-authorization-server`).
- **Just-in-time (JIT) one-off human approvals:** High-privilege requests pause briefly for instant 1-turn approval before falling back to a durable pending ticket, dispatching fire-and-forget deep-link alerts (`ntfy`, Matrix, Slack, HMAC-SHA-512 webhooks) to MAST's Passkey step-up PWA—including one-step **Unlock & Approve** for RAM-locked Vaults.
- **Multi-user, OIDC SSO, delegated sharing & `@mast/sdk`:** Admin-issued single-use invites, optional external OIDC SSO (`--oidc-config`), strictly opt-in cross-user Grants & JIT approvals (silent `404` when ungranted), curated MCP Bundles, and a zero-dependency TypeScript SDK (`web/packages/sdk`)—all backed by a tamper-resistant `SHA-512` allow + refusal audit chain.

## Quickstart & Live Demo

Prerequisites: Rust toolchain (`cargo`), Node.js + `pnpm`.

```sh
# 1. Build the embedded TypeScript Web UI
pnpm --dir web install --frozen-lockfile
pnpm --dir web build

# 2. Run the full automated end-to-end demo smoke test (OAuth 2.1 DCR, Vault locking,
#    PQ Recovery Kit, MCP allow/deny/ask JIT + ntfy alerts, Panic Lock, audit verify)
./scripts/demo.sh --smoke

# 3. Or launch the interactive live demo (MAST UI + mock OAuth 2.1 MCP + mock ntfy)
./scripts/demo.sh
```

In interactive mode, open **`http://localhost:8443`** (using `localhost` enables browser WebAuthn Passkeys).

### CLI Overview
```sh
# Bootstrap an admin user and default personal Vault
MAST_ADMIN_PASSWORD=... cargo run -p mast -- init --username admin --display-name "Admin" --password-env MAST_ADMIN_PASSWORD

# Serve MAST (embedded UI + API + MCP gateway + optional CONNECT MITM proxy)
cargo run -p mast -- serve --bind 127.0.0.1:8443 --public-url http://localhost:8443 --proxy-bind 127.0.0.1:8446 --ca-dir ./ca

# Verify the live SHA-512 chain from genesis or the latest archive checkpoint
cargo run -p mast -- audit verify --db ./mast.db

# Sign in once, then manage the running instance without repeating the password or 2FA code
export MAST_URL=http://localhost:8443
cargo run -p mast -- login --browser   # approve with a Passkey, password or SSO, on any device
cargo run -p mast -- whoami
cargo run -p mast -- vault list
cargo run -p mast -- logout
```
`mast login --username <name>` signs in on the terminal instead. The session is kept in `~/.local/state/mast/sessions.json`, readable only by you. Scripts can skip it and set `MAST_USERNAME` and `MAST_PASSWORD`, or pass a session in `MAST_SESSION_COOKIE` along with its server in `MAST_SESSION_URL`. Servers on other machines must be reached over `https://`.

### Archiving Audit Events

Stop MAST before archiving. Choose a new output file on a filesystem that supports hard links.
The command verifies and saves the oldest contiguous prefix, keeps at least the live head, and records
a checkpoint and a new `audit.archived` Audit Event in the same transaction as pruning.

```sh
mast audit archive --db ./mast.db --out audit.jsonl --older-than-days 90 --vacuum
mast audit verify --db ./mast.db

# Use archive_sha256_hex and to_seq from a trusted copy of the archive summary
mast audit verify-archive audit.jsonl --expected-sha256 "$SHA256" --expected-end-seq "$END_SEQ"
```

Use `--before-seq N` instead of the age cutoff to archive through at most `N-1`.
If no rows qualify, no file is created. Optional `--vacuum` reclaims space after commit.
Protect the JSONL files and keep the summaries and live heads separately.

`mast audit verify` checks the live chain against the latest `audit_checkpoints` row and its matching
Audit Event. Verify each archived file separately. An unsigned checkpoint helps detect an altered
boundary, but a writer who can rewrite both the database and the chain can recompute the hashes.
Checking the saved SHA-256 also catches a file cut short at a complete line.

### Shared / Team Vaults
Vaults can be shared with other Users as `owner`, `editor`, or `member` (ADR-0006). Every User gets a hybrid `ML-KEM-768 + X25519` keypair sealed under their account password, so a `ram_locked` Team Vault is wrapped once per member: each member unlocks (or **Unlock & Approve**s) with **their own password**, and no vault password is ever shared. Owners manage members under **Vault → Members**; after removing someone, `POST /api/v1/vaults/:id/rotate-key` re-encrypts every Credential under a fresh Vault Key and re-wraps it for the remaining members.

### Deployment
```sh
# Container (Podman or Docker): multi-stage build, non-root uid 1000, state in /data
podman build -t localhost/mast:latest -f Containerfile .
podman run -d --name mast -p 127.0.0.1:8443:8443 -v mast-data:/data localhost/mast:latest

# Compose (same image; commented knobs for MAST_PUBLIC_URL, --proxy-bind, --oidc-config)
docker compose up -d --build
```
- **Rootless Podman Quadlet:** [`deploy/quadlet/mast.container`](deploy/quadlet/mast.container) · **native systemd:** [`deploy/systemd/mast.service`](deploy/systemd/mast.service).
- **Persistent MITM Root CA:** with `--proxy-bind`, the CONNECT proxy's Root CA is loaded from (or created in) `--ca-dir` (`MAST_CA_DIR`, default `<db dir>/ca`: `mast-proxy-ca.crt` + `0600` `mast-proxy-ca.key`), so clients only trust it once. Back it up with the database and host key.
- Expose MAST through a TLS-terminating reverse proxy and set `--public-url` to the HTTPS origin (Passkeys require a DNS name).

## Documentation
- **[`GLOSSARY.md`](GLOSSARY.md)** — Canonical domain vocabulary.
- **[`docs/architecture.md`](docs/architecture.md)** — Architecture specification, post-quantum cryptographic posture, SQLite schema, MCP/JIT protocols, and Slice 1–4 cutline.
- **[`docs/api-contract.md`](docs/api-contract.md)** — HTTP JSON + WebAuthn API contract shared by `mast-server` and `web/apps/ui`.
- **[`docs/adr/`](docs/adr/)** — Architecture Decision Records (`0001`–`0006`).
- **[`AGENTS.md`](AGENTS.md)** — Contributor & agent engineering standards.
