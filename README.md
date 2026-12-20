# MAST — MCP, Access & Secrets Trust

A self-hosted **1Password / Bitwarden for AI agents** and central **MCP OAuth 2.1 gateway**, built in **Rust** (single binary with encrypted SQLite vault, post-quantum-agile cryptography, fail-closed policy engine, Streamable HTTP & legacy SSE MCP gateway, and hybrid JIT approvals) and **TypeScript** (embedded React + Vite + Tailwind mobile-first PWA).

*(Working name — easy to rename before publishing.)*

## Vision
- **Capability brokering over raw secrets:** Agents never hold long-lived API keys, OAuth refresh tokens, passwords, or SSH keys. MAST holds Credentials in an encrypted Vault and executes or brokers scoped operations on the Agent's behalf.
- **Post-quantum-ready cryptography:** 256-bit `XChaCha20-Poly1305` envelope encryption with AAD binding, `Argon2id` KEKs, per-Vault lock policies (`auto_unlock` vs `ram_locked` + Panic Lock), hybrid `ML-KEM-768 + X25519` offline Recovery Kits, `SHA-512` hash-chained Audit Events, opaque 256-bit Agent tokens, and `rustls` + `aws-lc-rs` (`X25519MLKEM768`).
- **Central MCP OAuth 2.1 gateway:** Authenticate each remote MCP once (RFC 9728 / RFC 8414 / RFC 7591 DCR + PKCE + RFC 9207 `iss`, singleflight refresh rotation, multi-account isolation, and static-key MCPs) and expose clean `/mcp/<vault>/<service>` endpoints with deterministic 3-state (`allow` / `ask` / `deny`) tool policies.
- **Just-in-time (JIT) one-off human approvals:** High-privilege requests pause briefly for instant 1-turn approval before falling back to a durable pending ticket, dispatching fire-and-forget deep-link alerts (`ntfy`, Matrix, Slack, HMAC-SHA-512 webhooks) to MAST's Passkey step-up PWA—including one-step **Unlock & Approve** for RAM-locked Vaults.
- **Multi-user & delegated sharing (Slice 4):** Principals (`Users` + `Agents`), ownership, and strictly opt-in cross-user one-off requests (e.g., *"Alice's agent wants to search Bob's email for X — Approve once"*), backed by a tamper-resistant `SHA-512` allow + refusal audit chain.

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

# Serve MAST (embedded UI + API + MCP gateway)
cargo run -p mast -- serve --bind 127.0.0.1:8443 --public-url http://localhost:8443

# Verify the entire SQLite SHA-512 audit hash chain offline
cargo run -p mast -- audit verify --db ./mast.db
```

## Documentation
- **[`GLOSSARY.md`](GLOSSARY.md)** — Canonical domain vocabulary.
- **[`docs/architecture.md`](docs/architecture.md)** — Architecture specification, post-quantum cryptographic posture, SQLite schema, MCP/JIT protocols, and Slice 1–4 cutline.
- **[`docs/api-contract.md`](docs/api-contract.md)** — HTTP JSON + WebAuthn API contract shared by `mast-server` and `web/apps/ui`.
- **[`docs/adr/`](docs/adr/)** — Architecture Decision Records (`0001`–`0005`).
- **[`AGENTS.md`](AGENTS.md)** — Contributor & agent engineering standards.
