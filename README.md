# MAST — MCP, Access & Secrets Trust

A self-hosted **1Password / Bitwarden for AI agents** and central **MCP OAuth 2.1 gateway**, built in **Rust** (core broker, encrypted vault, fail-closed policy engine, HTTP/MCP proxy) and **TypeScript** (web UI, mobile-friendly JIT approval cards, CLI/SDK).

*(Working name — easy to rename before publishing.)*

## Vision
- **Capability brokering over raw secrets:** Agents never hold long-lived API keys, OAuth refresh tokens, passwords, or SSH keys. MAST holds credentials in an encrypted vault and executes or brokers scoped operations on the agent's behalf.
- **Central MCP OAuth 2.1 gateway:** Authenticate each remote MCP once (supporting RFC 9728 / RFC 7591 DCR, multi-account isolation, and static-key MCPs) and expose clean per-service endpoints with per-tool allow/deny policies across all harnesses.
- **Just-in-time (JIT) one-off human approvals:** Unsupported or high-privilege requests pause in a structured pending-approval state so an owner can approve a single scoped action (or short-TTL lease) from their phone/desktop without ever handing over the underlying credential.
- **Multi-user & delegated sharing (long term):** Principals (`users` + `agents`), ownership, and cross-user one-off requests (e.g., *"Alice's agent wants to search Ryan's email for X — Approve once"*), backed by a tamper-resistant allow + refusal audit log.

## Documentation
- **[`GLOSSARY.md`](GLOSSARY.md)** — Canonical domain vocabulary.
- **[`docs/architecture.md`](docs/architecture.md)** — Locked-in architecture specification, post-quantum cryptographic posture, SQLite schema blueprint, MCP/JIT protocols, and Slice 1–4 cutline.
- **[`docs/adr/`](docs/adr/)** — Architecture Decision Records (`0001`–`0005`).
- **[`docs/seed-brief.md`](docs/seed-brief.md)** — Original pre-design brief and `/grill-me` input.
