# MAST Agent & Contributor Instructions

MAST (Managed Access, Secrets, and Trust) is a self-hosted capability broker, encrypted secret vault, and central MCP OAuth 2.1 gateway built in Rust (`crates/`) and TypeScript (`web/`).

## Authoritative Design Docs
- [`GLOSSARY.md`](GLOSSARY.md) — Use these exact domain terms everywhere (`User`, `Agent`, `Vault`, `Service`, `Credential`, `Grant`, `Policy Rule`, `Approval Request`, `Lease`, `Bundle`, `Audit Event`, `Vault Lock Policy`, `Panic Lock`, `Recovery Kit`).
- [`docs/architecture.md`](docs/architecture.md) — System design, PQ crypto posture, SQLite schema, MCP & JIT protocols.
- [`docs/api-contract.md`](docs/api-contract.md) — Authoritative HTTP JSON + WebAuthn API contract shared by `mast-server` and `web/apps/ui`.
- [`docs/adr/`](docs/adr/) — Architecture Decision Records (`0001`–`0006`).
- [`DESIGN.md`](DESIGN.md) — Read when building or polishing UI in `web/apps/ui` (Admiralty Ledger palette, layout geometry, a11y, dialog error discipline).
- [`CODING_STANDARDS.md`](CODING_STANDARDS.md) — Read during code review (anti-sprawl blocking bar, server-vs-UI trust boundary, security/atomicity review checklist, SDK compatibility).
- [`scripts/verify.sh`](scripts/verify.sh) — Run `./scripts/verify.sh` (or `--fast`) for the full web, Rust, and static guardrail verification matrix.

## Non-Negotiable Engineering & Security Rules
1. **Fail-closed everywhere:** Missing, invalid, revoked, expired, or ungranted credentials MUST reject (`401`/`403`/`404`). Never pass through downstream `Authorization` headers to upstreams. Never fall back to a default user, vault, or allow policy.
2. **Never expose raw secrets:** Credentials stay encrypted at rest and zeroized in memory (`ZeroizeOnDrop`, redacted `Debug`). Never log, return, or serialize secret values in errors, audit events, or UI DTOs.
3. **Post-quantum crypto-agility:** Every encrypted envelope, wrapped Vault Key, and Recovery Kit MUST carry a versioned `suite_id`. Use 256-bit symmetric keys (`XChaCha20-Poly1305` + AAD binding), `Argon2id`, `SHA-512` audit hash chains, opaque 256-bit agent tokens, hybrid `ML-KEM-768 + X25519` recovery wrapping, and `rustls` + `aws-lc-rs` (`X25519MLKEM768`).
4. **SQLite (`WAL` + `STRICT`):** Keep all SQL inside `crates/mast-store` behind domain repository traits. Use `BEGIN IMMEDIATE` for monotonic `SHA-512` audit appends and atomic single-use lease consumption.
5. **Deep modules & TDD:** Write tests at public module seams (behavior, not implementation details). Avoid tautological assertions and speculative abstractions.
6. **OSS hygiene:** Keep zero personal hostnames, emails, private IPs, or secrets out of code, tests, and docs.
7. **Worker isolation:** When working in a child worktree, edit ONLY your ticket's owned paths; treat `.tickets/`, `GLOSSARY.md`, `docs/adr/`, and other crates as read-only unless explicitly authorized.
