---
status: accepted
date: 2026-12-19
---

# SQLite-Only Storage and Single-Binary Embedded Packaging

We will use SQLite (WAL mode with `STRICT` tables) as the sole v1 database behind a Rust repository trait, and package MAST as a single Rust binary (`mast`) embedding its TypeScript SPA via `rust-embed`.

## Considered Options

- **SQLite-only behind a Rust repository trait + single `rust-embed` binary (chosen):** Eliminates dual-dialect SQL maintenance (`?` vs `$1`, migrations, type divergence, dual test matrices), keeps self-hosted deployment to a single zero-dependency container or systemd unit with atomic single-file backups, naturally serializes OAuth refresh-token rotation and hash-chained audit appends via `BEGIN IMMEDIATE`, and keeps integration tests sub-100ms in memory.
- **PostgreSQL-only from Day 1:** Offers native `UUID`/`JSONB`/`TIMESTAMPTZ`, `LISTEN/NOTIFY`, and multi-node horizontal HA, but forces every self-hoster and local developer to operate a sidecar database container even for single-node deployments.
- **Dual SQLite + PostgreSQL from Day 1:** Maximizes deployment flexibility up front but imposes permanent dual-dialect SQL, migration, and CI complexity before multi-node HA is even required.
- **Separate frontend container/process:** Splits static SPA delivery from the Rust API, complicating auth cookies, CSP/origin alignment, and single-unit deployment.

## Consequences

- MAST v1 is explicitly a single-node appliance; multi-node active-active HA is out of scope until a PostgreSQL implementation of the repository trait is added.
- Live approval notifications between HTTP handlers and connected UI/waiting callers use in-process `tokio::sync::broadcast` channels rather than an external pub/sub broker.
- All persistence queries live behind domain repository traits (`mast-store`) so adding a PostgreSQL backend later requires no domain or protocol rewrites.
