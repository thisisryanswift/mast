# MAST — Managed Access, Secrets, and Trust

A self-hosted **capability broker, encrypted secret vault, and central MCP OAuth 2.1 gateway** for AI agents — built as a single **Rust** binary (`crates/`) with an embedded **TypeScript** mobile-first PWA (`web/apps/ui`) and SQLite storage.

Agents never hold your long-lived API keys, OAuth refresh tokens, passwords, or SSH keys. MAST keeps Credentials encrypted at rest in lockable Vaults and brokers every MCP tool call, HTTP API request, short-lived OpenSSH certificate, and break-glass login through a fail-closed Policy Engine, just-in-time human approvals, and a `SHA-512` hash-chained Audit Log.

---

## Screenshots

| Services Workbench | Vaults & Lock Boundaries |
| --- | --- |
| ![Services workbench](docs/screenshots/services.png) | ![Vaults workbench](docs/screenshots/vaults.png) |

| Agents & Revocable Tokens | SHA-512 Hash-Chained Audit Log |
| --- | --- |
| ![Agents workbench](docs/screenshots/agents.png) | ![Audit log workbench](docs/screenshots/audit.png) |

<details>
<summary>Inbound MCP OAuth 2.1 Agent consent screen</summary>

![Inbound OAuth 2.1 consent](docs/screenshots/oauth-consent.png)

</details>

---

## Core Capabilities

- **Capability brokering over raw secrets:** Broker remote MCP servers (`mcp_remote`), outbound HTTP APIs (`http_upstream` via reverse proxy or optional HTTPS CONNECT MITM proxy with RFC 3986 canonicalization and SSRF egress guards), short-lived Ed25519 OpenSSH user certificates (`ssh_target`), and strictly opt-in break-glass logins (`generic_secret`).
- **Post-quantum-agile cryptography:** 256-bit `XChaCha20-Poly1305` envelope encryption with AAD binding and versioned `suite_id`, `Argon2id` KEKs, per-Vault lock policies (`auto_unlock` vs `ram_locked` + Panic Lock), hybrid `ML-KEM-768 + X25519` offline Recovery Kits and Shared Vault wrappers, `SHA-512` hash-chained Audit Events, opaque 256-bit Agent tokens, and `rustls` + `aws-lc-rs` (`X25519MLKEM768`).
- **Central MCP OAuth 2.1 gateway & Inbound OAuth 2.1 AS:** Authenticate each remote MCP once (RFC 9728 / RFC 8414 / RFC 7591 DCR + PKCE + RFC 9207 `iss`, CIMD, static OAuth clients, singleflight refresh rotation), expose `/mcp/<vault>/<service>` and curated `/mcp/bundles/<slug>` endpoints with deterministic `allow` / `ask` / `deny` Policy Rules, and let OAuth-only MCP clients authenticate directly to MAST via `/.well-known/oauth-authorization-server`.
- **Just-in-time (JIT) human approvals:** High-privilege calls pause briefly for instant 1-turn approval before falling back to a durable pending ticket, sending fire-and-forget alerts (`ntfy`, Matrix, Slack, HMAC-SHA-512 webhooks) to MAST's Passkey step-up PWA — with exact canonical argument inspection, hidden-character warnings, and one-step **Unlock & Approve** for RAM-locked Vaults.
- **Multi-user, OIDC SSO, Shared Vaults & `@mast/sdk`:** Admin-issued single-use invites, Passkeys + TOTP 2FA, optional external OIDC SSO (`--oidc-config`), per-User PQ-wrapped Shared Vaults (no shared vault passwords), opt-in cross-user Grants, and a zero-dependency TypeScript SDK (`web/packages/sdk`).

---

## Self-Hosting in 5 Minutes

### Option A: Prebuilt Container Image (GHCR)

Multi-arch images (`linux/amd64`, `linux/arm64`) are published to GitHub Container Registry on every tagged release:

```sh
docker run -d --name mast \
  -p 127.0.0.1:8443:8443 \
  -v mast-data:/data \
  -e MAST_PUBLIC_URL=https://mast.example.com \
  --read-only --tmpfs /tmp \
  --security-opt no-new-privileges:true \
  --cap-drop ALL \
  ghcr.io/thisisryanswift/mast:v1.0.0
```

Or use the included [`docker-compose.yml`](docker-compose.yml) (replace `build:` with `image: ghcr.io/thisisryanswift/mast:v1.0.0` or build locally with `docker compose up -d --build`).

### Option B: Prebuilt Binary (GitHub Releases)

Download the tarball for your platform (`linux-x86_64`, `linux-aarch64`, or `darwin-arm64`) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/thisisryanswift/mast/releases), verify the checksum, and start MAST:

```sh
sha256sum -c --ignore-missing SHA256SUMS.txt
tar -xzf mast-v1.0.0-x86_64-unknown-linux-gnu.tar.gz
./mast-v1.0.0-x86_64-unknown-linux-gnu/mast serve \
  --bind 127.0.0.1:8443 \
  --public-url https://mast.example.com \
  --db ./mast.db \
  --host-key ./mast-host.key
```

Open `MAST_PUBLIC_URL` in your browser to complete first-run admin setup.

### TLS Reverse Proxy (Required for Passkeys & Remote Access)

MAST binds to loopback (`127.0.0.1:8443`) by default and expects a TLS-terminating reverse proxy in front. Always set `MAST_PUBLIC_URL` to the exact `https://` origin you open in the browser (WebAuthn Passkeys require a DNS name and HTTPS; `http://localhost:8443` also works for local evaluation).

**Caddy example:**
```caddyfile
mast.example.com {
    reverse_proxy 127.0.0.1:8443
}
```

**Additional deployment templates:**
- **Rootless Podman Quadlet:** [`deploy/quadlet/mast.container`](deploy/quadlet/mast.container)
- **Native systemd unit:** [`deploy/systemd/mast.service`](deploy/systemd/mast.service)
- **Persistent MITM Root CA:** When enabling `--proxy-bind`, the CONNECT proxy Root CA is persisted in `--ca-dir` (`MAST_CA_DIR`, default `<db dir>/ca`: `mast-proxy-ca.crt` + `0600` `mast-proxy-ca.key`), so clients trust it once. Back it up alongside your database, host key, and offline Recovery Kits.

---

## Local Development & Live Demo

Prerequisites: Rust toolchain (`cargo`), Node.js 22+, and `pnpm`.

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

In interactive mode, open [http://localhost:8443](http://localhost:8443) (`localhost` enables browser WebAuthn Passkeys without TLS).

---

## CLI Overview

```sh
# Bootstrap an admin user and default personal Vault non-interactively
MAST_ADMIN_PASSWORD=... mast init --username admin --display-name "Admin" --password-env MAST_ADMIN_PASSWORD

# Serve MAST (embedded UI + API + MCP gateway + optional CONNECT MITM proxy)
mast serve --bind 127.0.0.1:8443 --public-url http://localhost:8443 --proxy-bind 127.0.0.1:8446 --ca-dir ./ca

# Sign in via browser (Passkey, password, or OIDC SSO) and manage a running instance
export MAST_URL=https://mast.example.com
mast login --browser
mast whoami
mast vault list
mast logout

# Verify the live SHA-512 audit chain from genesis or the latest archive checkpoint
mast audit verify --db ./mast.db
```

`mast login --username <name>` signs in on the terminal instead. Sessions are stored in `~/.local/state/mast/sessions.json` (`0600`). Automation scripts can set `MAST_USERNAME`/`MAST_PASSWORD` or `MAST_SESSION_COOKIE` + `MAST_SESSION_URL`; remote servers require `https://`.

### Archiving Audit Events

Stop MAST before archiving and write to a new file on a filesystem supporting hard links. Archiving verifies and exports the oldest contiguous prefix, retains at least the live head, and commits a checkpoint plus an `audit.archived` Audit Event atomically with pruning:

```sh
mast audit archive --db ./mast.db --out audit.jsonl --older-than-days 90 --vacuum
mast audit verify --db ./mast.db

# Verify an offline archive against a trusted copy of its SHA-256 and ending sequence
mast audit verify-archive audit.jsonl --expected-sha256 "$SHA256" --expected-end-seq "$END_SEQ"
```

Use `--before-seq N` instead of `--older-than-days` to archive through at most `N-1`.

### Shared / Team Vaults

Vaults can be shared with other Users as `owner`, `editor`, or `member` ([ADR-0006](docs/adr/0006-shared-team-vaults.md)). Every User has a hybrid `ML-KEM-768 + X25519` keypair sealed under their own account password, so a `ram_locked` Team Vault wraps its Vault Key once per member: each member unlocks (or **Unlock & Approve**s) with **their own password**, and no vault password is ever shared. After removing a member, rotate the Vault Key (`POST /api/v1/vaults/:id/rotate-key`) to re-encrypt every Credential under a fresh Vault Key for the remaining members.

---

## Threat Model & Security Boundaries

- **What MAST enforces:** Fail-closed authentication and authorization across every Agent and management route; encrypted-at-rest Credentials never exposed to Agents or audit logs; streaming proxy secret-echo scrubbing; SSRF egress blocking on private/loopback networks unless explicitly allowed by an Admin; exact canonical call-hash binding for JIT approvals; and tamper-evident `SHA-512` audit chains.
- **What remains the operator's responsibility:** Host/root isolation on the machine running MAST (a compromised host can inspect unlocked RAM or `auto_unlock` host keys — use `ram_locked` Vaults + Panic Lock for high-value credentials), TLS termination in front of MAST, safeguarding persistent MITM CA keys (`ca/mast-proxy-ca.key`), and keeping opt-in `ntfy` quick-action topics strictly private over HTTPS.

See [`SECURITY.md`](SECURITY.md) for vulnerability reporting and full cryptographic details.

---

## Documentation

- **[`GLOSSARY.md`](GLOSSARY.md)** — Canonical domain vocabulary.
- **[`docs/architecture.md`](docs/architecture.md)** — Architecture specification, post-quantum cryptographic posture, SQLite schema, and MCP/JIT protocols.
- **[`docs/api-contract.md`](docs/api-contract.md)** — Authoritative HTTP JSON + WebAuthn API contract shared by `mast-server`, `web/apps/ui`, and `web/packages/sdk`.
- **[`docs/adr/`](docs/adr/)** — Architecture Decision Records (`0001`–`0006`).
- **[`CHANGELOG.md`](CHANGELOG.md)** — Release history.
- **[`SECURITY.md`](SECURITY.md)** — Security policy and vulnerability reporting.
- **[`AGENTS.md`](AGENTS.md)** — Contributor & agent engineering standards.

## License

Licensed under the [GNU Affero General Public License v3.0 or later](LICENSE) (`AGPL-3.0-or-later`).
