![MAST — three-masted tall ship under a moonlit sky](docs/screenshots/banner.png)

# MAST — Managed Access, Secrets, and Trust

[![CI](https://github.com/thisisryanswift/mast/actions/workflows/ci.yml/badge.svg)](https://github.com/thisisryanswift/mast/actions/workflows/ci.yml)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](LICENSE)

**Let AI agents use your tools, APIs, and servers without handing them your keys.**

Agents that only need to open a GitHub issue often carry broad API tokens in plaintext `.env` files or MCP configs, where a prompt injection, log line, or shared transcript can expose the key. Secret managers encrypt keys at rest, but once an agent reads a key it holds the raw secret.

MAST sits between your agents and what they call. It keeps credentials encrypted in SQLite, gives each agent a revocable token, and brokers individual calls under `allow`, `ask`, or `deny` rules — so you can require approval for risky calls and cut off one agent without rotating upstream keys. It ships as a single self-hosted Rust binary with an embedded web app you can install on your phone for approvals.

[How it works](#how-it-works) · [Quickstart](#quickstart) · [Connect an Agent](#connect-your-first-agent) · [Reference](#endpoint--integration-reference) · [Threat model](#threat-model--security-boundaries) · [Comparison](#how-mast-compares) · [Docs & contributing](#documentation--contributing)

![Services page: a Billing HTTP API Service with its MAST endpoint, a masked stored Credential, and its allowed hosts](docs/screenshots/services.png)

## How it works

```mermaid
flowchart LR
    A["Agent<br/>(holds only a mast_ag_ token)"] -->|"MCP, HTTP, or SSH request"| G{"Grant +<br/>Policy Rules"}
    G -->|"allow"| B["Broker<br/>(adds the real Credential)"]
    G -->|"ask"| J["Approval Request<br/>(you approve on your phone)"]
    G -->|"deny"| X["Refused"]
    J -->|"approved"| B
    J -->|"denied or expired"| X
    V[("Encrypted Vault")] -.->|"Credential"| B
    B --> U["Service<br/>(MCP server, API, SSH host)"]
    B -.-> L[("SHA-512 Audit Log")]
    X -.-> L
```

- **Vault:** An encrypted container with its own key and lock policy that holds Services and their Credentials.
- **Service:** A remote MCP server, HTTP API, SSH host group, or stored login configured in a Vault.
- **Agent:** An identity for one AI client or worker, authenticated with its own revocable token.
- **Grant:** An authorization connecting an Agent to a Service. Its **Policy Rules** mark each capability `allow`, `ask`, or `deny`, and anything unmatched is denied by default.
- **Approval Request:** Created when a call hits an `ask` rule. MAST holds the call open while you review the exact arguments. If you approve within the hold window (60s by default), the Agent gets the result in the same turn; otherwise it receives a pending Approval Request reference to retry once approved.
- **Audit Event:** Every allowed or refused call is recorded in a SHA-512 hash-chained log.

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/vaults.png" alt="Vaults page showing lock status, members, and Recovery Kit export"><br><sub><b>Vaults.</b> Each has its own lock policy, members, and offline Recovery Kit.</sub></td>
    <td width="50%"><img src="docs/screenshots/agents.png" alt="Agents page showing an Agent, its tokens, and its Grants"><br><sub><b>Agents.</b> Mint and revoke tokens, and see which Services each Agent can access.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/audit.png" alt="Audit Log page with filters, event details, and chain verification"><br><sub><b>Audit Log.</b> Filter events and verify the whole chain in one click.</sub></td>
    <td width="50%"><img src="docs/screenshots/oauth-consent.png" alt="OAuth consent page where a User picks the Agent that an MCP client acts as"><br><sub><b>OAuth consent.</b> MCP clients can sign in to MAST and act as an Agent you pick.</sub></td>
  </tr>
</table>

## Capabilities

- **MCP gateway.** Connect each remote MCP server to MAST once, with OAuth 2.1 or a static key. Your Agents then share that connection under their own rules, and denied tools never appear in their tool list.
- **Bundles.** Combine selected Services behind one MCP URL. Tools appear as `<tool_prefix>__<tool>`.
- **OAuth sign-in for MCP clients.** Clients that only speak OAuth can authenticate to MAST itself, so there is no token to paste.
- **Client ID Metadata Documents (CIMD) in both directions.** MAST can identify itself to an MCP server's authorization server with its own metadata document, and MCP clients can sign in to MAST with theirs. Dynamic Client Registration (DCR) works in both directions too. See [OAuth client identity](#oauth-client-identity).
- **HTTP proxy.** Call APIs through a plain reverse proxy, or point unmodified SDKs and CLIs at the optional HTTPS `CONNECT` (MITM) proxy. Rules match on method and path. Private networks are blocked unless an admin User allows them.
- **SSH certificates.** A built-in Ed25519 CA signs short-lived OpenSSH user certificates (1–15 minutes).
- **Generic logins.** Store usernames and passwords. Plaintext checkout is off per login by default and still requires an `allow` rule or an explicit approval.
- **Just-in-time approvals.** Get alerts through `ntfy`, Matrix, Slack, or signed webhooks, then confirm with a Passkey, TOTP code, or password. Approve a single call, a short-lived **Lease** for matching calls, or a permanent allow rule.
- **Vault locking.** `auto_unlock` Vaults unlock at boot for unattended Agents; `ram_locked` Vaults stay locked until unlocked manually, and **Panic Lock** immediately zeroizes their keys in memory.
- **Post-quantum encryption.** `XChaCha20-Poly1305` envelopes with 256-bit keys, hybrid `ML-KEM-768 + X25519` for Recovery Kits and sharing, and `X25519MLKEM768` offered on outbound TLS.
- **Multiple Users.** Invites, Passkeys, TOTP, optional OIDC SSO, and Shared Vaults that each member unlocks with their own password ([ADR-0006](docs/adr/0006-shared-team-vaults.md)).
- **Tamper-evident Audit Log.** A SHA-512 hash chain with hybrid `Ed25519 + ML-DSA-65` signed checkpoints and archive manifests you can verify live or offline.

> [!IMPORTANT]
> Approvals cover MCP calls and login checkouts. HTTP proxy and SSH Services do not support them yet: an `ask` rule there is refused with `403`, so use `allow` or `deny`.

## Quickstart

### 1. Start MAST

**Try it locally with Docker** (Podman takes the same arguments):

```sh
docker run -d --name mast \
  -p 127.0.0.1:8443:8443 \
  -v mast-data:/data \
  -e MAST_PUBLIC_URL=http://localhost:8443 \
  --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges:true \
  ghcr.io/thisisryanswift/mast:v1.0.1
```

Open [http://localhost:8443](http://localhost:8443) and create the first admin User. MAST serves plain HTTP on port `8443`; HTTPS comes from your reverse proxy in step 2.

> [!WARNING]
> Until the first admin User exists, anyone who can reach MAST can claim it. Keep MAST bound to localhost until setup finishes, or start it with `--require-setup-token` (`MAST_REQUIRE_SETUP_TOKEN=true` or `MAST_SETUP_TOKEN`) so that first-run setup needs a one-time token. Versions before `v1.0.1` have no setup token.

<details>
<summary><b>Docker Compose</b></summary>

From a clone of this repository, build and start the included [`docker-compose.yml`](docker-compose.yml):

```sh
docker compose up -d --build
```

To run the published image instead, replace `image: localhost/mast:latest` with `image: ghcr.io/thisisryanswift/mast:v1.0.1` or newer, remove the `build:` block, and run `docker compose up -d`. To pin `v1.0.0`, which has no `mast health` command, remove the `healthcheck:` block too; otherwise Compose reports the container as unhealthy. Then open [http://localhost:8443](http://localhost:8443).

</details>

<details>
<summary><b>Prebuilt binary (Linux x86_64 / arm64, macOS arm64)</b></summary>

Download from [GitHub Releases](https://github.com/thisisryanswift/mast/releases), check the hash, and run:

```sh
VERSION=v1.0.1
TARGET=x86_64-unknown-linux-gnu   # or aarch64-unknown-linux-gnu, aarch64-apple-darwin
BASE=https://github.com/thisisryanswift/mast/releases/download/$VERSION

curl -fLO "$BASE/mast-$VERSION-$TARGET.tar.gz"
curl -fLO "$BASE/SHA256SUMS.txt"

# Linux:
sha256sum --ignore-missing -c SHA256SUMS.txt
# macOS:
grep "mast-$VERSION-$TARGET.tar.gz" SHA256SUMS.txt | shasum -a 256 -c -

tar -xzf "mast-$VERSION-$TARGET.tar.gz"
"./mast-$VERSION-$TARGET/mast" serve --public-url http://localhost:8443
```

Releases `v1.0.1` and later also carry signed build provenance, which the [GitHub CLI](https://cli.github.com) can check, and list the licenses of bundled Rust crates in `THIRD_PARTY_NOTICES.txt`:

```sh
gh attestation verify "mast-$VERSION-$TARGET.tar.gz" --repo thisisryanswift/mast
```

Starting MAST creates `mast.db`, `mast-host.key`, and `mast-audit-signing.key` in the current directory. The Linux builds bundle OpenSSL and require glibc (Debian 12, Ubuntu 22.04+, RHEL 9+); on musl systems such as Alpine, use the container.

</details>

<details>
<summary><b>systemd or rootless Podman Quadlet</b></summary>

- [`deploy/systemd/mast.service`](deploy/systemd/mast.service): hardened native unit
- [`deploy/quadlet/mast.container`](deploy/quadlet/mast.container): rootless Podman Quadlet unit

Install steps are in the comments at the top of each file.

</details>

### 2. Put it behind HTTPS

To reach MAST from your phone or another machine, add a TLS reverse proxy. Caddy example:

```caddyfile
mast.example.com {
    reverse_proxy 127.0.0.1:8443
}
```

Then restart MAST with `MAST_PUBLIC_URL=https://mast.example.com`. It must match the address in your browser exactly, because:

- **Passkeys** are bound to that domain. Browsers allow them only over HTTPS on a DNS name, or on `localhost`.
- **OAuth callbacks** for upstream Services go to `<MAST_PUBLIC_URL>/oauth/callback`. Without HTTPS, use the **Paste redirect URL** option when you connect a Service.

Passkeys you register on `localhost` do not carry over to the new domain.

### 3. Back it up

Everything lives in the `/data` volume, or next to your database file. Stop MAST before you copy it:

| Path in the container | What it is |
| --- | --- |
| `/data/mast.db` | All state, with Credentials encrypted |
| `/data/mast-host.key` | Unseals `auto_unlock` Vaults at boot |
| `/data/mast-audit-signing.key` | Hybrid `Ed25519 + ML-DSA-65` private key signing Audit Log checkpoints |
| `/data/ca/` | Root CA for the `CONNECT` proxy, if you enabled it |

Export a **Recovery Kit** for each Vault and keep it and its secret key offline. A Recovery Kit only restores a Vault Key; you still need `mast.db` for the encrypted data. Anyone with both `mast.db` and `mast-host.key` can unseal `auto_unlock` Vaults, so encrypt your backups and store the host key separately.

## Connect your first Agent

You can do all of this in the web app. To use the CLI instead, get the `mast` binary from the prebuilt download above; it is both server and client. This example adds an MCP server:

```sh
export MAST_URL=https://mast.example.com
mast login                                  # approve in your browser

# Add an MCP server that uses a static API key
export TICKETS_TOKEN=...                    # the real upstream key; only MAST stores it
mast service add --vault personal --slug tickets --name "Tickets" \
  --upstream-url https://mcp.example.com/mcp \
  --auth-mode static_bearer --secret-env TICKETS_TOKEN
mast service sync-tools --vault personal tickets

# Create an Agent. Preview a safe set of rules, then apply it
mast agent create --slug laptop --name "Laptop"
mast grant set --agent laptop --vault personal --service tickets --preset read-ask --dry-run
mast grant set --agent laptop --vault personal --service tickets --preset read-ask

# Mint its token (shown once)
mast agent mint-token laptop --label laptop --expires-days 90
```

For an OAuth MCP server, leave out `--auth-mode` and `--secret-env`, run `mast service oauth-start --vault personal tickets`, and open the URL it prints. MAST syncs the tools once you approve. This needs the HTTPS setup from step 2.

Then point your MCP client at MAST. Config keys vary slightly by client; a typical entry looks like:

```json
{
  "mcpServers": {
    "tickets": {
      "type": "http",
      "url": "https://mast.example.com/mcp/personal/tickets",
      "headers": { "Authorization": "Bearer mast_ag_..." }
    }
  }
}
```

If your client supports OAuth, give it only the `url`. It registers with MAST or presents its metadata document URL, and you pick which Agent it acts as. Those tokens last 24 hours.

## Endpoint & integration reference

Paths are relative to `MAST_PUBLIC_URL`. `<vault>`, `<service>`, and `<slug>` are slugs; `:id` is a Service ID, which a User finds with `mast service list --vault <vault> --json`.

### Agent endpoints

All of these take `Authorization: Bearer mast_ag_...`.

| Method and path | Purpose | Policy Rule capability |
| --- | --- | --- |
| `POST\|GET\|DELETE /mcp/<vault>/<service>` | MCP over Streamable HTTP | tool name, `prompt:<name>`, `resource:<uri>` |
| `GET /mcp/<vault>/<service>/sse`, `POST /mcp/<vault>/<service>/messages` | MCP over legacy SSE | same as above |
| `/mcp/u/<user>/<vault>/<service>` | Same, for a Service in a named User's Vault | same as above |
| `POST /mcp/bundles/<slug>`, `POST /mcp/u/<user>/bundles/<slug>` | Bundle; tools are named `<tool_prefix>__<tool>` | tool name, without the prefix |
| `ANY /proxy/<vault>/<service>/*path` | HTTP reverse proxy | `<METHOD> <path>`, such as `GET /v1/**` |
| `ANY /proxy/u/<user>/<vault>/<service>/*path` | Same, for a named User's Vault | same as above |
| `GET /api/v1/services/:id/ssh/ca-pubkey` | CA key to trust on SSH hosts (`TrustedUserCAKeys`) | active Grant only |
| `POST /api/v1/services/:id/ssh/sign` | Short-lived SSH certificate. Body: `{"public_key", "principals", "ttl_seconds"?}`; TTL 60–900, default 300 | `ssh:sign` |
| `POST /api/v1/services/:id/secret/checkout` | Plaintext login, if opted in. Body: `{"reason"}` | `secret:checkout` |

In capability patterns, `*` stops at `/` and `**` does not. A matching `deny` beats `allow`, and `allow` beats `ask`.

**`CONNECT` proxy.** Off by default. Enable it with `MAST_PROXY_BIND`; the usual port is `8446`. It matches requests to Services by their allowed hosts, and clients must trust the Root CA from `/api/v1/ca/cert`. It uses proxy Basic auth, with the Agent token as username and the Vault slug as password:

```sh
# On the MAST host. Sends Proxy-Authorization: Basic base64(<agent_token>:<vault_slug>)
curl -fsS https://mast.example.com/api/v1/ca/cert -o mast-ca.pem
curl --cacert mast-ca.pem --proxy http://127.0.0.1:8446 \
  --proxy-user "$MAST_AGENT_TOKEN:personal" https://api.example.com/v1/items
```

The client-to-proxy connection is plain HTTP and carries the Agent token. Keep the listener on loopback or a private network.

### Public endpoints

| Method and path | Purpose |
| --- | --- |
| `GET /api/v1/health` | Example: `{"status":"ok","version":"<version>","pq_tls_enabled":true}` |
| `GET /api/v1/ca/cert` | `CONNECT` proxy Root CA in PEM format; `404` when the proxy is off |
| `GET /oauth/client-metadata.json` | MAST's own Client ID Metadata Document; `404` unless `MAST_PUBLIC_URL` is HTTPS and not loopback |
| `GET /.well-known/oauth-authorization-server` | OAuth metadata (RFC 8414) for MCP clients |
| `GET /.well-known/oauth-protected-resource` | Protected resource metadata (RFC 9728) |
| `POST /oauth2/register`, `GET /oauth2/authorize`, `POST /oauth2/token` | Client registration and PKCE (`S256`) authorization code flow |

The management API under `/api/v1` uses the `mast_session` cookie, and every `POST`, `PUT`, `PATCH`, and `DELETE` there also needs the header `X-MAST-CSRF: 1`. See [`docs/api-contract.md`](docs/api-contract.md).

### OAuth client identity

**MAST as the client.** When you connect an OAuth MCP server, MAST uses the first of these that applies:

1. The static OAuth client you configured on the Service.
2. Its own CIMD, with `<MAST_PUBLIC_URL>/oauth/client-metadata.json` as the `client_id`. This needs an HTTPS `MAST_PUBLIC_URL` that is not loopback and that the authorization server can reach. The server must advertise support for CIMD, public clients (`none`), and the `iss` response parameter. MAST skips CIMD for the **Paste redirect URL** option.
3. DCR (RFC 7591).

MAST cannot detect that an authorization server is unable to reach it, for example when MAST is only on a private network. In that case, use **Paste redirect URL**, or send `"prefer_dcr": true` to `POST /api/v1/services/:id/oauth/start` ([API contract](docs/api-contract.md)). A CIMD `client_id` contains MAST's public URL, so changing `MAST_PUBLIC_URL` means connecting those Services again.

**MAST as the authorization server.** An MCP client can register at `/oauth2/register` or use the `https://` URL of its own CIMD as its `client_id`. MAST fetches that document only for a signed-in User, never from a private address, and shows its host on the consent page.

### Agent error responses

HTTP errors look like `{"error": {"code", "message", "details"}}`. A refused MCP tool call returns HTTP `200` with `isError: true` and the reason in `structuredContent.mast_error`.

| Response | Meaning | Client action |
| --- | --- | --- |
| `401 unauthorized` (`407` from the `CONNECT` proxy) | Agent token missing, expired, or revoked | Re-issue Agent token |
| `404 not_found` | Wrong path, or no Grant for another User's Service | Verify slugs; requires a Grant |
| `403 forbidden`, `policy_denied` | No Grant, or Policy Rules refuse this call | Terminal — do not retry until Grant changes |
| `403 service_disabled` | The Service is disabled (`/mcp` or `CONNECT` proxy) | Do not retry until the Service is re-enabled |
| `pending_approval` (`202` from checkout) | Waiting for a User decision | Surface `review_path` to User; retry the **identical** call before `expires_at` |
| `423 vault_locked`, `vault_locked` | The Vault is locked | Wait for Vault unlock |
| `rate_limited` | Too many Approval Requests are pending | Back off until pending Approval Requests clear |
| `502 upstream_auth_failed` | Stored upstream Credential is missing or was rejected | Reconnect Service or rotate upstream Credential |

`/proxy/...` passes upstream statuses through, so a `401` there can also come from the upstream API.

## Configuration

`mast serve` reads these. A flag overrides its environment variable.

| Flag | Environment variable | Default |
| --- | --- | --- |
| `--bind` | `MAST_BIND` | `127.0.0.1:8443` |
| `--public-url` | `MAST_PUBLIC_URL` | `http://<bind>`; the container image sets `http://localhost:8443` |
| `--db` | `MAST_DB` | `./mast.db` |
| `--host-key` | `MAST_HOST_KEY` | `./mast-host.key` |
| `--audit-signing-key` | `MAST_AUDIT_SIGNING_KEY` | `<db dir>/mast-audit-signing.key` |
| `--jit-hold-secs` | `MAST_JIT_HOLD_SECS` | `60`; lower it if your MCP client times out sooner |
| `--session-ttl-hours` | `MAST_SESSION_TTL_HOURS` | `168` (1–720) |
| `--proxy-timeout-secs` | `MAST_PROXY_TIMEOUT_SECS` | `120` (5–3600) |
| `--proxy-bind` | `MAST_PROXY_BIND` | off |
| `--ca-dir` | `MAST_CA_DIR` | `<db dir>/ca` |
| `--oidc-config` | `MAST_OIDC_CONFIG` | off; path to a JSON array of OIDC providers |
| `--require-setup-token` | `MAST_REQUIRE_SETUP_TOKEN` | `false`; when enabled, first-run setup requires a one-time token (generated and printed to stderr while no Users exist, unless `MAST_SETUP_TOKEN` is set) |
| | `MAST_SETUP_TOKEN` | unset; sets a specific first-run setup token (env-only, implies `--require-setup-token`) |
| | `RUST_LOG` | `info,sqlx=warn` |

**Container defaults:** The image's default command already sets `--bind 0.0.0.0:8443`, `--db /data/mast.db`, `--host-key /data/mast-host.key`, and `--ca-dir /data/ca`, so the matching variables have no effect. Set everything else through the environment. For example, to enable the `CONNECT` proxy, add `-e MAST_PROXY_BIND=0.0.0.0:8446 -p 127.0.0.1:8446:8446`.

**Health check:** Images `v1.0.1` and later, the Compose file, and the Quadlet unit run `mast health` every 30 seconds.

## CLI

`mast <command> --help` documents every flag.

| Command | What it does |
| --- | --- |
| `mast serve` | Run the server |
| `mast health` | Exit `0` if the server at `MAST_URL` is healthy; needs no login |
| `mast init` | Create the first admin User, the `personal` Vault, and its Recovery Kit without the web app |
| `mast login`, `logout`, `whoami` | Manage your CLI session |
| `mast vault list`, `create`, `unlock`, `lock`, `panic-lock` | Manage Vaults |
| `mast service list`, `add`, `delete`, `oauth-start`, `oauth-paste`, `sync-tools` | Manage Services |
| `mast agent list`, `create`, `mint-token` | Manage Agents |
| `mast grant list`, `set`, `revoke` | Manage Grants and Policy Rules |
| `mast bundle list`, `create` | Manage Bundles |
| `mast apply -f manifest.json` | Create or update Vaults, Services, Agents, Grants, and Bundles from a JSON file |
| `mast audit list` | List and filter Audit Events from the server (including `--agent-token-id`) |
| `mast audit verify`, `checkpoint`, `export-key`, `archive`, `verify-archive` | Check, sign, and archive the Audit Log |
| `mast recovery export`, `restore` | Export or use a Recovery Kit |
| `mast mfa disable <username>` | Turn off two-factor sign-in for a locked-out User |

- **Remote commands** (`login` through `apply`, `audit list`, and `health`) talk to `MAST_URL`, default `http://127.0.0.1:8443`. Any other host must use `https://`.
- **Offline commands** (`init`, `audit verify`, `audit checkpoint`, `audit export-key`, `audit archive`, `audit verify-archive`, `recovery`, `mfa`) open the database file directly with `--db`. Read-only checks (`mast audit verify`, `mast audit export-key`) can run against a live container via `docker exec mast mast audit verify`; write commands (`init`, `audit checkpoint`, `audit archive`, `recovery restore`, `mfa disable`) require stopping MAST first (or use `POST /api/v1/audit/checkpoint` while MAST is running).

**Scripting.** Add `--json` to any remote command. Set `MAST_USERNAME` and `MAST_PASSWORD` to sign in without a browser, plus `MAST_TOTP_CODE` if two-factor is on. You can also reuse a session with `MAST_SESSION_COOKIE` and `MAST_SESSION_URL`. Without a terminal, `mast grant set` refuses to allow calls or drop rules unless you pass `--plan-digest` with the digest from `--dry-run`.

### Archive and verify the Audit Log

Stop MAST first before running offline write commands (`audit checkpoint`, `audit archive`), or call `POST /api/v1/audit/checkpoint` while MAST is running. On initial setup, export the existing `0600` signing key's public hybrid `Ed25519 + ML-DSA-65` verifying key and record an initial signed checkpoint receipt off-host:

```sh
mast audit export-key --db ./mast.db --out audit-verifying-key.json
mast audit checkpoint --db ./mast.db --out audit-checkpoint.json
```

Before signing a new checkpoint or archiving (with MAST stopped; for a stopped container, run `docker run --rm -v mast-data:/data ghcr.io/thisisryanswift/mast:v1.0.1 audit ...`), verify the database against your off-host verifying key and last pinned receipt **first**, archive old events (writing `audit.jsonl` and `audit.jsonl.manifest.json`), and then record a fresh post-archive checkpoint receipt:

```sh
mast audit verify --db ./mast.db \
  --verifying-key audit-verifying-key.json \
  --expect-checkpoint audit-checkpoint.json
mast audit archive --db ./mast.db --out audit.jsonl --older-than-days 90 --vacuum
mast audit checkpoint --db ./mast.db --out audit-checkpoint-next.json
mast audit verify --db ./mast.db \
  --verifying-key audit-verifying-key.json \
  --expect-checkpoint audit-checkpoint-next.json
```

Verify the archived segment and its detached hybrid signature offline against your off-host verifying key:

```sh
mast audit verify-archive audit.jsonl --verifying-key audit-verifying-key.json
```

Unpinned `mast audit verify` (without `--verifying-key`) only checks self-consistency against public keys stored in SQLite; `--verifying-key` authenticates the signer through the retained signed checkpoint's `seq`, and `--expect-checkpoint` pins `(seq, event_hash_hex)` against a replayed live event or the latest archive boundary to detect rollback or wipe-and-resign (record a fresh checkpoint receipt after archiving, as receipts older than the latest archive boundary fail closed). Events appended after the latest signed checkpoint are covered only by the unkeyed `SHA-512` chain until the next checkpoint is signed. To cut by position instead of age, use `--before-seq N`, which archives events below `N`.

## Threat model & security boundaries

### What MAST enforces

- **Fail-closed auth and policy:** Requests with missing, revoked, or ungranted tokens are rejected, and an Agent's `Authorization` header is never forwarded upstream.
- **Credential isolation:** Upstream Credentials stay out of Agent responses, errors, and Audit Events, and the HTTP proxy scrubs them if an upstream echoes them back.
- **Exact-call approval binding:** Approvals bind to a hash of the exact call arguments, so any argument change requires a new approval.
- **SSRF egress blocking:** Private, loopback, and link-local upstream addresses are blocked unless an admin User explicitly allows them.

### Out of scope & operator responsibilities

- **Host compromise:** Root on the MAST host can read unlocked keys from memory and `mast-host.key` from disk. Put sensitive Credentials in `ram_locked` Vaults.
- **Misuse of allowed calls and checked-out logins:** A prompt-injected Agent can still abuse any capability marked `allow`, and a checked-out plaintext password cannot be recalled by MAST.
- **Stolen Agent tokens:** Valid within that Agent's Grants until revoked or expired.
- **Database write access:** Live and archived Audit Log checkpoints authenticate history up through `signed_checkpoint.seq` using `mast-audit-signing.key` (`0600`, stored outside SQLite); events appended after the newest signed checkpoint are protected only by the unkeyed `SHA-512` hash chain until checkpointed. Unpinned `mast audit verify` checks self-consistency only; keep the exported public verifying key (`mast audit export-key` or `GET /api/v1/audit/verifying-key`) and latest signed checkpoint receipt off-host (checkpointing again after archiving) so `mast audit verify --verifying-key ... --expect-checkpoint ...` and `mast audit verify-archive --verifying-key ...` detect SQLite rewrites, rollbacks to older checkpoints, and wipe-and-resign attacks prior to the pinned receipt.
- **Network, CA key, and notification hygiene:** Terminate TLS in front of MAST, keep the `CONNECT` proxy on loopback or a private network, protect `mast-host.key` and `ca/mast-proxy-ca.key` (clients trusting the CA trust anything signed by it), and keep `ntfy` topics private when one-tap approvals are enabled.

See [`SECURITY.md`](SECURITY.md) for vulnerability reporting and cryptographic details.

## How MAST compares

OneCLI, Infisical Agent Vault, and MAST all broker calls, so an agent can use a credential without receiving it. This comparison reflects their public docs as of January 2027.

- **[OneCLI](https://github.com/onecli/onecli)** is an Apache-2.0 credential gateway for agents. It has ready-made connections for about 75 apps, setup guides for many agents and sandboxes, and Postgres support, and it can read keys from Bitwarden or 1Password. Each tool can be allowed, blocked, or held for approval, including HTTP API calls. Those permissions are set on a service and apply to every agent session that uses it. The self-hosted edition is for one person; teams use OneCLI Cloud.
- **[Infisical](https://github.com/Infisical/infisical)** is a broader security platform with secrets management, certificates, and privileged access. Its core is MIT-licensed, and its enterprise code has a separate license. Its [Agent Vault](https://infisical.com/docs/documentation/platform/agent-vault/overview) brokers access to HTTP APIs, MCP servers, databases, and SSH servers, with limits on methods, paths, and tools. Hooks can check HTTP and MCP requests and each new database or SSH connection. You can use them to require approval. Self-hosting Agent Vault needs no license key.
- **MAST** is a single self-hosted binary that stores its data in SQLite and supports multiple Users. Each Grant has its own Policy Rules, so two Agents can have different access to the same Service. Approval Requests for MCP calls and login checkouts are built in. Each Vault has its own Vault Key and Vault Lock Policy, and Recovery Kits use hybrid post-quantum encryption.

Consider OneCLI for its app catalog or hosted service, and Infisical to manage agent access alongside secrets and infrastructure access. MAST has no hosted service, app catalog, or database brokering, and its HTTP proxy cannot hold a call for approval.

## Develop and demo

Building from source requires Rust 1.89+ (edition 2024), Node.js 22+, and `pnpm`. The demo script also requires `curl` and `jq`.

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web build        # build this first: the UI is embedded in the binary
cargo build -p mast

./scripts/demo.sh           # MAST plus a mock MCP server and ntfy, on http://localhost:8443
./scripts/demo.sh --smoke   # automated end-to-end test, then exit
```

CI runs these checks:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo nextest run --workspace --locked --no-fail-fast && cargo test --workspace --locked --doc
pnpm --dir web typecheck && pnpm --dir web test
```

## Documentation & contributing

| Document | Contents |
| --- | --- |
| [`AGENTS.md`](AGENTS.md) | Security invariants and contributor engineering rules |
| [`GLOSSARY.md`](GLOSSARY.md) | Canonical domain terms and terms to avoid |
| [`docs/api-contract.md`](docs/api-contract.md) | Authoritative HTTP routes, types, and error codes |
| [`docs/architecture.md`](docs/architecture.md) | Post-quantum crypto posture, SQLite schema, and MCP/JIT protocols |
| [`docs/adr/`](docs/adr/) | Architecture Decision Records (`0001`–`0006`) |
| [`web/packages/sdk/README.md`](web/packages/sdk/README.md) | Zero-dependency `@mast/sdk` TypeScript client (built from this repo) |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history |

**Automated setup:** Leave interactive steps (initial password creation, `mast login` approval, upstream OAuth consent, and offline Recovery Kit storage) to the operator. Secret flags such as `--secret-env` and `--password-env` expect an environment variable name, not the secret value itself.

## License

[AGPL-3.0-or-later](LICENSE)
