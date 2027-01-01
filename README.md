# MAST — Managed Access, Secrets, and Trust

[![CI](https://github.com/thisisryanswift/mast/actions/workflows/ci.yml/badge.svg)](https://github.com/thisisryanswift/mast/actions/workflows/ci.yml)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](LICENSE)

**Let AI agents use your tools, APIs, and servers without handing them your keys.**

An agent that can open a GitHub issue often holds a token that can do far more. That token sits in plaintext in a `.env` file or an MCP config, and every prompt injection, log line, and leaked transcript is a chance to lose it.

MAST sits between your agents and everything they call. It keeps the real Credentials encrypted, gives each Agent a revocable token of its own, and decides call by call what goes through: **allow**, **ask me first**, or **deny**.

You run it yourself: one Rust binary, one SQLite file, and an embedded web app that installs on your phone for approvals.

[How it works](#how-it-works) · [Quickstart](#quickstart) · [Connect an Agent](#connect-your-first-agent) · [Reference](#endpoint--integration-reference) · [Threat model](#threat-model--security-boundaries) · [For AI agents & contributors](#for-ai-agents--contributors)

![Services page: a Billing HTTP API Service with its MAST endpoint, a masked stored Credential, and its allowed hosts](docs/screenshots/services.png)

## Why not a `.env` file or a secret manager?

A secret manager protects a key until the agent asks for it. After that, the agent has the key. MAST hands out the *capability* and keeps the key.

| | `.env` / MCP config | Secret manager | MAST |
| --- | --- | --- | --- |
| Encrypted at rest | No | Yes | Yes |
| Agent never sees the upstream key | No | No | Yes, except [opt-in checkout](#what-you-get) |
| Limits *which calls* the agent can make | No | No | Yes, per tool, HTTP path, or SSH principal |
| Asks you before a risky call | No | No | Yes, for MCP tools and login checkouts |
| Cut off one agent without rotating upstream keys | No | Only if it has not read them yet | Yes |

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

1. A **Vault** is an encrypted container with its own key and lock policy. It holds Services and their Credentials.
2. A **Service** is one thing your agents can reach: a remote MCP server, an HTTP API, an SSH host group, or a stored login.
3. An **Agent** is an identity for one AI client or worker. It authenticates with its own revocable token.
4. A **Grant** connects an Agent to a Service. Its **Policy Rules** mark each capability `allow`, `ask`, or `deny`. Anything unmatched is denied by default.
5. An `ask` rule creates an **Approval Request**. MAST holds the call open while you review the exact arguments. Approve in time and the Agent gets its result in the same turn.
6. Every outcome, including refusals, becomes an **Audit Event** in a hash-chained log.

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/vaults.png" alt="Vaults page showing lock status, members, and Recovery Kit export"><br><sub><b>Vaults.</b> Each has its own lock policy, members, and offline Recovery Kit.</sub></td>
    <td width="50%"><img src="docs/screenshots/agents.png" alt="Agents page showing an Agent, its tokens, and its Grants"><br><sub><b>Agents.</b> Mint and revoke tokens, and see what each Agent may reach.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/audit.png" alt="Audit Log page with filters, event details, and chain verification"><br><sub><b>Audit Log.</b> Filter events and verify the whole chain in one click.</sub></td>
    <td width="50%"><img src="docs/screenshots/oauth-consent.png" alt="OAuth consent page where a User picks the Agent that an MCP client acts as"><br><sub><b>OAuth consent.</b> MCP clients can sign in to MAST and act as an Agent you pick.</sub></td>
  </tr>
</table>

## What you get

- **MCP gateway.** Connect each remote MCP server to MAST once, with OAuth 2.1 or a static key. Your Agents then share that connection under their own rules, and denied tools never appear in their tool list.
- **Bundles.** Combine selected Services behind one MCP URL. Tools appear as `<tool_prefix>__<tool>`.
- **OAuth sign-in for MCP clients.** Clients that only speak OAuth can authenticate to MAST itself, so there is no token to paste.
- **HTTP proxy.** Call APIs through a plain reverse proxy, or point unmodified SDKs and CLIs at the optional HTTPS `CONNECT` (MITM) proxy. Rules match on method and path. Private networks are blocked unless an Admin allows them.
- **SSH certificates.** A built-in Ed25519 CA signs OpenSSH user certificates that last 1 to 15 minutes, so no long-lived SSH key is handed out.
- **Generic logins.** Store usernames and passwords. An Agent can check one out in plaintext only if you opt that login in *and* its rules allow or you approve it.
- **Just-in-time approvals.** Get alerts through `ntfy`, Matrix, Slack, or signed webhooks, then confirm with a Passkey, TOTP code, or password. Approve one call, a short window of matching calls (a **Lease**), or from now on.
- **Vault locking.** `auto_unlock` Vaults open at boot for unattended Agents. `ram_locked` Vaults stay sealed until you unlock them, and **Panic Lock** wipes their keys from memory at once.
- **Post-quantum encryption.** `XChaCha20-Poly1305` envelopes with 256-bit keys, hybrid `ML-KEM-768 + X25519` for Recovery Kits and sharing, and `X25519MLKEM768` offered on outbound TLS.
- **Multiple Users.** Invites, Passkeys, TOTP, optional OIDC SSO, and Shared Vaults that each member unlocks with their own password ([ADR-0006](docs/adr/0006-shared-team-vaults.md)).
- **Tamper-evident Audit Log.** A SHA-512 hash chain you can verify live or export for offline verification.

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
  ghcr.io/thisisryanswift/mast:v1.0.0
```

Open [http://localhost:8443](http://localhost:8443) and create the first Admin. MAST serves plain HTTP on port `8443`; HTTPS comes from your reverse proxy in step 2.

> [!WARNING]
> Until the first Admin exists, anyone who can reach MAST can claim it. Finish setup before you expose it to a network.

<details>
<summary><b>Docker Compose</b></summary>

From a clone of this repository, build and start the included [`docker-compose.yml`](docker-compose.yml):

```sh
docker compose up -d --build
```

To run the published image instead, set `image: ghcr.io/thisisryanswift/mast:v1.0.0`, delete the `build:` block, and run `docker compose up -d`.

</details>

<details>
<summary><b>Prebuilt binary (Linux x86_64 / arm64, macOS arm64)</b></summary>

Download from [GitHub Releases](https://github.com/thisisryanswift/mast/releases), check the hash, and run:

```sh
VERSION=v1.0.0
TARGET=x86_64-unknown-linux-gnu   # or aarch64-unknown-linux-gnu, aarch64-apple-darwin
BASE=https://github.com/thisisryanswift/mast/releases/download/$VERSION

curl -fLO "$BASE/mast-$VERSION-$TARGET.tar.gz"
curl -fLO "$BASE/SHA256SUMS.txt"
sha256sum -c --ignore-missing SHA256SUMS.txt   # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS.txt
tar -xzf "mast-$VERSION-$TARGET.tar.gz"

"./mast-$VERSION-$TARGET/mast" serve --public-url http://localhost:8443
```

This creates `mast.db` and `mast-host.key` in the current directory. The Linux builds need glibc; on musl systems such as Alpine, use the container.

</details>

<details>
<summary><b>systemd or rootless Podman Quadlet</b></summary>

- [`deploy/systemd/mast.service`](deploy/systemd/mast.service): hardened native unit
- [`deploy/quadlet/mast.container`](deploy/quadlet/mast.container): rootless Podman Quadlet unit

Install steps are in the comments at the top of each file.

</details>

### 2. Put it behind HTTPS

To reach MAST from your phone or another machine, add a TLS reverse proxy. With Caddy, this is the whole config:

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
| `/data/ca/` | Root CA for the `CONNECT` proxy, if you enabled it |

Export a **Recovery Kit** for each Vault and keep it and its secret key offline. A kit recovers a Vault's key, not its data, so you still need the database backup. Anyone who has both the database and the host key can open your `auto_unlock` Vaults, so protect those backups accordingly.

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

Then point your MCP client at MAST. Key names vary by client; this is the common shape:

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

If your client supports OAuth, give it only the `url`. It registers with MAST, and you pick which Agent it acts as. Those tokens last 24 hours.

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
| `GET /api/v1/health` | `{"status":"ok","version":"1.0.0","pq_tls_enabled":true}` |
| `GET /api/v1/ca/cert` | `CONNECT` proxy Root CA in PEM format; `404` when the proxy is off |
| `GET /.well-known/oauth-authorization-server` | OAuth metadata (RFC 8414) for MCP clients |
| `GET /.well-known/oauth-protected-resource` | Protected resource metadata (RFC 9728) |
| `POST /oauth2/register`, `GET /oauth2/authorize`, `POST /oauth2/token` | Client registration and PKCE (`S256`) authorization code flow |

The management API under `/api/v1` uses the `mast_session` cookie, and every `POST`, `PUT`, `PATCH`, and `DELETE` there also needs the header `X-MAST-CSRF: 1`. See [`docs/api-contract.md`](docs/api-contract.md).

### What an Agent should do with a refusal

HTTP errors look like `{"error": {"code", "message", "details"}}`. A refused MCP tool call is a normal `200` result with `isError: true` and the reason in `structuredContent.mast_error`.

| Response | Meaning | Next step |
| --- | --- | --- |
| `401 unauthorized` (`407` from the `CONNECT` proxy) | Agent token missing, expired, or revoked | Ask the User for a new token |
| `404 not_found` | Wrong path, or no Grant for another User's Service | Check the slugs; ask the User for a Grant |
| `403 forbidden`, `policy_denied` | No Grant, or the rules refuse this call | Do not retry; ask the User to change the Grant |
| `pending_approval` (`202` from checkout) | Waiting for a User to decide | Send the User to `review_path`. Once approved, retry the **identical** call before `expires_at` |
| `423 vault_locked`, `vault_locked` | The Vault is locked | Ask the User to unlock it |
| `rate_limited` | Too many Approval Requests are pending | Wait for the User to decide those first |
| `502 upstream_auth_failed` | The stored upstream Credential is missing or was rejected | Ask the User to reconnect the Service or rotate its Credential |

`/proxy/...` passes upstream statuses through, so a `401` there can also come from the upstream API.

## Configuration

`mast serve` reads these. A flag overrides its environment variable.

| Flag | Environment variable | Default |
| --- | --- | --- |
| `--bind` | `MAST_BIND` | `127.0.0.1:8443` |
| `--public-url` | `MAST_PUBLIC_URL` | `http://<bind>`; the container image sets `http://localhost:8443` |
| `--db` | `MAST_DB` | `./mast.db` |
| `--host-key` | `MAST_HOST_KEY` | `./mast-host.key` |
| `--jit-hold-secs` | `MAST_JIT_HOLD_SECS` | `60`; lower it if your MCP client times out sooner |
| `--session-ttl-hours` | `MAST_SESSION_TTL_HOURS` | `168` (1–720) |
| `--proxy-timeout-secs` | `MAST_PROXY_TIMEOUT_SECS` | `120` (5–3600) |
| `--proxy-bind` | `MAST_PROXY_BIND` | off |
| `--ca-dir` | `MAST_CA_DIR` | `<db dir>/ca` |
| `--oidc-config` | `MAST_OIDC_CONFIG` | off; path to a JSON array of OIDC providers |
| | `RUST_LOG` | `info,sqlx=warn` |

**In the container,** the image's default command already sets `--bind 0.0.0.0:8443`, `--db /data/mast.db`, `--host-key /data/mast-host.key`, and `--ca-dir /data/ca`, so the matching variables have no effect. Set everything else through the environment. For example, to enable the `CONNECT` proxy, add `-e MAST_PROXY_BIND=0.0.0.0:8446 -p 127.0.0.1:8446:8446`.

## CLI

`mast <command> --help` documents every flag.

| Command | What it does |
| --- | --- |
| `mast serve` | Run the server |
| `mast init` | Create the first Admin, the `personal` Vault, and its Recovery Kit without the web app |
| `mast login`, `logout`, `whoami` | Manage your CLI session |
| `mast vault list`, `create`, `unlock`, `lock`, `panic-lock` | Manage Vaults |
| `mast service list`, `add`, `delete`, `oauth-start`, `oauth-paste`, `sync-tools` | Manage Services |
| `mast agent list`, `create`, `mint-token` | Manage Agents |
| `mast grant list`, `set`, `revoke` | Manage Grants and Policy Rules |
| `mast bundle list`, `create` | Manage Bundles |
| `mast apply -f manifest.json` | Create or update Vaults, Services, Agents, Grants, and Bundles from a JSON file |
| `mast audit verify`, `archive`, `verify-archive` | Check and archive the Audit Log |
| `mast recovery export`, `restore` | Export or use a Recovery Kit |
| `mast mfa disable <username>` | Turn off two-factor sign-in for a locked-out User |

- **Remote commands** (`login` through `apply`) talk to `MAST_URL`, default `http://127.0.0.1:8443`. Any other host must use `https://`.
- **Offline commands** (`init`, `audit`, `recovery`, `mfa`) open the database file directly with `--db`. In the container, run them as `docker exec mast mast audit verify`.

**Scripting.** Add `--json` to any remote command. Set `MAST_USERNAME` and `MAST_PASSWORD` to sign in without a browser, plus `MAST_TOTP_CODE` if two-factor is on. You can also reuse a session with `MAST_SESSION_COOKIE` and `MAST_SESSION_URL`. Without a terminal, `mast grant set` refuses to allow calls or drop rules unless you pass `--plan-digest` with the digest from `--dry-run`.

### Archive the Audit Log

Stop MAST first. (With a stopped container, run the same commands through `docker run --rm -v mast-data:/data ghcr.io/thisisryanswift/mast:v1.0.0 audit ...`.) Archiving verifies the oldest events, writes them to a new file, and then removes them from the database:

```sh
mast audit archive --db ./mast.db --out audit.jsonl --older-than-days 90 --vacuum
mast audit verify --db ./mast.db
```

It prints `archive_sha256_hex` and `to_seq`. Store both somewhere else, and use them to check the file later:

```sh
mast audit verify-archive audit.jsonl \
  --expected-sha256 "$ARCHIVE_SHA256" --expected-end-seq "$TO_SEQ"
```

To cut by position instead of age, use `--before-seq N`, which archives events below `N`.

## Threat model & security boundaries

**What MAST enforces**

- Every request fails closed. A missing, revoked, or ungranted token is rejected, and the Agent's `Authorization` header is never forwarded upstream.
- Upstream Credentials stay out of Agent responses, errors, and Audit Events. The HTTP proxy also scrubs them from responses that echo them back.
- An approval is bound to a hash of the exact call. Change one argument and it needs a new approval.
- Private, loopback, and link-local addresses are blocked as upstreams unless an Admin allows them.

**What MAST cannot do for you**

- **Protect a compromised host.** Root on the MAST machine can read unlocked keys from memory, and the host key from disk. Use `ram_locked` Vaults for your most sensitive Credentials.
- **Judge a call you allowed.** A prompt-injected Agent can still misuse anything marked `allow`. Keep those rules narrow.
- **Take back a checked-out login.** After a checkout, the Agent has the plaintext password.
- **Protect a stolen Agent token.** It works within that Agent's Grants until it expires or you revoke it.
- **Stop someone with database write access from rewriting the log.** The hash chain is not signed. Keep a copy of the latest hash and sequence number elsewhere.

**What you are responsible for**

- Terminating TLS in front of MAST, and keeping the `CONNECT` proxy on a private network.
- Guarding `mast-host.key` and `ca/mast-proxy-ca.key`. Clients that trust the CA trust anything signed with its key.
- Keeping `ntfy` topics private if you turn on one-tap approvals. Anyone who can read the topic can approve.

Found a vulnerability? Report it privately as described in [`SECURITY.md`](SECURITY.md), which also covers the cryptography in detail.

## Develop and demo

You need a stable Rust toolchain, Node.js 22+, and `pnpm`. The demo script also needs `curl` and `jq`.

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
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace --no-fail-fast && cargo test --workspace --doc
pnpm --dir web typecheck && pnpm --dir web test
```

## For AI agents & contributors

Read the document that matches your task before you start:

| Task | Read |
| --- | --- |
| Change anything in this repository | [`AGENTS.md`](AGENTS.md): non-negotiable security and engineering rules |
| Name something in code, UI, or docs | [`GLOSSARY.md`](GLOSSARY.md): the exact domain terms, and the words to avoid |
| Call or change an HTTP endpoint | [`docs/api-contract.md`](docs/api-contract.md): authoritative routes, types, and error codes |
| Understand the crypto, schema, or protocols | [`docs/architecture.md`](docs/architecture.md) |
| Learn why a design was chosen | [`docs/adr/`](docs/adr/): decision records `0001`–`0006` |
| Write a TypeScript client | [`web/packages/sdk`](web/packages/sdk/README.md): `@mast/sdk`, with no runtime dependencies. Build it from this repository |
| See what changed | [`CHANGELOG.md`](CHANGELOG.md) |

**If you are deploying or configuring MAST for a User,** leave these to them: creating the Admin password, approving `mast login`, completing upstream OAuth sign-in, and storing Recovery Kit secrets. Pass secrets through the environment variables that `--secret-env` and similar flags name, never as command arguments.

## License

[AGPL-3.0-or-later](LICENSE)
