---
status: accepted
date: 2026-12-19
---

# Per-Service MCP Gateway, Dual-Mode HTTP Proxy, and Ephemeral SSH Brokering

MAST exposes remote HTTP/SSE MCPs via per-service endpoints (`/mcp/<vault>/<service>`) in Slice 1 (deferring curated bundles to Slice 4 and excluding local stdio subprocess hosting), brokers non-MCP HTTP APIs in Slice 3 via both reverse-proxy URLs and an optional explicit HTTPS CONNECT MITM listener, and brokers SSH via short-lived OpenSSH CA certificates rather than exposing long-lived private keys.

## Considered Options

- **Per-service remote MCP endpoints + dual-mode Slice 3 HTTP proxy + OpenSSH CA & injection-first passwords (chosen):** Keeps MCP tool names clean and workspace-scoping trivial while avoiding local subprocess sandboxing in Slice 1; dual-mode HTTP brokering supports zero-CA reverse-proxy URLs (`/proxy/<vault>/<service>/...`) for new clients while providing an opt-in HTTPS CONNECT MITM listener so unmodified SDKs/CLIs with hardcoded API hosts can migrate cleanly off legacy MITM proxies; 5–15 minute OpenSSH CA certs eliminate static SSH key sprawl and minimize quantum signature windows.
- **Aggregated MCP bundles only:** Simplifies client URL count but collides tool names and can exceed harness tool-count limits.
- **Hosting local stdio MCP subprocesses inside MAST:** Turns a tight security broker into an arbitrary process runner and language-runtime host, drastically expanding attack surface.
- **Reverse-proxy HTTP mode only:** Eliminates TLS MITM complexity, but blocks retiring existing forward-proxy brokers for third-party CLIs whose upstream base URLs cannot be overridden.

## Consequences

- Slice 1 supports both MCP Streamable HTTP (`POST`/`GET`/`DELETE` with per-agent `Mcp-Session-Id` mapping and no premature stream timeouts) and legacy SSE (`endpoint` URL rewriting), plus headless OAuth 2.1 enrollment via both HTTPS callback URLs and paste-redirect fallback.
- Slice 3's optional HTTPS CONNECT MITM listener must enforce HTTP verb allowlisting, RFC 3986 path canonicalization (blocking `..` traversal), and strict SSRF/private-IP egress denial by default—fixing the structural gaps of legacy forward-only proxies.
- Generic login/password items default to brokered HTTP injection; raw secret checkout is disabled unless explicitly enabled and approved via a break-glass JIT Approval Request.
