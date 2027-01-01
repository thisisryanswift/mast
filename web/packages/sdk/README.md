# @mast/sdk

Zero-dependency TypeScript client for MAST. Uses the platform `fetch` (Node 18+, Deno, Bun, browsers).

## Agent plane

```ts
import { MastAgentClient, unwrapMcpOutcome } from "@mast/sdk";

const mast = new MastAgentClient({ baseUrl: "https://mast.example.com", token: process.env.MAST_AGENT_TOKEN! });

// MCP: works for /mcp/<vault>/<service> and /mcp/bundles/<slug>
const tools = await mast.mcpListTools("/mcp/bundles/dev");
const outcome = await mast.mcpCall("/mcp/personal/github", "create_issue", { repo: "acme/widgets", title: "Bug" });
switch (outcome.status) {
  case "ok": console.log(outcome.result.content); break;
  case "pending_approval": console.log("Waiting for approval", outcome.approvalId); break;
  case "policy_denied": console.log("Denied:", outcome.reason); break;
}
// Or throw MastApprovalPendingError / MastPolicyDeniedError instead:
const result = unwrapMcpOutcome(outcome);

// Outbound HTTP proxy (MAST injects the stored credential)
const res = await mast.proxyFetch("work", "openai", "/v1/models");

// SSH CA: short-lived OpenSSH user certificates
const cert = await mast.signSshCertificate(serviceId, { public_key, principals: ["deploy"], ttl_seconds: 300 });

// Break-glass checkout (only if the item opted in and policy allows/approves)
const login = await mast.checkoutSecret(serviceId, { reason: "incident 42" });
```

MCP sessions are cached per endpoint. If the server rejects a cached session with `404`/`400` (restart or expiry), the SDK re-initializes and retries the call once. Call `mast.resetMcpSession(path?)` to drop sessions yourself.

The token is sent only as `Authorization: Bearer`. Cookies are never sent, and the SDK drops any `Authorization` header you pass to `proxyFetch`.

## Management plane

`MastAdminClient` wraps `/api/v1` (Vaults, Services, credential rotation, Agents, Grants, Users/Invites, Bundles). It sends `X-MAST-CSRF: 1` on every mutating request. In Node it keeps the `mast_session` cookie it receives from `login()`/`register()`.

### Notification Channels

Use `MastAdminClient` to manage the signed-in User's Notification Channels.

- `listChannels()` returns `{ channels }`. Use each channel's `target_preview` to identify its destination.
- `createChannel({ kind, display_name, config, enabled })` returns `{ channel }`. The `enabled` flag is optional.
- `patchChannel(id, patch)` returns `{ channel }`. Send only changed fields. Omitting a field in `config` preserves its stored value.
- `testChannel(id)` sends a test notification. Check `delivered` and `detail` in the result.
- `deleteChannel(id)` removes the channel.

Responses omit tokens, signing secrets, ntfy topics, webhook URLs, and server URLs that may contain secrets. Supply replacements only when rotating them. To remove an ntfy or Matrix access token or a webhook signing secret, pass `{ config: { clear_secret: true } }` to `patchChannel`.

## Types

`src/types.ts` is the single TypeScript definition of the HTTP API in [`docs/api-contract.md`](../../../docs/api-contract.md). The Web UI re-exports it, so change a request or response type here only.

A client that handles sessions and step-up itself can reuse `managementRequest` (CSRF header, session cookie, JSON body), `readErrorResponse` and `queryString`, as the Web UI does.

## Errors

Non-2xx responses throw `MastSdkError` (`status`, `code`, `message`, `details`), parsed from the `{ error: { code, message, details } }` envelope.

`code` is the server's code as sent. That can be one the `MastErrorCode` type does not list, such as `upstream_auth_failed`, `service_disabled` (`/mcp`, CONNECT proxy, JIT, or upstream OAuth start), or `egress_forbidden`, so keep a default when you handle codes exhaustively. `responseCode` is the same code typed as a `string`, for comparing with such codes. If a response has no valid envelope, `code` follows from the status and `responseCode` is absent.
