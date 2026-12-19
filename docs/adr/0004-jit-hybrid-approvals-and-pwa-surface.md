---
status: accepted
date: 2026-12-19
---

# Hybrid Wait-Then-Ticket JIT Approvals and Authoritative PWA Step-Up Surface

When an Agent triggers an `ask` Policy Rule, MAST uses a hybrid wait-then-ticket protocol—holding the call open briefly (~20s) for instant single-turn approval before returning a durable `pending_approval` ticket—and treats the MAST mobile-friendly PWA with Passkey step-up as the sole authoritative approval surface, fed by pluggable fire-and-forget notification dispatchers (`ntfy` first-class).

## Considered Options

- **Hybrid wait-then-ticket + authoritative PWA with Passkey step-up + pluggable alert dispatchers (chosen):** Delivers 1-turn responsiveness when the human taps Approve within seconds, avoids hitting 30–60s MCP client timeouts when the human takes longer, keeps approval authority strictly inside MAST's WebAuthn-authenticated session (never trusting chat replies or unauthenticated push-action buttons), and cleanly integrates with self-hosted `ntfy`, Matrix, Slack, and generic webhooks.
- **Immediate async ticket only:** Always forces an extra LLM retry/poll turn even when the owner approves in 3 seconds.
- **Pure blocking long-poll (2–5 minutes):** Breaks coding harnesses with short MCP tool-call timeouts.
- **In-channel interactive approvals (Matrix reaction / ntfy direct HTTP action):** Faster from a notification shade, but delegates privileged secret execution authority to third-party messaging/push channels without Passkey biometric step-up.

## Consequences

- One-off approvals are cryptographically bound to `SHA-512(agent_id, service_id, capability, canonical_args)` and single-use, preventing argument tampering or replay between request and execution.
- Users can approve once, grant a short-TTL Lease, promote to a standing `allow` rule, or deny (triggering a per-call-hash cooldown alongside per-agent pending-request caps to stop prompt-injected approval spam).
- When a RAM-Locked Vault is locked at request time, the PWA supports a combined **Unlock + Approve** flow in a single Passkey/master-password step without ever exposing raw credentials to the requesting Agent.
