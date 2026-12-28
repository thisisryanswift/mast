---
status: accepted
date: 2026-12-19
---

# Dual Auth Plane, Fail-Closed 3-State Policy Engine, and Opt-In Cross-User Grants

MAST separates human authentication (built-in local accounts + WebAuthn/Passkeys with biometric step-up, plus optional OIDC SSO later) from agent authentication (scoped, revocable opaque 256-bit Bearer tokens, plus optional inbound OAuth 2.1 PKCE later), evaluates every capability through a strict default-deny 3-state policy engine (`allow` / `ask` / `deny`), and requires explicit opt-in grants before cross-user requests can even reach an owner.

## Considered Options

- **Built-in Local + Passkeys for humans, opaque Bearer tokens for agents, 3-state default-deny policy, opt-in cross-user grants (chosen):** Zero external IdP dependency to self-host, native biometric phone step-up for JIT approvals, eliminates per-harness interactive OAuth sprawl (`N services × M harnesses`), avoids Shor-vulnerable asymmetric JWTs on the hot path, and prevents cross-user enumeration or notification spam.
- **External OIDC IdP only for humans / full OAuth 2.1 AS only for agents:** Forces every self-hoster to run an external IdP and re-introduces repetitive interactive OAuth logins across every local coding harness.
- **Denylist (allow-by-default) per granted service:** Fails open whenever an upstream MCP server introduces a new destructive tool.
- **External policy engine (Cedar / OPA Rego) from Day 1:** Adds significant UX and policy-authoring friction for a 1Password-like human-managed vault; deterministic 3-state rules cover 99% of capability policies cleanly and remain auditable in a simple UI.
- **Open cross-user service directory with knock requests:** Creates an enumeration and phone-notification spam vector across users on a shared MAST instance.

## Consequences

- Every protected endpoint fails closed on missing, malformed, revoked, or expired credentials—never passing through upstream tokens or falling back to an implicit default principal.
- Policy precedence is deterministic: explicit `deny` > explicit `allow` > explicit `ask` > the Grant's `unknown_tool_action` (`deny` unless a User opts into `ask`). Neither rule priority nor how specific a pattern is changes this order. A newly discovered tool that no rule matches is never silently allowed, but an existing `allow` pattern such as `get_*` does cover new tools that match it.
- Upstream MCP annotations (`readOnlyHint`, `destructiveHint`, …) are untrusted. They may shape the rules a Grant Preset suggests for review, and are never consulted when a call or listing is evaluated.
- A User decides on what a policy *does*, not on how it is written. Before a change that permits more is saved, the server evaluates the whole draft with the policy engine and the User confirms the effective difference. No client re-implements matching.
- A reviewed change applies only to what was reviewed. Writes carry opaque revisions of the Grant and the Service, and the write lock also covers the actor's current authority. Restoring a revoked Grant is always a separate, explicit intent bound to that revoked state and to the Service it applies to; no write infers it. Revoking is never conditional.
- In Slice 4 multi-user sharing, an ungranted Agent calling another User's Service receives an opaque `403`/`404` refusal and triggers zero notifications to the Service owner.
