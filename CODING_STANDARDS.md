# MAST Coding & Review Standards

Consult this document during **code review** (both `Standards` and `Spec` axes) and when making judgment calls that static checks cannot enforce. Mechanical rules (formatting, `clippy`, `biome`, `sqlx` boundaries, OSS hygiene, docs/CLI parity, `cargo-deny`) live in [scripts/verify.sh](scripts/verify.sh) and CI—never duplicate them into prose review comments.

## 1. Anti-Sprawl Blocking Bar

A finding is **blocking** only when all three hold:
1. **Concrete failure or invariant violation:** a human-reachable reproduction, a real security/data-integrity/atomicity bug, or a direct API/spec contract mismatch.
2. **Proportional, minimal fix:** the fix stays inside the task's seam without introducing speculative state machines, caches, or extra abstraction layers.
3. **Immutable spec:** never ratchet a review prompt across rounds by folding prior fix-round workarounds into the "intended spec."

Cap review-and-fix loops at **2 rounds**. If blocking findings remain after Round 2, stop and escalate to the maintainer with the diff and open findings.

## 2. Server-vs-UI Trust Boundary

- **Rust server is the single source of truth** for authentication, RBAC, disabled-User/disabled-granter enforcement, Vault lock (`423`), optimistic concurrency (`409` `expected_service_revision`), step-up freshness, and secret handling.
- **UI guards stay simple:** use `AbortController` / request sequencing (`useDialogWrite` / `requestQueue`) for in-flight safety and reload from the server after mutations.
- **One-round-trip cosmetic staleness is acceptable.** Do not demand client-side MVCC engines, replay queues, or synthetic multi-tab interval fences to paper over server-enforced invariants.
- **Never lie about security state on load failure:** a failed Grants/Audit/Members fetch must render an explicit unavailable/retry state, never `"0 grants"` or `"valid"`.

## 3. Security & Atomicity Review Checklist (Judgement Calls)

1. **Atomic state + actor + audit writes:** every mutating route must validate current actor/owner enabled state & role and commit both the state mutation and its `AuditRecord` inside one `BEGIN IMMEDIATE` transaction in `crates/mast-store`. Network discovery or upstream HTTP calls stay *outside* write locks.
2. **Fail-closed cross-broker parity:** changes to User/Agent/Service/Grant lifecycle (such as disabling a User, demoting an Admin, or disabling a Service) must behave consistently across *all* entrypoints: MCP gateway (`/mcp`), HTTP proxy (`/proxy` + CONNECT MITM), SSH CA (`/ssh/sign`), secret checkout, and Lease claim.
3. **No secret readback or test-log leakage:** DTOs never echo secret-bearing fields (including URL userinfo, path/query tokens, `ntfy` topics, webhook URLs, or `client_secret`). In tests, avoid `assert_eq!` or `panic!("{body}")` on payloads containing tokens, `Set-Cookie`, Vault keys, or passwords—assert with static messages.
4. **Tamper-evident audit invariants:** checkpointing/archiving must anchor archived prefixes into the live chain (`audit.archived`), reject empty-live-log verification without a verified checkpoint, use contiguous prefix cutoffs (`MIN(seq) - 1`, never `MAX(seq)` under clock skew), and write archives atomically (`.partial` + fsync + rename).
5. **Strict PATCH semantics:** distinguish omitted fields from explicit `null` and reject non-object payloads (`[]`) and unknown fields (`#[serde(deny_unknown_fields)]`). Validate user-facing string lengths by Unicode scalar count (`.chars().count()`), not UTF-8 byte length.

## 4. SDK & API Contract Compatibility

- `@mast/sdk` (`web/packages/sdk`) is the single source of truth for HTTP API types and error codes.
- Keep `MastErrorCode` synchronized with backend error codes while preserving unknown runtime error codes gracefully.
- Adding a new response DTO field must keep backward compatibility with existing fixtures unless the contract explicitly bumps major version.
- Every UI test covering an admin/member-differentiated route (e.g. `/account`, `/users`, `/approvals`) should exercise the **non-admin (`member`)** path as well as admin.

## 5. Codebase Health & Deep Modules

- Keep route handlers thin and cohesive; decompose pages or trait files before they cross ~700–800 lines or force parallel edits to coordinate by line ranges.
- Guard against classic code smells during refactors: speculative generality, shotgun surgery across unrelated crates, duplicate DTO definitions, swallowed promise rejections inside dialogs, and boolean flag proliferation.
- Keep `README.md`, `SECURITY.md`, and `docs/api-contract.md` honest about opt-in break-glass exceptions (such as password checkout) and aligned with [GLOSSARY.md](GLOSSARY.md).
