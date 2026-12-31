# MAST

MAST (Managed Access, Secrets, and Trust) is a self-hosted capability broker, encrypted secret vault, and central MCP OAuth 2.1 gateway that lets AI agents invoke scoped capabilities without holding raw long-lived credentials.

## Language

### Principals & Organization

**User**:
A human principal who owns vaults, registers agents, configures policies, and approves or denies high-privilege requests. ("Account & Security" is an accepted UI page title for a User's self-service security console.)
_Avoid_: Account (in body copy/labels), admin (as a standalone noun), human

**Agent**:
A non-human client identity (such as a coding harness, workspace context, or unattended background worker) owned by a User and authorized to invoke brokered capabilities.
_Avoid_: Bot, client, harness, worker

**Vault**:
A security, namespace, and lock boundary—owned by one or more Users via Vault Memberships—that groups Services and Credentials under a single Vault Key and Vault Lock Policy.
_Avoid_: Folder, project, workspace, environment

**Vault Membership**:
An explicit role binding (`owner`, `editor`, or `member`) granting a User scoped management, Agent-granting, or JIT approval authority over a Shared Vault, backed by a per-member post-quantum Vault Key wrapper for `ram_locked` Vaults.
_Avoid_: Team permission, share link, collaborator

**Service**:
A named upstream integration inside a Vault (such as a remote MCP server, HTTP API target, or SSH host group) exposed to Agents through MAST's policy-enforced endpoints.
_Avoid_: Upstream, integration, connector, target

**Credential**:
Encrypted authentication material inside a Vault (such as an OAuth 2.1 token set, static API key, SSH CA key, or generic login secret) used exclusively by MAST to execute authorized calls on an Agent's behalf.
_Avoid_: Secret, key, token

### Authorization & Brokering

**Grant**:
An explicit authorization binding an Agent to a Service, defining the default posture and holding the Policy Rules that govern what that Agent may invoke.
_Avoid_: Permission, binding, assignment

**Policy Rule**:
A deterministic three-state rule (`allow`, `ask`, or `deny`) on a Grant matching a capability (such as an MCP tool name, HTTP method and path, or SSH command) with optional argument constraints.
_Avoid_: ACL, filter, scope

**Grant Preset**:
A named starting point (`read_only`, `read_ask`, or `ask_all`) that suggests explicit Policy Rules for a Service's discovered tools, for a User to review and save on a Grant. It has no effect once applied: only the saved Policy Rules decide calls.
_Avoid_: Template, role, profile, policy level

**Approval Request**:
A durable, time-bounded record created when an Agent triggers an `ask` Policy Rule, bound to the cryptographic hash of the exact requested operation until a User approves, denies, or lets it expire.
_Avoid_: Prompt, ticket, pending call

**Lease**:
A time-limited authorization issued by a User when resolving an Approval Request—either a single-use exact-call authorization or a short-TTL window for matching calls on that Service.
_Avoid_: Temporary grant, session override

**Bundle**:
An optional curated endpoint aggregating selected tools from multiple Services under prefixed tool names for Agents that prefer a single MCP URL.
_Avoid_: Aggregator, virtual server, pack

**Audit Event**:
An append-only, hash-chained record of every brokered allow, refusal, approval decision, and vault lifecycle change, storing sanitized metadata and never raw Credential material.
_Avoid_: Log entry, trace

### Vault Security & Lifecycle

**Vault Lock Policy**:
The per-Vault unseal rule determining whether a Vault unlocks automatically on boot via a sealed host key or remains RAM-locked behind a User's master password or Passkey until explicitly unlocked.
_Avoid_: Unseal mode, vault mode

**Panic Lock**:
An immediate User-triggered action that zeroizes unlocked Vault Keys in memory, halting brokered execution for lockable Vaults until explicitly re-unlocked.
_Avoid_: Kill switch, emergency stop

**Recovery Kit**:
An offline, hybrid post-quantum encrypted backup of a Vault's key material allowing a User to recover access after host loss or forgotten credentials.
_Avoid_: Backup key, master export
