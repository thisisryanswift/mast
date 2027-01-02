import { describe, expect, it, vi } from "vitest";
import { MastAdminClient, type FetchLike } from "./index.js";

const BASE = "https://mast.test";

function json(status: number, body: unknown, headers?: HeadersInit): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: headers ?? { "Content-Type": "application/json" },
  });
}

describe("MastAdminClient", () => {
  it("sends audit filters and reads the verification checkpoint", async () => {
    const fetch = vi.fn<FetchLike>()
      .mockResolvedValueOnce(json(200, { events: [], next_before_seq: null }))
      .mockResolvedValueOnce(json(200, { valid: true, checked_count: 2, checkpoint_seq: 10, checkpoint_hash_hex: "a".repeat(128), archive_sha256_hex: "b".repeat(64), archived_at: 1234 }));
    const c = new MastAdminClient({ baseUrl: BASE, fetch });
    await c.listAudit({
      event_type: "auth.setup,auth.login",
      exclude_event_types: "auth.login",
      agent_token_id: "01TOK",
    });
    expect(fetch.mock.calls[0]![0]).toBe(
      `${BASE}/api/v1/audit?event_type=auth.setup%2Cauth.login&exclude_event_types=auth.login&agent_token_id=01TOK`,
    );
    const verified = await c.verifyAudit();
    expect(verified.checkpoint_seq).toBe(10);
    expect(verified.archive_sha256_hex).toBe("b".repeat(64));
    expect(verified.archived_at).toBe(1234);
    expect(fetch.mock.calls[1]![0]).toBe(`${BASE}/api/v1/audit/verify`);
    expect(fetch.mock.calls[1]![1]!.method).toBe("POST");
  });

  it("fetches the audit verifying key and signs a live checkpoint at contract paths", async () => {
    const fetch = vi
      .fn<FetchLike>()
      .mockResolvedValueOnce(
        json(200, {
          v: 1,
          suite_id: "ed25519-mldsa65-v1",
          key_id: "f".repeat(64),
          public_key: "mast-vk1-test",
        }),
      )
      .mockResolvedValueOnce(
        json(200, {
          checkpoint: {
            seq: 12,
            event_hash_hex: "a".repeat(128),
            kind: "live",
            archive_sha256_hex: null,
            suite_id: "ed25519-mldsa65-v1",
            key_id: "f".repeat(64),
            public_key: "mast-vk1-test",
            signature: "sig",
            signed_at: 1700000000000,
          },
        }),
      );
    const c = new MastAdminClient({ baseUrl: BASE, sessionCookie: "s", fetch });

    const vk = await c.auditVerifyingKey();
    expect(vk.suite_id).toBe("ed25519-mldsa65-v1");
    const cp = await c.createAuditCheckpoint();
    expect(cp.checkpoint.seq).toBe(12);

    const [getCall, postCall] = fetch.mock.calls;
    expect(`${getCall![1]!.method} ${getCall![0]}`).toBe(`GET ${BASE}/api/v1/audit/verifying-key`);
    expect(new Headers(getCall![1]!.headers).get("x-mast-csrf")).toBeNull();
    expect(`${postCall![1]!.method} ${postCall![0]}`).toBe(`POST ${BASE}/api/v1/audit/checkpoint`);
    expect(new Headers(postCall![1]!.headers).get("x-mast-csrf")).toBe("1");
  });

  it("sends X-MAST-CSRF only on mutating requests", async () => {
    const fetch = vi.fn<FetchLike>(async () => json(200, {}));
    const c = new MastAdminClient({ baseUrl: BASE, fetch });

    await c.listBundles();
    await c.createBundle({ slug: "dev", display_name: "Dev", services: [{ service_id: "s1", tool_prefix: "gh" }] });

    const [get, post] = fetch.mock.calls;
    expect(get![0]).toBe(`${BASE}/api/v1/bundles`);
    expect(new Headers(get![1]!.headers).get("x-mast-csrf")).toBeNull();
    expect(post![1]!.method).toBe("POST");
    expect(new Headers(post![1]!.headers).get("x-mast-csrf")).toBe("1");
    expect(JSON.parse(post![1]!.body as string)).toEqual({
      slug: "dev",
      display_name: "Dev",
      services: [{ service_id: "s1", tool_prefix: "gh" }],
    });
  });

  it("captures the mast_session cookie on login and replays it, without leaking it via toJSON", async () => {
    const headers = new Headers({ "Content-Type": "application/json" });
    headers.append("Set-Cookie", "mast_session=sess-secret; HttpOnly; Path=/; SameSite=Lax");
    const fetch = vi
      .fn<FetchLike>()
      .mockResolvedValueOnce(json(200, { user: { id: "u" }, step_up_valid_until: 1 }, headers))
      .mockResolvedValueOnce(json(200, { vaults: [] }));
    const c = new MastAdminClient({ baseUrl: BASE, fetch });

    await c.login("alice", "pw");
    await c.listVaults();

    expect(c.hasSession).toBe(true);
    expect(new Headers(fetch.mock.calls[1]![1]!.headers).get("cookie")).toBe("mast_session=sess-secret");
    expect(JSON.stringify(c)).not.toContain("sess-secret");
  });

  it("rotates credentials and manages invites at contract paths", async () => {
    const fetch = vi
      .fn<FetchLike>()
      .mockResolvedValueOnce(json(200, { service: { id: "s1" }, ssh_ca_public_key: "ssh-ed25519 CA" }))
      .mockResolvedValueOnce(json(201, { invite: { id: "i1" }, invite_token: "inv_tok" }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    const c = new MastAdminClient({ baseUrl: BASE, sessionCookie: "s", fetch });

    const rot = await c.rotateCredential("s1", { generate_ssh_ca: true });
    const inv = await c.createInvite({ role: "member", expires_in_hours: 48 });
    await c.deleteInvite("i1");

    expect(rot.ssh_ca_public_key).toBe("ssh-ed25519 CA");
    expect(inv.invite_token).toBe("inv_tok");
    expect(fetch.mock.calls.map(([u, i]) => `${i!.method} ${u}`)).toEqual([
      `PUT ${BASE}/api/v1/services/s1/credential`,
      `POST ${BASE}/api/v1/users/invites`,
      `DELETE ${BASE}/api/v1/users/invites/i1`,
    ]);
  });

  it("changes, disables and resets the 2FA of another User at contract paths", async () => {
    const fetch = vi
      .fn<FetchLike>()
      .mockResolvedValueOnce(json(200, { user: { id: "u/2", role: "admin", disabled_at: 5 } }))
      .mockResolvedValueOnce(json(200, { user: { id: "u/2", mfa_enabled: false }, changed: true }));
    const c = new MastAdminClient({ baseUrl: BASE, sessionCookie: "s", fetch });

    const patched = await c.patchUser("u/2", { role: "admin", disabled: true });
    const reset = await c.resetUserMfa("u/2");

    expect(patched.user.disabled_at).toBe(5);
    expect(reset.changed).toBe(true);
    expect(fetch.mock.calls.map(([u, i]) => `${i!.method} ${u}`)).toEqual([
      `PATCH ${BASE}/api/v1/users/u%2F2`,
      `POST ${BASE}/api/v1/users/u%2F2/reset-mfa`,
    ]);
    expect(JSON.parse(fetch.mock.calls[0]![1]!.body as string)).toEqual({ role: "admin", disabled: true });
    for (const [, init] of fetch.mock.calls) expect(new Headers(init!.headers).get("x-mast-csrf")).toBe("1");
  });

  it("manages Vault Memberships and rotates the Vault Key at contract paths", async () => {
    const fetch = vi.fn<FetchLike>(async () => json(200, {}));
    const c = new MastAdminClient({ baseUrl: BASE, fetch });

    await c.listVaultMembers("v1");
    await c.addVaultMember("v1", { user_id: "u2", role: "editor" });
    await c.updateVaultMember("v1", "u2", { role: "member" });
    await c.removeVaultMember("v1", "u2");
    await c.rotateVaultKey("v1");

    expect(fetch.mock.calls.map(([url, init]) => `${init!.method} ${url}`)).toEqual([
      `GET ${BASE}/api/v1/vaults/v1/members`,
      `POST ${BASE}/api/v1/vaults/v1/members`,
      `PATCH ${BASE}/api/v1/vaults/v1/members/u2`,
      `DELETE ${BASE}/api/v1/vaults/v1/members/u2`,
      `POST ${BASE}/api/v1/vaults/v1/rotate-key`,
    ]);
    expect(JSON.parse(fetch.mock.calls[1]![1]!.body as string)).toEqual({ user_id: "u2", role: "editor" });
    expect(JSON.parse(fetch.mock.calls[2]![1]!.body as string)).toEqual({ role: "member" });
  });

  it("changes the User's password at the contract path", async () => {
    const fetch = vi.fn<FetchLike>(async () => json(200, { changed: true }));
    const c = new MastAdminClient({ baseUrl: BASE, sessionCookie: "s", fetch });

    await expect(
      c.changePassword({ current_password: "old-password-123", new_password: "new-password-456" }),
    ).resolves.toEqual({ changed: true });

    const [url, init] = fetch.mock.calls[0]!;
    expect(`${init!.method} ${url}`).toBe(`POST ${BASE}/api/v1/auth/change-password`);
    expect(new Headers(init!.headers).get("x-mast-csrf")).toBe("1");
    expect(JSON.parse(init!.body as string)).toEqual({
      current_password: "old-password-123",
      new_password: "new-password-456",
    });
  });

  it("saves a Grant's settings and rules in one conditional request", async () => {
    const fetch = vi.fn<FetchLike>(async () => json(200, { grant: { id: "g1" } }));
    const c = new MastAdminClient({ baseUrl: BASE, fetch });
    const body = {
      rules: [{ capability: "\\*", effect: "allow" as const, priority: 0 }],
      unknown_tool_action: "deny" as const,
      expected_rule_ids: ["r1"],
    };
    await c.putGrantRules("g1", body);
    const [url, init] = fetch.mock.calls[0]!;
    expect(`${init!.method} ${url}`).toBe(`PUT ${BASE}/api/v1/grants/g1/rules`);
    expect(JSON.parse(init!.body as string)).toEqual(body);
  });

  it("reads Grant Presets, previews drafts and syncs tools at contract paths", async () => {
    const fetch = vi.fn<FetchLike>(async () => json(200, {}));
    const c = new MastAdminClient({ baseUrl: BASE, fetch });
    await c.getServicePresets("s1");
    await c.getServicePresets("s1", { grant_id: "g1", preset: "read_ask" });
    await c.syncTools("s1");
    await c.previewPolicy("s1", { grant_id: "g1", rules: [] });
    await c.patchGrant("g1", { revoked: false, expected_grant_revision: "rev", expected_service_revision: "s" });
    await c.patchAgent("a1", { display_name: "Ops Bot", description: "Updated", disabled: true });
    expect(fetch.mock.calls.map(([url, init]) => `${init!.method} ${url}`)).toEqual([
      `GET ${BASE}/api/v1/services/s1/presets`,
      `GET ${BASE}/api/v1/services/s1/presets?grant_id=g1&preset=read_ask`,
      `POST ${BASE}/api/v1/services/s1/tools/sync`,
      `POST ${BASE}/api/v1/services/s1/policy-preview`,
      `PATCH ${BASE}/api/v1/grants/g1`,
      `PATCH ${BASE}/api/v1/agents/a1`,
    ]);
    expect(JSON.parse(fetch.mock.calls[5]![1]!.body as string)).toEqual({
      display_name: "Ops Bot",
      description: "Updated",
      disabled: true,
    });
  });

  /** A whole answer of the preview endpoint. */
  const impact = {
    service_revision: "rev",
    hosts_widened: true,
    credentials_invalidated: true,
    invalidated_credential_kinds: ["generic_login", "oauth21_client"],
    oauth_client_cleared: true,
    oauth_client_secret_cleared: false,
    oauth_flows_cleared: false,
    discovered_tools_cleared: false,
    active_leases_revoked: 0,
    pending_approvals_expired: 2,
  };

  it("previews an edit without its client secret, then saves it whole", async () => {
    const fetch = vi.fn<FetchLike>(async () => json(200, impact));
    const c = new MastAdminClient({ baseUrl: BASE, fetch });
    const oauth_client = { client_id: "c", client_secret: "never-previewed", token_auth_method: "basic" as const };
    const edit = { display_name: "New", oauth_client };

    await c.previewServiceEdit("s/1", edit);
    await c.patchService("s/1", { ...edit, expected_service_revision: "rev" });

    const [preview, patch] = fetch.mock.calls;
    expect(`${preview![1]!.method} ${preview![0]}`).toBe(`POST ${BASE}/api/v1/services/s%2F1/edit-preview`);
    expect(new Headers(preview![1]!.headers).get("x-mast-csrf")).toBe("1");
    expect(JSON.parse(preview![1]!.body as string)).toEqual({
      display_name: "New",
      oauth_client: { client_id: "c", token_auth_method: "basic", client_secret_withheld: true },
    });
    expect(`${patch![1]!.method} ${patch![0]}`).toBe(`PATCH ${BASE}/api/v1/services/s%2F1`);
    expect(JSON.parse(patch![1]!.body as string)).toEqual({ ...edit, expected_service_revision: "rev" });
  });

  it("previews a public or unchanged client secret as what it is", async () => {
    const fetch = vi.fn<FetchLike>(async () => json(200, impact));
    const c = new MastAdminClient({ baseUrl: BASE, fetch });
    const edits = [
      { proxy_config: { allowed_hosts: ["a.example.com"] } },
      { oauth_client: { client_id: "c" } },
      { oauth_client: { client_id: "c", preserve_client_secret: true as const } },
      // A preview request already.
      { oauth_client: { client_id: "c", client_secret_withheld: true as const } },
    ];
    for (const edit of edits) await c.previewServiceEdit("s1", edit);
    expect(fetch.mock.calls.map(([, init]) => JSON.parse(init!.body as string))).toEqual(edits);
  });

  it("previews nothing of a reused draft but what the endpoint knows", async () => {
    const fetch = vi.fn<FetchLike>(async () => json(200, impact));
    const c = new MastAdminClient({ baseUrl: BASE, fetch });
    const known = {
      display_name: "New",
      upstream_url: "https://api.example.com",
      mcp_transport: "auto" as const,
      audit_redaction_mode: "keys_only" as const,
      enabled: false,
      proxy_config: { allowed_hosts: ["api.example.com"] },
      expected_service_revision: "rev",
    };
    const client = {
      client_id: "c",
      scopes: ["read"],
      authorize_url: "https://auth.example.com/authorize",
      token_url: "https://auth.example.com/token",
      issuer: "https://auth.example.com",
      token_auth_method: "basic" as const,
    };
    const draft = {
      ...known,
      slug: "new",
      static_secret: { header_name: "X-Api-Key", value: "SECRET-value", cookie_value: "SECRET-cookie" },
      generic_login: { username: "u", password: "SECRET-password", notes: "SECRET-notes" },
      oauth_client: { ...client, client_secret: "SECRET-client", refresh_token: "SECRET-refresh" },
    };
    await c.previewServiceEdit("s1", draft);
    const body = fetch.mock.calls[0]![1]!.body as string;
    expect(body).not.toContain("SECRET");
    expect(JSON.parse(body)).toEqual({ ...known, oauth_client: { ...client, client_secret_withheld: true } });
  });

  it("accepts a preview only if all of it is there and makes sense", async () => {
    const preview = (body: unknown) => {
      const fetch = vi.fn<FetchLike>(async () => json(200, body));
      return new MastAdminClient({ baseUrl: BASE, fetch }).previewServiceEdit("s1", { enabled: false });
    };
    await expect(preview({ ...impact, added_later: 1 })).resolves.toEqual(impact);
    const secretOnly = {
      ...impact,
      credentials_invalidated: false,
      invalidated_credential_kinds: [],
      oauth_client_cleared: false,
      oauth_client_secret_cleared: true,
    };
    await expect(preview(secretOnly)).resolves.toEqual(secretOnly);
    const missing = Object.keys(impact).map((field) => ({ ...impact, [field]: undefined }));
    const wrong = [
      { service_revision: "" },
      { service_revision: 7 },
      { hosts_widened: "false" },
      { oauth_flows_cleared: 0 },
      { discovered_tools_cleared: null },
      { active_leases_revoked: -1 },
      { active_leases_revoked: "0" },
      { pending_approvals_expired: 1.5 },
      { invalidated_credential_kinds: "generic_login" },
      { invalidated_credential_kinds: ["generic_login", 1] },
      { invalidated_credential_kinds: ["oauth21_client", "something_else"] },
      { invalidated_credential_kinds: ["oauth21_client", "oauth21_client"] },
      { credentials_invalidated: false },
      { invalidated_credential_kinds: [] },
      { oauth_client_cleared: false },
      { oauth_client_secret_cleared: "true" },
      { oauth_client_secret_cleared: true },
    ].map((change) => ({ ...impact, ...change }));
    for (const body of [{}, null, [], "ok", ...missing, ...wrong]) {
      await expect(preview(body), JSON.stringify(body)).rejects.toMatchObject({ code: "invalid_response" });
    }
  });

  it("reads OAuth scope metadata and starts OAuth with the chosen scopes", async () => {
    const metadata = {
      scopes_supported: ["mail.read", "cards:read"],
      configured_scopes: [],
      configured_scopes_truncated: false,
      sensitive_scopes: ["cards:read"],
    };
    const fetch = vi
      .fn<FetchLike>()
      .mockResolvedValueOnce(json(200, metadata))
      .mockResolvedValue(json(200, { state: "st" }));
    const c = new MastAdminClient({ baseUrl: BASE, fetch });

    const found = await c.oauthMetadata("s/1");
    expect(found).toEqual(metadata);
    const scopes = found.scopes_supported.filter((s) => !found.sensitive_scopes.includes(s));
    await c.oauthStart("s/1", { callback_mode: "paste_redirect", scopes });

    const [get, post] = fetch.mock.calls;
    expect(`${get![1]!.method} ${get![0]}`).toBe(`GET ${BASE}/api/v1/services/s%2F1/oauth/metadata`);
    expect(new Headers(get![1]!.headers).get("x-mast-csrf")).toBeNull();
    expect(`${post![1]!.method} ${post![0]}`).toBe(`POST ${BASE}/api/v1/services/s%2F1/oauth/start`);
    expect(JSON.parse(post![1]!.body as string)).toEqual({ callback_mode: "paste_redirect", scopes: ["mail.read"] });
  });

  it("surfaces a refused OAuth metadata request", async () => {
    const fetch = vi.fn<FetchLike>(async () =>
      json(403, { error: { code: "forbidden", message: "Vault owner or editor role required" } }),
    );
    await expect(new MastAdminClient({ baseUrl: BASE, fetch }).oauthMetadata("s1")).rejects.toMatchObject({
      status: 403,
      code: "forbidden",
    });
  });

  it("surfaces step_up_required as a typed error", async () => {
    const fetch = vi.fn<FetchLike>(async () =>
      json(403, { error: { code: "step_up_required", message: "Step-up required" } }),
    );
    await expect(new MastAdminClient({ baseUrl: BASE, fetch }).deleteBundle("b1")).rejects.toMatchObject({
      status: 403,
      code: "step_up_required",
    });
  });

  it("calls the Passkey second-factor endpoints at contract paths", async () => {
    const fetch = vi
      .fn<FetchLike>()
      .mockResolvedValueOnce(json(200, { webauthn_challenge_id: "wa-1", publicKey: { challenge: "c" } }))
      .mockResolvedValueOnce(json(200, { user: { id: "u" }, step_up_valid_until: 1 }));
    const c = new MastAdminClient({ baseUrl: BASE, fetch });

    const start = await c.mfaPasskeyStart("mfa-1");
    await c.mfaPasskeyFinish({
      challenge_id: "mfa-1",
      webauthn_challenge_id: start.webauthn_challenge_id,
      credential: { id: "cred" },
    });

    expect(fetch.mock.calls.map(([u, i]) => `${i!.method} ${u}`)).toEqual([
      `POST ${BASE}/api/v1/auth/mfa/passkey/start`,
      `POST ${BASE}/api/v1/auth/mfa/passkey/finish`,
    ]);
  });

  it("calls the Passkey approval proof endpoints and preserves approval_mode on Grant rules", async () => {
    const fetch = vi
      .fn<FetchLike>()
      .mockResolvedValueOnce(json(200, { grant: { id: "g1" } }))
      .mockResolvedValueOnce(
        json(200, {
          challenge_id: "ap-ch-1",
          publicKey: { challenge: "det-ch", userVerification: "required" },
          proof_challenge: {
            v: 1,
            domain: "mast.approval-proof.v1",
            aud: "https://mcp.example.com",
            approval_id: "ap/1",
            expires_at: 1_700_000_060_000,
            capability: "delete_record",
            call_hash: "a".repeat(128),
          },
        }),
      )
      .mockResolvedValueOnce(json(200, { approval: { id: "ap/1", status: "approved" }, lease_id: "l1" }));
    const c = new MastAdminClient({ baseUrl: BASE, sessionCookie: "s", fetch });

    await c.putGrantRules("g1", {
      rules: [{ capability: "delete_record", effect: "ask", approval_mode: "once_passkey", priority: 10 }],
    });
    const start = await c.passkeyApproveStart("ap/1");
    expect(start.proof_challenge.aud).toBe("https://mcp.example.com");
    await c.passkeyApproveFinish("ap/1", {
      challenge_id: start.challenge_id,
      credential: { id: "cred-1", type: "public-key" },
      vault_master_password: "secret-vault-password",
    });

    expect(fetch.mock.calls.map(([u, i]) => `${i!.method} ${u}`)).toEqual([
      `PUT ${BASE}/api/v1/grants/g1/rules`,
      `POST ${BASE}/api/v1/approvals/ap%2F1/passkey-approve/start`,
      `POST ${BASE}/api/v1/approvals/ap%2F1/passkey-approve/finish`,
    ]);
    expect(JSON.parse(fetch.mock.calls[0]![1]!.body as string)).toEqual({
      rules: [{ capability: "delete_record", effect: "ask", approval_mode: "once_passkey", priority: 10 }],
    });
    expect(JSON.parse(fetch.mock.calls[2]![1]!.body as string)).toEqual({
      challenge_id: "ap-ch-1",
      credential: { id: "cred-1", type: "public-key" },
      vault_master_password: "secret-vault-password",
    });
    for (const [, init] of fetch.mock.calls) {
      expect(new Headers(init!.headers).get("x-mast-csrf")).toBe("1");
    }
  });
});
