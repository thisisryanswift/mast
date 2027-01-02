import { act, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import type { AuditEventDto, AuditListResponse, AuditQuery } from "@/lib/types";
import { authStatus, deferred, renderWithApi, renderWithAuth, service, stubApi, user, vault } from "@/test/utils";
import { AuditPage } from "./AuditPage";

const entry: AuditEventDto = {
  seq: 12,
  id: "e12",
  occurred_at: 1_700_000_000_000,
  event_type: "auth.login",
  actor_kind: "user",
  actor_id: "01USER",
  vault_id: null,
  service_id: null,
  credential_id: null,
  capability: null,
  decision: "info",
  reason: "Login succeeded",
  sanitized_meta: { method: "password" },
  event_hash_hex: "b".repeat(128),
};

const empty: AuditListResponse = { events: [], next_before_seq: null };

const lookups = {
  listAgents: async () => ({ agents: [{ id: "01AG", slug: "build", disabled_at: null }] }),
  listVaults: async () => ({ vaults: [vault()] }),
  listServices: async () => ({ services: [service()] }),
  directory: async () => ({
    users: [{ id: "01USER", username: "operator", display_name: "Operator" }],
    agents: [],
  }),
};

describe("Audit Log", () => {
  it("keeps decision and event filters together, pausing noise exclusions for explicit proxy or discovery searches", async () => {
    const api = stubApi({ ...lookups, listAudit: async () => empty });
    renderWithApi(<AuditPage />, api);
    expect(await screen.findByText("No Audit Events yet")).toBeInTheDocument();

    const event = screen.getByLabelText("Event");
    const hide = screen.getByRole("checkbox", { name: "Hide polling & discovery" });
    const proxy = "http.proxy_call,http.proxy_passthrough";
    const discovery = "mcp.tools_list,mcp.resources_list,mcp.prompts_list,mcp.bundle_tools_list";
    const exclude = `${proxy},${discovery}`;

    await userEvent.selectOptions(screen.getByLabelText("Decision"), "deny");
    await userEvent.click(hide);
    expect(api.listAudit).toHaveBeenLastCalledWith(
      expect.objectContaining({ decision: "deny", exclude_event_types: exclude }),
      expect.any(AbortSignal),
    );
    expect(await screen.findByText("No Audit Events match these filters.")).toBeInTheDocument();

    for (const [label, value] of [
      ["HTTP proxy calls", proxy],
      ["MCP discovery", discovery],
    ] as const) {
      await userEvent.selectOptions(event, label);
      expect(hide).toBeDisabled();
      expect(hide).not.toBeChecked();
      expect(api.listAudit).toHaveBeenLastCalledWith(
        expect.objectContaining({ event_type: value, exclude_event_types: undefined }),
        expect.any(AbortSignal),
      );
    }

    await userEvent.selectOptions(event, screen.getByRole("option", { name: "Tool & Credential calls" }));
    expect(hide).toBeEnabled();
    expect(hide).toBeChecked();
    expect(api.listAudit).toHaveBeenLastCalledWith(
      expect.objectContaining({
        decision: "deny",
        exclude_event_types: exclude,
        event_type:
          "mcp.tool_call,mcp.bundle_tool_call,mcp.prompts_get,mcp.resources_read,mcp.service_disabled,secret.break_glass_checkout,ssh.cert_signed",
      }),
      expect.any(AbortSignal),
    );

    await userEvent.click(hide);
    await userEvent.selectOptions(event, "All Audit Events");
    expect(api.listAudit).toHaveBeenLastCalledWith(
      expect.objectContaining({ event_type: undefined, exclude_event_types: undefined }),
      expect.any(AbortSignal),
    );

    await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(await screen.findByText("No Audit Events yet")).toBeInTheDocument();
  });

  it("includes Agent, Bundle, authentication, notification and archival events in grouped optgroups", async () => {
    const api = stubApi({ ...lookups, listAudit: async () => empty });
    renderWithApi(<AuditPage />, api);
    await screen.findByText("No Audit Events yet");

    const filter = screen.getByLabelText<HTMLSelectElement>("Event");
    expect(Array.from(filter.querySelectorAll("optgroup"), (g) => g.label)).toEqual([
      "Agent Traffic",
      "Access & Policy",
      "Vaults & Credentials",
      "Auth & System",
    ]);

    const groups = Array.from(filter.options, (option) => option.value.split(","));
    for (const group of groups) expect(group.length).toBeLessThanOrEqual(32);
    expect(groups.flat()).toEqual(
      expect.arrayContaining([
        "notification.channel_created",
        "notification.channel_updated",
        "notification.channel_deleted",
        "notification.delivery_failed",
        "oauth.inbound_client_registered",
        "oauth.inbound_authorized",
        "oauth.inbound_token_issued",
        "auth.pq_key_created",
        "cli_login_approved",
        "cli_login_denied",
        "audit.archived",
        "audit.checkpoint_signed",
      ]),
    );

    await userEvent.selectOptions(filter, screen.getByRole("option", { name: "Agents & Bundles" }));
    expect(api.listAudit).toHaveBeenLastCalledWith(
      expect.objectContaining({
        event_type:
          "agent.created,agent.updated,agent.deleted,agent.token_created,agent.token_revoked,bundle.created,bundle.updated,bundle.deleted",
      }),
      expect.any(AbortSignal),
    );
  });

  it("resolves Users, Agents, Vaults and Services in the 2-pane ledger and inspector with keyboard selection", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });

    const api = stubApi({
      ...lookups,
      listAudit: async () => ({
        events: [
          entry,
          {
            ...entry,
            seq: 11,
            id: "e11",
            event_type: "mcp.tool_call",
            actor_kind: "agent",
            actor_id: "01AG",
            vault_id: "01VAULT",
            service_id: "01SVC",
            credential_id: "01CRED",
            capability: "create_issue",
            decision: "error",
            reason: "Upstream timeout",
            sanitized_meta: { tool: "create_issue" },
          },
        ],
        next_before_seq: null,
      }),
    });
    renderWithApi(<AuditPage />, api);

    const list = await screen.findByRole("list", { name: "Audit Events" });
    expect(within(list).getByText("@operator")).toBeInTheDocument();
    expect(within(list).getByText("build")).toBeInTheDocument();

    // First row is selected by default in the right inspector.
    const inspector = screen.getByRole("complementary", { name: "Audit Event details" });
    expect(within(inspector).getByRole("heading", { name: "auth.login" })).toBeInTheDocument();
    expect(within(inspector).getByText("e12")).toBeInTheDocument();

    // Keyboard activation selects event #11 into the inspector.
    const rowButton = within(list).getByRole("button", { name: "Inspect Audit Event #11" });
    rowButton.focus();
    await userEvent.keyboard("{Enter}");
    expect(rowButton).toHaveAttribute("aria-current", "true");
    expect(within(inspector).getByRole("heading", { name: "mcp.tool_call" })).toBeInTheDocument();
    expect(within(inspector).getByText("Personal")).toBeInTheDocument();
    expect(within(inspector).getByText("01VAULT")).toBeInTheDocument();
    expect(within(inspector).getByText("personal/github")).toBeInTheDocument();
    expect(within(inspector).getByText("01CRED")).toBeInTheDocument();
    expect(within(inspector).getByLabelText("Sanitized metadata")).toHaveTextContent("create_issue");

    // Copy buttons work for both SHA-512 hash and Sanitized metadata JSON.
    await userEvent.click(within(inspector).getByRole("button", { name: "Copy hash" }));
    expect(writeText).toHaveBeenCalledWith("b".repeat(128));
    await userEvent.click(within(inspector).getByRole("button", { name: "Copy JSON" }));
    expect(writeText).toHaveBeenLastCalledWith(JSON.stringify({ tool: "create_issue" }, null, 2));
  });

  it("supports j/k row stepping and r refresh shortcuts while ignoring form inputs", async () => {
    const api = stubApi({
      ...lookups,
      listAudit: async () => ({
        events: [entry, { ...entry, seq: 11, id: "e11", event_type: "vault.locked" }],
        next_before_seq: null,
      }),
    });
    renderWithApi(<AuditPage />, api);

    const inspector = await screen.findByRole("complementary", { name: "Audit Event details" });
    expect(within(inspector).getByRole("heading", { name: "auth.login" })).toBeInTheDocument();

    await userEvent.keyboard("j");
    expect(within(inspector).getByRole("heading", { name: "vault.locked" })).toBeInTheDocument();

    await userEvent.keyboard("k");
    expect(within(inspector).getByRole("heading", { name: "auth.login" })).toBeInTheDocument();

    const callsBefore = (api.listAudit as ReturnType<typeof vi.fn>).mock.calls.length;
    await userEvent.keyboard("r");
    expect((api.listAudit as ReturnType<typeof vi.fn>).mock.calls.length).toBeGreaterThan(callsBefore);

    // Typing 'j' in search does not trigger shortcut stepping.
    const search = screen.getByLabelText("Search loaded events");
    await userEvent.click(search);
    await userEvent.keyboard("j");
    expect(search).toHaveValue("j");
  });

  it("resolves disabled Users for admins and explains user-scoped ledger vs instance-wide verify for Members", async () => {
    const adminApi = stubApi({
      ...lookups,
      authStatus: async () => authStatus({ authenticated: true, user: user({ role: "admin" }) }),
      listUsers: async () => ({
        users: [
          user({ id: "01USER", username: "operator", disabled_at: null }),
          user({ id: "02USER", username: "former", disabled_at: 1_700_000_000_000 }),
        ],
      }),
      listAudit: async () => ({
        events: [{ ...entry, seq: 20, actor_kind: "user", actor_id: "02USER" }],
        next_before_seq: null,
      }),
    });
    const { unmount } = renderWithAuth(<AuditPage />, adminApi, "/audit", "/audit");

    const list = await screen.findByRole("list", { name: "Audit Events" });
    expect(await within(list).findByText("@former (disabled)")).toBeInTheDocument();
    const actorSelect = screen.getByLabelText<HTMLSelectElement>("Actor");
    expect(Array.from(actorSelect.options, (o) => o.text)).toContain("@former (disabled)");
    unmount();

    // Non-admin Member sees explicit scope note and never calls /users.
    const memberApi = stubApi({
      ...lookups,
      authStatus: async () => authStatus({ authenticated: true, user: user({ id: "03USER", username: "alice", role: "member" }) }),
      listAudit: async () => ({ events: [entry], next_before_seq: null }),
      verifyAudit: async () => ({
        valid: true,
        checked_count: 420,
        first_invalid_seq: null,
        head_hash_hex: entry.event_hash_hex,
      }),
    });
    renderWithAuth(<AuditPage />, memberApi, "/audit", "/audit");
    expect(
      await screen.findByText("Showing your Audit Events; chain verification covers the full instance ledger."),
    ).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Verify SHA-512 Chain" }));
    expect(await screen.findByText("(instance-wide)")).toBeInTheDocument();
  });

  it("resolves other Users' Agents, groups Services by Vault label, and offers Retry when a Vault fails", async () => {
    let failUnavailable = true;
    const api = stubApi({
      ...lookups,
      listVaults: async () => ({
        vaults: [
          vault({ id: "01VAULT", slug: "shared", display_name: "Shared" }),
          vault({ id: "unavailable", slug: "shared", display_name: "Shared" }),
        ],
      }),
      listServices: async (id: string) => {
        if (id === "unavailable" && failUnavailable) throw new Error("Unavailable");
        return { services: [service({ id: `svc-${id}`, vault_id: id, vault_slug: "shared", slug: "github" })] };
      },
      directory: async () => ({
        users: [{ id: "01USER", username: "operator", display_name: "Operator" }],
        agents: [
          { id: "01AG", slug: "build", display_name: "Build", owner_username: "operator" },
          { id: "02AG", slug: "build", display_name: "Build", owner_username: "alice" },
        ],
      }),
      listAudit: async () => ({
        events: [{ ...entry, actor_kind: "agent", actor_id: "02AG" }],
        next_before_seq: null,
      }),
    });
    renderWithApi(<AuditPage />, api);

    const warning = await screen.findByRole("alert");
    expect(warning).toHaveTextContent(/Some Services could not be loaded/);
    const list = screen.getByRole("list", { name: "Audit Events" });
    expect(within(list).getByText("@alice/build")).toBeInTheDocument();

    const actors = screen.getByLabelText<HTMLSelectElement>("Actor");
    expect(Array.from(actors.options, (option) => option.text)).toEqual([
      "All Actors",
      "@operator",
      "build",
      "@alice/build",
    ]);

    await userEvent.selectOptions(actors, "@alice/build");
    await userEvent.selectOptions(screen.getByLabelText("Service"), "svc-01VAULT");
    expect(api.listAudit).toHaveBeenLastCalledWith(
      expect.objectContaining({ agent_id: "02AG", service_id: "svc-01VAULT" }),
      expect.any(AbortSignal),
    );

    // Retry recovers partial Service lookup.
    failUnavailable = false;
    await userEvent.click(within(warning).getByRole("button", { name: "Retry" }));
    expect(screen.queryByText(/Some Services could not be loaded/)).not.toBeInTheDocument();
  });

  it("keeps the ledger and other lookups usable when the directory is unavailable", async () => {
    const api = stubApi({
      ...lookups,
      directory: async () => {
        throw new Error("Unavailable");
      },
      listAudit: async () => ({ events: [entry], next_before_seq: null }),
    });
    renderWithApi(<AuditPage />, api);

    const list = await screen.findByRole("list", { name: "Audit Events" });
    expect(within(list).getByText("01USER")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Actor"), "build");
    await userEvent.selectOptions(screen.getByLabelText("Service"), "01SVC");
    expect(api.listAudit).toHaveBeenLastCalledWith(
      expect.objectContaining({ agent_id: "01AG", service_id: "01SVC" }),
      expect.any(AbortSignal),
    );
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("discards pending older events on filter change, aborts superseded calls, and retries inline pagination errors", async () => {
    const pending = deferred<AuditListResponse>();
    let failMore = false;
    const signals: AbortSignal[] = [];
    const api = stubApi({
      ...lookups,
      listAudit: async (q: AuditQuery, signal?: AbortSignal) => {
        if (signal) signals.push(signal);
        if (q.before_seq) {
          if (failMore) throw new Error("Pager timeout");
          return pending.promise;
        }
        if (q.decision) return empty;
        return { events: [entry], next_before_seq: 12 };
      },
    });
    renderWithApi(<AuditPage />, api);

    expect(screen.getByText(/Loading Audit Events/)).toBeInTheDocument();
    await userEvent.selectOptions(
      screen.getByLabelText("Event"),
      screen.getByRole("option", { name: "Auth, Users & MFA" }),
    );
    await userEvent.click(await screen.findByRole("button", { name: "Load older events" }));
    expect(api.listAudit).toHaveBeenLastCalledWith(
      expect.objectContaining({ before_seq: 12, event_type: expect.stringContaining("auth.login") }),
      expect.any(AbortSignal),
    );

    // Changing filter aborts the pending pagination request and discards its late resolution.
    await userEvent.selectOptions(screen.getByLabelText("Decision"), "deny");
    expect(signals.some((s) => s.aborted)).toBe(true);
    await act(async () => pending.resolve({ events: [{ ...entry, seq: 11 }], next_before_seq: 11 }));
    expect(screen.getByText("No Audit Events match these filters.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Load older events" })).not.toBeInTheDocument();

    // Reset filter and test inline pagination error + Retry.
    failMore = true;
    await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    await userEvent.click(await screen.findByRole("button", { name: "Load older events" }));
    const pagerAlert = await screen.findByRole("alert");
    expect(pagerAlert).toHaveTextContent("Could not load older events");
    expect(pagerAlert).toHaveTextContent("Pager timeout");

    failMore = false;
    await userEvent.click(within(pagerAlert).getByRole("button", { name: "Retry" }));
    expect(screen.queryByText("Could not load older events")).not.toBeInTheDocument();
  });

  it("shows LoadError with Retry when the initial ledger fetch fails", async () => {
    let fail = true;
    const api = stubApi({
      ...lookups,
      listAudit: async () => {
        if (fail) throw new Error("SQLite busy");
        return { events: [entry], next_before_seq: null };
      },
    });
    renderWithApi(<AuditPage />, api);

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Could not load Audit Events");
    expect(alert).toHaveTextContent("SQLite busy");

    fail = false;
    await userEvent.click(within(alert).getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("list", { name: "Audit Events" })).toBeInTheDocument();
  });

  it("hydrates URL search params and supports Before seq # jump and quick search", async () => {
    const api = stubApi({
      ...lookups,
      listAudit: async () => ({
        events: [
          { ...entry, seq: 499, event_type: "vault.locked", reason: "Auto-locked" },
          { ...entry, seq: 498, event_type: "auth.login", reason: "Password login" },
        ],
        next_before_seq: null,
      }),
    });
    renderWithApi(<AuditPage />, api, "/audit?decision=info&before_seq=500&limit=250");

    await screen.findByRole("list", { name: "Audit Events" });
    expect(api.listAudit).toHaveBeenCalledWith(
      expect.objectContaining({ decision: "info", before_seq: 500, limit: 250 }),
      expect.any(AbortSignal),
    );
    expect(screen.getByLabelText("Before seq #")).toHaveValue("500");
    expect(screen.getByLabelText("Rows")).toHaveValue("250");
    expect(screen.getByText(/End of matching Audit Events/)).toBeInTheDocument();

    // Quick search filters loaded events client-side without extra server call.
    const callsBefore = (api.listAudit as ReturnType<typeof vi.fn>).mock.calls.length;
    await userEvent.type(screen.getByLabelText("Search loaded events"), "Auto-locked");
    expect((api.listAudit as ReturnType<typeof vi.fn>).mock.calls.length).toBe(callsBefore);
    const list = screen.getByRole("list", { name: "Audit Events" });
    expect(within(list).getByText("vault.locked")).toBeInTheDocument();
    expect(within(list).queryByText("auth.login")).not.toBeInTheDocument();

    // Jump to a different seq via the form.
    const beforeInput = screen.getByLabelText("Before seq #");
    await userEvent.clear(beforeInput);
    await userEvent.type(beforeInput, "200");
    await userEvent.click(screen.getByRole("button", { name: "Go" }));
    expect(api.listAudit).toHaveBeenLastCalledWith(
      expect.objectContaining({ before_seq: 200 }),
      expect.any(AbortSignal),
    );
  });

  it("shows timestamped dismissible receipt, preserves it on verify error, and jumps to broken seq", async () => {
    const checkpoint = "a".repeat(128);
    let mode: "valid" | "error" | "broken" = "valid";
    const api = stubApi({
      ...lookups,
      listAudit: async (q: AuditQuery) => {
        if (q.before_seq === 11518) {
          return {
            events: [{ ...entry, seq: 11517, event_type: "vault.key_rotated", reason: "Tampered row" }],
            next_before_seq: 11517,
          };
        }
        return empty;
      },
      verifyAudit: async () => {
        if (mode === "error") throw new Error("Database locked");
        return {
          valid: mode === "valid",
          checked_count: 2,
          first_invalid_seq: mode === "valid" ? null : 11517,
          archive_sha256_hex: "c".repeat(64),
          archived_at: entry.occurred_at,
          checkpoint_seq: 11515,
          checkpoint_hash_hex: checkpoint,
          head_hash_hex: entry.event_hash_hex,
        };
      },
    });
    renderWithApi(<AuditPage />, api);

    const verifyButton = screen.getByRole("button", { name: "Verify SHA-512 Chain" });
    await userEvent.click(verifyButton);
    expect(screen.getByText("Audit chain valid")).toBeInTheDocument();
    expect(screen.getByText(/since archive checkpoint #11,515/)).toBeInTheDocument();
    expect(screen.getByTitle(checkpoint)).toBeInTheDocument();
    expect(screen.getByText("c".repeat(64))).toBeInTheDocument();
    expect(screen.getByText(/mast audit verify-archive/)).toBeInTheDocument();
    expect(screen.getByText(/Verified/)).toBeInTheDocument();

    // Error during re-verify keeps prior valid receipt visible alongside Retry + Dismiss alert.
    mode = "error";
    await userEvent.click(verifyButton);
    expect(await screen.findByText("Chain verification failed")).toBeInTheDocument();
    expect(screen.getByText("Database locked")).toBeInTheDocument();
    expect(screen.getByText("Audit chain valid")).toBeInTheDocument();

    // Retry settles to broken chain and offers Jump to #11,517.
    mode = "broken";
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Audit chain broken at #11,517")).toBeInTheDocument();
    expect(screen.queryByText("Audit chain valid")).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Jump to #11,517" }));
    expect(api.listAudit).toHaveBeenLastCalledWith(
      expect.objectContaining({ before_seq: 11518 }),
      expect.any(AbortSignal),
    );
    const inspector = await screen.findByRole("complementary", { name: "Audit Event details" });
    expect(within(inspector).getByRole("heading", { name: "vault.key_rotated" })).toBeInTheDocument();
    expect(within(inspector).getByText("First broken chain entry")).toBeInTheDocument();

    // Dismiss clears the receipt.
    await userEvent.click(screen.getByRole("button", { name: "Dismiss verification receipt" }));
    expect(screen.queryByText("Audit chain broken at #11,517")).not.toBeInTheDocument();
  });

  it("filters by Agent token, renders token attribution in ledger and inspector, and supports quick search across Admin and Member views", async () => {
    const tokenLookups = {
      ...lookups,
      listAgents: async () => ({
        agents: [
          {
            id: "01AG",
            slug: "workstation-work",
            disabled_at: null,
            tokens: [
              {
                id: "01TOK_CODEX",
                label: "codex",
                token_prefix: "aaaaaaaaaaaa",
                expires_at: null,
                revoked_at: null,
                last_used_at: null,
                created_at: 1,
              },
              {
                id: "01TOK_REVOKED",
                label: "",
                token_prefix: "bbbbbbbbbbbb",
                expires_at: null,
                revoked_at: 1_700_000_000_000,
                last_used_at: null,
                created_at: 1,
              },
            ],
          },
        ],
      }),
    };
    const codexEvent: AuditEventDto = {
      ...entry,
      seq: 31,
      id: "e31",
      event_type: "mcp.tool_call",
      actor_kind: "agent",
      actor_id: "01AG",
      agent_token_id: "01TOK_CODEX",
      agent_token_prefix: "aaaaaaaaaaaa",
      agent_token_label: "codex",
      vault_id: "01VAULT",
      service_id: "01SVC",
      capability: "create_issue",
      decision: "allow",
      reason: "Policy allowed",
    };
    const prefixOnlyEvent: AuditEventDto = {
      ...codexEvent,
      seq: 30,
      id: "e30",
      agent_token_id: "01TOK_REVOKED",
      agent_token_prefix: "bbbbbbbbbbbb",
      agent_token_label: null,
    };

    for (const role of ["admin", "member"] as const) {
      const api = stubApi({
        ...tokenLookups,
        authStatus: async () => authStatus({ authenticated: true, user: user({ role }) }),
        ...(role === "admin" ? { listUsers: async () => ({ users: [user()] }) } : {}),
        listAudit: async (q: AuditQuery) => ({
          events:
            q.agent_token_id === "01TOK_CODEX"
              ? [codexEvent]
              : q.agent_token_id === "01TOK_REVOKED"
                ? [prefixOnlyEvent]
                : [codexEvent, prefixOnlyEvent],
          next_before_seq: null,
        }),
      });
      const { unmount } = renderWithAuth(<AuditPage />, api, "/audit", "/audit");

      const list = await screen.findByRole("list", { name: "Audit Events" });
      expect(within(list).getByText("workstation-work · codex")).toBeInTheDocument();
      expect(within(list).getByText("workstation-work · bbbbbbbbbbbb…")).toBeInTheDocument();

      const inspector = screen.getByRole("complementary", { name: "Audit Event details" });
      expect(within(inspector).getByText("Agent token")).toBeInTheDocument();
      expect(within(inspector).getByText("codex")).toBeInTheDocument();
      expect(within(inspector).getByText("aaaaaaaaaaaa…")).toBeInTheDocument();
      expect(within(inspector).getByText("01TOK_CODEX")).toBeInTheDocument();

      // Quick search matches by token label and token prefix without extra server round-trips.
      const search = screen.getByLabelText("Search loaded events");
      await userEvent.type(search, "bbbbbbbbbbbb");
      expect(within(list).queryByText("workstation-work · codex")).not.toBeInTheDocument();
      expect(within(list).getByText("workstation-work · bbbbbbbbbbbb…")).toBeInTheDocument();
      await userEvent.clear(search);

      // Token dropdown includes labeled + unlabeled/revoked tokens and passes `agent_token_id`.
      const tokenSelect = screen.getByLabelText<HTMLSelectElement>("Agent token");
      expect(tokenSelect.className).toContain("h-11");
      expect(tokenSelect.className).toContain("md:h-10");
      expect(tokenSelect.className).not.toContain("sm:h-10");
      expect(Array.from(tokenSelect.querySelectorAll("optgroup"), (g) => g.label)).toEqual(["workstation-work"]);
      expect(Array.from(tokenSelect.options, (o) => o.text)).toEqual([
        "All Agent tokens",
        "codex (aaaaaaaaaaaa…)",
        "bbbbbbbbbbbb… · revoked",
      ]);
      await userEvent.selectOptions(tokenSelect, "01TOK_CODEX");
      expect(api.listAudit).toHaveBeenLastCalledWith(
        expect.objectContaining({ agent_token_id: "01TOK_CODEX" }),
        expect.any(AbortSignal),
      );

      await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
      expect(tokenSelect.value).toBe("");
      unmount();
    }
  });

  it("renders hybrid signed checkpoint metadata and signature failure notices for both Admins and Members", async () => {
    const keyId = "d".repeat(64);
    let sigValid = true;
    for (const role of ["admin", "member"] as const) {
      sigValid = true;
      const api = stubApi({
        ...lookups,
        authStatus: async () => authStatus({ authenticated: true, user: user({ role }) }),
        listUsers: async () => ({ users: [user({ role: "admin" })] }),
        listAudit: async () => ({ events: [entry], next_before_seq: null }),
        verifyAudit: async () => ({
          valid: sigValid,
          checked_count: 12,
          first_invalid_seq: sigValid ? null : 12,
          head_hash_hex: entry.event_hash_hex,
          signature_valid: sigValid,
          signed_checkpoint: {
            seq: 12,
            event_hash_hex: entry.event_hash_hex,
            kind: "live" as const,
            suite_id: "ed25519-mldsa65-v1" as const,
            key_id: keyId,
            signed_at: entry.occurred_at,
          },
        }),
      });
      const { unmount } = renderWithAuth(<AuditPage />, api, "/audit", "/audit");
      await screen.findByRole("list", { name: "Audit Events" });

      const verifyBtn = screen.getByRole("button", { name: "Verify SHA-512 Chain" });
      await userEvent.click(verifyBtn);
      expect(await screen.findByText("Signed live checkpoint #12")).toBeInTheDocument();
      expect(screen.getByText("ed25519-mldsa65-v1")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Copy key ID" })).toBeInTheDocument();

      sigValid = false;
      await userEvent.click(verifyBtn);
      expect(await screen.findByText(/Checkpoint hybrid signature verification failed/)).toBeInTheDocument();
      unmount();
    }
  });
});
