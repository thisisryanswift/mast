import { act, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import type { AuditEventDto, AuditListResponse, AuditQuery } from "@/lib/types";
import { deferred, renderWithApi, service, stubApi, vault } from "@/test/utils";
import { AuditPage } from "./AuditPage";

const entry: AuditEventDto = {
  seq: 12, id: "e12", occurred_at: 1_700_000_000_000,
  event_type: "auth.login", actor_kind: "user", actor_id: "01USER",
  vault_id: null, service_id: null, credential_id: null, capability: null,
  decision: "info", reason: "Login succeeded", sanitized_meta: { method: "password" },
  event_hash_hex: "b".repeat(128),
};
const empty = { events: [], next_before_seq: null };
const lookups = {
  listAgents: async () => ({ agents: [{ id: "01AG", slug: "build" }] }),
  listVaults: async () => ({ vaults: [vault()] }),
  listServices: async () => ({ services: [service()] }),
  directory: async () => ({ users: [{ id: "01USER", username: "operator", display_name: "Operator" }], agents: [] }),
};

describe("Audit Log", () => {
  it("keeps decision and event filters together, pausing noise exclusions for explicit proxy or discovery searches", async () => {
    const api = stubApi({ ...lookups, listAudit: async () => empty });
    renderWithApi(<AuditPage />, api);
    expect(await screen.findByText(/No Audit Events/)).toBeInTheDocument();
    const event = screen.getByLabelText("Event");
    const hide = screen.getByRole("checkbox", { name: "Hide polling & discovery" });
    const proxy = "http.proxy_call,http.proxy_passthrough";
    const discovery = "mcp.tools_list,mcp.resources_list,mcp.prompts_list,mcp.bundle_tools_list";
    const exclude = `${proxy},${discovery}`;
    await userEvent.selectOptions(screen.getByLabelText("Decision"), "deny");
    await userEvent.click(hide);
    expect(api.listAudit).toHaveBeenLastCalledWith(expect.objectContaining({ decision: "deny", exclude_event_types: exclude }));
    for (const [label, value] of [["HTTP proxy calls", proxy], ["MCP discovery", discovery]] as const) {
      await userEvent.selectOptions(event, label);
      expect(hide).toBeDisabled();
      expect(hide).not.toBeChecked();
      expect(api.listAudit).toHaveBeenLastCalledWith(expect.objectContaining({ event_type: value, exclude_event_types: undefined }));
    }
    await userEvent.selectOptions(event, screen.getByRole("option", { name: "Tool & secret calls" }));
    expect(hide).toBeEnabled();
    expect(hide).toBeChecked();
    expect(api.listAudit).toHaveBeenLastCalledWith(expect.objectContaining({
      decision: "deny", exclude_event_types: exclude,
      event_type: "mcp.tool_call,mcp.bundle_tool_call,mcp.prompts_get,mcp.resources_read,secret.break_glass_checkout,ssh.cert_signed",
    }));
    await userEvent.click(hide);
    await userEvent.selectOptions(event, "All events");
    expect(api.listAudit).toHaveBeenLastCalledWith(expect.objectContaining({ event_type: undefined, exclude_event_types: undefined }));
  });

  it("includes Agent, Bundle, authentication, notification and archival events in the filter", async () => {
    const api = stubApi({ ...lookups, listAudit: async () => empty });
    renderWithApi(<AuditPage />, api);
    await screen.findByText(/No Audit Events/);
    const filter = screen.getByLabelText<HTMLSelectElement>("Event");
    const groups = Array.from(filter.options, (option) => option.value.split(","));
    for (const group of groups) expect(group.length).toBeLessThanOrEqual(32);
    expect(groups.flat()).toEqual(expect.arrayContaining([
      "notification.channel_created", "notification.channel_deleted", "notification.delivery_failed",
      "oauth.inbound_client_registered", "oauth.inbound_authorized", "oauth.inbound_token_issued",
      "auth.pq_key_created", "cli_login_approved", "cli_login_denied", "audit.archived",
    ]));
    await userEvent.selectOptions(filter, screen.getByRole("option", { name: "Agents & Bundles" }));
    expect(api.listAudit).toHaveBeenLastCalledWith(expect.objectContaining({
      event_type: "agent.created,agent.updated,agent.deleted,agent.token_created,agent.token_revoked,bundle.created,bundle.updated,bundle.deleted",
    }));
  });

  it("resolves Users separately from Agents and expands sanitized details from the keyboard", async () => {
    const api = stubApi({
      ...lookups,
      listAudit: async () => ({
        events: [entry, { ...entry, seq: 11, actor_kind: "agent", actor_id: "01AG", service_id: "01SVC" }],
        next_before_seq: null,
      }),
    });
    renderWithApi(<AuditPage />, api);
    expect(await screen.findByText("@operator")).toBeInTheDocument();
    expect(screen.getByText("build", { selector: "span" })).toBeInTheDocument();
    const button = screen.getByRole("button", { name: "Expand Audit Event #11" });
    button.focus();
    await userEvent.keyboard("{Enter}");
    expect(button).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByLabelText("Sanitized metadata")).toHaveTextContent("password");
    expect(screen.getByText("personal/github", { selector: "code" })).toBeInTheDocument();
    await userEvent.keyboard(" ");
    expect(button).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByLabelText("Sanitized metadata")).not.toBeInTheDocument();
  });

  it("resolves other Users' Agents and preserves available filters when one Vault fails", async () => {
    const api = stubApi({
      ...lookups,
      listVaults: async () => ({ vaults: [vault(), vault({ id: "unavailable" })] }),
      listServices: async (id: string) => {
        if (id === "unavailable") throw new Error("Unavailable");
        return lookups.listServices();
      },
      directory: async () => ({
        users: [],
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
    expect(await screen.findByText(/Some Services could not be loaded/)).toBeInTheDocument();
    expect(screen.getByText("@alice/build", { selector: "span" })).toBeInTheDocument();
    const agents = screen.getByLabelText<HTMLSelectElement>("Agent");
    expect(Array.from(agents.options, (option) => option.text)).toEqual(["All agents", "build", "@alice/build"]);
    await userEvent.selectOptions(agents, "@alice/build");
    await userEvent.selectOptions(screen.getByLabelText("Service"), "personal/github");
    expect(api.listAudit).toHaveBeenLastCalledWith(expect.objectContaining({ agent_id: "02AG", service_id: "01SVC" }));
  });

  it("keeps the ledger and other lookups usable when the directory is unavailable", async () => {
    const api = stubApi({
      ...lookups,
      directory: async () => { throw new Error("Unavailable"); },
      listAudit: async () => ({ events: [entry], next_before_seq: null }),
    });
    renderWithApi(<AuditPage />, api);
    expect(await screen.findByText("01USER")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Agent"), "build");
    await userEvent.selectOptions(screen.getByLabelText("Service"), "personal/github");
    expect(api.listAudit).toHaveBeenLastCalledWith(expect.objectContaining({ agent_id: "01AG", service_id: "01SVC" }));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("discards pending older events on filter change and starts with a fresh cursor", async () => {
    const pending = deferred<AuditListResponse>();
    const api = stubApi({
      ...lookups,
      listAudit: async (q: AuditQuery) => {
        if (q.before_seq) return pending.promise;
        if (q.decision) return empty;
        return { events: [entry], next_before_seq: 12 };
      },
    });
    renderWithApi(<AuditPage />, api);
    expect(screen.getByText(/Loading Audit Events/)).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Event"), screen.getByRole("option", { name: "Auth, Users & MFA" }));
    await userEvent.click(await screen.findByText("Load older events"));
    expect(api.listAudit).toHaveBeenLastCalledWith(expect.objectContaining({ before_seq: 12, event_type: expect.stringContaining("auth.login") }));
    await userEvent.selectOptions(screen.getByLabelText("Decision"), "deny");
    await act(async () => pending.resolve({ events: [{ ...entry, seq: 11 }], next_before_seq: 11 }));
    expect(screen.getByText(/No Audit Events/)).toBeInTheDocument();
    expect(screen.queryByText("auth.login")).not.toBeInTheDocument();
    expect(screen.queryByText("Load older events")).not.toBeInTheDocument();
  });

  it("shows the verified live range and checkpoint hash, then replaces the banner on failure", async () => {
    const checkpoint = "a".repeat(128);
    let valid = true;
    const api = stubApi({
      ...lookups, listAudit: async () => empty,
      verifyAudit: async () => ({
        valid, checked_count: 2, first_invalid_seq: valid ? null : 11517,
        archive_sha256_hex: "c".repeat(64), archived_at: entry.occurred_at,
        checkpoint_seq: 11515, checkpoint_hash_hex: checkpoint, head_hash_hex: entry.event_hash_hex,
      }),
    });
    renderWithApi(<AuditPage />, api);
    const button = screen.getByRole("button", { name: "Verify SHA-512 Chain" });
    await userEvent.click(button);
    expect(screen.getByText("Audit chain valid")).toBeInTheDocument();
    expect(screen.getByText(/since archive checkpoint #11,515/)).toBeInTheDocument();
    expect(screen.getByTitle(checkpoint)).toBeInTheDocument();
    expect(screen.getByText(/Archive SHA-256/)).toBeInTheDocument();
    expect(screen.getByText("c".repeat(64))).toBeInTheDocument();
    valid = false;
    await userEvent.click(button);
    expect(screen.getByRole("alert")).toHaveTextContent("11,517");
    expect(screen.queryByText("Audit chain valid")).not.toBeInTheDocument();
  });
});
