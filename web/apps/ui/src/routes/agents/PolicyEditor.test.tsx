import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { presetsFor, presetTool, service } from "@/test/utils";
import { PolicyEditor } from "./PolicyEditor";
import type { GrantDto } from "@/lib/types";

const grant: GrantDto = {
  id: "g1",
  agent_id: "a1",
  agent_slug: "claude",
  service_id: "01SVC",
  service_slug: "github",
  vault_slug: "personal",
  unknown_tool_action: "ask",
  max_pending_approvals: 3,
  deny_cooldown_seconds: 60,
  revoked_at: null,
  rules: [{ id: "r1", capability: "delete_repo", effect: "deny", constraints: {}, priority: 0 }],
  created_at: 0,
};

const effect = (tool: string, name: string) =>
  within(screen.getByRole("group", { name: `Effect for ${tool}` })).getByRole("button", { name });

describe("PolicyEditor", () => {
  it("shows existing effects as pressed toggles and saves the updated 3-state rules", async () => {
    const onSave = vi.fn();
    render(<PolicyEditor service={service()} grant={grant} onSave={onSave} />);

    const del = screen.getByRole("group", { name: "Effect for delete_repo" });
    expect(within(del).getByRole("button", { name: "deny" })).toHaveAttribute("aria-pressed", "true");

    const list = screen.getByRole("group", { name: "Effect for list_repos" });
    expect(within(list).getAllByRole("button").every((b) => b.getAttribute("aria-pressed") === "false")).toBe(true);
    await userEvent.click(within(list).getByRole("button", { name: "allow" }));
    expect(within(list).getByRole("button", { name: "allow" })).toHaveAttribute("aria-pressed", "true");

    const create = screen.getByRole("group", { name: "Effect for create_issue" });
    await userEvent.click(within(create).getByRole("button", { name: "ask" }));
    await userEvent.click(within(create).getByRole("button", { name: "ask" })); // toggle off → inherit

    await userEvent.type(screen.getByLabelText("Custom capability glob"), "admin_*");
    await userEvent.click(screen.getByRole("button", { name: /add glob/i }));
    await userEvent.click(within(screen.getByRole("group", { name: "Effect for admin_*" })).getByRole("button", { name: "deny" }));

    await userEvent.click(screen.getByRole("button", { name: /save policy/i }));
    expect(onSave).toHaveBeenCalledWith({
      settings: {}, // none edited
      rules: [
        { capability: "list_repos", effect: "allow" },
        { capability: "delete_repo", effect: "deny", priority: 0 },
        { capability: "admin_*", effect: "deny" },
      ],
      expected_rule_ids: ["r1"],
    });
  });

  it("blocks saving when constraint JSON is invalid", async () => {
    const onSave = vi.fn();
    render(<PolicyEditor service={service()} grant={null} onSave={onSave} />);
    await userEvent.click(within(screen.getByRole("group", { name: "Effect for list_repos" })).getByRole("button", { name: "allow" }));
    await userEvent.click(screen.getByRole("button", { name: "Constraints for list_repos" }));
    await userEvent.type(screen.getByLabelText("Constraints JSON for list_repos"), "not json");
    await userEvent.click(screen.getByRole("button", { name: /create grant/i }));
    expect(onSave).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent(/not valid JSON/);
  });

  it("keeps the draft and its starting rule IDs when newer props arrive", async () => {
    const onSave = vi.fn();
    const { rerender } = render(<PolicyEditor service={service()} grant={grant} onSave={onSave} />);
    await userEvent.click(effect("list_repos", "allow"));
    await userEvent.selectOptions(screen.getByLabelText("Unknown tool action"), "deny");
    const newer = { ...grant, rules: [{ ...grant.rules[0]!, id: "r9" }] };
    rerender(<PolicyEditor service={service()} grant={newer} onSave={onSave} />);
    expect(effect("list_repos", "allow")).toHaveAttribute("aria-pressed", "true");
    await userEvent.click(screen.getByRole("button", { name: /save policy/i }));
    expect(onSave).toHaveBeenCalledWith(
      expect.objectContaining({ settings: { unknown_tool_action: "deny" }, expected_rule_ids: ["r1"] }),
    );
  });

  it("sends every setting for a new Grant, matching the server's defaults", async () => {
    const onSave = vi.fn();
    render(<PolicyEditor service={service()} grant={null} onSave={onSave} />);
    await userEvent.click(screen.getByRole("button", { name: /create grant/i }));
    expect(onSave).toHaveBeenCalledWith({
      settings: { unknown_tool_action: "deny", max_pending_approvals: 3, deny_cooldown_seconds: 300 },
      rules: [],
      expected_rule_ids: [],
    });
  });

  it("warns that ask cannot work on an HTTP Service", async () => {
    render(<PolicyEditor service={service({ service_kind: "http_upstream", discovered_tools: [] })} grant={null} onSave={vi.fn()} />);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Custom capability glob"), "POST /**");
    await userEvent.click(screen.getByRole("button", { name: /add glob/i }));
    expect(screen.getByRole("alert")).toHaveTextContent(/do not support approvals yet/);
    await userEvent.click(effect("POST /**", "deny"));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });
});

describe("PolicyEditor — Grant Presets and review", () => {
  const decided = { capability: "delete_repo", effect: "deny" as const };
  const presets = presetsFor(
    presetTool("list_repos", "read"),
    presetTool("create_issue", "write", { source: "heuristic" }),
    presetTool("delete_repo", "destructive", { flags: ["annotation_conflict"], decided_by: decided }),
  );
  const button = (name: string | RegExp) => screen.getByRole("button", { name });
  const click = (name: string | RegExp) => userEvent.click(button(name));
  const pressed = () =>
    Object.fromEntries(
      screen.getAllByRole("group", { name: /^Effect for/ }).map((g) => [
        g.getAttribute("aria-label")!.slice("Effect for ".length),
        within(g).queryByRole("button", { pressed: true })?.textContent ?? null,
      ]),
    );
  const setup = (over: Partial<Parameters<typeof PolicyEditor>[0]> = {}) => {
    const onSave = vi.fn();
    const onDirtyChange = vi.fn();
    render(
      <PolicyEditor service={service()} grant={grant} presets={presets} onSave={onSave} onDirtyChange={onDirtyChange} {...over} />,
    );
    return { onSave, onDirtyChange };
  };

  it("stages a preset for a new Grant, which is saved only on request", async () => {
    const { onSave, onDirtyChange } = setup({ grant: null });
    expect(onDirtyChange).toHaveBeenLastCalledWith(false);
    await click("Read + Ask-to-Act");
    await click("Replace discovered tool rules with preset");
    expect(pressed()).toEqual({ list_repos: "allow", create_issue: "ask", delete_repo: "deny" });
    expect(screen.getByText(/staged: 1 allow, 1 ask, 1 deny \(1 flagged\)/)).toBeInTheDocument();
    expect(onDirtyChange).toHaveBeenLastCalledWith(true);
    expect(onSave).not.toHaveBeenCalled();
    await click(/undo bulk change/i);
    expect(pressed()).toEqual({ list_repos: null, create_issue: null, delete_repo: null });
    expect(onDirtyChange).toHaveBeenLastCalledWith(false);
  });

  it("confirms before a preset replaces rules, warning about Allow globs that stay", async () => {
    const rule = (id: string, capability: string, effect: "allow" | "deny") => ({
      id,
      capability,
      effect,
      constraints: {},
      priority: 1,
    });
    setup({ grant: { ...grant, rules: [rule("r1", "list_repos", "deny"), rule("r2", "create_*", "allow")] } });
    await click("Read-Only");
    await click("Replace discovered tool rules with preset");
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByRole("list", { name: "Changed rules" })).toHaveTextContent("list_repos: deny → allow");
    expect(within(dialog).getByRole("alert")).toHaveTextContent("create_*");
    expect(pressed().list_repos).toBe("deny");
    await click("Replace in draft");
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(pressed()).toEqual({ list_repos: "allow", create_issue: "deny", delete_repo: "deny", "create_*": "allow" });
    expect(screen.getByLabelText("Unknown tool action")).toHaveValue("deny");
  });

  it("fills uncovered tools without touching covered ones, and not on top of unsaved globs", async () => {
    const ask = { capability: "*", effect: "ask" as const };
    const underGlob = presetsFor(...presets.tools.map((t) => ({ ...t, decided_by: ask })));
    const starred = { ...grant, rules: [{ ...grant.rules[0]!, capability: "*", effect: "ask" as const }] };
    const { rerender } = render(<PolicyEditor service={service()} grant={starred} presets={underGlob} onSave={vi.fn()} />);
    await click("Read + Ask-to-Act");
    expect(button("Apply preset to uncovered tools (0)")).toBeDisabled();
    expect(screen.getAllByText(/ask by glob/)).toHaveLength(3);
    expect(screen.queryByText("no rule")).not.toBeInTheDocument();

    rerender(<PolicyEditor key="2" service={service()} grant={grant} presets={presets} onSave={vi.fn()} />);
    expect(screen.getAllByText("no rule")).toHaveLength(2);
    await click("Read + Ask-to-Act");
    await userEvent.type(screen.getByLabelText("Custom capability glob"), "list_*");
    await click(/add glob/i);
    expect(button(/uncovered tools \(2\)/)).toBeDisabled();
    await click("Remove list_*");
    await click(/uncovered tools \(2\)/);
    expect(pressed()).toEqual({ list_repos: "allow", create_issue: "ask", delete_repo: "deny" });
    expect(screen.getByLabelText("Unknown tool action")).toHaveValue("ask");
  });

  it("denies the remaining tools explicitly", async () => {
    const { onSave } = setup();
    expect(screen.getByText(/2 tools have no rule, so each call requires approval/)).toBeInTheDocument();
    await click("Deny remaining");
    expect(pressed()).toEqual({ list_repos: "deny", create_issue: "deny", delete_repo: "deny" });
    expect(screen.queryByText(/have no rule/)).not.toBeInTheDocument();
    await click(/save policy/i);
    expect(onSave.mock.calls[0]![0].rules).toHaveLength(3);
  });

  it("keeps filtered rows in place while they are edited", async () => {
    setup();
    await click(/^Uncovered/);
    expect(Object.keys(pressed())).toEqual(["list_repos", "create_issue"]);
    await userEvent.click(effect("list_repos", "ask"));
    expect(pressed()).toEqual({ list_repos: "ask", create_issue: null });
    expect(button(/^Uncovered/)).toHaveTextContent("1");
    await userEvent.selectOptions(screen.getByLabelText("Filter by effect"), "inherit");
    expect(Object.keys(pressed())).toEqual(["create_issue"]);
    expect(screen.getByText(/1 changed rule is hidden by the filter/)).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Filter by effect"), "any");
    await click(/^Flagged/);
    expect(Object.keys(pressed())).toEqual(["delete_repo"]);
    await click(/^All \d/);
    await userEvent.type(screen.getByLabelText("Search rules"), "OPEN AN");
    expect(Object.keys(pressed())).toEqual(["create_issue"]); // by description
  });

  it("bulk edits only the shown tools, and confirms before allowing risky ones", async () => {
    setup();
    await userEvent.type(screen.getByLabelText("Search rules"), "repo");
    await click("Shown allow");
    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveTextContent("delete_repo");
    expect(dialog).not.toHaveTextContent("list_repos");
    await click("Cancel");
    expect(pressed()).toEqual({ list_repos: null, delete_repo: "deny" });
    await click("Shown allow");
    await click("Allow 2 tools");
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    await userEvent.clear(screen.getByLabelText("Search rules"));
    expect(pressed()).toEqual({ list_repos: "allow", create_issue: null, delete_repo: "allow" });
    expect(screen.getByText(/allows 1 destructive or flagged tool without approval/)).toBeInTheDocument();
  });

  it("claims nothing about coverage, and confirms every bulk Allow, until tools are classified", async () => {
    setup({ presets: undefined, presetsError: "offline" });
    expect(screen.getByText(/Presets are unavailable: offline/)).toBeInTheDocument();
    expect(screen.queryByText(/no rule/)).not.toBeInTheDocument();
    expect(button("Uncovered")).toBeDisabled();
    await click("All allow");
    expect(screen.getByRole("dialog")).toHaveTextContent("list_repos");
    expect(pressed().list_repos).toBeNull();
  });

  it("offers nothing to apply without a catalog, and says when hints are missing", () => {
    const { unmount } = render(
      <PolicyEditor service={service({ discovered_tools: [] })} grant={null} presets={presetsFor()} onSave={vi.fn()} />,
    );
    for (const name of ["Read-Only", "Read + Ask-to-Act", "Ask Everything"]) {
      expect(button(name)).toBeDisabled();
      expect(button(name)).toHaveAttribute("title", "Sync tools first");
    }
    unmount();
    setup({ presets: { ...presets, has_annotations: false } });
    expect(screen.getByText(/No MCP annotations cached/)).toBeInTheDocument();
  });

  it("offers only Read-Only on HTTP Services", async () => {
    const http = { ...presetsFor(), service_kind: "http_upstream" as const, supported_presets: ["read_only" as const] };
    const { onSave } = setup({
      service: service({ service_kind: "http_upstream", discovered_tools: [] }),
      grant: null,
      presets: {
        ...http,
        read_only: [
          { capability: "GET /**", effect: "allow" },
          { capability: "HEAD /**", effect: "allow" },
        ],
      },
    });
    for (const name of ["Read + Ask-to-Act", "Ask Everything"]) {
      expect(button(name)).toBeDisabled();
      expect(button(name)).toHaveAttribute("title", "HTTP Services do not support approvals yet");
    }
    await click("Read-Only");
    await click("Apply preset");
    await click(/create grant/i);
    expect(onSave.mock.calls[0]![0].rules).toEqual([
      { capability: "GET /**", effect: "allow" },
      { capability: "HEAD /**", effect: "allow" },
    ]);
  });

  it("does not let an unsupported tool name get a rule, or pass for another name", async () => {
    const name = "list_\u202erepos";
    const bad = presetTool(name, "read", { supported: false, flags: ["unsupported_name"] });
    const tools = [{ name, capability: name, description: null }];
    setup({ service: service({ discovered_tools: tools }), grant: null, presets: presetsFor(bad) });
    expect(effect("list_\\u{202e}repos", "allow")).toBeDisabled();
    expect(button("All allow")).toBeDisabled();
    expect(button("Deny remaining")).toBeDisabled();
    expect(screen.getByText("unsupported name")).toBeInTheDocument();
    await click("Ask Everything");
    expect(button("Apply preset to uncovered tools (0)")).toBeDisabled();
  });
});
