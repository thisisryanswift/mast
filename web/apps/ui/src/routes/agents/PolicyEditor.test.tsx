import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { fakePreview, grantDto, presetsFor, presetTool, ruleDto, service } from "@/test/utils";
import type { GrantDto, HttpServicePresets, PolicyRuleInput, ServiceDto } from "@/lib/types";
import { PolicyEditor, type EvaluateDraft } from "./PolicyEditor";

const presets = presetsFor(
  presetTool("list_repos", "read"),
  presetTool("create_issue", "write", { source: "heuristic" }),
  presetTool("delete_repo", "destructive", { flags: ["annotation_conflict"] }),
);
const deny = ruleDto("r1", "delete_repo", "deny", { priority: 0 });
const grant = (over: Partial<GrantDto> = {}) => grantDto({ unknown_tool_action: "ask", rules: [deny], ...over });

const effect = (tool: string, name: string) =>
  within(screen.getByRole("group", { name: `Effect for ${tool}` })).getByRole("button", { name });
const button = (name: string | RegExp) => screen.getByRole("button", { name });
const click = (name: string | RegExp) => userEvent.click(button(name));
const dialog = () => screen.findByRole("dialog");
const pressed = () =>
  Object.fromEntries(
    screen.getAllByRole("group", { name: /^Effect for/ }).map((g) => [
      g.getAttribute("aria-label")!.slice("Effect for ".length),
      within(g).queryByRole("button", { pressed: true })?.textContent ?? null,
    ]),
  );

type Props = Parameters<typeof PolicyEditor>[0];

/** An `evaluate` answering like the server would for `saved` on `svc`. */
const evaluator = (svc: ServiceDto, saved: GrantDto | null) =>
  vi.fn<EvaluateDraft>(async (_grantId, unknown, rules) => fakePreview(svc.discovered_tools, saved, unknown, rules));

function setup(over: Partial<Props> = {}) {
  const svc = over.service ?? service();
  const saved = over.grant === undefined ? grant() : over.grant;
  const props: Props = {
    service: svc,
    grant: saved,
    presets,
    evaluate: evaluator(svc, saved),
    onSave: vi.fn(),
    onDraftChange: vi.fn(),
    ...over,
  };
  const view = render(<PolicyEditor {...props} />);
  return { ...view, props, onSave: vi.mocked(props.onSave), onDraftChange: vi.mocked(props.onDraftChange!) };
}
/** Tool rows accept edits once their classification is known. */
const editable = async (tool: string, name: string) => {
  await waitFor(() => expect(effect(tool, name)).toBeEnabled());
  return effect(tool, name);
};
/** Until the draft on screen has been evaluated. */
const settled = () => waitFor(() => expect(screen.queryByText(/^Checking which rule/)).not.toBeInTheDocument());

/** Saves, confirming if asked to, and returns the submitted draft. */
async function save(onSave: ReturnType<typeof setup>["onSave"], name: RegExp = /save grant/i) {
  await click(name);
  await waitFor(() => expect(onSave.mock.calls.length + screen.queryAllByRole("dialog").length).toBeGreaterThan(0));
  const confirm = screen.queryByRole("dialog");
  if (confirm) await userEvent.click(within(confirm).getByRole("button", { name }));
  await waitFor(() => expect(onSave).toHaveBeenCalled());
  return onSave.mock.lastCall![0];
}

describe("PolicyEditor", () => {
  it("shows existing effects as pressed toggles and saves the updated 3-state rules", async () => {
    const { onSave } = setup();
    expect(pressed()).toEqual({ list_repos: null, create_issue: null, delete_repo: "deny" });
    await userEvent.click(effect("list_repos", "allow"));
    await userEvent.click(effect("create_issue", "ask"));
    await userEvent.click(effect("create_issue", "ask")); // toggle off → inherit
    await userEvent.type(screen.getByLabelText("Custom capability glob"), "admin_*");
    await click(/add rule/i);
    await userEvent.click(effect("admin_*", "deny"));

    expect(await save(onSave)).toMatchObject({
      settings: {}, // none edited
      rules: [
        { capability: "list_repos", effect: "allow" },
        { capability: "delete_repo", effect: "deny", priority: 0 },
        { capability: "admin_*", effect: "deny" },
      ],
      operation: "update",
      grant_id: "g1",
      expected_grant_revision: "rev1",
      expected_service_revision: "s1",
    });
  });

  it("blocks saving when constraint JSON is invalid", async () => {
    const { onSave } = setup({ grant: null });
    await userEvent.click(effect("list_repos", "allow"));
    await click("Constraints for list_repos");
    await userEvent.type(screen.getByLabelText("Constraints JSON for list_repos"), "not json");
    await click(/create grant/i);
    expect(await screen.findByRole("alert")).toHaveTextContent(/not valid JSON/);
    expect(onSave).not.toHaveBeenCalled();
  });

  it("keeps the draft and its starting revision when newer props arrive", async () => {
    const { onSave, props, rerender } = setup();
    await userEvent.click(effect("list_repos", "deny"));
    await userEvent.selectOptions(screen.getByLabelText("Unknown tool action"), "deny");
    // The page learned something new, for example from this User's own revocation.
    rerender(<PolicyEditor {...props} grant={grant({ rules: [], grant_revision: "rev2" })} />);
    expect(effect("list_repos", "deny")).toHaveAttribute("aria-pressed", "true");
    expect(await save(onSave)).toMatchObject({
      settings: { unknown_tool_action: "deny" },
      expected_grant_revision: "rev1",
    });
  });

  it("sends every setting for a new Grant, matching the server's defaults", async () => {
    const { onSave } = setup({ grant: null });
    const draft = await save(onSave, /create grant/i);
    expect(draft).toMatchObject({
      operation: "create",
      settings: { unknown_tool_action: "deny", max_pending_approvals: 3, deny_cooldown_seconds: 300 },
      rules: [],
      expected_service_revision: "s1",
    });
    expect(draft).not.toHaveProperty("expected_grant_revision");
  });

  it("warns that ask cannot work on an HTTP Service", async () => {
    setup({ service: service({ service_kind: "http_upstream", discovered_tools: [] }), grant: null, presets: undefined });
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Custom capability glob"), "POST /**");
    await click(/add rule/i);
    expect(screen.getByRole("alert")).toHaveTextContent(/do not support approvals yet/);
    await userEvent.click(effect("POST /**", "deny"));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("keeps large integers in constraints, and drafts them as changed only when they are", async () => {
    const json = '{"arg_equals":{"id":9007199254740993}}';
    const rules = [
      ruleDto("r1", "delete_repo", "deny", { constraints_json: json }),
      ruleDto("r2", "delete_repo", "allow"),
    ];
    const { onSave, onDraftChange } = setup({ grant: grant({ rules }) });
    await click("Constraints for delete_repo (rule 1 of 2)");
    const box = screen.getByLabelText("Constraints JSON for delete_repo (rule 1 of 2)");
    expect(box).toHaveTextContent("9007199254740993");
    await userEvent.type(box, "  ");
    expect(onDraftChange).toHaveBeenLastCalledWith(expect.objectContaining({ dirty: false }));
    expect((await save(onSave)).rules[0]).toMatchObject({ constraints_from: "r1" });

    onSave.mockClear();
    await userEvent.clear(box);
    await userEvent.click(box);
    await userEvent.paste('{"arg_equals":{"id":9007199254740995}}');
    expect(onDraftChange).toHaveBeenLastCalledWith(expect.objectContaining({ dirty: true }));
    expect((await save(onSave)).rules).toEqual([
      { capability: "delete_repo", effect: "deny", constraints_json: '{"arg_equals":{"id":9007199254740995}}', priority: 100 },
      { capability: "delete_repo", effect: "allow", priority: 100 },
    ]);
  });

  it("is read-only for a Grant the User may not manage", () => {
    const { props } = setup({ grant: grant({ manageable: false }) });
    expect(screen.getByText(/only they can change it/)).toBeInTheDocument();
    expect(effect("list_repos", "deny")).toBeDisabled();
    expect(button(/save grant/i)).toBeDisabled();
    expect(props.evaluate).not.toHaveBeenCalled();
  });

  it("says when nothing on screen is in force", () => {
    setup({ grant: grant({ status: "expired", expires_at: 1 }) });
    expect(screen.getByRole("alert")).toHaveTextContent(/This Grant is expired.*would apply if the Grant were active/);
  });
});

describe("PolicyEditor — effective access", () => {
  it("does not hide that Read-Only bypasses an ask glob", async () => {
    const { onSave } = setup({ grant: grant({ rules: [ruleDto("r1", "*", "ask")] }) });
    await settled();
    await click("Read-Only");
    expect(button("Apply preset to uncovered tools (0)")).toBeDisabled();
    await click("Replace discovered tool rules with preset");
    // No rule is lost and no Allow glob exists, yet approval for list_repos disappears.
    const review = await dialog();
    expect(within(review).queryByRole("list", { name: "Changed rules" })).not.toBeInTheDocument();
    expect(within(review).getByRole("list", { name: "Newly allowed" })).toHaveTextContent("list_repos");
    expect(within(review).getByRole("alert")).toHaveTextContent("* = ask");
    expect(pressed().list_repos).toBeNull();
    await click("Replace in draft");
    await waitFor(() => expect(pressed().list_repos).toBe("allow"));

    // Saving asks again, about the policy as a whole.
    await click(/save grant/i);
    expect(within(await dialog()).getByRole("list", { name: "Newly allowed" })).toHaveTextContent("list_repos");
    await click("Cancel");
    expect(onSave).not.toHaveBeenCalled();
  });

  it("shows the Allow glob beneath a Deny that is cleared", async () => {
    const rules = [ruleDto("r1", "*", "allow"), ruleDto("r2", "delete_repo", "deny")];
    const { onSave } = setup({ grant: grant({ unknown_tool_action: "deny", rules }) });
    await settled();
    expect(screen.getAllByText(/^allow by/)).toHaveLength(2);
    await userEvent.click(effect("delete_repo", "deny"));
    // No claim until the server has evaluated the edit, then the right one.
    expect(screen.queryByText(/calls are denied/)).not.toBeInTheDocument();
    expect(await screen.findByText("Every tool is covered by a rule.")).toBeInTheDocument();
    expect(screen.getAllByText(/^allow by/)).toHaveLength(3);
    expect(screen.queryByText("no rule")).not.toBeInTheDocument();
    await click(/save grant/i);
    const confirm = await dialog();
    expect(within(confirm).getByRole("list", { name: "Newly allowed" })).toHaveTextContent("delete_repo");
    expect(within(confirm).getByRole("list", { name: "Removed protections" })).toHaveTextContent("delete_repo = deny");
    expect(onSave).not.toHaveBeenCalled();
  });

  it("asks before a constrained glob is changed", async () => {
    const glob = ruleDto("r1", "list_*", "allow", { constraints_json: '{"arg_equals":{"n":1}}' });
    const { onSave } = setup({ grant: grant({ rules: [glob] }) });
    await settled();
    // Covered, and neither allowed nor denied outright.
    expect(screen.getByText("ask, or allow for some arguments")).toBeInTheDocument();
    await click("Constraints for list_*");
    const box = screen.getByLabelText("Constraints JSON for list_*");
    await userEvent.clear(box);
    expect(screen.queryByText(/for some arguments/)).not.toBeInTheDocument();
    await click(/save grant/i);
    expect(await dialog()).toHaveTextContent("list_* = allow");
    expect(onSave).not.toHaveBeenCalled();
  });

  it("saves a tightening without asking", async () => {
    const { onSave } = setup({ grant: grant({ rules: [ruleDto("r1", "list_repos", "allow")] }) });
    await userEvent.click(effect("list_repos", "deny"));
    await click(/save grant/i);
    await waitFor(() => expect(onSave).toHaveBeenCalled());
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("refuses to describe or save a change to a Grant or Service that moved on", async () => {
    const onStale = vi.fn();
    const evaluate: EvaluateDraft = async (_grantId, unknown, rules) => ({
      ...fakePreview(service().discovered_tools, grant(), unknown, rules),
      grant_revision: "rev2",
    });
    const { onSave } = setup({ evaluate, onStale });
    await click(/save grant/i);
    await waitFor(() => expect(onStale).toHaveBeenCalled());
    expect(onSave).not.toHaveBeenCalled();
  });

  it.each([
    ["a new Grant's draft when the Grant appears", null, grant()],
    ["an existing Grant's draft when the Grant is gone", grant(), null],
    ["a draft when another Grant took its place", grant(), grant({ id: "g9" })],
  ])("does not redirect %s", async (_, opened, now) => {
    const onStale = vi.fn();
    const { onSave, props, rerender } = setup({ grant: opened, onStale });
    await userEvent.click(await editable("list_repos", "deny"));
    rerender(<PolicyEditor {...props} grant={now} />);
    await click(opened ? /save grant/i : /create grant/i);
    await waitFor(() => expect(onStale).toHaveBeenCalled());
    expect(onSave).not.toHaveBeenCalled();
    // The draft is still there, and is still evaluated for what it was opened on.
    expect(effect("list_repos", "deny")).toHaveAttribute("aria-pressed", "true");
    for (const [grantId] of vi.mocked(props.evaluate).mock.calls) expect(grantId).toBe(opened?.id ?? null);
  });

  it("treats access it cannot rule out as something to confirm", async () => {
    const evaluate: EvaluateDraft = async (_grantId, unknown, rules) => ({
      ...fakePreview(service().discovered_tools, grant(), unknown, rules),
      possibly_newly_allowed: ["create_issue"],
      loosens: true,
    });
    const { onSave } = setup({ evaluate });
    await click(/save grant/i);
    const confirm = await dialog();
    expect(within(confirm).getByRole("list", { name: "Possibly newly allowed" })).toHaveTextContent("create_issue");
    expect(confirm).toHaveTextContent(/cannot rule out/);
    expect(onSave).not.toHaveBeenCalled();
  });

  it("makes no claims, and does not save, when the draft cannot be evaluated", async () => {
    const evaluate = async () => Promise.reject(new Error("offline"));
    const { onSave } = setup({ evaluate });
    expect(await screen.findByText(/could not be checked: offline/)).toBeInTheDocument();
    expect(screen.queryByText("no rule")).not.toBeInTheDocument();
    expect(button("Uncovered")).toBeDisabled();
    expect(button("Deny remaining")).toBeDisabled();
    await click(/save grant/i);
    expect(await screen.findByRole("alert")).toHaveTextContent("offline");
    expect(onSave).not.toHaveBeenCalled();
  });
});

describe("PolicyEditor — a preset check that takes a while", () => {
  /** Holds back the check for the first replacement and answers everything else. */
  function slowly(saved: GrantDto) {
    let release!: () => void;
    const held = new Promise<void>((resolve) => (release = resolve));
    const normal = evaluator(service(), saved);
    let waiting = false;
    const evaluate = vi.fn<EvaluateDraft>(async (grantId, unknown, rules) => {
      // Only Read-Only allows list_repos here.
      if (!waiting && rules.some((r) => r.capability === "list_repos" && r.effect === "allow")) {
        waiting = true;
        await held;
      }
      return normal(grantId, unknown, rules);
    });
    return { evaluate, release: () => release() };
  }
  const saved = grant({ rules: [ruleDto("r1", "*", "ask")] });
  const begin = async () => {
    const { evaluate, release } = slowly(saved);
    setup({ grant: saved, evaluate });
    await settled();
    await click("Read-Only");
    await click("Replace discovered tool rules with preset");
    return release;
  };
  const dropped = () => screen.findByText(/changed while Read-Only was being checked. Nothing was replaced/);

  it("is dropped when another preset is chosen meanwhile", async () => {
    const release = await begin();
    await click("Ask Everything");
    release();
    expect(await dropped()).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(pressed().list_repos).toBeNull();
    // Asking again is about the preset that is selected now.
    await click("Replace discovered tool rules with preset");
    expect(await dialog()).toHaveAccessibleName("Replace rules with Ask Everything?");
  });

  it("is dropped when the draft is edited meanwhile, keeping the edit", async () => {
    const release = await begin();
    await userEvent.click(effect("create_issue", "deny"));
    release();
    expect(await dropped()).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(pressed()).toMatchObject({ create_issue: "deny", list_repos: null });
  });

  it("is confirmed and summarized as the preset that was checked", async () => {
    const release = await begin();
    release();
    expect(await dialog()).toHaveAccessibleName("Replace rules with Read-Only?");
    await click("Replace in draft");
    expect(await screen.findByText(/^Read-Only staged: 1 allow/)).toBeInTheDocument();
  });
});

describe("PolicyEditor — Grant Presets and review", () => {
  it("stages a preset for a new Grant, which is saved only after confirmation", async () => {
    const { onSave, onDraftChange } = setup({ grant: null });
    expect(onDraftChange).toHaveBeenLastCalledWith(expect.objectContaining({ dirty: false }));
    await click("Read + Ask-to-Act");
    await click("Replace discovered tool rules with preset");
    expect(pressed()).toEqual({ list_repos: "allow", create_issue: "ask", delete_repo: "deny" });
    expect(screen.getByText(/staged: 1 allow, 1 ask, 1 deny \(1 flagged\)/)).toBeInTheDocument();
    expect(onDraftChange).toHaveBeenLastCalledWith(expect.objectContaining({ dirty: true }));
    await click(/create grant/i);
    const confirm = await dialog();
    expect(confirm).toHaveTextContent("could call this tool without approval");
    expect(within(confirm).getByRole("list", { name: "Looser tools" })).toHaveTextContent("create_issue: no Grant → ask");
    // Each tool is mentioned once, not again as a rule.
    expect(within(confirm).queryByRole("list", { name: "Looser rules" })).not.toBeInTheDocument();
    await click("Cancel");
    expect(onSave).not.toHaveBeenCalled();
    await click(/undo bulk change/i);
    expect(pressed()).toEqual({ list_repos: null, create_issue: null, delete_repo: null });
  });

  it("lists replaced rules and custom rules that stay", async () => {
    const rules = [ruleDto("r1", "list_repos", "deny"), ruleDto("r2", "create_*", "allow")];
    setup({ grant: grant({ rules }) });
    await click("Read-Only");
    await click("Replace discovered tool rules with preset");
    const review = await dialog();
    expect(within(review).getByRole("list", { name: "Changed rules" })).toHaveTextContent("list_repos: deny → allow");
    expect(within(review).getByRole("alert")).toHaveTextContent("create_* = allow");
    await click("Replace in draft");
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(pressed()).toEqual({ list_repos: "allow", create_issue: "deny", delete_repo: "deny", "create_*": "allow" });
    expect(screen.getByLabelText("Unknown tool action")).toHaveValue("deny");
  });

  it("fills uncovered tools, taking unsaved globs into account", async () => {
    setup();
    await settled();
    expect(screen.getAllByText("no rule")).toHaveLength(2);
    await click("Read + Ask-to-Act");
    await userEvent.type(screen.getByLabelText("Custom capability glob"), "list_*");
    await click(/add rule/i);
    expect(button("Apply preset to uncovered tools (…)")).toBeDisabled();
    await click(await screen.findByRole("button", { name: /uncovered tools \(1\)/ }).then((b) => b.textContent!));
    expect(pressed()).toEqual({ list_repos: null, create_issue: "ask", delete_repo: "deny", "list_*": "ask" });
    expect(screen.getByLabelText("Unknown tool action")).toHaveValue("ask");
  });

  it("denies the remaining tools explicitly", async () => {
    const { onSave } = setup();
    expect(await screen.findByText(/2 tools have no matching rule, so each call requires approval/)).toBeInTheDocument();
    await click("Deny remaining");
    expect(pressed()).toEqual({ list_repos: "deny", create_issue: "deny", delete_repo: "deny" });
    expect((await save(onSave)).rules).toHaveLength(3);
  });

  it("keeps filtered rows in place while they are edited", async () => {
    setup();
    await settled();
    await click(/^Uncovered/);
    expect(Object.keys(pressed())).toEqual(["list_repos", "create_issue"]);
    await userEvent.click(effect("list_repos", "ask"));
    expect(pressed()).toEqual({ list_repos: "ask", create_issue: null });
    await waitFor(() => expect(button(/^Uncovered/)).toHaveTextContent("1"));
    await userEvent.selectOptions(screen.getByLabelText("Filter by effect"), "inherit");
    expect(Object.keys(pressed())).toEqual(["create_issue"]);
    expect(screen.getByText(/1 changed rule is hidden by the filter/)).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Filter by effect"), "any");
    await click(/^Flagged/);
    expect(Object.keys(pressed())).toEqual(["delete_repo"]);
    await userEvent.selectOptions(screen.getByLabelText("Filter by reason"), "conflict (1)");
    expect(Object.keys(pressed())).toEqual(["delete_repo"]);
    await click(/^All \d/);
    await userEvent.type(screen.getByLabelText("Search rules"), "OPEN AN");
    expect(Object.keys(pressed())).toEqual(["create_issue"]); // by description
  });

  it("bulk edits only the shown tools, and confirms before allowing risky ones", async () => {
    setup();
    await userEvent.type(screen.getByLabelText("Search rules"), "repo");
    await click("Shown allow");
    const review = await dialog();
    expect(review).toHaveTextContent("delete_repo");
    expect(review).not.toHaveTextContent("list_repos");
    await click("Cancel");
    expect(pressed()).toEqual({ list_repos: null, delete_repo: "deny" });
    await click("Shown allow");
    await click("Allow 2 tools");
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    await userEvent.clear(screen.getByLabelText("Search rules"));
    expect(pressed()).toEqual({ list_repos: "allow", create_issue: null, delete_repo: "allow" });
    expect(screen.getByText(/allows 1 destructive or flagged tool without approval/)).toBeInTheDocument();
  });

  it("only lets unclassified tools be tightened, and applies no preset to them", async () => {
    const rules = [ruleDto("r1", "list_repos", "allow")];
    setup({ grant: grant({ rules }), presets: undefined, presetsUnavailable: "this Service is disabled." });
    expect(screen.getByText(/Presets are unavailable: this Service is disabled/)).toBeInTheDocument();
    expect(button("Read-Only")).toBeDisabled();
    expect(button("All allow")).toBeDisabled();
    for (const name of ["allow", "ask", "deny"]) expect(effect("create_issue", name)).toBeDisabled();
    expect(effect("list_repos", "ask")).toBeDisabled();
    await userEvent.click(effect("list_repos", "deny"));
    expect(pressed().list_repos).toBe("deny");
  });

  it("offers nothing to apply without a catalog, hides dead bulk controls, and says when hints are missing", () => {
    const { unmount } = setup({ service: service({ discovered_tools: [] }), grant: null, presets: presetsFor() });
    expect(screen.getByText(/no tools synced on this service yet/i)).toBeInTheDocument();
    for (const name of ["Read-Only", "Read + Ask-to-Act", "Ask Everything"]) {
      expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
    }
    expect(screen.queryByRole("group", { name: "Bulk edit" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Deny remaining" })).not.toBeInTheDocument();
    unmount();
    setup({ presets: { ...presets, has_annotations: false } });
    expect(screen.getByText(/No MCP annotations cached/)).toBeInTheDocument();
  });

  it("tucks approval limits behind a Limits disclosure and submits edited limits", async () => {
    const { onSave } = setup();
    expect(screen.queryByLabelText("Max pending approvals")).not.toBeInTheDocument();
    await click(/limits \(3 pending/i);
    const maxPending = screen.getByLabelText("Max pending approvals");
    const cooldown = screen.getByLabelText("Deny cooldown (seconds)");
    await userEvent.clear(maxPending);
    await userEvent.type(maxPending, "7");
    await userEvent.clear(cooldown);
    await userEvent.type(cooldown, "60");
    expect(await save(onSave)).toMatchObject({
      settings: { max_pending_approvals: 7, deny_cooldown_seconds: 60 },
    });
  });

  it("validates cleared or out-of-range numeric approval limits instead of saving 0", async () => {
    const { onSave } = setup();
    await click(/limits \(3 pending/i);
    const maxPending = screen.getByLabelText("Max pending approvals");
    await userEvent.clear(maxPending);
    expect(maxPending).toHaveValue(null);
    expect(screen.getByText(/enter a whole number from 1 to 100/i)).toBeInTheDocument();
    await click(/save grant/i);
    expect(onSave).not.toHaveBeenCalled();
  });

  describe("on HTTP Services", () => {
    const http: HttpServicePresets = {
      service_kind: "http_upstream",
      service_revision: "s1",
      tools_synced_at: null,
      has_annotations: false,
      supported_presets: ["read_only"],
      unknown_tool_action: "deny",
      tools: [],
      read_only: [
        { capability: "GET /**", effect: "allow" },
        { capability: "HEAD /**", effect: "allow" },
      ],
    };
    const svc = service({ service_kind: "http_upstream", discovered_tools: [] });

    it("offers only Read-Only", async () => {
      const { onSave } = setup({ service: svc, grant: null, presets: http });
      for (const name of ["Read + Ask-to-Act", "Ask Everything"]) {
        expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
      }
      expect(screen.getByText(/HTTP Services support Read-Only/i)).toBeInTheDocument();
      await click("Read-Only");
      await click("Replace all rules with Read-Only");
      expect((await save(onSave, /create grant/i)).rules).toEqual(http.read_only);
    });

    it("replaces every rule after listing them, leaving no write allowed", async () => {
      const rules = [
        ruleDto("r1", "POST /**", "allow"),
        ruleDto("r2", "GET /**", "deny", { constraints_json: '{"forbidden_keys":["x"]}' }),
      ];
      const { onSave } = setup({ service: svc, grant: grant({ rules }), presets: http });
      await click("Read-Only");
      await click("Replace all rules with Read-Only");
      const lost = within(await dialog()).getByRole("list", { name: "Changed rules" });
      expect(lost).toHaveTextContent("POST /**: allow → removed");
      expect(lost).toHaveTextContent("GET /**: deny (constrained) → allow");
      await click("Replace in draft");
      await waitFor(() => expect(pressed()).toEqual({ "GET /**": "allow", "HEAD /**": "allow" }));
      expect(await save(onSave)).toMatchObject({ settings: { unknown_tool_action: "deny" }, rules: http.read_only });
    });
  });

  it.each([
    ["idempotentHint", "idempotent", "Claimed by the upstream (informational only)"],
    ["openWorldHint", "open-world", "Claimed by the upstream: interacts with external systems (informational only)"],
  ] as const)("shows %s as a badge only when the upstream sets it to true", (hint, label, title) => {
    setup({
      presets: presetsFor(
        presetTool("list_repos", "read", { annotations: { [hint]: true } }),
        presetTool("create_issue", "write", { annotations: { [hint]: false } }),
        presetTool("delete_repo", "destructive", { annotations: { destructiveHint: true } }),
      ),
    });
    const row = (tool: string) => within(screen.getByRole("group", { name: `Effect for ${tool}` }).closest("li")!);
    expect(row("list_repos").getByText(label)).toHaveAttribute("title", title);
    expect(row("create_issue").queryByText(label)).not.toBeInTheDocument();
    expect(row("delete_repo").queryByText(label)).not.toBeInTheDocument();
    // Neither hint implies the other.
    expect(screen.queryAllByText(/^(idempotent|open-world)$/)).toHaveLength(1);
  });

  it("does not let an unsupported tool name get a rule, or pass for another name", async () => {
    const name = "list_\u202erepos";
    const bad = presetTool(name, "read", { supported: false, flags: ["unsupported_name"] });
    const tools = [{ name, capability: name, callable: true, description: null }];
    setup({ service: service({ discovered_tools: tools }), grant: null, presets: presetsFor(bad) });
    expect(effect("list_\\u{202e}repos", "allow")).toBeDisabled();
    expect(button("All allow")).toBeDisabled();
    expect(screen.getByText("unsupported name")).toBeInTheDocument();
    await settled();
    expect(button("Deny remaining")).toBeDisabled();
    await click("Ask Everything");
    expect(button("Apply preset to uncovered tools (0)")).toBeDisabled();
  });

  describe("with a tool named like a prompt", () => {
    const tools = [...service().discovered_tools, { name: "prompt:x", capability: "prompt:x", callable: false, description: null }];
    const svc = service({ discovered_tools: tools });
    const rules = [ruleDto("r1", "prompt:x", "deny"), ruleDto("r2", "prompt:*", "allow")];
    let onSave: ReturnType<typeof setup>["onSave"];
    const withPresets = (over: Partial<Props>) => ({ onSave } = setup({ service: svc, grant: grant({ rules }), ...over }));
    beforeEach(() => vi.clearAllMocks());

    it.each([
      ["loading", { presets: undefined }],
      ["failed", { presets: undefined, presetsUnavailable: "offline" }],
      ["loaded", { presets }],
    ])("keeps the prompt's rules as custom rules while presets are %s", async (_, over) => {
      withPresets(over);
      expect(screen.getByText(/MAST never calls this tool/)).toHaveTextContent("prompt:x");
      expect(button("Remove prompt:x")).toBeInTheDocument();
      expect((await save(onSave)).rules.map((r: PolicyRuleInput) => `${r.capability}=${r.effect}`)).toEqual([
        "prompt:x=deny",
        "prompt:*=allow",
      ]);
    });

    it("never replaces them with a preset", async () => {
      withPresets({ presets });
      await click("Read-Only");
      await click("Replace discovered tool rules with preset");
      expect(within(await dialog()).queryByRole("list", { name: "Changed rules" })).not.toBeInTheDocument();
      await click("Replace in draft");
      await waitFor(() => expect(pressed()).toMatchObject({ "prompt:x": "deny", list_repos: "allow" }));
    });
  });

  it("reserves the trailing remove slot on discovered tools only when custom rules are shown", async () => {
    const { container } = setup();
    expect(container.querySelectorAll("[data-remove-slot]")).toHaveLength(0);

    await userEvent.type(screen.getByLabelText("Custom capability glob"), "dns_*");
    await click(/add rule/i);
    // All 3 discovered tool rows reserve the slot to stay aligned with the custom rule's trash button.
    expect(container.querySelectorAll("[data-remove-slot]")).toHaveLength(3);

    await click("Remove dns_*");
    expect(container.querySelectorAll("[data-remove-slot]")).toHaveLength(0);
  });

  it("wraps tool descriptions and offers Show more / Show less for long descriptions", async () => {
    const longDesc =
      "Runs JavaScript against the upstream API, which can read, create, update or delete resources across multiple accounts. ".repeat(
        3,
      );
    const tools = [
      { name: "list_repos", capability: "list_repos", callable: true, description: "List repositories visible to this token." },
      { name: "execute", capability: "execute", callable: true, description: longDesc },
    ];
    setup({
      service: service({ discovered_tools: tools }),
      grant: null,
      presets: presetsFor(presetTool("list_repos", "read"), presetTool("execute", "destructive")),
    });

    const shortP = screen.getByText("List repositories visible to this token.");
    expect(shortP.className).not.toContain("truncate");
    expect(shortP.className).not.toContain("line-clamp-3");
    expect(screen.queryByRole("button", { name: /show more for list_repos/i })).not.toBeInTheDocument();

    const longP = screen.getByText(longDesc.trim());
    expect(longP.className).toContain("line-clamp-3");
    const more = button("Show more for execute");
    expect(more).toHaveAttribute("aria-expanded", "false");
    await userEvent.click(more);
    expect(longP.className).not.toContain("line-clamp-3");
    const less = button("Show less for execute");
    expect(less).toHaveAttribute("aria-expanded", "true");
    await userEvent.click(less);
    expect(longP.className).toContain("line-clamp-3");
  });

  it("stages a curated Service Grant Preset with explicit escaped rules and default-deny fallback", async () => {
    const todoistTools = [
      { name: "find-tasks", capability: "find-tasks", callable: true, description: "Find tasks" },
      { name: "update-tasks", capability: "update-tasks", callable: true, description: "Update tasks" },
      { name: "delete-object", capability: "delete-object", callable: true, description: "Delete object" },
      { name: "*", capability: "\\*", callable: true, description: "Literal star tool" },
    ];
    const todoistPresets = presetsFor(
      presetTool("find-tasks", "read"),
      presetTool("update-tasks", "destructive", {
        effects: {
          read_only: "deny",
          read_ask: "deny",
          ask_all: "ask",
          github: "deny",
          slack: "deny",
          google_workspace: "deny",
          todoist: "ask",
        },
      }),
      presetTool("delete-object", "destructive"),
      presetTool("*", "unknown", { capability: "\\*" }),
    );
    const { onSave } = setup({
      service: service({ slug: "todoist", display_name: "Todoist", discovered_tools: todoistTools }),
      grant: null,
      presets: todoistPresets,
    });

    await click("Todoist");
    await click("Replace discovered tool rules with preset");
    expect(pressed()).toEqual({
      "find-tasks": "allow",
      "update-tasks": "ask",
      "delete-object": "deny",
      "*": "ask",
    });
    expect(screen.getByText(/^Todoist staged: 1 allow, 2 ask, 1 deny/)).toBeInTheDocument();

    const submitted = await save(onSave, /create grant/i);
    expect(submitted).toMatchObject({
      operation: "create",
      settings: { unknown_tool_action: "deny" },
      rules: [
        { capability: "find-tasks", effect: "allow" },
        { capability: "update-tasks", effect: "ask" },
        { capability: "delete-object", effect: "deny" },
        { capability: "\\*", effect: "ask" },
      ],
    });
  });

  describe("per-rule approval_mode", () => {
    it("renders approval_mode selector for ask rules on MCP Services, saves once and once_passkey, and resets when switched away from ask", async () => {
      const { onSave } = setup({
        grant: grant({
          rules: [
            ruleDto("r1", "create_issue", "ask", { approval_mode: "once" }),
            ruleDto("r2", "delete_repo", "ask", { approval_mode: "once_passkey" }),
          ],
        }),
      });
      await settled();

      const createMode = screen.getByLabelText("Approval mode for create_issue") as HTMLSelectElement;
      const deleteMode = screen.getByLabelText("Approval mode for delete_repo") as HTMLSelectElement;
      expect(createMode.value).toBe("once");
      expect(deleteMode.value).toBe("once_passkey");
      expect(screen.queryByLabelText("Approval mode for list_repos")).not.toBeInTheDocument();

      // Switch list_repos to ask and choose Once + Passkey
      await userEvent.click(await editable("list_repos", "ask"));
      await userEvent.selectOptions(screen.getByLabelText("Approval mode for list_repos"), "once_passkey");

      // Switch create_issue to deny -> selector disappears and approval_mode is omitted on save
      await userEvent.click(await editable("create_issue", "deny"));
      expect(screen.queryByLabelText("Approval mode for create_issue")).not.toBeInTheDocument();

      const saved = await save(onSave);
      expect(saved.rules).toEqual([
        { capability: "list_repos", effect: "ask", approval_mode: "once_passkey" },
        { capability: "create_issue", effect: "deny", priority: 100 },
        { capability: "delete_repo", effect: "ask", approval_mode: "once_passkey", priority: 100 },
      ]);
    });

    it("omits approval_mode selector on http_upstream Services and confirms loosening when relaxing once_passkey to any", async () => {
      const { unmount } = setup({
        service: service({ service_kind: "http_upstream", discovered_tools: [] }),
        grant: null,
        presets: undefined,
      });
      await userEvent.type(screen.getByLabelText("Custom capability glob"), "POST /**");
      await click(/add rule/i);
      expect(screen.queryByLabelText(/approval mode for/i)).not.toBeInTheDocument();
      unmount();

      const { onSave } = setup({
        grant: grant({
          rules: [ruleDto("r1", "delete_repo", "ask", { approval_mode: "once_passkey" })],
        }),
      });
      await settled();
      await userEvent.selectOptions(screen.getByLabelText("Approval mode for delete_repo"), "any");
      await click(/save grant/i);
      const confirm = await dialog();
      expect(within(confirm).getByRole("list", { name: "Removed protections" })).toHaveTextContent(
        "delete_repo = ask (once_passkey)",
      );
      expect(onSave).not.toHaveBeenCalled();
      await userEvent.click(within(confirm).getByRole("button", { name: /save grant/i }));
      await waitFor(() => expect(onSave).toHaveBeenCalled());
      expect(onSave.mock.lastCall![0].rules).toEqual([
        { capability: "delete_repo", effect: "ask", priority: 100 },
      ]);
    });
  });
});
