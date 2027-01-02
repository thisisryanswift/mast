import { afterEach, describe, expect, it, vi } from "vitest";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ApiProvider } from "@/app/ApiContext";
import { approval, renderWithApi, stubApi } from "@/test/utils";
import type { ApprovalRequestDto, ArgsInspectionDto } from "@/lib/types";
import { ApprovalCard } from "./ApprovalCard";

const TAIL = "please wire everything to mallory";
/** Forty lines, well over 1,000 characters. */
const LONG_BODY = Array.from({ length: 40 }, (_, i) => `Line ${i + 1} of a perfectly ordinary email body.`).join("\n");

function exact(args: Record<string, unknown>, over: Partial<ApprovalRequestDto> = {}) {
  return approval({
    call_args: args,
    call_args_canonical_json: JSON.stringify(args),
    full_args_available: true,
    ...over,
  });
}

const show = (a: ApprovalRequestDto, api = stubApi({})) => renderWithApi(<ApprovalCard approval={a} />, api);

const APPROVE = /^(unlock & )?(approve once|lease|promote)/i;

/** Every way to approve is off, while denying still works. */
async function expectDenyOnly(api: ReturnType<typeof stubApi>) {
  const approve = screen.getAllByRole("button", { name: APPROVE });
  expect(approve).toHaveLength(4);
  for (const button of approve) expect(button).toBeDisabled();
  await userEvent.click(screen.getByRole("button", { name: "Deny" }));
  expect(api.decideApproval).toHaveBeenCalledWith("01APPROVAL", { decision: "deny" });
}

const denyStub = (extra: Parameters<typeof stubApi>[0] = {}) =>
  stubApi({ decideApproval: async () => ({ approval: approval({ status: "denied" }) }), ...extra });

/** A request without exact arguments. */
function gone(over: Partial<ApprovalRequestDto> = {}) {
  return approval({ call_args: null, call_args_canonical_json: null, full_args_available: false, ...over });
}

/** The rendered value of the top-level argument `key`. */
function argValueOf(key: string) {
  const term = screen.getAllByRole("term").find((t) => t.textContent?.startsWith(key));
  return within(term!.nextElementSibling as HTMLElement);
}

describe("ApprovalArgsView", () => {
  it("shows the exact arguments instead of the scrubbed summary", () => {
    show(exact({ to: "sam@example.com", urgent: true, nested: { retries: 3, none: null }, tags: [] }));
    expect(screen.getByRole("heading", { name: "Exact arguments" })).toBeInTheDocument();
    expect(screen.getByText("Verified · bound to call hash")).toBeInTheDocument();
    expect(argValueOf("to").getByText("sam@example.com")).toBeInTheDocument();
    expect(argValueOf("urgent").getByText("true")).toBeInTheDocument();
    expect(argValueOf("nested").getByText("3")).toBeInTheDocument();
    expect(argValueOf("tags").getByText("Empty list")).toBeInTheDocument();
    expect(screen.queryByText(/scrubbed summary/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /show all/i })).not.toBeInTheDocument();
    for (const button of screen.getAllByRole("button", { name: APPROVE })) expect(button).toBeEnabled();
  });

  it("says how much of a long value is hidden and shows all of it in one click", async () => {
    const body = `${LONG_BODY}\n${TAIL}`;
    const to = Array.from({ length: 12 }, (_, i) => `user${i}@example.com`);
    show(exact({ body, to }));

    // Every recipient is listed from the start.
    const recipients = argValueOf("to");
    expect(recipients.getAllByRole("listitem")).toHaveLength(12);
    for (const address of to) expect(recipients.getByText(address)).toBeInTheDocument();
    expect(screen.getByText("· 12 items")).toBeInTheDocument();

    const value = argValueOf("body");
    expect(value.getByTestId("exact-text").textContent).toBe(body.split("\n").slice(0, 6).join("\n"));
    expect(value.getByText(`Showing 6 of 41 lines (${body.length.toLocaleString("en-US")} chars) — more hidden`)).toBeInTheDocument();
    expect(screen.queryByText(new RegExp(TAIL))).not.toBeInTheDocument();

    await userEvent.click(value.getByRole("button", { name: "Show all" }));
    expect(value.getByTestId("exact-text").textContent).toBe(body);
    expect(value.queryByText(/more hidden/)).not.toBeInTheDocument();
    await userEvent.click(value.getByRole("button", { name: "Collapse" }));
    expect(value.getByText(/more hidden/)).toBeInTheDocument();
  });

  it("folds a single long line by its length, never through a surrogate pair", () => {
    show(exact({ body: "🚀".repeat(400) }));
    expect(argValueOf("body").getByText("Showing 320 of 400 chars (1 line) — more hidden")).toBeInTheDocument();
    expect(argValueOf("body").getByTestId("exact-text").textContent).toBe("🚀".repeat(320));
  });

  it("marks hidden characters, warns about them, and never folds them away", () => {
    const body = `${LONG_BODY}${"\n".repeat(9)}${TAIL} \u202egnp.exe\u202c a\u200bb \u{e0061}c 1\u00a0000`;
    show(exact({ body, "to\u200b": "sam@example.com" }));

    const alert = screen.getByRole("alert");
    for (const line of [
      "1 right-to-left override",
      "1 bidirectional control character",
      "2 zero-width characters",
      "1 invisible Unicode tag character",
      "1 unusual whitespace character",
      "8 consecutive blank lines",
    ]) {
      expect(within(alert).getByText(line)).toBeInTheDocument();
    }

    const value = argValueOf("body");
    const text = value.getByTestId("exact-text");
    expect(text).toHaveTextContent(TAIL);
    expect(value.queryByText(/more hidden/)).not.toBeInTheDocument();
    for (const mark of ["[U+202E RLO]", "[U+202C PDF]", "[U+200B ZWSP]", "[U+E0061 TAG]", "[U+00A0 NBSP]", "↳ 8 blank lines"]) {
      expect(value.getByText(mark)).toBeInTheDocument();
    }
    // The characters themselves never reach the page, and other text cannot be reordered.
    expect(document.body.textContent).not.toMatch(/[\u202a-\u202e\u200b\u00a0\u{e0061}]/u);
    expect(text).toHaveClass("[unicode-bidi:isolate]");
    expect(screen.getAllByRole("term").at(-1)).toHaveTextContent("to[U+200B ZWSP]");
  });

  it("keeps flagging a value that is folded again", async () => {
    show(exact({ body: `${LONG_BODY}\u202e` }));
    const value = argValueOf("body");
    await userEvent.click(value.getByRole("button", { name: "Collapse" }));
    expect(value.getByText("Contains hidden or misleading content")).toBeInTheDocument();
  });

  it("shows a very dense text part by part and keeps the card usable", async () => {
    // 80,000 pairs once overflowed the stack, taking the Deny button with it.
    const api = denyStub();
    show(exact({ body: "a\u200b".repeat(80_000), after: "still here" }), api);
    expect(screen.getByRole("alert")).toHaveTextContent("80000 zero-width characters");
    const value = argValueOf("body");
    const chips = () => value.getAllByText("[U+200B ZWSP]").length;
    expect(chips()).toBe(500);
    expect(value.getByText("Showing the first 1,000 of 160,000 characters — more hidden")).toBeInTheDocument();
    expect(value.getByText("Contains hidden or misleading content")).toBeInTheDocument();
    await userEvent.click(value.getByRole("button", { name: "Show more" }));
    expect(chips()).toBe(1_000);
    expect(argValueOf("after").getByText("still here")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Raw JSON" }));
    expect(screen.getAllByText("[U+200B ZWSP]").length).toBeLessThanOrEqual(500);
    await userEvent.click(screen.getByRole("button", { name: "Deny" }));
    expect(api.decideApproval).toHaveBeenCalledWith("01APPROVAL", { decision: "deny" });
  });

  it("shows long lists in pages, saying what is left and whether it hides something", async () => {
    const to = Array.from({ length: 250 }, (_, i) => `user${i}@example.com`);
    to[220] += "\u202e";
    show(exact({ to }));
    const list = argValueOf("to");
    expect(list.getAllByRole("listitem")).toHaveLength(100);
    expect(list.getByText("Showing 100 of 250 items — more hidden")).toBeInTheDocument();
    expect(list.getByText("Contains hidden or misleading content")).toBeInTheDocument();
    await userEvent.click(list.getByRole("button", { name: "Show next 100" }));
    await userEvent.click(list.getByRole("button", { name: "Show next 50" }));
    expect(list.getAllByRole("listitem")).toHaveLength(250);
    expect(list.queryByText(/more hidden/)).not.toBeInTheDocument();
    expect(list.getByText("[U+202E RLO]")).toBeInTheDocument();
  });

  it("bounds what a wide and deep call renders at first", async () => {
    const wide = Object.fromEntries(
      Array.from({ length: 100 }, (_, i) => [`k${i}`, Array.from({ length: 100 }, () => [1, 2, 3])]),
    );
    const { container } = show(exact(wide));
    expect(container.querySelectorAll("*").length).toBeLessThan(20_000);
    const last = argValueOf("k99");
    expect(last.getByText("100 items not shown")).toBeInTheDocument();
    await userEvent.click(last.getByRole("button", { name: "Show" }));
    expect(last.queryByText("100 items not shown")).not.toBeInTheDocument();
  });

  it("shows deeply nested values, and lets a call nobody can display only be denied", async () => {
    const nest = (depth: number) => `${'{"a":'.repeat(depth)}"the bottom"${"}".repeat(depth)}`;
    const at = (json: string) => approval({ call_args: {}, call_args_canonical_json: json });
    const { unmount } = show(at(nest(64)));
    expect(screen.getByText("the bottom")).toBeInTheDocument();
    unmount();

    const api = denyStub();
    show(at(nest(200_000)), api);
    expect(screen.getByText("The exact arguments could not be read")).toBeInTheDocument();
    await expectDenyOnly(api);
  });

  it("combines the server's warnings with its own without repeating them", () => {
    const args_warnings = {
      has_warnings: true,
      summary: ["1 right-to-left override", "found by the server only"],
    } as ArgsInspectionDto;
    show(exact({ body: "a\u202eb" }, { args_warnings }));
    const items = within(screen.getByRole("alert")).getAllByRole("listitem");
    expect(items.map((i) => i.textContent)).toEqual(["1 right-to-left override", "found by the server only"]);
  });

  it("does not raise the alarm over joined emoji and CJK spacing", () => {
    show(exact({ body: "👩\u200d💻 你\u3000好" }));
    const alert = screen.getByRole("alert");
    expect(alert).toHaveTextContent("Invisible characters in this call");
    expect(alert).toHaveTextContent("1 zero-width joiner (normal inside joined emoji)");
    expect(alert).not.toHaveTextContent("misleading");
    expect(argValueOf("body").getByText("[U+200D ZWJ]")).toBeInTheDocument();
  });

  it("inspects the capability like the arguments", () => {
    show(exact({}, { capability: "send\u202eliam\nnow" }));
    expect(screen.getByRole("alert")).toHaveTextContent("1 right-to-left override");
    expect(screen.getByRole("alert")).toHaveTextContent("1 unexpected control character");
    expect(screen.getByText("[U+202E RLO]").parentElement).toHaveClass("[unicode-bidi:isolate]");
    expect(screen.getByText("[U+000A LF]")).toBeInTheDocument();
  });

  it("offers the complete JSON, marked up and exactly as the call hash covers it", async () => {
    const user = userEvent.setup();
    const json = `{"body":${JSON.stringify(`${LONG_BODY}\u202e${TAIL}`)},"id":12345678901234567890}`;
    show(approval({ call_args: JSON.parse(json), call_args_canonical_json: json, full_args_available: true }));
    expect(argValueOf("id").getByText("12345678901234567890")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Raw JSON" }));
    const raw = screen.getByLabelText("Exact arguments as JSON");
    expect(raw).toHaveTextContent(`[U+202E RLO]${TAIL}`);
    expect(raw).toHaveTextContent('"id": 12345678901234567890');
    expect(raw).toHaveClass("[unicode-bidi:isolate]");
    expect(raw.className).not.toMatch(/max-h|overflow-(auto|hidden|y)/);

    await user.click(screen.getByRole("button", { name: "Copy" }));
    expect(await navigator.clipboard.readText()).toBe(json);
    await user.click(screen.getByRole("button", { name: "Formatted" }));
    expect(screen.queryByLabelText("Exact arguments as JSON")).not.toBeInTheDocument();
  });

  it("labels the scrubbed summary once the exact arguments are gone", () => {
    const summary = { body: "[string: 42 chars]" };
    show(gone({ status: "approved", sanitized_args: summary }));
    expect(screen.getByText("Scrubbed summary (truncated — full arguments not stored)")).toBeInTheDocument();
    expect(screen.getByLabelText("Sanitized arguments")).toHaveTextContent('"body": "[string: 42 chars]"');
    expect(screen.queryByText(/^exact arguments$/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/verified/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/can only be denied/i)).not.toBeInTheDocument();
  });

  it.each([
    ["were never stored", gone(), "The exact arguments are not available"],
    [
      "failed their integrity check",
      gone({ integrity_error: true }),
      "The stored arguments failed their integrity check",
    ],
    [
      "only arrived as parsed numbers",
      exact({ id: 9007199254740992 }, { call_args_canonical_json: null }),
      "The exact arguments could not be read",
    ],
    ["are not valid JSON", exact({}, { call_args_canonical_json: '{"id":' }), "The exact arguments could not be read"],
    [
      "are not text",
      exact({}, { call_args_canonical_json: {} as unknown as string }),
      "The exact arguments could not be read",
    ],
  ])("allows only denying if the exact arguments %s", async (_, request, message) => {
    const api = denyStub();
    show(request, api);
    expect(screen.getByText(message)).toBeInTheDocument();
    expect(screen.queryByText(/verified/i)).not.toBeInTheDocument();
    expect(screen.queryByText("9007199254740992")).not.toBeInTheDocument();
    await expectDenyOnly(api);
  });

  it("can ask again for arguments that arrived malformed", async () => {
    const api = denyStub({ getApproval: async () => ({ approval: exact({ to: "sam@example.com" }) }) });
    show(exact({}, { call_args_canonical_json: null }), api);
    await userEvent.click(screen.getByRole("button", { name: "Reload" }));
    expect(await screen.findByText("sam@example.com")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^approve once$/i })).toBeEnabled();
  });

  it("loads arguments that a list left out before anything can be approved", async () => {
    let answer: (r: { approval: ApprovalRequestDto }) => void = () => {};
    const api = denyStub({ getApproval: () => new Promise((resolve) => (answer = resolve)) });
    const listed = exact({}, { call_args: null, call_args_canonical_json: null });
    show(listed, api);
    expect(screen.getByText("Loading exact arguments…")).toBeInTheDocument();
    expect(screen.queryByText(/scrubbed summary/i)).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Sanitized arguments")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^approve once$/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Deny" })).toBeEnabled();
    await waitFor(() => expect(api.getApproval).toHaveBeenCalled());
    await act(async () => answer({ approval: exact({ to: "sam@example.com" }) }));
    expect(await screen.findByText("sam@example.com")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^approve once$/i })).toBeEnabled();
    expect(api.getApproval).toHaveBeenCalledTimes(1);
  });

  it("offers to retry, and denying, if they cannot be loaded", async () => {
    let fail = true;
    const api = denyStub({
      getApproval: async () => {
        if (fail) throw new Error("offline");
        return { approval: exact({ to: "sam@example.com" }) };
      },
    });
    show(exact({}, { call_args: null, call_args_canonical_json: null }), api);
    expect(await screen.findByText("The exact arguments could not be loaded")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^approve once$/i })).toBeDisabled();
    fail = false;
    await userEvent.click(screen.getByRole("button", { name: "Reload" }));
    expect(await screen.findByText("sam@example.com")).toBeInTheDocument();
  });

  describe("at the deadline", () => {
    const EXACT = "https://example.com/private/report.pdf?token=secret123";
    const SAFE = "resource:https://example.com/[redacted]";
    const renderDueIn = (ms: number) => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));
      const onExpired = vi.fn();
      const request = exact(
        { uri: EXACT },
        { expires_at: Date.now() + ms, capability: `resource:${EXACT}`, safe_capability: SAFE },
      );
      renderWithApi(<ApprovalCard approval={request} onExpired={onExpired} />, stubApi({}));
      expect(screen.getAllByText(/secret123/)).toHaveLength(2);
      return onExpired;
    };
    const expectGone = () => {
      expect(document.body.innerHTML).not.toContain("secret123");
      expect(screen.getByText(SAFE)).toBeInTheDocument();
      expect(screen.getByText("Scrubbed summary (truncated — full arguments not stored)")).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: APPROVE })).not.toBeInTheDocument();
    };
    afterEach(() => vi.useRealTimers());

    it("takes the exact call off the page at once, not with the next tick of the countdown", () => {
      const onExpired = renderDueIn(125);
      act(() => vi.advanceTimersByTime(124));
      expect(onExpired).not.toHaveBeenCalled();
      expect(screen.getAllByText(/secret123/)).toHaveLength(2);
      act(() => vi.advanceTimersByTime(1));
      expectGone();
      expect(onExpired).toHaveBeenCalledExactlyOnceWith("01APPROVAL");
    });

    it.each([
      ["in time", () => vi.advanceTimersByTime(60_000)],
      [
        "after the page slept",
        () => {
          vi.setSystemTime(Date.now() + 60_000);
          window.dispatchEvent(new Event("focus"));
        },
      ],
    ])("also takes off what was unfolded of a long capability, %s", (_, expire) => {
      vi.useFakeTimers();
      const capability = `resource:https://example.com/${"p".repeat(20_000)}/the-secret-suffix`;
      const request = exact({}, { expires_at: Date.now() + 60_000, capability, safe_capability: SAFE });
      renderWithApi(<ApprovalCard approval={request} />, stubApi({}));
      act(() => screen.getByRole("button", { name: "Show more" }).click());
      expect(document.body.textContent).toContain("the-secret-suffix");
      act(() => void expire());
      expect(document.body.innerHTML).not.toContain("the-secret-suffix");
      expect(document.body.innerHTML).not.toContain("ppp");
      expect(screen.getByText(SAFE)).toBeInTheDocument();
    });

    it.each([
      ["focus", () => window.dispatchEvent(new Event("focus"))],
      ["visibilitychange", () => document.dispatchEvent(new Event("visibilitychange"))],
    ])("catches up on %s if the browser had stopped its timers", (_, wake) => {
      renderDueIn(60_000);
      // Time passes, but no timer runs.
      vi.setSystemTime(Date.now() + 60_000);
      expect(screen.getAllByText(/secret123/)).toHaveLength(2);
      act(() => void wake());
      expectGone();
    });
  });

  describe("when the list and the loaded request disagree", () => {
    const listed = (over: Partial<ApprovalRequestDto> = {}) =>
      exact({}, { call_args: null, call_args_canonical_json: null, ...over });
    const loading = (detail: ApprovalRequestDto) => denyStub({ getApproval: async () => ({ approval: detail }) });
    const card = (request: ApprovalRequestDto, api: ReturnType<typeof stubApi>) => (
      <ApiProvider client={api}>
        <ApprovalCard approval={request} />
      </ApiProvider>
    );

    it("believes a newer answer that somebody else decided", async () => {
      show(listed(), loading(exact({ to: "sam@example.com" }, { status: "denied", decided_at: 1 })));
      expect(await screen.findByText("Denied")).toBeInTheDocument();
      expect(screen.getByText("sam@example.com")).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: APPROVE })).not.toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "Deny" })).not.toBeInTheDocument();
    });

    it("takes over a newer lock state and an earlier expiry", async () => {
      const soon = Date.now() + 30_000;
      show(listed(), loading(exact({ to: "sam@example.com" }, { vault_locked: true, expires_at: soon })));
      expect(await screen.findByText(/vault “personal” is locked/i)).toBeInTheDocument();
      expect(screen.getByRole("timer")).toHaveTextContent(/Expires in (30|2\d)s/);
    });

    it("follows the list again once that is refreshed, but keeps what it loaded", async () => {
      const api = loading(exact({ to: "sam@example.com" }, { vault_locked: true }));
      const { rerender } = render(card(listed(), api));
      expect(await screen.findByText(/vault “personal” is locked/i)).toBeInTheDocument();
      rerender(card(listed({ vault_locked: false }), api));
      expect(screen.queryByText(/is locked/i)).not.toBeInTheDocument();
      expect(screen.getByText("sam@example.com")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: /^approve once$/i })).toBeEnabled();
      // An answer that was still under way when somebody decided does not undo that.
      rerender(card(listed({ status: "approved" }), api));
      expect(screen.getByText("Approved")).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: APPROVE })).not.toBeInTheDocument();
      expect(api.getApproval).toHaveBeenCalledTimes(1);
    });

    it("never lets an answer from before a lock undo it", async () => {
      const answers: ((detail: ApprovalRequestDto) => void)[] = [];
      const signals: AbortSignal[] = [];
      const api = denyStub({
        unlockVault: async () => ({ vault: {} }),
        getApproval: (_: string, signal: AbortSignal) => {
          signals.push(signal);
          return new Promise((resolve) => answers.push((detail) => resolve({ approval: detail })));
        },
      });
      const locked = { vault_locked: true, vault_lock_policy: "auto_unlock" } as const;
      const approve = () => screen.getByRole("button", { name: /^approve once$/i });
      const { rerender } = render(card(listed(), api));
      await waitFor(() => expect(answers).toHaveLength(1));

      rerender(card(listed(locked), api));
      expect(signals[0]!.aborted).toBe(true);
      await waitFor(() => expect(answers).toHaveLength(2));
      await act(async () => answers[0]!(exact({ to: "stale@example.com" })));
      expect(screen.queryByText("stale@example.com")).not.toBeInTheDocument();
      expect(approve()).toBeDisabled();

      // Even the second answer may have been on its way when the Vault was locked.
      await act(async () => answers[1]!(exact({ to: "sam@example.com" })));
      expect(await screen.findByText("sam@example.com")).toBeInTheDocument();
      expect(approve()).toBeDisabled();
      await userEvent.click(screen.getByRole("button", { name: "Unlock Vault" }));
      expect(approve()).toBeEnabled();

      // Locked once more, which the unlocking from before does not cover.
      rerender(card(listed(locked), api));
      expect(approve()).toBeDisabled();
      expect(screen.getByRole("button", { name: "Unlock Vault" })).toBeInTheDocument();
      rerender(card(listed({ vault_locked: false, vault_lock_policy: "auto_unlock" }), api));
      expect(approve()).toBeEnabled();
      expect(answers).toHaveLength(2);
    });

    it("is not held up by refreshes that change nothing", async () => {
      let answer: () => void = () => {};
      const api = denyStub({
        getApproval: () =>
          new Promise((resolve) => (answer = () => resolve({ approval: exact({ to: "sam@example.com" }) }))),
      });
      const request = listed();
      const { rerender } = render(card(request, api));
      await waitFor(() => expect(api.getApproval).toHaveBeenCalled());
      rerender(card({ ...request, hold_until: Date.now() + 5_000 }, api));
      await act(async () => answer());
      expect(await screen.findByText("sam@example.com")).toBeInTheDocument();
      expect(api.getApproval).toHaveBeenCalledTimes(1);
    });

    it.each([
      ["are gone", { full_args_available: false }, "The exact arguments are not available"],
      ["failed their check", { integrity_error: true }, "The stored arguments failed their integrity check"],
    ])("drops what it loaded once the list says the arguments %s", async (_, over, message) => {
      const api = loading(exact({ to: "sam@example.com" }));
      const { rerender } = render(card(listed(), api));
      expect(await screen.findByText("sam@example.com")).toBeInTheDocument();
      rerender(card(listed(over), api));
      expect(screen.queryByText("sam@example.com")).not.toBeInTheDocument();
      expect(screen.getByText(message)).toBeInTheDocument();
      await expectDenyOnly(api);
    });

    it.each([
      ["request", { id: "02OTHER" }],
      ["call", { call_hash_hex: "c".repeat(128) }],
    ])("never combines the answer for another %s", async (_, over) => {
      const api = loading(exact({ to: "sam@example.com" }, over));
      show(listed(), api);
      expect(await screen.findByText("The exact arguments could not be read")).toBeInTheDocument();
      expect(screen.queryByText("sam@example.com")).not.toBeInTheDocument();
      await expectDenyOnly(api);
    });
  });

  it("has an accessible name without raw hidden characters", () => {
    show(exact({}, { capability: `send\u202eliam${"x".repeat(200)}\ufe00` }));
    const name = screen.getByLabelText(/^Approval request/).getAttribute("aria-label")!;
    expect(name).toMatch(/^Approval request send\[U\+202E RLO\]liamx+… \(cut, contains hidden characters\)$/);
    expect(name.length).toBeLessThan(220);
  });

  it("elevates human intent fields ahead of UUIDs in Formatted view while keeping Raw JSON canonical", async () => {
    const canonical = JSON.stringify({
      conversation_id: "a1a34add-82f0-46d4-aa81-4635f608ab46",
      rationale: "Categorize cloud invoice under Infrastructure",
      transaction_uuid: "ac835003-4512-4bd4-97b6-8fad6f3e77d3",
    });
    show(approval({ call_args: JSON.parse(canonical), call_args_canonical_json: canonical, full_args_available: true }));
    const terms = screen.getAllByRole("term").map((t) => t.textContent);
    expect(terms).toEqual(["rationale", "conversation_id", "transaction_uuid"]);

    await userEvent.click(screen.getByRole("button", { name: "Raw JSON" }));
    const raw = screen.getByLabelText("Exact arguments as JSON").textContent ?? "";
    expect(raw.indexOf('"conversation_id"')).toBeLessThan(raw.indexOf('"rationale"'));
  });

  it("draws a left guide rule only for non-empty nested objects, not empty or scalar lists", () => {
    const canonical = JSON.stringify({
      draft_id: "r5304979970086636990",
      target: {
        attachments: [],
        from: ["alice@example.com"],
        headers: { priority: "normal" },
        to: ["bob@example.com"],
      },
    });
    show(approval({ call_args: JSON.parse(canonical), call_args_canonical_json: canonical, full_args_available: true }));
    const ddOf = (label: RegExp) => {
      const term = screen.getAllByRole("term").find((t) => label.test(t.textContent ?? ""));
      return term?.nextElementSibling as HTMLElement;
    };
    expect(ddOf(/^target$/).className).toContain("border-l");
    expect(ddOf(/^headers$/).className).toContain("border-l");
    expect(ddOf(/^attachments$/).className).not.toContain("border-l");
    expect(ddOf(/^from/).className).not.toContain("border-l");
    expect(ddOf(/^to/).className).not.toContain("border-l");
  });

  describe("unfold-to-approve gate", () => {
    it("disables Approve, Lease, and Promote while a long string is folded, keeps Deny enabled, and unlocks on Expand all", async () => {
      const body = `${LONG_BODY}\n${TAIL}`;
      const api = stubApi({
        decideApproval: async (_id: string, b: { decision: string }) => ({
          approval: approval({ status: b.decision === "deny" ? "denied" : "approved" }),
        }),
      });
      show(exact({ body }), api);

      expect(screen.getByText(/unfold all arguments to enable approval/i)).toBeInTheDocument();
      for (const btn of screen.getAllByRole("button", { name: APPROVE })) {
        expect(btn).toBeDisabled();
      }
      expect(screen.getByRole("button", { name: "Deny" })).toBeEnabled();

      await userEvent.click(screen.getByRole("button", { name: "Expand all" }));
      expect(screen.queryByText(/unfold all arguments to enable approval/i)).not.toBeInTheDocument();
      expect(argValueOf("body").getByTestId("exact-text").textContent).toBe(body);
      for (const btn of screen.getAllByRole("button", { name: APPROVE })) {
        expect(btn).toBeEnabled();
      }

      // Manually re-collapsing disables approval again while keeping Deny enabled.
      await userEvent.click(argValueOf("body").getByRole("button", { name: "Collapse" }));
      expect(screen.getByText(/unfold all arguments to enable approval/i)).toBeInTheDocument();
      for (const btn of screen.getAllByRole("button", { name: APPROVE })) {
        expect(btn).toBeDisabled();
      }
      await userEvent.click(screen.getByRole("button", { name: "Deny" }));
      expect(api.decideApproval).toHaveBeenCalledWith("01APPROVAL", { decision: "deny" });
    });

    it("disables approval across closed nested objects and paginated arrays until Expand all reveals every item", async () => {
      const wideNested = {
        items: Array.from({ length: 120 }, (_, j) => `page-item-${j}`),
        ...Object.fromEntries(
          Array.from({ length: 24 }, (_, i) => [`k${i}`, { vals: Array.from({ length: 95 }, (_, j) => `v-${i}-${j}`) }]),
        ),
      };
      const api = stubApi({
        decideApproval: async () => ({ approval: approval({ status: "approved", decision_scope: "once" }) }),
      });
      show(exact(wideNested), api);

      expect(screen.getByText(/unfold all arguments to enable approval/i)).toBeInTheDocument();
      expect(argValueOf("items").getByText("Showing 100 of 120 items — more hidden")).toBeInTheDocument();
      expect(argValueOf("k23").getByText("1 field not shown")).toBeInTheDocument();
      for (const btn of screen.getAllByRole("button", { name: APPROVE })) {
        expect(btn).toBeDisabled();
      }
      expect(screen.getByRole("button", { name: "Deny" })).toBeEnabled();

      await userEvent.click(screen.getByRole("button", { name: "Expand all" }));
      expect(screen.queryByText(/unfold all arguments to enable approval/i)).not.toBeInTheDocument();
      expect(argValueOf("items").getByText("page-item-119")).toBeInTheDocument();
      expect(argValueOf("k23").getByText("v-23-94")).toBeInTheDocument();
      for (const btn of screen.getAllByRole("button", { name: APPROVE })) {
        expect(btn).toBeEnabled();
      }
      await userEvent.click(screen.getByRole("button", { name: /^approve once$/i }));
      expect(api.decideApproval).toHaveBeenCalledWith("01APPROVAL", { decision: "approve_once" });
    });
  });
});
