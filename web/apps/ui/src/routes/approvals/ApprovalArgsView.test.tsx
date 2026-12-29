import { describe, expect, it } from "vitest";
import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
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

const show = (a: ApprovalRequestDto) => renderWithApi(<ApprovalCard approval={a} />, stubApi({}));

/** The rendered value of the top-level argument `key`. */
function valueOf(key: string) {
  const term = screen.getAllByRole("term").find((t) => t.textContent?.startsWith(key));
  return within(term!.nextElementSibling as HTMLElement);
}

describe("ApprovalArgsView", () => {
  it("shows the exact arguments instead of the scrubbed summary", () => {
    show(exact({ to: "sam@example.com", urgent: true, nested: { retries: 3, none: null }, tags: [] }));
    expect(screen.getByRole("heading", { name: "Exact arguments" })).toBeInTheDocument();
    expect(screen.getByText("Verified · bound to call hash")).toBeInTheDocument();
    expect(valueOf("to").getByText("sam@example.com")).toBeInTheDocument();
    expect(valueOf("urgent").getByText("true")).toBeInTheDocument();
    expect(valueOf("nested").getByText("3")).toBeInTheDocument();
    expect(valueOf("tags").getByText("Empty list")).toBeInTheDocument();
    expect(screen.queryByText(/scrubbed summary/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /show all/i })).not.toBeInTheDocument();
  });

  it("says how much of a long value is hidden and shows all of it in one click", async () => {
    const body = `${LONG_BODY}\n${TAIL}`;
    const to = Array.from({ length: 12 }, (_, i) => `user${i}@example.com`);
    show(exact({ body, to }));

    // Every recipient is listed from the start.
    const recipients = valueOf("to");
    expect(recipients.getAllByRole("listitem")).toHaveLength(12);
    for (const address of to) expect(recipients.getByText(address)).toBeInTheDocument();
    expect(screen.getByText("· 12 items")).toBeInTheDocument();

    const value = valueOf("body");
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
    expect(valueOf("body").getByText("Showing 320 of 400 chars (1 line) — more hidden")).toBeInTheDocument();
    expect(valueOf("body").getByTestId("exact-text").textContent).toBe("🚀".repeat(320));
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

    const value = valueOf("body");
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
    const value = valueOf("body");
    await userEvent.click(value.getByRole("button", { name: "Collapse" }));
    expect(value.getByText("Contains hidden or misleading content")).toBeInTheDocument();
  });

  it("folds, but flags, a value with too many hidden characters to mark up at once", () => {
    show(exact({ body: "a\u200bb\u200c".repeat(2_000) }));
    const value = valueOf("body");
    expect(value.getByText("Contains hidden or misleading content")).toBeInTheDocument();
    expect(value.getByText(/more hidden/)).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("4000 zero-width characters");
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

  it("offers the complete JSON, marked up and exactly as the call hash covers it", async () => {
    const user = userEvent.setup();
    const json = `{"body":${JSON.stringify(`${LONG_BODY}\u202e${TAIL}`)},"id":12345678901234567890}`;
    show(approval({ call_args: JSON.parse(json), call_args_canonical_json: json, full_args_available: true }));
    expect(valueOf("id").getByText("12345678901234567890")).toBeInTheDocument();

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
    show(approval({ status: "approved", sanitized_args: { body: "Hello…[truncated]" } }));
    expect(screen.getByText("Scrubbed summary (truncated — full arguments not stored)")).toBeInTheDocument();
    expect(screen.getByLabelText("Sanitized arguments")).toHaveTextContent('"body": "Hello…[truncated]"');
    expect(screen.queryByText(/^exact arguments$/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/verified/i)).not.toBeInTheDocument();
  });

  it("does not claim that arguments are gone when they were only left out", () => {
    show(approval({ full_args_available: true }));
    expect(screen.getByText(/scrubbed summary \(truncated — reopen this request/i)).toBeInTheDocument();
  });
});
