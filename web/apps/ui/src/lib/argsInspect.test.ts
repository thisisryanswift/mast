import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AnomalyCounts, classify, cutAt, plainLabel, readTokens, START, type TextToken } from "./argsInspect";
import { formatJsonNode, jsonTexts, parseJsonNode } from "./jsonNode";

// Vitest runs in `web/apps/ui`.
const FIXTURE = resolve("../../../crates/mast-policy/tests/fixtures/hidden_chars.json");

/** All tokens, read in parts of the given size. */
function tokenize(text: string, maxTokens = Infinity, maxLength = Infinity): TextToken[] {
  const tokens: TextToken[] = [];
  let cursor: typeof START | null = START;
  while (cursor) {
    const part = readTokens(text, cursor, maxTokens, maxLength);
    for (const token of part.tokens) tokens.push(token);
    cursor = part.next;
  }
  return tokens;
}

const summarize = (...texts: string[]) => {
  const counts = new AnomalyCounts();
  for (const text of texts) counts.add(text);
  return counts.summary();
};

const blank = (text: string) => tokenize(text).flatMap((t) => (t.type === "blank" ? [t.lines] : []));

describe("classify", () => {
  it("agrees with the server and with Unicode on every code point", () => {
    const fixture = JSON.parse(readFileSync(FIXTURE, "utf8")) as { hidden: [string, string, string][] };
    const expected = new Map<number, string>();
    for (const [first, last, kind] of fixture.hidden) {
      for (let c = parseInt(first, 16); c <= parseInt(last, 16); c++) expected.set(c, kind);
    }
    const wrong: string[] = [];
    for (let c = 0; c <= 0x10ffff; c++) {
      const kind = classify(c)?.kind;
      const ignorable = /\p{Default_Ignorable_Code_Point}/u.test(String.fromCodePoint(c));
      if (kind !== expected.get(c) || (ignorable && !kind)) wrong.push(c.toString(16));
    }
    expect(wrong).toEqual([]);
  });
});

describe("readTokens", () => {
  it.each([
    "",
    "Hi Sam,\n\nThe report is attached.\n\n\nBest,\r\n\r\n\r\nAlex\t(on the move)\n",
    "Ship it 🚀🎉 👍🏽 🇩🇪",
    "你好,世界。こんにちは。안녕하세요 Grüße Привет שלום مرحبا",
  ])("leaves ordinary text alone: %j", (text) => {
    expect(tokenize(text)).toEqual(text ? [{ type: "text", text }] : []);
    expect(summarize(text)).toEqual([]);
  });

  it("names characters and folds repeats of the same one", () => {
    expect(tokenize("a\u202eb\u200b\u200b\u200b\u{e0061}\u00a0")).toEqual([
      { type: "text", text: "a" },
      { type: "hidden", kind: "right_to_left_override", label: "U+202E RLO", count: 1 },
      { type: "text", text: "b" },
      { type: "hidden", kind: "zero_width", label: "U+200B ZWSP", count: 3 },
      { type: "hidden", kind: "tag", label: "U+E0061 TAG", count: 1 },
      { type: "hidden", kind: "space", label: "U+00A0 NBSP", count: 1 },
    ]);
  });

  it("explains characters that ordinary text contains, too", () => {
    const text = "👩\u200d💻 ❤\ufe0f 你\u3000好";
    expect(summarize(text)).toEqual([
      "1 zero-width joiner (normal inside joined emoji)",
      "1 variation selector (normal after some emoji)",
      "1 ideographic space (normal in Chinese and Japanese text)",
    ]);
    expect(new AnomalyCounts().add(text).onlyCommon).toBe(true);
    expect(new AnomalyCounts().add(`${text}\u17b4`).onlyCommon).toBe(false);
  });

  it("measures long runs of blank lines like the server", () => {
    expect(blank("a\n\n\nb")).toEqual([]);
    expect(blank("a\n\n\n\nb")).toEqual([3]);
    expect(blank(`a${"\n".repeat(15)}b`)).toEqual([14]);
    expect(blank("a\r\n\r\n\r\nb")).toEqual([]);
    expect(blank("a\r\n\r\n\r\n\r\nb")).toEqual([3]);
    expect(blank("a\r\r\r\rb")).toEqual([3]);
    expect(blank("\n\n\n\nb")).toEqual([4]);
    expect(blank("  \n\n\n\nb")).toEqual([4]);
    expect(blank("a\n\n\n\n")).toEqual([4]);
    expect(blank("a\n  \n\t\n   \n\nb")).toEqual([4]);
    expect(blank("a\n\n.\n\nb")).toEqual([]);
    expect(blank("a\u2028\u2028\u2029\u2029b")).toEqual([3]);
    expect(blank("a\n\ufe00\n\u17b4\n\n\nb")).toEqual([4]);
    expect(summarize(`a${"\n".repeat(9)}b`, "a\n\n\n\n\nb")).toEqual([
      "2 runs of blank lines (longest: 8 consecutive blank lines)",
    ]);
  });

  it("still lists hidden characters inside a run of blank lines", () => {
    expect(tokenize("a\n\u200b\n \u00a0\n\nb")).toMatchObject([
      { type: "text", text: "a" },
      { type: "blank", lines: 3 },
      { type: "hidden", label: "U+200B ZWSP" },
      { type: "hidden", label: "U+00A0 NBSP" },
      { type: "text", text: "b" },
    ]);
  });

  it("flags line breaks and tabs in text that should be a single line", () => {
    expect(readTokens("a\nb\tc", START, 10, 10, true).tokens).toMatchObject([
      { text: "a" },
      { label: "U+000A LF" },
      { text: "b" },
      { label: "U+0009 TAB" },
      { text: "c" },
    ]);
    expect(new AnomalyCounts().add("a\n\n\n\nb", true).summary()).toEqual(["4 unexpected control characters"]);
  });

  it("gives the same result in parts of any size", () => {
    const text = `🚀 one${"\n".repeat(6)}two\u200b\u200b \n\n three\n \u202e\n\ufe00\n\n\n four \u{e0061}\u{e0062}\n`;
    const join = (tokens: TextToken[]) =>
      tokens.reduce<TextToken[]>((all, token) => {
        const last = all.at(-1);
        if (token.type === "text" && last?.type === "text") last.text += token.text;
        else if (token.type === "hidden" && last?.type === "hidden" && last.label === token.label) last.count += token.count;
        else all.push({ ...token });
        return all;
      }, []);
    const whole = join(tokenize(text));
    expect(blank(text)).toEqual([5, 4]);
    for (let length = 1; length < 12; length++) {
      expect(join(tokenize(text, Infinity, length)), `${length} characters`).toEqual(whole);
      expect(join(tokenize(text, length, Infinity)), `${length} tokens`).toEqual(whole);
    }
  });

  it("copes with the densest input a call can hold", () => {
    const dense = "a\u200b".repeat(80_000);
    expect(tokenize(dense)).toHaveLength(160_000);
    expect(summarize(dense)).toEqual(["80000 zero-width characters"]);
    const first = readTokens(dense, START, 1_000, 20_000);
    expect(first.tokens).toHaveLength(1_000);
    expect(first.next).toMatchObject({ at: 1_000 });
    for (const unit of ["\n\u200b", "\n", " \n.", "\u{e0061}\u{e0062}"]) {
      const huge = unit.repeat(500_000);
      expect(readTokens(huge, START, 1_000, 20_000).tokens.length).toBeLessThanOrEqual(1_000);
      expect(new AnomalyCounts().add(huge).total).toBeGreaterThanOrEqual(0);
    }
  });
});

describe("cutting texts", () => {
  it("never cuts through what a reader sees as one character", () => {
    expect(cutAt("abc", 5)).toBe("abc");
    expect(cutAt("abc", 2)).toBe("ab");
    expect(cutAt("a🚀b", 2)).toBe("a🚀");
    expect(cutAt("a👩\u200d💻b", 2)).toBe("a👩\u200d💻");
    expect(cutAt("ae\u0301x", 2)).toBe("ae\u0301");
  });

  describe.each(["with", "without"])("%s Intl.Segmenter", (support) => {
    afterEach(() => vi.unstubAllGlobals());

    it("always returns whole code points", () => {
      if (support === "without") vi.stubGlobal("Intl", { ...Intl, Segmenter: undefined });
      const texts = [
        // The bound on what is looked at falls into the emoji.
        `e${"\u0301".repeat(3_198)}🚀`,
        `e${"\u0301".repeat(10_000)}`,
        `${"a".repeat(100)}${"\u0301".repeat(3_099)}🚀tail`,
        "🚀".repeat(5_000),
        `a${"🚀".repeat(5_000)}`,
        "👩\u200d💻".repeat(1_000),
      ];
      for (const text of texts) {
        for (const max of [1, 2, 3, 199, 200, 201]) {
          const start = cutAt(text, max);
          // Half a surrogate pair does not survive this.
          expect(new TextDecoder().decode(new TextEncoder().encode(start))).toBe(start);
          expect(text.startsWith(start)).toBe(true);
          expect(start.length).toBeGreaterThan(0);
          expect(start.length).toBeLessThanOrEqual(max * 16);
        }
      }
      expect(cutAt("", 5)).toBe("");
      expect(cutAt("a🚀b", 2)).toBe("a🚀");
    });
  });

  it("writes hidden characters out and says what is missing", () => {
    expect(plainLabel("send_mail")).toBe("send_mail");
    expect(plainLabel("a\u202eb\nc")).toBe("a[U+202E RLO]b[U+000A LF]c");
    expect(plainLabel("x".repeat(9), 4)).toBe("xxxx… (cut)");
    expect(plainLabel(`${"x".repeat(4)}y\ufe00`, 4)).toBe("xxxx… (cut, contains hidden characters)");
  });
});

describe("parseJsonNode", () => {
  it("keeps the digits of numbers, the order of keys, and every text", () => {
    const json = '{"b":12345678901234567890,"10":0.1,"2":[1e300,true,null,{}],"a\\"]}\\\\":"x\\n,}\\u0001"}';
    const node = parseJsonNode(json);
    expect(formatJsonNode(node)).toBe(
      '{\n  "b": 12345678901234567890,\n  "10": 0.1,\n  "2": [\n    1e300,\n    true,\n    null,\n    {}\n  ],\n' +
        '  "a\\"]}\\\\": "x\\n,}\\u0001"\n}',
    );
    expect([...jsonTexts(node)]).toEqual(["b", "10", "2", 'a"]}\\', "x\n,}\u0001"]);
  });

  it("agrees with JSON.stringify on ordinary values and rejects invalid JSON", () => {
    for (const value of [{}, [], "", 0, { a: [[], { b: "c" }], d: "é 🚀" }, null]) {
      expect(formatJsonNode(parseJsonNode(JSON.stringify(value)))).toBe(JSON.stringify(value, null, 2));
    }
    expect(formatJsonNode(parseJsonNode(' { "a" : [ 1 , 2 ] } '))).toBe('{\n  "a": [\n    1,\n    2\n  ]\n}');
    expect(() => parseJsonNode('{"a":')).toThrow(SyntaxError);
  });
});
