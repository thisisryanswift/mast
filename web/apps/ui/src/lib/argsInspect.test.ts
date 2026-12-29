import { describe, expect, it } from "vitest";
import { summarizeAnomalies, tokenize } from "./argsInspect";
import { formatJsonNode, jsonTexts, parseJsonNode } from "./jsonNode";

const labels = (text: string) => tokenize(text).flatMap((t) => (t.type === "hidden" ? [t.label] : []));
const range = (first: number, last: number) =>
  Array.from({ length: last - first + 1 }, (_, i) => String.fromCodePoint(first + i));

describe("tokenize", () => {
  it.each([
    "",
    "Hi Sam,\n\nThe report is attached.\n\n\nBest,\r\n\r\n\r\nAlex\t(on the move)\n",
    "Ship it 🚀🎉 ❤️ 👍🏽 🇩🇪",
    "你好,世界。こんにちは。안녕하세요 Grüße Привет שלום مرحبا",
  ])("leaves ordinary text alone: %j", (text) => {
    expect(tokenize(text)).toEqual(text ? [{ type: "text", text }] : []);
    expect(summarizeAnomalies([text])).toEqual([]);
  });

  it("finds every character the server warns about, under the same name", () => {
    const kinds: [string[], string][] = [
      [["\u202e"], "1 right-to-left override"],
      [
        [...range(0x202a, 0x202d), ...range(0x2066, 0x2069), "\u200e", "\u200f", "\u061c"],
        "11 bidirectional control characters",
      ],
      [["\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"], "5 zero-width characters"],
      [range(0xe0000, 0xe007f), "128 invisible Unicode tag characters"],
      [
        ["\u00ad", "\u034f", "\u180e", "\u115f", "\u1160", "\u3164", "\uffa0"],
        "7 other invisible characters",
      ],
      [
        [...range(0x2061, 0x2065), ...range(0x206a, 0x206f), ...range(0xfff9, 0xfffb), ...range(0xe0100, 0xe01ef)],
        "254 other invisible characters",
      ],
      [
        ["\u2028", "\u2029", ...range(0, 8), "\u000b", "\u000c", ...range(0x0e, 0x1f), ...range(0x7f, 0x9f)],
        "64 unexpected control characters",
      ],
      [
        ["\u00a0", ...range(0x2000, 0x200a), "\u202f", "\u205f", "\u3000"],
        "15 unusual whitespace characters",
      ],
    ];
    for (const [chars, summary] of kinds) {
      const text = chars.map((c) => `a${c}b`).join("");
      expect(labels(text)).toHaveLength(chars.length);
      expect(summarizeAnomalies([text])).toEqual([summary]);
    }
  });

  it("names characters and folds repeats of the same one", () => {
    expect(labels("a\u202eb\u200bc\u{e0061}d\u00a0e")).toEqual([
      "U+202E RLO",
      "U+200B ZWSP",
      "U+E0061 TAG",
      "U+00A0 NBSP",
    ]);
    expect(tokenize("a\u200b\u200b\u200bb")).toEqual([
      { type: "text", text: "a" },
      { type: "hidden", kind: "zeroWidth", label: "U+200B ZWSP", count: 3 },
      { type: "text", text: "b" },
    ]);
  });

  it("measures long runs of blank lines like the server", () => {
    const blank = (text: string) => tokenize(text).flatMap((t) => (t.type === "blank" ? [t.lines] : []));
    expect(blank("a\n\n\nb")).toEqual([]);
    expect(blank("a\n\n\n\nb")).toEqual([3]);
    expect(blank(`a${"\n".repeat(15)}b`)).toEqual([14]);
    expect(blank("a\r\n\r\n\r\nb")).toEqual([]);
    expect(blank("a\r\n\r\n\r\n\r\nb")).toEqual([3]);
    expect(blank("\n\n\n\nb")).toEqual([4]);
    expect(blank("a\n\n\n\n")).toEqual([4]);
    expect(blank("a\n  \n\t\n   \n\nb")).toEqual([4]);
    expect(blank("a\n\n.\n\nb")).toEqual([]);
    expect(blank("a\u2028\u2028\u2029\u2029b")).toEqual([3]);
    expect(summarizeAnomalies([`a${"\n".repeat(9)}b`, "a\n\n\n\n\nb"])).toEqual([
      "2 runs of blank lines (longest: 8 consecutive blank lines)",
    ]);
  });

  it("still lists hidden characters inside a run of blank lines", () => {
    expect(tokenize("a\n\u200b\n\u00a0\n\nb")).toMatchObject([
      { type: "text", text: "a" },
      { type: "blank", lines: 3, hidden: [{ label: "U+200B ZWSP" }, { label: "U+00A0 NBSP" }] },
      { type: "text", text: "b" },
    ]);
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
