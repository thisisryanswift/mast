/**
 * Finds characters and layout tricks that can hide part of a call from the User approving it,
 * and splits text so that each of them can be shown. The server counts the same things: keep
 * `crates/mast-policy/src/args_inspect.rs` in step.
 */

/** This many line breaks with nothing visible between them can push text out of view. */
const MIN_LINE_BREAKS = 4;

type HiddenKind = "rtl" | "bidi" | "zeroWidth" | "tag" | "invisible" | "control" | "space";

const KIND_LABELS: [HiddenKind, string][] = [
  ["rtl", "right-to-left override"],
  ["bidi", "bidirectional control character"],
  ["zeroWidth", "zero-width character"],
  ["tag", "invisible Unicode tag character"],
  ["invisible", "other invisible character"],
  ["control", "unexpected control character"],
  ["space", "unusual whitespace character"],
];

/** `[first, last, kind, short name]` */
const RANGES: [number, number, HiddenKind, string][] = [
  [0x00, 0x00, "control", "NUL"],
  [0x01, 0x08, "control", "CTRL"],
  [0x0b, 0x0b, "control", "VT"],
  [0x0c, 0x0c, "control", "FF"],
  [0x0e, 0x1a, "control", "CTRL"],
  [0x1b, 0x1b, "control", "ESC"],
  [0x1c, 0x1f, "control", "CTRL"],
  [0x7f, 0x7f, "control", "DEL"],
  [0x80, 0x84, "control", "CTRL"],
  [0x85, 0x85, "control", "NEL"],
  [0x86, 0x9f, "control", "CTRL"],
  [0xa0, 0xa0, "space", "NBSP"],
  [0xad, 0xad, "invisible", "SHY"],
  [0x34f, 0x34f, "invisible", "CGJ"],
  [0x61c, 0x61c, "bidi", "ALM"],
  [0x115f, 0x1160, "invisible", "FILLER"],
  [0x180e, 0x180e, "invisible", "MVS"],
  [0x2000, 0x200a, "space", "SPACE"],
  [0x200b, 0x200b, "zeroWidth", "ZWSP"],
  [0x200c, 0x200c, "zeroWidth", "ZWNJ"],
  [0x200d, 0x200d, "zeroWidth", "ZWJ"],
  [0x200e, 0x200e, "bidi", "LRM"],
  [0x200f, 0x200f, "bidi", "RLM"],
  [0x2028, 0x2028, "control", "LINE SEP"],
  [0x2029, 0x2029, "control", "PARA SEP"],
  [0x202a, 0x202a, "bidi", "LRE"],
  [0x202b, 0x202b, "bidi", "RLE"],
  [0x202c, 0x202c, "bidi", "PDF"],
  [0x202d, 0x202d, "bidi", "LRO"],
  [0x202e, 0x202e, "rtl", "RLO"],
  [0x202f, 0x202f, "space", "NNBSP"],
  [0x205f, 0x205f, "space", "MMSP"],
  [0x2060, 0x2060, "zeroWidth", "WJ"],
  [0x2061, 0x2065, "invisible", "INVISIBLE"],
  [0x2066, 0x2066, "bidi", "LRI"],
  [0x2067, 0x2067, "bidi", "RLI"],
  [0x2068, 0x2068, "bidi", "FSI"],
  [0x2069, 0x2069, "bidi", "PDI"],
  [0x206a, 0x206f, "invisible", "INVISIBLE"],
  [0x3000, 0x3000, "space", "IDEOGRAPHIC SPACE"],
  [0x3164, 0x3164, "invisible", "FILLER"],
  [0xfeff, 0xfeff, "zeroWidth", "BOM"],
  [0xffa0, 0xffa0, "invisible", "FILLER"],
  [0xfff9, 0xfffb, "invisible", "ANNOTATION"],
  [0xe0000, 0xe007f, "tag", "TAG"],
  [0xe0100, 0xe01ef, "invisible", "VARIATION SELECTOR"],
];

function classify(codePoint: number): { kind: HiddenKind; name: string } | null {
  // Printable ASCII is by far the most common.
  if (codePoint >= 0x20 && codePoint < 0x7f) return null;
  for (const [first, last, kind, name] of RANGES) {
    if (codePoint < first) return null;
    if (codePoint <= last) return { kind, name };
  }
  return null;
}

export type HiddenToken = {
  type: "hidden";
  kind: HiddenKind;
  /** For example `U+202E RLO`. */
  label: string;
  /** How many of this very character follow each other. */
  count: number;
};

export type TextToken =
  | { type: "text"; text: string }
  | HiddenToken
  /** A long run of blank lines, with whatever hidden characters it contains. */
  | { type: "blank"; lines: number; hidden: HiddenToken[] };

type BlankRun = { start: number; end: number; lines: number };

function isLineBreak(codePoint: number): boolean {
  return (
    codePoint === 0x0a ||
    codePoint === 0x0d ||
    codePoint === 0x0b ||
    codePoint === 0x0c ||
    codePoint === 0x85 ||
    codePoint === 0x2028 ||
    codePoint === 0x2029
  );
}

/** Runs of at least `MIN_LINE_BREAKS` line breaks with only invisible content between them. */
function blankRuns(text: string): BlankRun[] {
  const runs: BlankRun[] = [];
  let breaks = 0;
  let firstBreak = 0;
  let afterLastBreak = 0;
  let atStart = true;
  let previous = -1;
  const endRun = (atEnd: boolean) => {
    if (breaks >= MIN_LINE_BREAKS) {
      runs.push({
        start: atStart ? 0 : firstBreak,
        end: atEnd ? text.length : afterLastBreak,
        // n line breaks between two visible lines enclose n - 1 blank ones; at either end of
        // the text there is one more.
        lines: breaks - 1 + (atStart ? 1 : 0) + (atEnd ? 1 : 0),
      });
    }
    breaks = 0;
  };
  for (let i = 0; i < text.length; ) {
    const codePoint = text.codePointAt(i)!;
    const next = i + (codePoint > 0xffff ? 2 : 1);
    if (isLineBreak(codePoint)) {
      if (!(codePoint === 0x0a && previous === 0x0d)) {
        if (breaks === 0) firstBreak = i;
        breaks += 1;
      }
      afterLastBreak = next;
    } else if (!classify(codePoint) && !/\s/.test(String.fromCodePoint(codePoint))) {
      endRun(false);
      atStart = false;
    }
    previous = codePoint;
    i = next;
  }
  endRun(true);
  return runs;
}

function splitHidden(text: string): (HiddenToken | { type: "text"; text: string })[] {
  const tokens: (HiddenToken | { type: "text"; text: string })[] = [];
  let textStart = 0;
  for (let i = 0; i < text.length; ) {
    const codePoint = text.codePointAt(i)!;
    const next = i + (codePoint > 0xffff ? 2 : 1);
    const found = classify(codePoint);
    if (found) {
      if (i > textStart) tokens.push({ type: "text", text: text.slice(textStart, i) });
      textStart = next;
      const label = `U+${codePoint.toString(16).toUpperCase().padStart(4, "0")} ${found.name}`;
      const last = tokens.at(-1);
      if (last?.type === "hidden" && last.label === label) last.count += 1;
      else tokens.push({ type: "hidden", kind: found.kind, label, count: 1 });
    }
    i = next;
  }
  if (textStart < text.length) tokens.push({ type: "text", text: text.slice(textStart) });
  return tokens;
}

/** Splits `text` into plain text and the hidden or misleading parts that must be marked. */
export function tokenize(text: string): TextToken[] {
  const tokens: TextToken[] = [];
  let position = 0;
  for (const run of blankRuns(text)) {
    tokens.push(...splitHidden(text.slice(position, run.start)));
    const hidden = splitHidden(text.slice(run.start, run.end)).filter((t) => t.type === "hidden");
    tokens.push({ type: "blank", lines: run.lines, hidden });
    position = run.end;
  }
  tokens.push(...splitHidden(text.slice(position)));
  return tokens;
}

/** One line per kind of anomaly in any of `texts`, worded as the server does. */
export function summarizeAnomalies(texts: Iterable<string>): string[] {
  const counts = new Map<HiddenKind, number>();
  let runs = 0;
  let longest = 0;
  const add = (token: TextToken) => {
    if (token.type === "hidden") counts.set(token.kind, (counts.get(token.kind) ?? 0) + token.count);
  };
  for (const text of texts) {
    for (const token of tokenize(text)) {
      add(token);
      if (token.type === "blank") {
        token.hidden.forEach(add);
        runs += 1;
        longest = Math.max(longest, token.lines);
      }
    }
  }
  const summary = KIND_LABELS.flatMap(([kind, label]) => {
    const count = counts.get(kind) ?? 0;
    return count ? [`${count} ${label}${count === 1 ? "" : "s"}`] : [];
  });
  if (runs === 1) summary.push(`${longest} consecutive blank lines`);
  if (runs > 1) summary.push(`${runs} runs of blank lines (longest: ${longest} consecutive blank lines)`);
  return summary;
}
