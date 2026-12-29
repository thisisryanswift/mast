/**
 * Finds characters and layout tricks that can hide part of a call from the User approving it,
 * and splits text so that each of them can be shown.
 *
 * `crates/mast-policy/src/args_inspect.rs` warns about the same things. Both are tested against
 * `crates/mast-policy/tests/fixtures/hidden_chars.json`.
 */

/** This many line breaks with nothing visible between them can push text out of view. */
const MIN_LINE_BREAKS = 4;

export type HiddenKind =
  | "right_to_left_override"
  | "bidi"
  | "zero_width"
  | "joiner"
  | "variation_selector"
  | "tag"
  | "invisible"
  | "control"
  | "ideographic_space"
  | "space";

/** Singular name and note, in the order they are listed. The notes keep ordinary emoji and CJK
 * text from looking like an attack. */
const KINDS: [HiddenKind, string, string][] = [
  ["right_to_left_override", "right-to-left override", ""],
  ["bidi", "bidirectional control character", ""],
  ["zero_width", "zero-width character", ""],
  ["joiner", "zero-width joiner", " (normal inside joined emoji)"],
  ["variation_selector", "variation selector", " (normal after some emoji)"],
  ["tag", "invisible Unicode tag character", ""],
  ["invisible", "other invisible character", ""],
  ["control", "unexpected control character", ""],
  ["ideographic_space", "ideographic space", " (normal in Chinese and Japanese text)"],
  ["space", "unusual whitespace character", ""],
];

/** Kinds that ordinary text contains, too. */
const COMMON_KINDS: ReadonlySet<HiddenKind> = new Set(["joiner", "variation_selector", "ideographic_space"]);

/** `[first, last, kind, short name]`, sorted. */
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
  [0x1680, 0x1680, "space", "SPACE"],
  [0x17b4, 0x17b5, "invisible", "INVISIBLE"],
  [0x180b, 0x180d, "variation_selector", "VS"],
  [0x180e, 0x180e, "invisible", "MVS"],
  [0x180f, 0x180f, "variation_selector", "VS"],
  [0x2000, 0x200a, "space", "SPACE"],
  [0x200b, 0x200b, "zero_width", "ZWSP"],
  [0x200c, 0x200c, "zero_width", "ZWNJ"],
  [0x200d, 0x200d, "joiner", "ZWJ"],
  [0x200e, 0x200e, "bidi", "LRM"],
  [0x200f, 0x200f, "bidi", "RLM"],
  [0x2028, 0x2028, "control", "LINE SEP"],
  [0x2029, 0x2029, "control", "PARA SEP"],
  [0x202a, 0x202a, "bidi", "LRE"],
  [0x202b, 0x202b, "bidi", "RLE"],
  [0x202c, 0x202c, "bidi", "PDF"],
  [0x202d, 0x202d, "bidi", "LRO"],
  [0x202e, 0x202e, "right_to_left_override", "RLO"],
  [0x202f, 0x202f, "space", "NNBSP"],
  [0x205f, 0x205f, "space", "MMSP"],
  [0x2060, 0x2060, "zero_width", "WJ"],
  [0x2061, 0x2065, "invisible", "INVISIBLE"],
  [0x2066, 0x2066, "bidi", "LRI"],
  [0x2067, 0x2067, "bidi", "RLI"],
  [0x2068, 0x2068, "bidi", "FSI"],
  [0x2069, 0x2069, "bidi", "PDI"],
  [0x206a, 0x206f, "invisible", "INVISIBLE"],
  [0x2800, 0x2800, "space", "BLANK"],
  [0x3000, 0x3000, "ideographic_space", "IDSP"],
  [0x3164, 0x3164, "invisible", "FILLER"],
  [0xfe00, 0xfe0f, "variation_selector", "VS"],
  [0xfeff, 0xfeff, "zero_width", "BOM"],
  [0xffa0, 0xffa0, "invisible", "FILLER"],
  [0xfff0, 0xfffb, "invisible", "INVISIBLE"],
  [0x1bca0, 0x1bca3, "invisible", "INVISIBLE"],
  [0x1d173, 0x1d17a, "invisible", "INVISIBLE"],
  [0xe0000, 0xe007f, "tag", "TAG"],
  [0xe0080, 0xe00ff, "invisible", "INVISIBLE"],
  [0xe0100, 0xe01ef, "variation_selector", "VS"],
  [0xe01f0, 0xe0fff, "invisible", "INVISIBLE"],
];

export function classify(codePoint: number): { kind: HiddenKind; name: string } | null {
  // Printable ASCII is by far the most common.
  if (codePoint >= 0x20 && codePoint < 0x7f) return null;
  let low = 0;
  let high = RANGES.length - 1;
  while (low <= high) {
    const middle = (low + high) >> 1;
    const [first, last, kind, name] = RANGES[middle]!;
    if (codePoint < first) high = middle - 1;
    else if (codePoint > last) low = middle + 1;
    else return { kind, name };
  }
  return null;
}

const LINE_CHARS: Record<number, string> = { 0x09: "TAB", 0x0a: "LF", 0x0d: "CR" };

/** In text that is meant to be a single line, a tab or line break is out of place, too. */
function classifyIn(codePoint: number, singleLine: boolean) {
  if (singleLine && codePoint in LINE_CHARS) return { kind: "control" as const, name: LINE_CHARS[codePoint]! };
  return classify(codePoint);
}

function isLineBreak(codePoint: number): boolean {
  return (
    (codePoint >= 0x0a && codePoint <= 0x0d) || codePoint === 0x85 || codePoint === 0x2028 || codePoint === 0x2029
  );
}

const size = (codePoint: number) => (codePoint > 0xffff ? 2 : 1);

export type TextToken =
  | { type: "text"; text: string }
  | {
      type: "hidden";
      kind: HiddenKind;
      /** For example `U+202E RLO`. */
      label: string;
      /** How many of this very character follow each other. */
      count: number;
    }
  /** A long run of blank lines. Hidden characters inside of it follow as tokens of their own. */
  | { type: "blank"; lines: number };

/** Where in a text reading continues. */
export type Cursor = {
  at: number;
  /** End of the blank run being read, whose plain whitespace is left out. */
  runEnd: number;
  /** Whether nothing visible came before. */
  blankSoFar: boolean;
};

export const START: Cursor = { at: 0, runEnd: 0, blankSoFar: true };

/**
 * The run of line breaks starting at `start`, with everything invisible in between. `lines` is 0
 * if it is too short to matter.
 */
function measureRun(text: string, start: number, atStart: boolean): { end: number; next: number; lines: number } {
  let breaks = 0;
  let end = start;
  let at = start;
  let previous = -1;
  while (at < text.length) {
    const codePoint = text.codePointAt(at)!;
    if (isLineBreak(codePoint)) {
      if (!(codePoint === 0x0a && previous === 0x0d)) breaks += 1;
      end = at + 1;
    } else if (!classify(codePoint) && !/\s/.test(String.fromCodePoint(codePoint))) {
      break;
    }
    previous = codePoint;
    at += size(codePoint);
  }
  const atEnd = at >= text.length;
  // n line breaks between two visible lines enclose n - 1 blank ones; at either end of the text
  // there is one more.
  const lines = breaks < MIN_LINE_BREAKS ? 0 : breaks - 1 + (atStart ? 1 : 0) + (atEnd ? 1 : 0);
  return { end: atEnd ? at : end, next: at, lines };
}

/**
 * Reads tokens from `cursor` on, until there are `maxTokens` or they cover `maxLength` UTF-16
 * units. `next` is where to continue, or `null` at the end.
 *
 * Works in a single pass and in constant stack, so that no input can keep a request from being
 * shown.
 */
export function readTokens(
  text: string,
  cursor: Cursor,
  maxTokens: number,
  maxLength: number,
  singleLine = false,
): { tokens: TextToken[]; next: Cursor | null } {
  const tokens: TextToken[] = [];
  let { at, runEnd, blankSoFar } = cursor;
  const limit = at + maxLength;
  let textStart = at;
  // Up to here line breaks are known not to start a long run.
  let checkedTo = at;
  const flush = (end: number) => {
    if (end > textStart) tokens.push({ type: "text", text: text.slice(textStart, end) });
  };
  while (at < text.length && at < limit && tokens.length < maxTokens) {
    const codePoint = text.codePointAt(at)!;
    if (!singleLine && at >= runEnd && at >= checkedTo && isLineBreak(codePoint)) {
      const run = measureRun(text, at, blankSoFar);
      if (run.lines) {
        flush(at);
        tokens.push({ type: "blank", lines: run.lines });
        runEnd = run.end;
        textStart = at;
        continue;
      }
      checkedTo = run.next;
    }
    const inRun = at < runEnd;
    const next = at + size(codePoint);
    const found = classifyIn(codePoint, singleLine);
    if (found) {
      if (!inRun) flush(at);
      const label = `U+${codePoint.toString(16).toUpperCase().padStart(4, "0")} ${found.name}`;
      const last = tokens.at(-1);
      if (last?.type === "hidden" && last.label === label && textStart === at) last.count += 1;
      else tokens.push({ type: "hidden", kind: found.kind, label, count: 1 });
      textStart = next;
    } else if (inRun) {
      textStart = next;
    } else if (blankSoFar && !/\s/.test(String.fromCodePoint(codePoint))) {
      blankSoFar = false;
    }
    at = next;
  }
  if (at >= runEnd) flush(at);
  return { tokens, next: at < text.length ? { at, runEnd, blankSoFar } : null };
}

/** How often each kind of anomaly occurs in some texts. */
export class AnomalyCounts {
  readonly #hidden = new Map<HiddenKind, number>();
  #runs = 0;
  #longestRun = 0;

  /** Counts without collecting anything, however long the text is. */
  add(text: string, singleLine = false): this {
    let blankSoFar = true;
    let checkedTo = 0;
    for (let at = 0; at < text.length; ) {
      const codePoint = text.codePointAt(at)!;
      if (!singleLine && at >= checkedTo && isLineBreak(codePoint)) {
        const run = measureRun(text, at, blankSoFar);
        if (run.lines) {
          this.#runs += 1;
          this.#longestRun = Math.max(this.#longestRun, run.lines);
        }
        checkedTo = run.next;
      }
      const found = classifyIn(codePoint, singleLine);
      if (found) this.#hidden.set(found.kind, (this.#hidden.get(found.kind) ?? 0) + 1);
      else if (blankSoFar && !/\s/.test(String.fromCodePoint(codePoint))) blankSoFar = false;
      at += size(codePoint);
    }
    return this;
  }

  get any(): boolean {
    return this.#hidden.size > 0 || this.#runs > 0;
  }

  get total(): number {
    return [...this.#hidden.values()].reduce((sum, count) => sum + count, this.#runs);
  }

  /** Whether everything found also occurs in ordinary text, such as joined emoji. */
  get onlyCommon(): boolean {
    return this.#runs === 0 && [...this.#hidden.keys()].every((kind) => COMMON_KINDS.has(kind));
  }

  /** One line per kind, worded as the server does. */
  summary(): string[] {
    const summary = KINDS.flatMap(([kind, label, note]) => {
      const count = this.#hidden.get(kind) ?? 0;
      return count ? [`${count} ${label}${count === 1 ? "" : "s"}${note}`] : [];
    });
    if (this.#runs === 1) summary.push(`${this.#longestRun} consecutive blank lines`);
    if (this.#runs > 1) {
      summary.push(`${this.#runs} runs of blank lines (longest: ${this.#longestRun} consecutive blank lines)`);
    }
    return summary;
  }
}

export function isCommon(kind: HiddenKind): boolean {
  return COMMON_KINDS.has(kind);
}

/** `text` up to `end`, or one less if that would cut a surrogate pair in half. */
function sliceWhole(text: string, end: number): string {
  const last = text.charCodeAt(end - 1);
  const half = end < text.length && last >= 0xd800 && last <= 0xdbff;
  return text.slice(0, half ? end - 1 : end);
}

/**
 * The first `max` characters of `text`, counting what a reader sees as one character once. Never
 * more than `16 * max` UTF-16 units, and never half of a character, unless a single one of them is
 * longer than that.
 */
export function cutAt(text: string, max: number): string {
  const bounded = sliceWhole(text, Math.min(text.length, max * 16));
  if (typeof Intl.Segmenter === "function") {
    let end = 0;
    let count = 0;
    for (const { segment, index } of new Intl.Segmenter().segment(bounded)) {
      const next = index + segment.length;
      // The last character may go on beyond what was looked at.
      if (count === max || (next === bounded.length && bounded.length < text.length)) break;
      count += 1;
      end = next;
    }
    if (end > 0 || !text) return text.slice(0, end);
  }
  let end = 0;
  for (let count = 0; count < max && end < bounded.length; count++) end += size(bounded.codePointAt(end)!);
  return bounded.slice(0, end);
}

/**
 * `text` for places that only take plain text, such as `aria-label`: hidden characters are
 * written out, and a long text is cut visibly.
 */
export function plainLabel(text: string, max = 120): string {
  const start = cutAt(text, max);
  const { tokens } = readTokens(start, START, Infinity, Infinity, true);
  const label = tokens.map((t) => (t.type === "text" ? t.text : t.type === "hidden" ? `[${t.label}]` : "")).join("");
  if (start === text) return label;
  const flagged = new AnomalyCounts().add(text.slice(start.length), true).any;
  return `${label}… (cut${flagged ? ", contains hidden characters" : ""})`;
}
