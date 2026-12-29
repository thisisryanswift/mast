/**
 * JSON as written. `JSON.parse` rounds large numbers and moves integer-like keys to the front,
 * which would show an approver something other than what is sent.
 */
export type JsonNode =
  | { type: "object"; entries: [string, JsonNode][] }
  | { type: "array"; items: JsonNode[] }
  | { type: "string"; value: string; raw: string }
  /** A number, `true`, `false` or `null`. */
  | { type: "literal"; raw: string };

/** Parses `json`; throws a `SyntaxError` if it is invalid. */
export function parseJsonNode(json: string): JsonNode {
  JSON.parse(json); // Validates, so the scanner below can stay simple.
  let at = 0;
  const skipSpace = () => {
    while (/[ \t\r\n]/.test(json[at] ?? "")) at += 1;
  };
  const scanString = () => {
    const start = at;
    at += 1;
    while (json[at] !== '"') at += json[at] === "\\" ? 2 : 1;
    at += 1;
    const raw = json.slice(start, at);
    return { raw, value: JSON.parse(raw) as string };
  };
  /** Reads the parts between the current bracket and `close`. */
  const scanParts = (close: string, scanPart: () => void) => {
    at += 1;
    skipSpace();
    while (json[at] !== close) {
      scanPart();
      skipSpace();
      if (json[at] === ",") at += 1;
      skipSpace();
    }
    at += 1;
  };
  const scan = (): JsonNode => {
    skipSpace();
    const first = json[at];
    if (first === "{") {
      const entries: [string, JsonNode][] = [];
      scanParts("}", () => {
        const key = scanString().value;
        skipSpace();
        at += 1; // ":"
        entries.push([key, scan()]);
      });
      return { type: "object", entries };
    }
    if (first === "[") {
      const items: JsonNode[] = [];
      scanParts("]", () => items.push(scan()));
      return { type: "array", items };
    }
    if (first === '"') return { type: "string", ...scanString() };
    const start = at;
    while (at < json.length && !/[\s,\]}]/.test(json[at]!)) at += 1;
    return { type: "literal", raw: json.slice(start, at) };
  };
  return scan();
}

/** Indented like `JSON.stringify(value, null, 2)`, with every scalar exactly as written. */
export function formatJsonNode(node: JsonNode): string {
  const out: string[] = [];
  const write = (node: JsonNode, indent: string) => {
    if (node.type === "string" || node.type === "literal") {
      out.push(node.raw);
      return;
    }
    const [open, close] = node.type === "object" ? "{}" : "[]";
    const inner = `${indent}  `;
    const count = node.type === "object" ? node.entries.length : node.items.length;
    out.push(open!);
    for (let i = 0; i < count; i++) {
      out.push(i ? ",\n" : "\n", inner);
      if (node.type === "object") {
        const [key, value] = node.entries[i]!;
        out.push(JSON.stringify(key), ": ");
        write(value, inner);
      } else {
        write(node.items[i]!, inner);
      }
    }
    if (count) out.push("\n", indent);
    out.push(close!);
  };
  write(node, "");
  return out.join("");
}

/** Every key and string value in `node`. */
export function* jsonTexts(node: JsonNode): Generator<string> {
  if (node.type === "string") yield node.value;
  if (node.type === "array") for (const item of node.items) yield* jsonTexts(item);
  if (node.type === "object") {
    for (const [key, value] of node.entries) {
      yield key;
      yield* jsonTexts(value);
    }
  }
}
