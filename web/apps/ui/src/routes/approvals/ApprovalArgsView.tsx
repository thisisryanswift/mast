import { memo, useMemo, useState } from "react";
import { Braces, List, ShieldCheck } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { CopyButton } from "@/components/CopyButton";
import { summarizeAnomalies, tokenize, type HiddenToken, type TextToken } from "@/lib/argsInspect";
import { formatJsonNode, jsonTexts, parseJsonNode, type JsonNode } from "@/lib/jsonNode";
import type { ApprovalRequestDto } from "@/lib/types";

const COLLAPSED_LINES = 6;
const COLLAPSED_CHARS = 320;
/** Beyond this, marking up a whole value could stall the page, and with it the Deny button. */
const MAX_AUTO_EXPANDED_TOKENS = 2_000;

/** Keeps bidirectional text from reordering anything outside its own box. */
const EXACT_TEXT = "whitespace-pre-wrap [overflow-wrap:anywhere] [unicode-bidi:isolate]";

/**
 * What the Agent's call contains: every argument in full, with hidden and misleading characters
 * made visible, or the scrubbed summary if the exact arguments are not at hand.
 */
export const ApprovalArgsView = memo(function ApprovalArgsView({ approval }: { approval: ApprovalRequestDto }) {
  const { call_args, call_args_canonical_json, full_args_available } = approval;
  if (full_args_available && call_args !== null) {
    return (
      <ExactArgs
        json={call_args_canonical_json ?? JSON.stringify(call_args)}
        serverWarnings={approval.args_warnings?.summary}
      />
    );
  }
  return (
    <div className="flex flex-col gap-1.5">
      <p className="text-[13px] font-medium text-ask-ink">
        {full_args_available
          ? "Scrubbed summary (truncated — reopen this request to see its full arguments)"
          : "Scrubbed summary (truncated — full arguments not stored)"}
      </p>
      <RawJson text={JSON.stringify(approval.sanitized_args, null, 2)} label="Sanitized arguments" />
    </div>
  );
});

function ExactArgs({ json, serverWarnings = [] }: { json: string; serverWarnings?: string[] }) {
  const [raw, setRaw] = useState(false);
  const node = useMemo(() => parseJsonNode(json), [json]);
  const found = useMemo(() => summarizeAnomalies(jsonTexts(node)), [node]);
  const warnings = [...new Set([...serverWarnings, ...found])];
  return (
    <section aria-label="Exact arguments" className="flex min-w-0 flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="font-sans text-[13px] font-medium text-muted">Exact arguments</h2>
        <Badge>
          <ShieldCheck className="h-3 w-3" aria-hidden /> Verified · bound to call hash
        </Badge>
        <div className="ml-auto flex gap-2">
          <Button size="sm" onClick={() => setRaw(!raw)}>
            {raw ? <List className="h-3.5 w-3.5" aria-hidden /> : <Braces className="h-3.5 w-3.5" aria-hidden />}
            {raw ? "Formatted" : "Raw JSON"}
          </Button>
          <CopyButton value={json} label="Copy" />
        </div>
      </div>
      {warnings.length > 0 && (
        <Alert tone="danger" title="Hidden or misleading content in these arguments">
          <ul className="list-disc pl-4">
            {warnings.map((warning) => (
              <li key={warning}>{warning}</li>
            ))}
          </ul>
          <p className="mt-1">Each one is marked below. Text around it may be meant to escape your notice.</p>
        </Alert>
      )}
      {raw ? (
        <RawJson text={formatJsonNode(node)} label="Exact arguments as JSON" />
      ) : (
        <div className="rounded-sm bg-bg p-3.5 text-sm leading-relaxed">
          <NodeView node={node} />
        </div>
      )}
    </section>
  );
}

function RawJson({ text, label }: { text: string; label: string }) {
  return (
    <pre aria-label={label} className={`rounded-sm bg-bg p-3.5 font-mono text-[13px] leading-relaxed text-fg ${EXACT_TEXT}`}>
      <InspectedText text={text} />
    </pre>
  );
}

function NodeView({ node }: { node: JsonNode }) {
  switch (node.type) {
    case "string":
      return <StringValue text={node.value} />;
    case "literal":
      return <span className="font-mono text-[13px] text-accent [overflow-wrap:anywhere]">{node.raw}</span>;
    case "array":
      if (!node.items.length) return <Empty>Empty list</Empty>;
      return (
        <ol className="flex flex-col gap-1.5">
          {node.items.map((item, i) => (
            <li key={i} className="flex min-w-0 gap-2">
              <span className="shrink-0 select-none font-mono text-xs leading-6 text-muted" aria-hidden>
                {i + 1}.
              </span>
              <div className="min-w-0 flex-1">
                <NodeView node={item} />
              </div>
            </li>
          ))}
        </ol>
      );
    case "object":
      if (!node.entries.length) return <Empty>Empty object</Empty>;
      return (
        <dl className="flex flex-col gap-3">
          {node.entries.map(([key, value]) => (
            <div key={key} className="min-w-0">
              <dt className={`font-mono text-[13px] font-medium text-muted ${EXACT_TEXT}`}>
                <InspectedText text={key} />
                {value.type === "array" && value.items.length > 0 && (
                  <span className="font-sans font-normal"> · {plural(value.items.length, "item")}</span>
                )}
              </dt>
              <dd className={value.type === "object" || value.type === "array" ? "mt-1 border-l border-border pl-3" : ""}>
                <NodeView node={value} />
              </dd>
            </div>
          ))}
        </dl>
      );
  }
}

function Empty({ children }: { children: string }) {
  return <span className="text-muted">{children}</span>;
}

/** Where to fold a long string, and how much there is of it. */
function measure(text: string) {
  let lines = 1;
  let chars = 0;
  let fold = -1;
  let shown = { lines: 1, chars: 0 };
  for (let i = 0; i < text.length; ) {
    const codePoint = text.codePointAt(i)!;
    // `\r\n` counts once, at its `\n`.
    const newLine = codePoint === 0x0a || (codePoint === 0x0d && text.charCodeAt(i + 1) !== 0x0a);
    if (fold < 0 && (chars === COLLAPSED_CHARS || (newLine && lines === COLLAPSED_LINES))) {
      fold = i;
      shown = { lines, chars };
    }
    if (newLine) lines += 1;
    chars += 1;
    i += codePoint > 0xffff ? 2 : 1;
  }
  return { lines, chars, fold, shown };
}

function StringValue({ text }: { text: string }) {
  const { lines, chars, fold, shown } = useMemo(() => measure(text), [text]);
  const tokens = useMemo(() => tokenize(text), [text]);
  const flagged = tokens.some((token) => token.type !== "text");
  const long = fold >= 0;
  // Whatever tries to hide must not end up below the fold.
  const [expanded, setExpanded] = useState(flagged && tokens.length <= MAX_AUTO_EXPANDED_TOKENS);
  if (!text) return <Empty>Empty text</Empty>;
  if (!long) return <ExactText tokens={tokens} />;
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      {expanded ? <ExactText tokens={tokens} /> : <ExactText tokens={tokenize(text.slice(0, fold))} />}
      <div
        className={`flex flex-wrap items-center gap-x-3 gap-y-1 rounded-sm border border-dashed px-2.5 py-1.5 text-[13px] ${
          expanded ? "border-border text-muted" : "border-ask/60 bg-ask/10 text-ask-ink"
        }`}
      >
        <span>
          {expanded
            ? `Showing all of ${plural(lines, "line")} (${plural(chars, "char")})`
            : shown.chars < COLLAPSED_CHARS
              ? `Showing ${shown.lines} of ${plural(lines, "line")} (${plural(chars, "char")}) — more hidden`
              : `Showing ${shown.chars} of ${plural(chars, "char")} (${plural(lines, "line")}) — more hidden`}
        </span>
        {flagged && !expanded && (
          <span className="font-semibold text-deny-ink">Contains hidden or misleading content</span>
        )}
        <Button size="sm" className="ml-auto" aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>
          {expanded ? "Collapse" : "Show all"}
        </Button>
      </div>
    </div>
  );
}

function plural(count: number, noun: string) {
  return `${count.toLocaleString("en-US")} ${noun}${count === 1 ? "" : "s"}`;
}

function ExactText({ tokens }: { tokens: TextToken[] }) {
  return (
    <div className={EXACT_TEXT} data-testid="exact-text">
      <Tokens tokens={tokens} />
    </div>
  );
}

/** `text` with everything hidden or misleading in it marked. */
export function InspectedText({ text }: { text: string }) {
  return <Tokens tokens={tokenize(text)} />;
}

function Tokens({ tokens }: { tokens: TextToken[] }) {
  return tokens.map((token, i) => {
    switch (token.type) {
      case "text":
        return token.text;
      case "hidden":
        return <HiddenChip key={i} token={token} />;
      case "blank":
        return (
          <span key={i}>
            <span className="my-1 block w-fit rounded-sm bg-deny-fill px-2 py-0.5 font-sans text-xs font-medium text-on-deny-fill">
              ↳ {plural(token.lines, "blank line")}
            </span>
            {token.hidden.map((hidden, j) => (
              <HiddenChip key={j} token={hidden} />
            ))}
          </span>
        );
    }
  });
}

function HiddenChip({ token }: { token: HiddenToken }) {
  return (
    <mark className="mx-0.5 rounded-sm bg-deny-fill px-1 font-mono text-[11px] font-medium text-on-deny-fill">
      [{token.label}
      {token.count > 1 && ` ×${token.count}`}]
    </mark>
  );
}
