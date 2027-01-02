import {
  Component,
  createContext,
  memo,
  useCallback,
  useContext,
  useId,
  useLayoutEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { Braces, List, ShieldCheck } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { CopyButton } from "@/components/CopyButton";
import { AnomalyCounts, cutAt, isCommon, readTokens, START, type TextToken } from "@/lib/argsInspect";
import { formatJsonNode, jsonTexts, type JsonNode } from "@/lib/jsonNode";
import { PAGE_SIZE, planInitialView, type ArgsState } from "./exactArgs";

const COLLAPSED_LINES = 6;
const COLLAPSED_CHARS = 320;
/** Longer texts are unfolded in parts of this size, which any phone renders at once. */
const PART_TOKENS = 1_000;
const PART_LENGTH = 20_000;
const MAX_INLINE_KEY = 200;
/** Deeper levels are not indented any further, to leave room on a phone. */
const MAX_INDENT = 6;

/** Human-context keys promoted to the top of the formatted ledger (Raw JSON stays canonical). */
const INTENT_KEYS = new Set(["rationale", "reason", "summary", "description", "intent"]);
/** Canonical UUID strings contain only ASCII hex and hyphens, so they can never hold hidden chars. */
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Keeps bidirectional text from reordering anything outside its own box. */
const EXACT_TEXT = "whitespace-pre-wrap [overflow-wrap:anywhere] [unicode-bidi:isolate]";

/** Catches a failure to render the arguments, so that the rest of the card keeps working. */
export class ArgsBoundary extends Component<{ onError: () => void; children: ReactNode }, { failed: boolean }> {
  override state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  override componentDidCatch() {
    this.props.onError();
  }

  override render() {
    if (!this.state.failed) return this.props.children;
    return (
      <Alert tone="danger" title="These arguments could not be displayed">
        You cannot approve what you cannot read. You can still deny this request.
      </Alert>
    );
  }
}

/**
 * What the Agent's call contains: every argument, with hidden and misleading characters made
 * visible, or the scrubbed summary and why there is nothing else.
 */
export const ApprovalArgsView = memo(function ApprovalArgsView({
  args,
  summary,
  actionable,
  loadError,
  onReload,
  onFoldedChange,
}: {
  args: ArgsState;
  /** `sanitized_args`. */
  summary: unknown;
  /** Whether the request still awaits a decision. */
  actionable: boolean;
  loadError: string | null;
  onReload: () => void;
  /** Reports whether any part of the exact arguments is currently folded/hidden. */
  onFoldedChange?: (folded: boolean) => void;
}) {
  const isExact = args.status === "exact";
  useLayoutEffect(() => {
    if (!isExact) onFoldedChange?.(false);
  }, [isExact, onFoldedChange]);

  if (args.status === "exact") {
    return (
      <ExactArgs
        key={args.json}
        args={args}
        actionable={actionable}
        onFoldedChange={onFoldedChange}
      />
    );
  }

  // While exact arguments are actively fetching, avoid flashing a scrubbed stub above disabled buttons.
  if (args.status === "omitted" && !loadError) {
    return (
      <div role="status" className="flex min-w-0 flex-col gap-3 border-t border-border/70 pt-3">
        <p className="text-[13px] text-muted">Loading exact arguments…</p>
        <div aria-hidden className="flex flex-col gap-2.5">
          <div className="h-3.5 w-3/4 rounded-sm bg-surface-2" />
          <div className="h-3.5 w-1/2 rounded-sm bg-surface-2/75" />
          <div className="h-3.5 w-2/3 rounded-sm bg-surface-2/55" />
        </div>
      </div>
    );
  }

  const reload = (
    <Button size="sm" className="mt-2" onClick={onReload}>
      Reload
    </Button>
  );
  return (
    <div className="flex min-w-0 flex-col gap-2.5">
      {args.status === "omitted" && loadError && (
        <Alert tone="danger" title="The exact arguments could not be loaded">
          <p>{loadError}</p>
          {reload}
        </Alert>
      )}
      {args.status === "invalid" && (
        <Alert tone="danger" title="The exact arguments could not be read">
          <p>MAST’s answer was incomplete or malformed, so this request can only be denied.</p>
          {reload}
        </Alert>
      )}
      {args.status === "integrity" && (
        <Alert tone="danger" title="The stored arguments failed their integrity check">
          They do not match the call hash, so this request can only be denied.
        </Alert>
      )}
      {args.status === "missing" && actionable && (
        <Alert tone="warning" title="The exact arguments are not available">
          This request can only be denied. Deny it and have the Agent retry the call to review it in full.
        </Alert>
      )}
      <p className="text-[13px] font-medium text-ask-ink">
        {args.status === "missing"
          ? "Scrubbed summary (truncated — full arguments not stored)"
          : "Scrubbed summary (truncated)"}
      </p>
      <RawJson text={JSON.stringify(summary, null, 2)} label="Sanitized arguments" />
    </div>
  );
});

const InitialView = createContext<ReadonlySet<JsonNode>>(new Set());
const ExpandAllContext = createContext<number>(0);
const FoldReportContext = createContext<((id: string, hidden: boolean) => void) | null>(null);

function ExactArgs({
  args,
  actionable,
  onFoldedChange,
}: {
  args: Extract<ArgsState, { status: "exact" }>;
  actionable: boolean;
  onFoldedChange?: (folded: boolean) => void;
}) {
  const { json, node, warnings, onlyCommon } = args;
  const [raw, setRaw] = useState(false);
  const [expandAllEpoch, setExpandAllEpoch] = useState(0);
  const [hiddenFolds, setHiddenFolds] = useState<ReadonlySet<string>>(() => new Set());
  const reportFold = useCallback((id: string, hidden: boolean) => {
    setHiddenFolds((prev) => {
      if (prev.has(id) === hidden) return prev;
      const next = new Set(prev);
      if (hidden) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);
  const hasFolded = hiddenFolds.size > 0;
  useLayoutEffect(() => {
    onFoldedChange?.(hasFolded);
  }, [hasFolded, onFoldedChange]);
  useLayoutEffect(() => () => onFoldedChange?.(false), [onFoldedChange]);

  const initial = useMemo(() => planInitialView(node), [node]);
  return (
    <FoldReportContext.Provider value={reportFold}>
      <ExpandAllContext.Provider value={expandAllEpoch}>
        <section aria-label="Exact arguments" className="flex min-w-0 flex-col gap-1.5 sm:gap-2.5">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 sm:gap-x-3">
            <h3 className="font-sans text-xs font-medium text-muted">Exact arguments</h3>
            <span
              className="inline-flex items-center gap-1 text-xs text-muted"
              title="Verified · bound to call hash"
            >
              <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-allow-ink" aria-hidden />
              <span className="sr-only sm:not-sr-only">Verified · bound to call hash</span>
            </span>
            <div className="ml-auto flex items-center gap-0.5 sm:gap-1">
              <Button size="sm" variant="ghost" className="min-h-11 px-2 md:min-h-8 sm:px-3" onClick={() => setRaw(!raw)}>
                {raw ? <List className="h-3.5 w-3.5 shrink-0" aria-hidden /> : <Braces className="h-3.5 w-3.5 shrink-0" aria-hidden />}
                {raw ? "Formatted" : "Raw JSON"}
              </Button>
              <CopyButton value={json} label="Copy" variant="ghost" className="min-h-11 px-2 md:min-h-8 sm:px-3" />
            </div>
          </div>
          {actionable && hasFolded && (
            <div
              role="status"
              className="flex flex-wrap items-center justify-between gap-2 rounded-sm border border-ask/60 bg-ask/10 px-3 py-2 font-sans text-xs text-ask-ink sm:text-[13px]"
            >
              <span>Unfold all arguments to enable approval (Deny remains available).</span>
              <Button
                size="sm"
                variant="secondary"
                className="min-h-11 shrink-0 md:min-h-8"
                onClick={() => setExpandAllEpoch((n) => n + 1)}
              >
                Expand all
              </Button>
            </div>
          )}
          {warnings.length > 0 && (
            <Alert
              tone={onlyCommon ? "warning" : "danger"}
              title={onlyCommon ? "Invisible characters in this call" : "Hidden or misleading content in this call"}
            >
              <ul className="list-disc pl-4">
                {warnings.map((warning) => (
                  <li key={warning}>{warning}</li>
                ))}
              </ul>
              <p className="mt-1">
                {onlyCommon
                  ? "Each one is marked where it occurs. They are common in ordinary text, but can also disguise it."
                  : "Each one is marked where it occurs. Text around it may be meant to escape your notice."}
              </p>
            </Alert>
          )}
          {raw ? (
            <RawJson text={formatJsonNode(node)} label="Exact arguments as JSON" />
          ) : (
            <div className="min-w-0 text-sm leading-relaxed">
              <InitialView.Provider value={initial}>
                <NodeView node={node} depth={0} />
              </InitialView.Provider>
            </div>
          )}
        </section>
      </ExpandAllContext.Provider>
    </FoldReportContext.Provider>
  );
}

function RawJson({ text, label }: { text: string; label: string }) {
  const parts = useParts(text);
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <pre aria-label={label} className={`rounded-sm border border-border/70 bg-bg p-3.5 font-mono text-[13px] leading-relaxed text-fg ${EXACT_TEXT}`}>
        {parts.rendered}
      </pre>
      {parts.rest !== null && (
        <Fold hidden flagged={parts.restFlagged} status={partStatus(text, parts.rest)}>
          <Button size="sm" className="min-h-11 md:min-h-8" onClick={parts.showMore}>
            Show more
          </Button>
        </Fold>
      )}
    </div>
  );
}

function isIntentEntry([key, value]: [string, JsonNode]): boolean {
  return INTENT_KEYS.has(key) && value.type === "string" && value.value.trim().length > 0;
}

function isUuidNode(node: JsonNode): boolean {
  return node.type === "string" && UUID_RE.test(node.value);
}

/** Only non-empty nested objects (or arrays holding nested structures) earn a vertical guide rule. */
function needsTreeRule(node: JsonNode): boolean {
  if (node.type === "object") return node.entries.length > 0;
  if (node.type === "array") {
    return node.items.some((item) => item.type === "object" || item.type === "array");
  }
  return false;
}

function NodeView({ node, depth }: { node: JsonNode; depth: number }) {
  const initiallyOpen = useContext(InitialView).has(node);
  const expandEpoch = useContext(ExpandAllContext);
  const [open, setOpen] = useState(initiallyOpen || expandEpoch > 0);
  useLayoutEffect(() => {
    if (expandEpoch > 0) setOpen(true);
  }, [expandEpoch]);
  if (node.type === "string") return <StringValue text={node.value} unfolded={initiallyOpen} />;
  if (node.type === "literal") {
    return <span className="font-mono text-[13px] text-accent [overflow-wrap:anywhere]">{node.raw}</span>;
  }
  const count = node.type === "array" ? node.items.length : node.entries.length;
  const noun = node.type === "array" ? "item" : "field";
  if (!count) return <Muted>{node.type === "array" ? "Empty list" : "Empty object"}</Muted>;
  if (!open) {
    return (
      <Fold hidden flagged={hasAnomalies([node])} status={`${plural(count, noun)} not shown`}>
        <Button size="sm" className="min-h-11 md:min-h-8" onClick={() => setOpen(true)}>
          Show
        </Button>
      </Fold>
    );
  }
  if (node.type === "array") {
    return (
      <Entries count={count} noun={noun} restFlagged={(from) => hasAnomalies(node.items.slice(from))}>
        {(to) => (
          <ol className="flex flex-col gap-1.5">
            {node.items.slice(0, to).map((item, i) => (
              <li key={i} className="flex min-w-0 gap-2">
                <span className="shrink-0 select-none font-mono text-xs leading-6 text-muted" aria-hidden>
                  {i + 1}.
                </span>
                <div className="min-w-0 flex-1">
                  <NodeView node={item} depth={depth + 1} />
                </div>
              </li>
            ))}
          </ol>
        )}
      </Entries>
    );
  }

  // Top-level object: calm editorial hairline ledger matching Services/Vaults/Bundles,
  // elevating human intent fields (`rationale`, `reason`, etc.) above opaque IDs.
  if (depth === 0) {
    const ordered =
      node.entries.length <= PAGE_SIZE
        ? [...node.entries.filter(isIntentEntry), ...node.entries.filter((entry) => !isIntentEntry(entry))]
        : node.entries;
    return (
      <Entries
        count={count}
        noun={noun}
        restFlagged={(from) => hasAnomalies([{ type: "object", entries: ordered.slice(from) }])}
      >
        {(to) => (
          <dl className="divide-y divide-border/70 border-t border-border/70">
            {ordered.slice(0, to).map(([key, value], i) => {
              const intent = isIntentEntry([key, value]);
              const complex = value.type === "object" || value.type === "array";
              const treeRule = needsTreeRule(value);
              const inlineRow = !intent && !complex && key.length <= 40;
              const uuid = !intent && isUuidNode(value);
              return (
                <div
                  key={i}
                  className={
                    inlineRow
                      ? "flex min-w-0 flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5 py-1.5 sm:grid sm:grid-cols-[164px_minmax(0,1fr)] sm:items-baseline sm:gap-4 sm:py-2.5"
                      : "min-w-0 py-2 sm:py-3"
                  }
                >
                  <dt className={`font-mono text-xs font-medium text-muted ${EXACT_TEXT}`}>
                    {key.length > MAX_INLINE_KEY ? <StringValue text={key} unfolded={false} /> : <InspectedText text={key} />}
                    {value.type === "array" && value.items.length > 0 && (
                      <span className="font-sans font-normal"> · {plural(value.items.length, "item")}</span>
                    )}
                  </dt>
                  <dd
                    className={
                      intent
                        ? "mt-0.5 min-w-0 text-[15px] leading-relaxed text-fg sm:mt-1"
                        : treeRule
                          ? "mt-1 min-w-0 border-l border-border/75 pl-3 sm:mt-1.5"
                          : complex
                            ? "mt-0.5 min-w-0"
                            : uuid
                              ? "min-w-0 font-mono text-xs text-muted"
                              : "min-w-0"
                    }
                  >
                    <NodeView node={value} depth={depth + 1} />
                  </dd>
                </div>
              );
            })}
          </dl>
        )}
      </Entries>
    );
  }

  return (
    <Entries
      count={count}
      noun={noun}
      restFlagged={(from) => hasAnomalies([{ type: "object", entries: node.entries.slice(from) }])}
    >
      {(to) => (
        <dl className="flex flex-col gap-1.5 sm:gap-2.5">
          {node.entries.slice(0, to).map(([key, value], i) => {
            const uuid = isUuidNode(value);
            const treeRule = needsTreeRule(value) && depth < MAX_INDENT;
            return (
              <div key={i} className="min-w-0">
                <dt className={`font-mono text-xs font-medium text-muted ${EXACT_TEXT}`}>
                  {key.length > MAX_INLINE_KEY ? <StringValue text={key} unfolded={false} /> : <InspectedText text={key} />}
                  {value.type === "array" && value.items.length > 0 && (
                    <span className="font-sans font-normal"> · {plural(value.items.length, "item")}</span>
                  )}
                </dt>
                <dd
                  className={
                    value.type !== "object" && value.type !== "array"
                      ? uuid
                        ? "min-w-0 font-mono text-xs text-muted"
                        : "min-w-0"
                      : treeRule
                        ? "mt-1 min-w-0 border-l border-border/75 pl-3"
                        : "mt-0.5 min-w-0"
                  }
                >
                  <NodeView node={value} depth={depth + 1} />
                </dd>
              </div>
            );
          })}
        </dl>
      )}
    </Entries>
  );
}

/** Renders the first entries, and more of them on request. */
function Entries({
  count,
  noun,
  restFlagged,
  children,
}: {
  count: number;
  noun: string;
  restFlagged: (from: number) => boolean;
  children: (to: number) => ReactNode;
}) {
  const expandEpoch = useContext(ExpandAllContext);
  const [shown, setShown] = useState(() => (expandEpoch > 0 ? count : PAGE_SIZE));
  useLayoutEffect(() => {
    if (expandEpoch > 0) setShown(count);
  }, [expandEpoch, count]);
  const rest = count - shown;
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      {children(shown)}
      {rest > 0 && (
        <Fold
          hidden
          flagged={restFlagged(shown)}
          status={`Showing ${number(shown)} of ${plural(count, noun)} — more hidden`}
        >
          <Button size="sm" className="min-h-11 md:min-h-8" onClick={() => setShown(shown + PAGE_SIZE)}>
            Show next {Math.min(rest, PAGE_SIZE)}
          </Button>
        </Fold>
      )}
    </div>
  );
}

function hasAnomalies(nodes: JsonNode[]): boolean {
  const counts = new AnomalyCounts();
  for (const node of nodes) {
    for (const text of jsonTexts(node)) {
      if (counts.add(text).any) return true;
    }
  }
  return false;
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

/** A text of any length. `unfolded` texts show their first part from the start. */
export function StringValue({
  text,
  unfolded,
  singleLine = false,
}: {
  text: string;
  unfolded: boolean;
  singleLine?: boolean;
}) {
  const { lines, chars, fold, shown } = useMemo(() => measure(text), [text]);
  const flagged = useMemo(() => new AnomalyCounts().add(text, singleLine).any, [text, singleLine]);
  const expandEpoch = useContext(ExpandAllContext);
  const [expanded, setExpanded] = useState(unfolded || expandEpoch > 0);
  useLayoutEffect(() => {
    if (expandEpoch > 0) setExpanded(true);
  }, [expandEpoch]);
  const parts = useParts(text, singleLine);
  if (!text) return <Muted>Empty text</Muted>;
  if (fold < 0) return <ExactText>{parts.rendered}</ExactText>;
  if (!expanded) {
    return (
      <div className="flex min-w-0 flex-col gap-1.5">
        <ExactText>
          <InspectedText text={text.slice(0, fold)} singleLine={singleLine} />
        </ExactText>
        <Fold
          hidden
          flagged={flagged}
          status={
            shown.chars < COLLAPSED_CHARS
              ? `Showing ${shown.lines} of ${plural(lines, "line")} (${plural(chars, "char")}) — more hidden`
              : `Showing ${shown.chars} of ${plural(chars, "char")} (${plural(lines, "line")}) — more hidden`
          }
        >
          <Button size="sm" className="min-h-11 md:min-h-8" aria-expanded={false} onClick={() => setExpanded(true)}>
            {parts.rest === null ? "Show all" : "Show more"}
          </Button>
        </Fold>
      </div>
    );
  }
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <ExactText>{parts.rendered}</ExactText>
      <Fold
        hidden={parts.rest !== null}
        flagged={parts.restFlagged}
        status={
          parts.rest === null
            ? `Showing all of ${plural(lines, "line")} (${plural(chars, "char")})`
            : partStatus(text, parts.rest)
        }
      >
        {parts.rest !== null && (
          <Button size="sm" className="min-h-11 md:min-h-8" onClick={parts.showMore}>
            Show more
          </Button>
        )}
        <Button size="sm" className="min-h-11 md:min-h-8" aria-expanded onClick={() => setExpanded(false)}>
          Collapse
        </Button>
      </Fold>
    </div>
  );
}

/** Reads `text` part by part. `rest` is where the unread text begins, or `null` at the end. */
function useParts(text: string, singleLine = false) {
  const expandEpoch = useContext(ExpandAllContext);
  const read = (from: typeof START) => readTokens(text, from, PART_TOKENS, PART_LENGTH, singleLine);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const first = useMemo(() => read(START), [text, singleLine]);
  // Belongs to one text only: nothing of it may stay when another one takes its place.
  const [extra, setRead] = useState<{ text: string; parts: ReturnType<typeof readTokens>[] }>({ text, parts: [] });
  useLayoutEffect(() => {
    if (expandEpoch <= 0) return;
    setRead((prev) => {
      const current = prev.text === text ? [...prev.parts] : [];
      let cursor = (current.at(-1) ?? first).next;
      if (!cursor) return prev;
      while (cursor) {
        const part = readTokens(text, cursor, PART_TOKENS, PART_LENGTH, singleLine);
        current.push(part);
        cursor = part.next;
      }
      return { text, parts: current };
    });
  }, [expandEpoch, text, first, singleLine]);
  const more = extra.text === text ? extra.parts : [];
  const next = (more.at(-1) ?? first).next;
  const rest = next?.at ?? null;
  const restFlagged = useMemo(
    () => rest !== null && new AnomalyCounts().add(text.slice(rest), singleLine).any,
    [text, rest, singleLine],
  );
  return {
    rendered: [first, ...more].map((part, i) => <Tokens key={i} tokens={part.tokens} />),
    rest,
    restFlagged,
    showMore: () => next && setRead({ text, parts: [...more, read(next)] }),
  };
}

function partStatus(text: string, shown: number) {
  return `Showing the first ${number(shown)} of ${number(text.length)} characters — more hidden`;
}

/** Says how much is shown. It stands out if something is `hidden`, above all something `flagged`. */
function Fold({
  hidden,
  flagged,
  status,
  children,
}: {
  hidden: boolean;
  flagged: boolean;
  status: string;
  children: ReactNode;
}) {
  const foldId = useId();
  const reportFold = useContext(FoldReportContext);
  useLayoutEffect(() => {
    if (!reportFold || !hidden) return;
    reportFold(foldId, true);
    return () => reportFold(foldId, false);
  }, [reportFold, foldId, hidden]);
  return (
    <div
      className={`flex items-center justify-between gap-2 rounded-sm border px-2.5 py-1.5 font-sans text-xs font-normal sm:text-[13px] ${
        hidden ? "border-ask/60 bg-ask/10 text-ask-ink" : "border-border text-muted"
      }`}
    >
      <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-0.5 leading-snug">
        <span>{status}</span>
        {hidden && flagged && <span className="font-semibold text-deny-ink">Contains hidden or misleading content</span>}
      </div>
      <span className="flex shrink-0 gap-1.5">{children}</span>
    </div>
  );
}

function Muted({ children }: { children: string }) {
  return <span className="text-muted">{children}</span>;
}

const number = (n: number) => n.toLocaleString("en-US");
const plural = (n: number, noun: string) => `${number(n)} ${noun}${n === 1 ? "" : "s"}`;

function ExactText({ children }: { children: ReactNode }) {
  return (
    <div className={EXACT_TEXT} data-testid="exact-text">
      {children}
    </div>
  );
}

/** A short `text` with everything hidden or misleading in it marked. */
export function InspectedText({ text, singleLine = false }: { text: string; singleLine?: boolean }) {
  return <Tokens tokens={readTokens(text, START, PART_TOKENS, PART_LENGTH, singleLine).tokens} />;
}

/**
 * A preview of a single-line `text` in one line. What does not fit is cut off, so the note about
 * hidden characters covers the whole text and has its own place.
 */
export function InspectedPreview({ text, max }: { text: string; max: number }) {
  const start = useMemo(() => cutAt(text, max), [text, max]);
  const flagged = useMemo(() => new AnomalyCounts().add(text, true).any, [text]);
  const omitted = text.length - start.length;
  return (
    <span className="flex min-w-0 items-baseline gap-1">
      <code className="min-w-0 truncate font-mono [unicode-bidi:isolate]">
        <InspectedText text={start} singleLine />
      </code>
      {omitted > 0 && (
        <span className="shrink-0 text-muted" title={`${number(omitted)} more characters`}>
          …
        </span>
      )}
      {flagged && (
        <mark className="shrink-0 rounded-sm bg-deny-fill px-1 font-sans text-[11px] font-medium text-on-deny-fill">
          hidden characters
        </mark>
      )}
    </span>
  );
}

const Tokens = memo(function Tokens({ tokens }: { tokens: TextToken[] }) {
  return tokens.map((token, i) => {
    switch (token.type) {
      case "text":
        return token.text;
      case "hidden":
        return (
          <mark
            key={i}
            className={`mx-0.5 rounded-sm px-1 font-mono text-[11px] font-medium ${
              isCommon(token.kind) ? "bg-ask-fill text-on-ask-fill" : "bg-deny-fill text-on-deny-fill"
            }`}
          >
            [{token.label}
            {token.count > 1 && ` ×${token.count}`}]
          </mark>
        );
      case "blank":
        return (
          <span
            key={i}
            className="my-1 block w-fit rounded-sm bg-deny-fill px-2 py-0.5 font-sans text-xs font-medium text-on-deny-fill"
          >
            ↳ {plural(token.lines, "blank line")}
          </span>
        );
      default: {
        const exhaustive: never = token;
        return exhaustive;
      }
    }
  });
});
