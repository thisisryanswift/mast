import { memo, useState } from "react";
import { Braces, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Badge, type BadgeTone } from "@/components/ui/badge";
import { cn } from "@/lib/cn";
import { EFFECTS, isUncovered, printable, rowName, type RuleRow, type ToolView } from "@/lib/policy";
import type { ApprovalMode, PolicyEffect, ToolPresetDto, ToolReviewFlag } from "@/lib/types";

const effectStyles: Record<PolicyEffect, string> = {
  allow: "aria-pressed:bg-allow/20 aria-pressed:text-allow-ink aria-pressed:border-allow/50",
  ask: "aria-pressed:bg-ask/20 aria-pressed:text-ask-ink aria-pressed:border-ask/50",
  deny: "aria-pressed:bg-deny/20 aria-pressed:text-deny-ink aria-pressed:border-deny/50",
};

function EffectToggle({
  capability,
  value,
  onToggle,
  permits = () => true,
}: {
  capability: string;
  value: PolicyEffect | null;
  onToggle: (e: PolicyEffect) => void;
  /** Whether a button may be used now. */
  permits?: (e: PolicyEffect) => boolean;
}) {
  return (
    <div role="group" aria-label={`Effect for ${capability}`} className="inline-flex overflow-hidden rounded-sm border border-border">
      {EFFECTS.map((e) => (
        <button
          key={e}
          type="button"
          aria-pressed={value === e}
          disabled={!permits(e)}
          onClick={() => onToggle(e)}
          className={cn(
            "min-h-9 border-l border-transparent px-2.5 py-1 text-xs font-medium text-muted first:border-l-0 hover:text-fg disabled:opacity-50 sm:min-h-0",
            "[&:not(:first-child)]:border-l-border",
            effectStyles[e],
          )}
        >
          {e}
        </button>
      ))}
    </div>
  );
}

export const FLAGS: Record<ToolReviewFlag, { label: string; tone: BadgeTone; title: string }> = {
  annotation_conflict: {
    label: "conflict",
    tone: "deny",
    title: "The upstream’s hints contradict each other or the tool’s name. Presets use the stricter reading.",
  },
  sensitive_name: {
    label: "sensitive",
    tone: "ask",
    title: "The name suggests secrets or card data. Presets never allow it outright.",
  },
  destructive_unspecified: {
    label: "may be destructive",
    tone: "ask",
    title: "The upstream says it is not read-only, but not whether it is destructive.",
  },
  unsupported_name: {
    label: "unsupported name",
    tone: "deny",
    title: "The name has invisible characters or surrounding spaces, or is too long for a rule. Presets leave it alone.",
  },
  reserved_namespace: {
    label: "reserved name",
    tone: "deny",
    title: "Names starting with prompt: or resource: belong to MCP prompts and resources. MAST never calls this tool.",
  },
};

/** Which effects a row accepts. A tool may only be loosened once its name is known to be safe. */
function permitted(r: RuleRow, tool: ToolPresetDto | undefined) {
  return (e: PolicyEffect) => {
    if (r.kind === "custom" || tool?.supported) return true;
    // Unsupported: the saved rule can only be cleared, by pressing it again.
    if (tool) return r.effect === e;
    // Not classified: an existing rule can still be tightened.
    return e === "deny" && r.effect !== null && r.effect !== "deny";
  };
}

const LONG_DESCRIPTION_CHARS = 240;

/** One rule row. Memoized with stable callbacks so editing one of 400 rows renders one row. */
export const RuleRowItem = memo(function RuleRowItem({
  row: r,
  tool,
  access,
  isHttp = false,
  showCustomBadge = true,
  reserveRemoveSlot = false,
  expanded,
  onToggle,
  onApprovalMode,
  onExpand,
  onConstraints,
  onRemove,
}: {
  row: RuleRow;
  tool: ToolPresetDto | undefined;
  /** What the draft does with the tool. Absent while that is being worked out. */
  access: ToolView | undefined;
  isHttp?: boolean;
  /** Only needed when custom patterns sit alongside discovered tools. */
  showCustomBadge?: boolean;
  /** Reserves the trailing trash-button column on tool rows when custom rules are visible alongside them. */
  reserveRemoveSlot?: boolean;
  expanded: boolean;
  onToggle: (key: string, effect: PolicyEffect) => void;
  onApprovalMode?: (key: string, mode: ApprovalMode) => void;
  onExpand: (key: string) => void;
  onConstraints: (key: string, text: string) => void;
  onRemove: (key: string) => void;
}) {
  const [descExpanded, setDescExpanded] = useState(false);
  const name = rowName(r);
  const description = r.description ? printable(r.description) : "";
  const isLongDescription = description.length > LONG_DESCRIPTION_CHARS;
  const permits = permitted(r, tool);
  const elsewhere = access?.decided_by && access.decided_by.capability !== r.pattern ? access.decided_by : null;
  const overridden = elsewhere && access!.effect !== r.effect;
  const more = access ? access.conditional_count - access.conditional.length : 0;
  const conditions = [
    ...(access?.conditional ?? []).map((c) => `${printable(c.capability)}=${c.effect}`),
    ...(more > 0 ? [`${more} more`] : []),
  ].join(", ");
  const others = access?.possible.filter((e) => e !== access.effect) ?? [];
  return (
    <li className="flex flex-col gap-2 py-2.5">
      <div className={cn("flex flex-wrap gap-2", description ? "items-start" : "items-center")}>
        <div className="min-w-[12rem] flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <code className="whitespace-pre-wrap break-all font-mono text-xs">{printable(r.label)}</code>
            {r.kind === "custom" && showCustomBadge && <Badge>custom</Badge>}
            {r.part && (
              <Badge>
                rule {r.part.index} of {r.part.count}
              </Badge>
            )}
            {tool?.annotations?.readOnlyHint && <Badge title="Claimed by the upstream">readOnly</Badge>}
            {/* MCP treats an absent openWorldHint as true, so only explicit claims are shown. */}
            {tool?.annotations?.idempotentHint === true && (
              <Badge title="Claimed by the upstream (informational only)">idempotent</Badge>
            )}
            {tool?.annotations?.openWorldHint === true && (
              <Badge title="Claimed by the upstream: interacts with external systems (informational only)">open-world</Badge>
            )}
            {tool?.category === "destructive" && <Badge tone="deny">destructive</Badge>}
            {tool?.source === "heuristic" && <Badge title="Classified by its name, not by an annotation">heuristic</Badge>}
            {tool?.flags.map((f) => (
              <Badge key={f} tone={FLAGS[f].tone} title={FLAGS[f].title}>
                {FLAGS[f].label}
              </Badge>
            ))}
            {isUncovered(access) && <Badge tone="ask">no rule</Badge>}
            {overridden && (
              <Badge tone={elsewhere.effect} title="Deny beats Allow beats Ask, however specific the rule is.">
                {elsewhere.effect} by <code className="font-mono">{printable(elsewhere.capability)}</code>
              </Badge>
            )}
            {others.length > 0 && (
              <Badge title={`Rules with constraints: ${conditions}`}>
                {access!.effect}, or {others.join(" or ")} for some arguments
              </Badge>
            )}
          </div>
          {description && (
            <div className="mt-0.5">
              <p
                className={cn(
                  "break-words text-xs leading-snug text-muted",
                  isLongDescription && !descExpanded && "line-clamp-3",
                )}
              >
                {description}
              </p>
              {isLongDescription && (
                <button
                  type="button"
                  aria-expanded={descExpanded}
                  aria-label={descExpanded ? `Show less for ${name}` : `Show more for ${name}`}
                  onClick={() => setDescExpanded((v) => !v)}
                  className="mt-0.5 text-xs font-medium text-muted underline-offset-2 hover:text-fg hover:underline"
                >
                  {descExpanded ? "Show less" : "Show more"}
                </button>
              )}
            </div>
          )}
        </div>
        <div className="ml-auto flex shrink-0 flex-wrap items-center justify-end gap-2">
          <EffectToggle capability={name} value={r.effect} permits={permits} onToggle={(e) => onToggle(r.key, e)} />
          {r.effect === "ask" && !isHttp && onApprovalMode && (
            <div className="w-[8.75rem] shrink-0">
              <Select
                aria-label={`Approval mode for ${name}`}
                className="h-11 py-1 text-xs md:h-7"
                value={r.approvalMode ?? "any"}
                onChange={(e) => onApprovalMode(r.key, e.target.value as ApprovalMode)}
              >
                <option value="any">Any scope</option>
                <option value="once">Once only</option>
                <option value="once_passkey">Once + Passkey</option>
              </Select>
            </div>
          )}
          <Button
            size="icon"
            variant="ghost"
            className="h-9 w-9 sm:h-7 sm:w-7"
            aria-label={`Constraints for ${name}`}
            aria-expanded={expanded}
            onClick={() => onExpand(r.key)}
          >
            <Braces className={cn("h-3.5 w-3.5", r.constraintsText && "text-accent")} aria-hidden />
          </Button>
          {r.kind === "custom" ? (
            <Button
              size="icon"
              variant="ghost"
              className="h-9 w-9 sm:h-7 sm:w-7"
              aria-label={`Remove ${r.label}`}
              onClick={() => onRemove(r.key)}
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden />
            </Button>
          ) : reserveRemoveSlot ? (
            <span className="h-9 w-9 shrink-0 sm:h-7 sm:w-7" aria-hidden data-remove-slot="" />
          ) : null}
        </div>
      </div>
      {expanded && (
        <Textarea
          aria-label={`Constraints JSON for ${name}`}
          placeholder='{ "arg_prefix": { "path": "/repos/acme/" } }'
          readOnly={r.kind === "tool" && !tool?.supported}
          value={r.constraintsText}
          onChange={(e) => onConstraints(r.key, e.target.value)}
        />
      )}
    </li>
  );
});
