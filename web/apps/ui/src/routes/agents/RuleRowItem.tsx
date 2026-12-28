import { memo } from "react";
import { Braces, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/input";
import { Badge, type BadgeTone } from "@/components/ui/badge";
import { cn } from "@/lib/cn";
import { EFFECTS, decidingGlob, isUncovered, printable, rowName, type RuleRow } from "@/lib/policy";
import type { PolicyEffect, ToolPresetDto, ToolReviewFlag } from "@/lib/types";

const effectStyles: Record<PolicyEffect, string> = {
  allow: "aria-pressed:bg-allow/20 aria-pressed:text-allow-ink aria-pressed:border-allow/50",
  ask: "aria-pressed:bg-ask/20 aria-pressed:text-ask-ink aria-pressed:border-ask/50",
  deny: "aria-pressed:bg-deny/20 aria-pressed:text-deny-ink aria-pressed:border-deny/50",
};

export function EffectToggle({
  capability,
  value,
  onToggle,
  disabled,
}: {
  capability: string;
  value: PolicyEffect | null;
  onToggle: (e: PolicyEffect) => void;
  disabled?: boolean;
}) {
  return (
    <div role="group" aria-label={`Effect for ${capability}`} className="inline-flex overflow-hidden rounded-sm border border-border">
      {EFFECTS.map((e) => (
        <button
          key={e}
          type="button"
          aria-pressed={value === e}
          disabled={disabled}
          onClick={() => onToggle(e)}
          className={cn(
            "border-l border-transparent px-2.5 py-1 text-xs font-medium text-muted first:border-l-0 hover:text-fg disabled:opacity-50",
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

const FLAGS: Record<ToolReviewFlag, { label: string; tone: BadgeTone; title: string }> = {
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
    title: "The name has invisible characters or surrounding spaces, or is too long for a rule. It follows the unknown tool action.",
  },
  reserved_namespace: {
    label: "reserved name",
    tone: "deny",
    title: "Names starting with prompt: or resource: belong to MCP prompts and resources. MAST never calls this tool.",
  },
};

const precedence: PolicyEffect[] = ["deny", "allow", "ask"];

/** One rule row. Memoized with stable callbacks so editing one of 400 rows renders one row. */
export const RuleRowItem = memo(function RuleRowItem({
  row: r,
  tool,
  globInDraft,
  expanded,
  onToggle,
  onExpand,
  onConstraints,
  onRemove,
}: {
  row: RuleRow;
  tool: ToolPresetDto | undefined;
  /** Whether the saved glob deciding this tool is still in the draft. */
  globInDraft: boolean;
  expanded: boolean;
  onToggle: (key: string, effect: PolicyEffect) => void;
  onExpand: (key: string) => void;
  onConstraints: (key: string, text: string) => void;
  onRemove: (key: string) => void;
}) {
  const name = rowName(r);
  const glob = globInDraft ? decidingGlob(r, tool) : null;
  const globWins = glob && (!r.effect || precedence.indexOf(glob.effect) < precedence.indexOf(r.effect));
  // A saved rule can always be cleared, even if its tool has since become unsupported.
  const locked = r.kind === "tool" && tool?.supported === false && !r.effect;
  return (
    <li className="flex flex-col gap-2 px-3 py-2.5">
      <div className="flex flex-wrap items-center gap-2">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <code className="whitespace-pre-wrap break-all font-mono text-xs">{printable(r.label)}</code>
            {r.kind === "custom" && <Badge>custom</Badge>}
            {r.part && (
              <Badge>
                rule {r.part.index} of {r.part.count}
              </Badge>
            )}
            {tool?.annotations?.readOnlyHint && <Badge title="Claimed by the upstream">readOnly</Badge>}
            {tool?.category === "destructive" && <Badge tone="deny">destructive</Badge>}
            {tool?.source === "heuristic" && <Badge title="Classified by its name, not by an annotation">heuristic</Badge>}
            {tool?.flags.map((f) => (
              <Badge key={f} tone={FLAGS[f].tone} title={FLAGS[f].title}>
                {FLAGS[f].label}
              </Badge>
            ))}
            {tool && isUncovered(r, tool) && <Badge tone="ask">no rule</Badge>}
            {globWins && (
              <Badge tone={glob.effect} title="Deny beats Allow beats Ask, however specific the rule is.">
                {glob.effect} by glob <code className="font-mono">{glob.capability}</code>
              </Badge>
            )}
          </div>
          {r.description && <p className="truncate text-[11px] text-muted">{printable(r.description)}</p>}
        </div>
        <EffectToggle capability={name} value={r.effect} disabled={locked} onToggle={(e) => onToggle(r.key, e)} />
        <Button
          size="icon"
          variant="ghost"
          className="h-7 w-7"
          aria-label={`Constraints for ${name}`}
          aria-expanded={expanded}
          onClick={() => onExpand(r.key)}
        >
          <Braces className={cn("h-3.5 w-3.5", r.constraintsText && "text-accent")} />
        </Button>
        {r.kind === "custom" && (
          <Button size="icon" variant="ghost" className="h-7 w-7" aria-label={`Remove ${r.label}`} onClick={() => onRemove(r.key)}>
            <Trash2 className="h-3.5 w-3.5" />
          </Button>
        )}
      </div>
      {expanded && (
        <Textarea
          aria-label={`Constraints JSON for ${name}`}
          placeholder='{ "arg_prefix": { "path": "/repos/acme/" } }'
          value={r.constraintsText}
          onChange={(e) => onConstraints(r.key, e.target.value)}
        />
      )}
    </li>
  );
});
