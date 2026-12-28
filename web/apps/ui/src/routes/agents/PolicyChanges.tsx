import { Alert } from "@/components/ui/alert";
import { printable } from "@/lib/policy";
import type { PolicyPreviewResponse, RuleRef } from "@/lib/types";

const SHOWN = 100;

function NameList({ label, items }: { label: string; items: string[] }) {
  return (
    <ul aria-label={label} className="max-h-48 overflow-y-auto rounded-sm border border-border p-2 text-xs">
      {items.slice(0, SHOWN).map((item) => (
        <li key={item}>
          <code className="break-all font-mono">{item}</code>
        </li>
      ))}
      {items.length > SHOWN && <li className="text-muted">and {items.length - SHOWN} more</li>}
    </ul>
  );
}

const describe = (r: RuleRef) => `${printable(r.capability)} = ${r.effect}${r.conditional ? " (for some arguments)" : ""}`;

/** What a draft would permit that the saved policy does not, as evaluated by the server. */
export function PolicyChanges({ preview }: { preview: PolicyPreviewResponse }) {
  const names = preview.newly_allowed.map(printable);
  const added = preview.rules.filter((r) => r.loosens && r.added);
  const removed = preview.rules.filter((r) => r.loosens && !r.added);
  const allowed = new Set(preview.newly_allowed);
  const allLooser = preview.tools.filter((t) => t.change === "looser");
  const looser = allLooser.filter((t) => !allowed.has(t.name));
  // The rules naming exactly those tools would only repeat them.
  const listed = new Set(allLooser.map((t) => t.capability));
  const patterns = added.filter((r) => !listed.has(r.capability));
  return (
    <>
      {names.length > 0 && (
        <>
          <p>
            The Agent could call {names.length === 1 ? "this tool" : `these ${names.length} tools`} without approval, and
            cannot now:
          </p>
          <NameList label="Newly allowed" items={names} />
        </>
      )}
      {looser.length > 0 && (
        <>
          <p>{looser.length === 1 ? "This tool gets" : `These ${looser.length} tools get`} more access than now:</p>
          <NameList
            label="Looser tools"
            items={looser.map((t) => `${printable(t.name)}: ${t.before?.effect ?? "no Grant"} → ${t.after.effect}`)}
          />
        </>
      )}
      {patterns.length > 0 && (
        <>
          <p>New rules that permit more, including anything matching the upstream adds later:</p>
          <NameList label="Looser rules" items={patterns.map(describe)} />
        </>
      )}
      {removed.length > 0 && (
        <>
          <p>Protections that go away:</p>
          <NameList label="Removed protections" items={removed.map(describe)} />
        </>
      )}
      {preview.fallback_after === "ask" && preview.fallback_before !== "ask" && (
        <p>Tools without a rule could be requested instead of being denied.</p>
      )}
      {preview.retained_patterns.length > 0 && (
        <Alert tone="warning" title="Patterns that stay in force">
          Allow beats Ask, however specific a rule is.
          {preview.retained_patterns.map(describe).map((pattern) => (
            <code key={pattern} className="block break-words font-mono">
              {pattern}
            </code>
          ))}
        </Alert>
      )}
      {preview.catalog !== "ready" && preview.tools.length === 0 && (
        <p className="text-muted">There is no tool list to compare, so only the rules themselves were checked.</p>
      )}
    </>
  );
}
