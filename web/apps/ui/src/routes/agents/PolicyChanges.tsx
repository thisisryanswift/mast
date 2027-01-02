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

const describe = (r: RuleRef) => {
  const mode = r.effect === "ask" && r.approval_mode && r.approval_mode !== "any" ? ` (${r.approval_mode})` : "";
  return `${printable(r.capability)} = ${r.effect}${mode}${r.conditional ? " (for some arguments)" : ""}`;
};

type Compared = PolicyPreviewResponse["tools"][number];

function describeChange({ name, before, after }: Compared): string {
  const from = before?.effect ?? "no Grant";
  // Only the conditions moved, so there is no outcome to contrast.
  return `${printable(name)}: ${from === after.effect ? "different arguments" : `${from} → ${after.effect}`}`;
}

/** What a draft would permit that the saved policy does not, as evaluated by the server. */
export function PolicyChanges({ preview }: { preview: PolicyPreviewResponse }) {
  const names = preview.newly_allowed.map(printable);
  const possible = preview.possibly_newly_allowed.map(printable);
  const added = preview.rules.filter((r) => r.loosens && r.change === "added");
  const removed = preview.rules.filter((r) => r.loosens && r.change === "removed");
  const kept = preview.rules.filter((r) => r.pattern && r.change === "kept");
  const allowed = new Set([...preview.newly_allowed, ...preview.possibly_newly_allowed]);
  const allLooser = preview.tools.filter((t) => t.change === "looser" || t.change === "changed");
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
      {possible.length > 0 && (
        <>
          <p>
            Several rules with constraints interact here, so MAST cannot rule out that the Agent could call{" "}
            {possible.length === 1 ? "this tool" : `these ${possible.length} tools`} without approval in more cases than
            now:
          </p>
          <NameList label="Possibly newly allowed" items={possible} />
        </>
      )}
      {looser.length > 0 && (
        <>
          <p>{looser.length === 1 ? "This tool gets" : `These ${looser.length} tools get`} more access than now:</p>
          <NameList
            label="Looser tools"
            items={looser.map(describeChange)}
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
      {kept.length > 0 && (
        <Alert tone="warning" title="Patterns that stay in force">
          Allow beats Ask, however specific a rule is.
          {kept.map(describe).map((pattern) => (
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
