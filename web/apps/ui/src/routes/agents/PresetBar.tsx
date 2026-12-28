import { useState } from "react";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  effectCounts,
  fillUncovered,
  infoOf,
  isGlob,
  isUncovered,
  lostRules,
  printable,
  replaceWithPreset,
  rowsSignature,
  type RuleChange,
  type RuleRow,
  type ToolInfo,
} from "@/lib/policy";
import type { GrantPreset, ServiceDto, ServicePresetsResponse } from "@/lib/types";

export const PRESETS: { key: GrantPreset; label: string; about: string }[] = [
  { key: "read_only", label: "Read-Only", about: "Allow reads. Deny everything else." },
  { key: "read_ask", label: "Read + Ask-to-Act", about: "Allow reads, ask before writes, deny destructive tools." },
  { key: "ask_all", label: "Ask Everything", about: "Ask before every call." },
];

type Staged = { rows: RuleRow[]; replaced: boolean };
type Review = Staged & { lost: RuleChange[]; allowGlobs: string[] };

/** Stages a Grant Preset into the draft. Nothing is saved until the User saves the policy. */
export function PresetBar({
  service,
  presets,
  error,
  info,
  rows,
  savedRows,
  unknownAsks,
  onStage,
}: {
  service: ServiceDto;
  presets: ServicePresetsResponse | undefined;
  error?: string | null;
  info: ToolInfo;
  rows: RuleRow[];
  savedRows: RuleRow[];
  unknownAsks: boolean;
  onStage: (staged: Staged, summary: string) => void;
}) {
  const [selected, setSelected] = useState<GrantPreset | null>(null);
  const [review, setReview] = useState<Review | null>(null);
  const isHttp = service.service_kind === "http_upstream";
  if (!isHttp && service.service_kind !== "mcp_remote") return null;

  const noCatalog = !isHttp && !!presets && presets.tools.length === 0;
  const preset = PRESETS.find((p) => p.key === selected);
  const filled = selected ? fillUncovered(rows, info, selected) : rows;
  const fillCount = filled.filter((r, i) => r !== rows[i]).length;
  // Coverage describes the saved globs. With other globs in the draft it would be a guess.
  const globsEdited = rowsSignature(rows, "custom") !== rowsSignature(savedRows, "custom");

  const stage = (staged: Staged) => {
    const c = effectCounts(staged.rows.filter((r) => isHttp || r.kind === "tool"));
    const tools = staged.rows.map((r) => infoOf(info, r));
    const guessed = staged.rows.filter((r, i) => r.effect === "deny" && tools[i]?.source === "heuristic").length;
    const flagged = tools.filter((t) => t?.flags.length).length;
    const uncovered = staged.rows.filter((r, i) => isUncovered(r, tools[i])).length;
    const notes = [
      guessed && `${guessed} denied by name only`,
      flagged && `${flagged} flagged`,
      uncovered && `${uncovered} without a rule`,
    ].filter(Boolean);
    onStage(
      staged,
      `${preset!.label} staged: ${c.allow} allow, ${c.ask} ask, ${c.deny} deny${notes.length ? ` (${notes.join(", ")})` : ""}. Review the rules below, then save.`,
    );
    setReview(null);
  };

  const replace = () => {
    if (!presets || !selected) return;
    const next = replaceWithPreset(rows, presets, selected);
    const lost = lostRules(rows, next);
    const allowGlobs = next
      .filter((r) => r.kind === "custom" && r.effect === "allow" && isGlob(r.pattern) && rows.some((x) => x.key === r.key))
      .map((r) => r.pattern);
    if (lost.length || allowGlobs.length) setReview({ rows: next, replaced: true, lost, allowGlobs });
    else stage({ rows: next, replaced: true });
  };

  return (
    <section aria-label="Grant Presets" className="flex flex-col gap-3 rounded-sm border border-border p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-[13px] font-medium text-fg/85">Grant Preset</span>
        {PRESETS.map((p) => {
          const unsupported = isHttp && p.key !== "read_only";
          return (
            <Button
              key={p.key}
              size="sm"
              variant={selected === p.key ? "primary" : "secondary"}
              aria-pressed={selected === p.key}
              disabled={!presets || unsupported || noCatalog}
              title={
                unsupported ? "HTTP Services do not support approvals yet" : noCatalog ? "Sync tools first" : p.about
              }
              onClick={() => setSelected(p.key)}
            >
              {p.label}
            </Button>
          );
        })}
        {noCatalog && <span className="text-xs text-muted">Sync tools first: this Service has no cached tools.</span>}
        {isHttp && <span className="text-xs text-muted">HTTP Services do not support approvals yet.</span>}
      </div>
      {error && <p role="status" className="text-xs text-muted">Presets are unavailable: {error}</p>}
      {!isHttp && presets && !noCatalog && !presets.has_annotations && (
        <Alert title="No MCP annotations cached">
          Tools are classified by name alone. Click Sync Tools on the Service to refresh.
        </Alert>
      )}
      {preset && presets && (
        <div className="flex flex-wrap items-center gap-2">
          <p className="mr-auto text-xs text-muted">
            {preset.about} {!isHttp && "Prompts and resources are not covered: add prompt: or resource: rules for those."}
          </p>
          {!isHttp && (
            <Button
              size="sm"
              disabled={!fillCount || globsEdited}
              title={
                globsEdited
                  ? "Save your custom rule changes first, so MAST can tell which tools they cover"
                  : "Adds rules only for tools no saved rule matches"
              }
              onClick={() => stage({ rows: filled, replaced: false })}
            >
              Apply preset to uncovered tools ({fillCount})
            </Button>
          )}
          <Button size="sm" onClick={replace}>
            {isHttp ? "Apply preset" : "Replace discovered tool rules with preset"}
          </Button>
          {globsEdited && !isHttp && (
            <p className="w-full text-xs text-muted">Save your custom rule changes before filling uncovered tools.</p>
          )}
          {unknownAsks && !isHttp && (
            <p className="w-full text-xs text-muted">
              Filling keeps the unknown tool action at <b>ask</b>; replacing sets it to <b>deny</b>.
            </p>
          )}
        </div>
      )}
      <ConfirmDialog
        open={!!review}
        title={`Replace rules with ${preset?.label ?? "preset"}?`}
        confirmLabel="Replace in draft"
        onClose={() => setReview(null)}
        onConfirm={async () => stage(review!)}
      >
        {!!review?.lost.length && (
          <>
            <p>{review.lost.length} existing rules change or go away:</p>
            <ul aria-label="Changed rules" className="max-h-60 overflow-y-auto rounded-sm border border-border p-2 text-xs">
              {review.lost.map((c) => (
                <li key={`${c.label} ${c.before}`}>
                  <code className="break-all font-mono">{printable(c.label)}</code>: {c.before} → {c.after ?? "removed"}
                </li>
              ))}
            </ul>
          </>
        )}
        {!!review?.allowGlobs.length && (
          <Alert tone="warning" title="Custom Allow rules stay in force">
            Allow beats Ask, so these keep allowing every tool they match, now and later:{" "}
            <code className="break-all font-mono">{review.allowGlobs.join(", ")}</code>
          </Alert>
        )}
        <p className="text-muted">Your other custom rules are kept. Nothing is saved until you save the policy.</p>
      </ConfirmDialog>
    </section>
  );
}
