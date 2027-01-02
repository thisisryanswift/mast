import { useId, useRef, useState } from "react";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import {
  effectCounts,
  fillUncovered,
  infoOf,
  isUncovered,
  lostRules,
  printable,
  replaceWithPreset,
  type RuleChange,
  type RuleRow,
  type ToolInfo,
  type ToolView,
} from "@/lib/policy";
import type {
  DestructiveMode,
  GrantPreset,
  PolicyPreviewResponse,
  ServiceDto,
  ServicePresetsResponse,
} from "@/lib/types";
import { PolicyChanges } from "./PolicyChanges";

type PresetDef = {
  key: GrantPreset;
  label: string;
  about: string;
  supportsDestructive?: boolean;
};

const GENERAL_PRESETS: PresetDef[] = [
  { key: "read_only", label: "Read-Only", about: "Allow reads. Deny everything else." },
  {
    key: "read_ask",
    label: "Read + Ask-to-Act",
    about: "Allow reads, ask before writes, deny destructive tools by default.",
    supportsDestructive: true,
  },
  { key: "ask_all", label: "Ask Everything", about: "Ask before every call." },
];

const CURATED_PRESETS: PresetDef[] = [
  {
    key: "github",
    label: "GitHub",
    about:
      "Allow repository, issue, pull request, and workflow reads; ask before writes and reviews; deny deletes and repository settings changes by default.",
    supportsDestructive: true,
  },
  {
    key: "slack",
    label: "Slack",
    about:
      "Allow channel, thread, and search reads; ask before messages, reactions, pins, canvases, lists, and todos; deny deletes and channel archival by default.",
    supportsDestructive: true,
  },
  {
    key: "google_workspace",
    label: "Google Workspace",
    about:
      "Allow mail, calendar, file, and document reads; ask before drafts, edits, events, and sends; deny deletes and sharing changes by default.",
    supportsDestructive: true,
  },
  {
    key: "todoist",
    label: "Todoist",
    about:
      "Allow task, project, and comment reads; ask before creating, updating, completing, or rescheduling tasks and comments; deny deletes by default.",
    supportsDestructive: true,
  },
];

const PRESETS: PresetDef[] = [...GENERAL_PRESETS, ...CURATED_PRESETS];

type Preset = PresetDef;
type Staged = { rows: RuleRow[]; replaced: boolean };
/** Everything the confirmation shows and applies, fixed when the check was requested. */
type Review = Staged & { preset: Preset; lost: RuleChange[]; preview: PolicyPreviewResponse };

/** Stages a Grant Preset into the draft. Nothing is saved until the User saves the policy. */
export function PresetBar({
  service,
  presets,
  unavailable,
  destructiveMode = "deny",
  destructiveLoading = false,
  onDestructiveModeChange,
  info,
  rows,
  access,
  unknownAsks,
  draftSignature,
  evaluate,
  onStage,
}: {
  service: ServiceDto;
  presets: ServicePresetsResponse | undefined;
  /** Why presets cannot be applied now, if they cannot. */
  unavailable?: string | null;
  destructiveMode?: DestructiveMode;
  destructiveLoading?: boolean;
  onDestructiveModeChange?: (mode: DestructiveMode) => void;
  info: ToolInfo;
  rows: RuleRow[];
  /** What the current draft does, or `null` until the server has evaluated it. */
  access: ReadonlyMap<string, ToolView> | null;
  unknownAsks: boolean;
  /** Identifies the draft that `rows` belongs to. */
  draftSignature: string;
  /** Evaluates rows under the preset's `deny` fallback. */
  evaluate: ((rows: RuleRow[]) => Promise<PolicyPreviewResponse>) | undefined;
  onStage: (staged: Staged, summary: string) => void;
}) {
  const destructiveId = useId();
  const [selected, setSelected] = useState<GrantPreset | null>(null);
  const [review, setReview] = useState<Review | null>(null);
  const [checking, setChecking] = useState(false);
  // What a check depends on. If any of it changes meanwhile, the answer is about something else.
  const context = `${selected} ${destructiveMode} ${presets?.service_revision} ${draftSignature}`;
  const currentContext = useRef(context);
  currentContext.current = context;
  const [error, setError] = useState<string | null>(null);
  const isHttp = service.service_kind === "http_upstream";
  if (!isHttp && service.service_kind !== "mcp_remote") return null;

  const usable = presets && !unavailable ? presets : undefined;
  const noCatalog = presets?.service_kind === "mcp_remote" && presets.tools.length === 0;
  const preset = PRESETS.find((p) => p.key === selected);
  const filled = selected && access && !destructiveLoading ? fillUncovered(rows, info, access, selected) : rows;
  const fillCount = filled.filter((r, i) => r !== rows[i]).length;

  const stage = (staged: Staged, by: Preset) => {
    const c = effectCounts(staged.rows.filter((r) => isHttp || r.kind === "tool"));
    const tools = staged.rows.map((r) => infoOf(info, r));
    const guessed = staged.rows.filter((r, i) => r.effect === "deny" && tools[i]?.source === "heuristic").length;
    const flagged = new Set(tools.filter((t) => t?.flags.length)).size;
    const uncovered = staged.replaced
      ? 0
      : staged.rows.filter((r) => !r.effect && isUncovered(access?.get(r.pattern))).length;
    const notes = [
      guessed && `${guessed} denied by name only`,
      flagged && `${flagged} flagged`,
      uncovered && `${uncovered} without a rule`,
    ].filter(Boolean);
    onStage(
      staged,
      `${by.label} staged: ${c.allow} allow, ${c.ask} ask, ${c.deny} deny${notes.length ? ` (${notes.join(", ")})` : ""}. Review the rules below, then save.`,
    );
    setReview(null);
  };

  const replace = async () => {
    if (!usable || !preset || destructiveLoading) return;
    const next = { rows: replaceWithPreset(rows, usable, preset.key), replaced: true };
    // Nothing to lose or to clash with. Saving still asks before allowing anything.
    if (!rows.some((r) => r.effect)) return stage(next, preset);
    if (!evaluate) return;
    setChecking(true);
    setError(null);
    try {
      const preview = await evaluate(next.rows);
      if (currentContext.current !== context) {
        setError(`The draft or preset changed while ${preset.label} was being checked. Nothing was replaced.`);
        return;
      }
      setReview({ ...next, preset, lost: lostRules(rows, next.rows), preview });
    } catch (e) {
      setError(e instanceof Error ? e.message : "The preset could not be checked");
    } finally {
      setChecking(false);
    }
  };

  const supportedSet = usable ? new Set<GrantPreset>(usable.supported_presets) : null;
  const isSupported = (key: GrantPreset) => (isHttp ? key === "read_only" : !supportedSet || supportedSet.has(key));
  const visibleGeneral = GENERAL_PRESETS.filter((p) => isSupported(p.key));
  const visibleCurated = isHttp ? [] : CURATED_PRESETS.filter((p) => isSupported(p.key));

  return (
    <section aria-label="Grant Presets" className="flex flex-col gap-2.5">
      {noCatalog ? (
        <p className="text-xs text-muted">
          No tools synced on this Service yet — sync tools on the Service to enable presets.
        </p>
      ) : (
        <div className="flex flex-col gap-2">
          <div className="flex flex-wrap items-center gap-2">
            {visibleGeneral.map((p) => (
              <Button
                key={p.key}
                size="sm"
                variant={selected === p.key ? "primary" : "secondary"}
                className="min-h-11 sm:min-h-0"
                aria-pressed={selected === p.key}
                disabled={!usable}
                title={p.about}
                onClick={() => setSelected(p.key)}
              >
                {p.label}
              </Button>
            ))}
            {isHttp && <span className="text-xs text-muted">HTTP Services support Read-Only (no approvals yet).</span>}
          </div>
          {visibleCurated.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-muted">Service presets:</span>
              {visibleCurated.map((p) => (
                <Button
                  key={p.key}
                  size="sm"
                  variant={selected === p.key ? "primary" : "secondary"}
                  className="min-h-11 sm:min-h-0"
                  aria-pressed={selected === p.key}
                  disabled={!usable}
                  title={p.about}
                  onClick={() => setSelected(p.key)}
                >
                  {p.label}
                </Button>
              ))}
            </div>
          )}
        </div>
      )}
      {unavailable && (
        <p role="status" className="text-xs text-muted">
          Presets are unavailable: {unavailable}
        </p>
      )}
      {usable?.service_kind === "mcp_remote" && !noCatalog && !usable.has_annotations && (
        <Alert title="No MCP annotations cached">
          Tools are classified by name alone. Click Sync Tools on the Service to refresh.
        </Alert>
      )}
      {preset && usable && !noCatalog && (
        <div className="flex flex-col gap-2.5 rounded-sm border border-border/75 bg-bg/50 px-3 py-2.5">
          <p className="text-xs text-muted">
            {isHttp ? (
              <>
                Replaces every rule with <code className="font-mono">GET /**</code> and{" "}
                <code className="font-mono">HEAD /**</code> = allow, and denies all other requests.
              </>
            ) : (
              <>{preset.about} Prompts and resources are not covered: add prompt: or resource: rules for those.</>
            )}
          </p>
          {!isHttp && preset.supportsDestructive && onDestructiveModeChange && (
            <div className="flex flex-wrap items-center gap-2">
              <label htmlFor={destructiveId} className="text-xs font-medium text-muted">
                Destructive tools
              </label>
              <div className="w-full sm:w-56">
                <Select
                  id={destructiveId}
                  className="h-11 text-[13px] sm:h-8"
                  value={destructiveMode}
                  onChange={(e) => onDestructiveModeChange(e.target.value as DestructiveMode)}
                >
                  <option value="deny">deny (fail-closed default)</option>
                  <option value="ask">ask (require approval)</option>
                </Select>
              </div>
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2">
            {!isHttp && (
              <Button
                size="sm"
                className="min-h-11 sm:min-h-0"
                disabled={!fillCount || destructiveLoading}
                title={access ? "Adds rules only for tools no rule matches" : "Checking which tools your rules cover"}
                onClick={() => stage({ rows: filled, replaced: false }, preset)}
              >
                Apply preset to uncovered tools ({access && !destructiveLoading ? fillCount : "…"})
              </Button>
            )}
            <Button
              size="sm"
              className="min-h-11 sm:min-h-0"
              loading={checking || destructiveLoading}
              onClick={replace}
            >
              {isHttp ? "Replace all rules with Read-Only" : "Replace discovered tool rules with preset"}
            </Button>
          </div>
          {unknownAsks && !isHttp && (
            <p className="w-full text-xs text-muted">
              Filling keeps the unknown tool action at <b>ask</b>; replacing sets it to <b>deny</b>.
            </p>
          )}
        </div>
      )}
      {error && <Alert tone="danger">{error}</Alert>}
      <ConfirmDialog
        open={!!review}
        title={`Replace rules with ${review?.preset.label}?`}
        confirmLabel="Replace in draft"
        onClose={() => setReview(null)}
        onConfirm={async () => stage(review!, review!.preset)}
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
        {review && <PolicyChanges preview={review.preview} />}
        <p className="text-muted">
          {!isHttp && "Your custom rules are kept. "}Nothing is saved until you save the Grant.
        </p>
      </ConfirmDialog>
    </section>
  );
}
