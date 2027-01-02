import { useCallback, useEffect, useId, useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Plus, Save, Undo2 } from "lucide-react";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Button } from "@/components/ui/button";
import { Input, Field } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Alert } from "@/components/ui/alert";
import { LEDGER_ROW_TOP } from "../services/serviceMeta";
import {
  EFFECTS,
  FLAG_ORDER,
  NO_FILTER,
  addCustomRow,
  asNewRules,
  buildRuleRows,
  countTools,
  currentAccess,
  denyRemaining,
  effectCounts,
  evaluationOf,
  filterRows,
  infoOf,
  isBulkEditable,
  isUncovered,
  needsReview,
  printable,
  removeRow,
  rowsSignature,
  rowsToRuleInputs,
  setApprovalMode,
  setConstraints,
  setEffects,
  toggleEffect,
  toolInfo,
  type Evaluation,
  type RuleFilter,
  type RuleRow,
  type ToolView,
} from "@/lib/policy";
import type {
  ApprovalMode,
  DestructiveMode,
  GrantDto,
  NewPolicyRuleInput,
  PolicyEffect,
  PolicyPreviewResponse,
  PolicyRuleInput,
  ServiceDto,
  ServicePresetsResponse,
  UnknownToolAction,
} from "@/lib/types";
import { PolicyChanges } from "./PolicyChanges";
import { PresetBar } from "./PresetBar";
import { FLAGS, RuleRowItem } from "./RuleRowItem";

type GrantSettings = {
  unknown_tool_action: UnknownToolAction;
  max_pending_approvals: number;
  deny_cooldown_seconds: number;
};

/**
 * Everything to save. What it does, to which Grant, and what it was based on are fixed when
 * the editor opens, so a Grant that appears or disappears meanwhile cannot redirect it.
 */
export type PolicyDraft = {
  expected_service_revision: string;
  /** Identifies the draft, to recognize it again when the save completes. */
  signature: string;
} & (
  | { operation: "create"; settings: GrantSettings; rules: NewPolicyRuleInput[] }
  | {
      operation: "update";
      grant_id: string;
      expected_grant_revision: string;
      /** Only the edited ones. */
      settings: Partial<GrantSettings>;
      rules: PolicyRuleInput[];
    }
);

/** Evaluates a draft for a Grant, or for a new one, with the server's policy engine. */
export type EvaluateDraft = (
  grantId: string | null,
  unknown: UnknownToolAction,
  rules: PolicyRuleInput[],
) => Promise<PolicyPreviewResponse>;

function initialSettings(grant: GrantDto | null): GrantSettings {
  return {
    unknown_tool_action: grant?.unknown_tool_action ?? "deny",
    max_pending_approvals: grant?.max_pending_approvals ?? 3,
    deny_cooldown_seconds: grant?.deny_cooldown_seconds ?? 300,
  };
}

function parseIntInRange(raw: string, min: number, max?: number): number | null {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const n = Number(trimmed);
  if (!Number.isSafeInteger(n) || n < min) return null;
  if (max !== undefined && n > max) return null;
  return n;
}

const PILLS: { key: RuleFilter["show"]; label: string }[] = [
  { key: "all", label: "All" },
  { key: "uncovered", label: "Uncovered" },
  { key: "destructive", label: "Destructive" },
  { key: "flagged", label: "Flagged" },
];

/** A new Grant permits nothing yet, so only unattended access needs a second look there. */
function needsConfirmation(preview: PolicyPreviewResponse, isNew: boolean): boolean {
  return isNew
    ? preview.newly_allowed.length > 0 ||
        preview.possibly_newly_allowed.length > 0 ||
        preview.rules.some((r) => r.loosens && r.effect === "allow")
    : preview.loosens;
}

const EVALUATE_AFTER_MS = 150;

/**
 * 3-state Policy Rule editor for one Grant (or a new Grant when `grant` is null).
 * Rows without an explicit effect inherit `unknown_tool_action` (fail-closed default).
 *
 * The draft starts from the props at mount and ignores later ones, so a background refresh
 * cannot discard it. Change `key` to start over.
 *
 * Which rule wins for a tool is only ever taken from the server's evaluation of the draft.
 * Until there is one, the editor makes no claim about it.
 */
export function PolicyEditor({
  service,
  grant,
  presets,
  presetsUnavailable,
  destructiveMode = "deny",
  destructiveLoading = false,
  onDestructiveModeChange,
  evaluate,
  onSave,
  onCancel,
  onStale,
  onDraftChange,
  saving,
}: {
  service: ServiceDto;
  grant: GrantDto | null;
  /** Classification of the Service's tools. Absent while loading or if it is out of date. */
  presets?: ServicePresetsResponse;
  /** Why presets cannot be applied now, if they cannot. */
  presetsUnavailable?: string | null;
  /** How `read_ask` and curated Service presets treat destructive tools (`"deny"` default). */
  destructiveMode?: DestructiveMode;
  destructiveLoading?: boolean;
  onDestructiveModeChange?: (mode: DestructiveMode) => void;
  evaluate: EvaluateDraft;
  onSave: (draft: PolicyDraft) => Promise<void> | void;
  /** Optional cancel button in the sticky footer when editing inline. */
  onCancel?: () => void;
  /** The Grant or Service is no longer what the draft was based on. */
  onStale?: () => void;
  onDraftChange?: (draft: { dirty: boolean; signature: string }) => void;
  saving?: boolean;
}) {
  const unknownId = useId();
  const [base] = useState({ grant, serviceRevision: service.service_revision });
  const baseId = base.grant?.id ?? null;
  /** The Grant was created, deleted or replaced by another since the editor opened. */
  const displaced = (grant?.id ?? null) !== baseId;
  const readOnly = base.grant?.manageable === false;
  const [savedRows] = useState<RuleRow[]>(() => buildRuleRows(service.discovered_tools, grant?.rules ?? []));
  const [rows, setRows] = useState(savedRows);
  const [settings, setSettings] = useState<GrantSettings>(() => initialSettings(grant));
  const [limitInputs, setLimitInputs] = useState(() => {
    const s = initialSettings(grant);
    return {
      max_pending_approvals: String(s.max_pending_approvals),
      deny_cooldown_seconds: String(s.deny_cooldown_seconds),
    };
  });
  const [limitsOpen, setLimitsOpen] = useState(false);
  const [custom, setCustom] = useState("");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<RuleFilter>(NO_FILTER);
  // Decided when the filter changes, not on every edit, so a row never vanishes mid-review.
  const [shownKeys, setShownKeys] = useState<string[] | null>(null);
  const [staged, setStaged] = useState<string | null>(null);
  const [undo, setUndo] = useState<{ rows: RuleRow[]; settings: GrantSettings } | null>(null);
  const [confirmAllow, setConfirmAllow] = useState<RuleRow[] | null>(null);
  const [checking, setChecking] = useState(false);
  const [confirmSave, setConfirmSave] = useState<{ draft: PolicyDraft; preview: PolicyPreviewResponse } | null>(null);
  const [evaluation, setEvaluation] = useState<(Evaluation & { signature: string }) | null>(null);
  const [evaluationError, setEvaluationError] = useState<string | null>(null);

  const info = useMemo(() => toolInfo(presets), [presets]);
  const isHttp = service.service_kind === "http_upstream";
  const isMcp = service.service_kind === "mcp_remote";
  const hasDiscoveredTools = useMemo(() => service.discovered_tools.some((t) => t.callable), [service.discovered_tools]);
  const hasPresetsRow = isHttp || isMcp;
  const unknown = settings.unknown_tool_action;
  const counts = effectCounts(rows);
  const asksOverHttp = isHttp && (counts.ask > 0 || unknown === "ask");
  const excluded = useMemo(
    () => service.discovered_tools.filter((t) => !t.callable).map((t) => printable(t.name)),
    [service.discovered_tools],
  );

  const maxPendingParsed = parseIntInRange(limitInputs.max_pending_approvals, 1, 100);
  const denyCooldownParsed = parseIntInRange(limitInputs.deny_cooldown_seconds, 0);
  const maxPendingError = maxPendingParsed === null ? "Enter a whole number from 1 to 100." : null;
  const denyCooldownError = denyCooldownParsed === null ? "Enter a whole number 0 or higher." : null;

  const ruleSignature = useMemo(() => rowsSignature(rows), [rows]);
  const savedSignature = useMemo(() => rowsSignature(savedRows), [savedRows]);
  const signature = `${JSON.stringify(settings)} ${JSON.stringify(limitInputs)} ${ruleSignature}`;
  const initialBase = initialSettings(base.grant);
  const initialLimitInputs = {
    max_pending_approvals: String(initialBase.max_pending_approvals),
    deny_cooldown_seconds: String(initialBase.deny_cooldown_seconds),
  };
  const dirty = signature !== `${JSON.stringify(initialBase)} ${JSON.stringify(initialLimitInputs)} ${savedSignature}`;
  useEffect(() => onDraftChange?.({ dirty, signature }), [dirty, signature, onDraftChange]);

  // Evaluate the draft once it settles. A result that a newer edit overtook is dropped.
  const draftKey = `${unknown} ${ruleSignature}`;
  useEffect(() => {
    if (readOnly) return;
    let current = true;
    const timer = setTimeout(async () => {
      try {
        const result = await evaluate(baseId, unknown, rowsToRuleInputs(rows));
        if (!current) return;
        setEvaluation((old) => ({ ...evaluationOf(rows, unknown, result, old), signature: draftKey }));
        setEvaluationError(null);
      } catch (e) {
        if (current) setEvaluationError(e instanceof Error ? e.message : "The draft could not be checked");
      }
    }, EVALUATE_AFTER_MS);
    return () => {
      current = false;
      clearTimeout(timer);
    };
    // `draftKey` stands for `rows` and `unknown`.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [draftKey, evaluate, baseId, readOnly]);
  const evaluated = evaluation?.signature === draftKey;
  // Per tool, so an edit to one row does not blank what is still known about the others.
  const access = useMemo(() => currentAccess(rows, unknown, evaluation), [rows, unknown, evaluation]);

  const changeFilter = (change: Partial<RuleFilter>) => {
    const next = { ...filter, ...change };
    setFilter(next);
    setShownKeys(filterRows(rows, info, access, next));
  };

  const byKey = new Map(rows.map((r) => [r.key, r]));
  const shown = shownKeys ? shownKeys.flatMap((k) => byKey.get(k) ?? []) : rows;
  const hasCustomRows = shown.some((r) => r.kind === "custom");
  const bulk = shown.filter((r) => isBulkEditable(r) && infoOf(info, r)?.supported);
  const uncovered = evaluated ? rows.filter((r) => r.kind === "tool" && isUncovered(access.get(r.pattern))).length : null;
  const denied = evaluated ? denyRemaining(rows, info, access) : rows;
  const deniable = denied.some((r, i) => r !== rows[i]);
  const flagCounts = useMemo(
    () => FLAG_ORDER.map((f) => ({ flag: f, count: countTools(rows, info, (t) => t.flags.includes(f)) })),
    [rows, info],
  );
  const pillCounts: Record<RuleFilter["show"], number | null> = {
    all: rows.length,
    uncovered,
    destructive: presets ? countTools(rows, info, (t) => t.category === "destructive") : null,
    flagged: presets ? countTools(rows, info, (t) => t.flags.length > 0) : null,
  };
  const riskyAllows = countTools(
    rows.filter((r) => r.effect === "allow"),
    info,
    needsReview,
  );
  const hiddenChanges = useMemo(() => {
    if (!shownKeys) return 0;
    const visible = new Set(shownKeys);
    const before = new Map(savedRows.map((r) => [r.key, rowsSignature([r])]));
    return rows.filter((r) => !visible.has(r.key) && rowsSignature([r]) !== (before.get(r.key) ?? "[]")).length;
  }, [rows, savedRows, shownKeys]);

  /** A bulk change the User can take back. */
  const change = (next: RuleRow[], nextSettings = settings) => {
    setUndo({ rows, settings });
    setRows(next);
    setSettings(nextSettings);
  };
  const setBulk = (effect: PolicyEffect | null) => {
    setStaged(null);
    change(setEffects(rows, new Set(bulk.map((r) => r.key)), effect));
  };
  const requestBulk = (effect: PolicyEffect | null) => {
    const risky = effect === "allow" ? bulk.filter((r) => needsReview(infoOf(info, r))) : [];
    if (risky.length) setConfirmAllow(risky);
    else setBulk(effect);
  };

  const onToggle = useCallback((key: string, e: PolicyEffect) => {
    setUndo(null);
    setRows((rs) => toggleEffect(rs, key, e));
  }, []);
  const onApprovalMode = useCallback((key: string, mode: ApprovalMode) => {
    setUndo(null);
    setRows((rs) => setApprovalMode(rs, key, mode));
  }, []);
  const onExpand = useCallback((key: string) => setExpanded((x) => (x === key ? null : key)), []);
  const onConstraints = useCallback((key: string, text: string) => {
    setUndo(null);
    setRows((rs) => setConstraints(rs, key, text));
  }, []);
  const onRemove = useCallback((key: string) => {
    setUndo(null);
    setRows((rs) => removeRow(rs, key));
  }, []);

  /** The submission, exactly as it was drafted against `base`. */
  const draftOf = (rules: PolicyRuleInput[]): PolicyDraft => {
    const common = { expected_service_revision: base.serviceRevision, signature };
    if (!base.grant) return { ...common, operation: "create", settings, rules: asNewRules(rules) };
    // Sending only edited settings leaves a concurrent change to the others alone.
    const before = initialSettings(base.grant);
    const edited = Object.fromEntries(
      Object.entries(settings).filter(([k, v]) => v !== before[k as keyof GrantSettings]),
    ) as Partial<GrantSettings>;
    return {
      ...common,
      operation: "update",
      grant_id: base.grant.id,
      expected_grant_revision: base.grant.grant_revision,
      settings: edited,
      rules,
    };
  };

  const save = async () => {
    setError(null);
    if (maxPendingError || denyCooldownError) {
      setLimitsOpen(true);
      setError(maxPendingError ?? denyCooldownError);
      return;
    }
    // It would create a Grant that exists, or replace one the User has not seen.
    if (displaced) return onStale?.();
    setChecking(true);
    try {
      const draft = draftOf(rowsToRuleInputs(rows));
      const preview = await evaluate(baseId, unknown, draft.rules);
      const sameGrant = preview.grant_revision === (base.grant?.grant_revision ?? null);
      if (!sameGrant || preview.service_revision !== base.serviceRevision) {
        // The preview compares with something other than what is on screen.
        onStale?.();
      } else if (needsConfirmation(preview, !base.grant)) {
        setConfirmSave({ draft, preview });
      } else {
        await onSave(draft);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : "Invalid rules");
    } finally {
      setChecking(false);
    }
  };

  return (
    <fieldset disabled={saving || readOnly} className="flex min-w-0 flex-1 flex-col gap-5">
      {readOnly && (
        <Alert title="Read-only">
          A Vault owner or editor made this Grant, so only they can change it.
        </Alert>
      )}
      {base.grant && base.grant.status !== "active" && (
        <Alert tone="warning" title={`This Grant is ${base.grant.status}`}>
          The Agent has no access. Everything below describes what would apply if the Grant were active.
        </Alert>
      )}

      {/* Editorial hairline settings ledger (matches Services, Vaults, Bundles, and Agents) */}
      <dl className="divide-y divide-border/70 border-y border-border/70 text-sm">
        <div className={LEDGER_ROW_TOP}>
          <dt className="text-xs font-medium text-muted sm:pt-2">
            <label htmlFor={unknownId}>Unknown tool action</label>
          </dt>
          <dd className="flex min-w-0 flex-col gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <div className="w-full sm:w-56">
                <Select
                  id={unknownId}
                  value={settings.unknown_tool_action}
                  onChange={(e) => setSettings((s) => ({ ...s, unknown_tool_action: e.target.value as UnknownToolAction }))}
                >
                  <option value="deny">deny (fail-closed)</option>
                  <option value="ask">ask (JIT approval)</option>
                </Select>
              </div>
              <Button
                size="sm"
                variant="ghost"
                className="min-h-11 sm:min-h-0"
                aria-expanded={limitsOpen}
                onClick={() => setLimitsOpen((v) => !v)}
              >
                {limitsOpen ? (
                  <ChevronDown className="h-3.5 w-3.5 shrink-0" aria-hidden />
                ) : (
                  <ChevronRight className="h-3.5 w-3.5 shrink-0" aria-hidden />
                )}
                Limits ({settings.max_pending_approvals} pending · {settings.deny_cooldown_seconds}s)
              </Button>
            </div>
            {limitsOpen && (
              <div className="grid gap-3 rounded-sm border border-border/75 bg-bg/50 p-3 sm:grid-cols-2">
                <Field
                  label="Max pending approvals"
                  hint={maxPendingError ? <span role="alert" className="text-deny-ink">{maxPendingError}</span> : undefined}
                >
                  {(id) => (
                    <Input
                      id={id}
                      type="number"
                      min={1}
                      max={100}
                      inputMode="numeric"
                      aria-invalid={maxPendingError ? true : undefined}
                      value={limitInputs.max_pending_approvals}
                      onChange={(e) => {
                        const raw = e.target.value;
                        setLimitInputs((l) => ({ ...l, max_pending_approvals: raw }));
                        const n = parseIntInRange(raw, 1, 100);
                        if (n !== null) setSettings((s) => ({ ...s, max_pending_approvals: n }));
                      }}
                    />
                  )}
                </Field>
                <Field
                  label="Deny cooldown (seconds)"
                  hint={denyCooldownError ? <span role="alert" className="text-deny-ink">{denyCooldownError}</span> : undefined}
                >
                  {(id) => (
                    <Input
                      id={id}
                      type="number"
                      min={0}
                      inputMode="numeric"
                      aria-invalid={denyCooldownError ? true : undefined}
                      value={limitInputs.deny_cooldown_seconds}
                      onChange={(e) => {
                        const raw = e.target.value;
                        setLimitInputs((l) => ({ ...l, deny_cooldown_seconds: raw }));
                        const n = parseIntInRange(raw, 0);
                        if (n !== null) setSettings((s) => ({ ...s, deny_cooldown_seconds: n }));
                      }}
                    />
                  )}
                </Field>
              </div>
            )}
          </dd>
        </div>

        {hasPresetsRow && (
          <div className={LEDGER_ROW_TOP}>
            <dt className="text-xs font-medium text-muted sm:pt-1.5">Grant Preset</dt>
            <dd className="min-w-0">
              <PresetBar
                service={service}
                presets={presets}
                unavailable={presetsUnavailable}
                destructiveMode={destructiveMode}
                destructiveLoading={destructiveLoading}
                onDestructiveModeChange={onDestructiveModeChange}
                info={info}
                rows={rows}
                access={evaluated ? access : null}
                unknownAsks={unknown === "ask"}
                draftSignature={signature}
                evaluate={readOnly ? undefined : (next) => evaluate(baseId, "deny", rowsToRuleInputs(next))}
                onStage={(next, summary) => {
                  change(next.rows, next.replaced ? { ...settings, unknown_tool_action: "deny" } : settings);
                  setStaged(summary);
                  // Replacing can merge several rows into one; filling keeps the rows on screen.
                  if (next.replaced) setShownKeys(filterRows(next.rows, info, new Map<string, ToolView>(), filter));
                }}
              />
            </dd>
          </div>
        )}
      </dl>

      {staged && <Alert tone="info">{staged}</Alert>}

      {asksOverHttp && (
        <Alert tone="warning" title="ask blocks calls on HTTP Services">
          HTTP Services do not support approvals yet, so MAST refuses every request that resolves to <b>ask</b> without
          notifying anyone. Use <b>allow</b> or <b>deny</b>.
        </Alert>
      )}

      {/* Policy Rules section */}
      <section aria-label="Policy Rules" className="flex min-w-0 flex-col gap-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-sans text-xs font-semibold uppercase tracking-[0.06em] text-muted">Policy Rules</h3>
          <div className="flex flex-wrap items-center gap-2">
            {undo && (
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  setRows(undo.rows);
                  setSettings(undo.settings);
                  setLimitInputs({
                    max_pending_approvals: String(undo.settings.max_pending_approvals),
                    deny_cooldown_seconds: String(undo.settings.deny_cooldown_seconds),
                  });
                  setShownKeys(filterRows(undo.rows, info, access, filter));
                  setUndo(null);
                  setStaged(null);
                }}
              >
                <Undo2 className="h-3.5 w-3.5" aria-hidden /> Undo bulk change
              </Button>
            )}
            {isMcp && !readOnly && hasDiscoveredTools && (
              <Button
                size="sm"
                variant="secondary"
                disabled={!deniable}
                title="Adds an explicit Deny for every tool no rule matches"
                onClick={() => {
                  setStaged(null);
                  change(denied);
                }}
              >
                Deny remaining
              </Button>
            )}
          </div>
        </div>

        {isMcp && !readOnly && (hasDiscoveredTools || evaluationError) && (
          <p className="text-xs text-muted" aria-live="polite">
            {evaluationError
              ? `Which rule applies to each tool could not be checked: ${evaluationError}`
              : uncovered === null
                ? "Checking which rule applies to each tool…"
                : uncovered === 0
                  ? "Every tool is covered by a rule."
                  : `${uncovered} ${uncovered === 1 ? "tool has" : "tools have"} no matching rule, so ${
                      unknown === "ask" ? "each call requires approval" : "calls are denied"
                    }.`}
          </p>
        )}

        {excluded.length > 0 && (
          <p className="text-xs text-muted">
            MAST never calls {excluded.length === 1 ? "this tool" : "these tools"}, because names starting with prompt: or
            resource: belong to MCP prompts and resources:{" "}
            <code className="break-all font-mono">{excluded.join(", ")}</code>
          </p>
        )}

        {(hasDiscoveredTools || rows.length > 0) && (
          <div className="flex flex-col gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <Input
                type="search"
                aria-label="Search rules"
                placeholder={hasDiscoveredTools ? "Search tools and rules" : "Filter rules…"}
                className="h-11 min-w-[12rem] flex-1 text-[13px] sm:h-8"
                value={filter.text}
                onChange={(e) => changeFilter({ text: e.target.value })}
              />
              <div className="w-36 shrink-0">
                <Select
                  aria-label="Filter by effect"
                  className="h-11 text-[13px] sm:h-8"
                  value={filter.effect}
                  onChange={(e) => changeFilter({ effect: e.target.value as RuleFilter["effect"] })}
                >
                  <option value="any">All effects</option>
                  <option value="allow">Allow</option>
                  <option value="ask">Ask</option>
                  <option value="deny">Deny</option>
                  <option value="inherit">Inherit</option>
                </Select>
              </div>
            </div>
            {hasDiscoveredTools && (
              <div className="flex flex-wrap items-center gap-2">
                <div role="group" aria-label="Show" className="flex flex-wrap gap-1">
                  {PILLS.map((p) => (
                    <Button
                      key={p.key}
                      size="sm"
                      variant={filter.show === p.key ? "outline" : "ghost"}
                      aria-pressed={filter.show === p.key}
                      disabled={(p.key === "uncovered" && !evaluated) || (p.key !== "all" && pillCounts[p.key] === null)}
                      onClick={() => changeFilter({ show: p.key })}
                    >
                      {p.label}{" "}
                      {pillCounts[p.key] !== null && (
                        <span className="font-mono text-xs tabular-nums">{pillCounts[p.key]}</span>
                      )}
                    </Button>
                  ))}
                </div>
                {filter.show === "flagged" && (
                  <div className="w-48">
                    <Select
                      aria-label="Filter by reason"
                      className="h-8 text-[13px]"
                      value={filter.reason}
                      onChange={(e) => changeFilter({ reason: e.target.value as RuleFilter["reason"] })}
                    >
                      <option value="any">All reasons</option>
                      {flagCounts
                        .filter((f) => f.count > 0)
                        .map((f) => (
                          <option key={f.flag} value={f.flag}>
                            {FLAGS[f.flag].label} ({f.count})
                          </option>
                        ))}
                    </Select>
                  </div>
                )}
              </div>
            )}
            {hasDiscoveredTools && (
              <div
                role="group"
                aria-label="Bulk edit"
                className="flex flex-wrap items-center gap-1 text-xs text-muted"
                title="Discovered tools only. Custom globs, constrained rules and tools with several rules are left alone."
              >
                <span className="mr-1">
                  {shownKeys ? "Set shown" : "Set all"} ({bulk.length} {bulk.length === 1 ? "tool" : "tools"}):
                </span>
                {EFFECTS.map((e) => (
                  <Button key={e} size="sm" variant="ghost" disabled={!bulk.length} onClick={() => requestBulk(e)}>
                    {shownKeys ? "Shown" : "All"} {e}
                  </Button>
                ))}
                <Button size="sm" variant="ghost" disabled={!bulk.length} onClick={() => requestBulk(null)}>
                  {shownKeys ? "Shown" : "All"} inherit
                </Button>
              </div>
            )}
          </div>
        )}

        <div className="border-y border-border/75">
          {rows.length === 0 ? (
            <p className="py-4 text-sm text-muted">
              No discovered tools. Sync tools on the Service or add a custom capability rule below.
            </p>
          ) : shown.length === 0 ? (
            <p className="py-4 text-sm text-muted">No rules match this filter.</p>
          ) : (
            <ul className="divide-y divide-border/70" aria-label="Policy rules">
              {shown.map((r) => (
                <RuleRowItem
                  key={r.key}
                  row={r}
                  tool={infoOf(info, r)}
                  access={r.kind === "tool" ? access.get(r.pattern) : undefined}
                  isHttp={isHttp}
                  showCustomBadge={hasDiscoveredTools}
                  reserveRemoveSlot={hasCustomRows}
                  expanded={expanded === r.key}
                  onToggle={onToggle}
                  onApprovalMode={onApprovalMode}
                  onExpand={onExpand}
                  onConstraints={onConstraints}
                  onRemove={onRemove}
                />
              ))}
            </ul>
          )}

          {!readOnly && (
            <form
              className="flex gap-2 border-t border-border/70 bg-bg/35 py-2.5"
              onSubmit={(e) => {
                e.preventDefault();
                const next = addCustomRow(rows, custom);
                setUndo(null);
                setRows(next);
                const added = next.find((r) => !rows.includes(r));
                if (added) setShownKeys((keys) => keys && [...keys, added.key]);
                setCustom("");
              }}
            >
              <Input
                aria-label="Custom capability glob"
                className="h-11 bg-surface font-mono text-[13px] sm:h-8"
                placeholder="Add rule pattern, e.g. repo.* or delete_*"
                value={custom}
                onChange={(e) => setCustom(e.target.value)}
              />
              <Button size="sm" variant="secondary" className="min-h-11 sm:min-h-0" type="submit" disabled={!custom.trim()}>
                <Plus className="h-3.5 w-3.5" aria-hidden /> Add rule
              </Button>
            </form>
          )}
        </div>
      </section>

      {riskyAllows > 0 && (
        <p className="text-sm text-deny-ink">
          This draft allows {riskyAllows} destructive or flagged {riskyAllows === 1 ? "tool" : "tools"} without approval.
        </p>
      )}
      {hiddenChanges > 0 && (
        <p className="text-sm text-muted">
          {hiddenChanges} changed {hiddenChanges === 1 ? "rule is" : "rules are"} hidden by the filter.
        </p>
      )}
      {error && <Alert tone="danger">{error}</Alert>}

      {/* Sticky Save bar: always reachable without scrolling past hundreds of discovered tools */}
      <div className="sticky bottom-0 z-10 -mx-5 mt-auto flex flex-wrap items-center justify-between gap-3 border-t border-border bg-bg/95 px-5 py-3 backdrop-blur-xs sm:-mx-6 sm:px-6">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs tabular-nums text-muted">
          <span className="font-medium text-allow-ink">{counts.allow} allow</span>
          <span aria-hidden>·</span>
          <span className="font-medium text-ask-ink">{counts.ask} ask</span>
          <span aria-hidden>·</span>
          <span className="font-medium text-deny-ink">{counts.deny} deny</span>
          {counts.inherit > 0 && (
            <>
              <span aria-hidden>·</span>
              <span>
                {counts.inherit} inherit → {settings.unknown_tool_action}
              </span>
            </>
          )}
          {base.grant && (
            <>
              <span aria-hidden>·</span>
              <span>Saving revokes active Leases</span>
            </>
          )}
        </div>
        <div className="flex items-center gap-2">
          {onCancel && (
            <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-0" onClick={onCancel} disabled={saving || checking}>
              Cancel
            </Button>
          )}
          <Button size="sm" variant="primary" className="min-h-11 sm:min-h-0" onClick={save} loading={saving || checking}>
            <Save className="h-3.5 w-3.5" aria-hidden /> {base.grant ? "Save Grant" : "Create Grant"}
          </Button>
        </div>
      </div>

      <ConfirmDialog
        open={!!confirmAllow}
        title="Allow destructive or flagged tools?"
        confirmLabel={`Allow ${bulk.length} tools`}
        onClose={() => setConfirmAllow(null)}
        onConfirm={async () => setBulk("allow")}
      >
        <p>The Agent could call these {confirmAllow?.length} without approval:</p>
        <ul className="max-h-60 overflow-y-auto rounded-sm border border-border p-2 text-xs">
          {confirmAllow?.map((r) => (
            <li key={r.key}>
              <code className="break-all font-mono">{printable(r.label)}</code>
            </li>
          ))}
        </ul>
      </ConfirmDialog>
      <ConfirmDialog
        open={!!confirmSave}
        title="Permit more than now?"
        confirmLabel={base.grant ? "Save Grant" : "Create Grant"}
        onClose={() => setConfirmSave(null)}
        onConfirm={async () => {
          await onSave(confirmSave!.draft);
        }}
      >
        {confirmSave && <PolicyChanges preview={confirmSave.preview} />}
      </ConfirmDialog>
    </fieldset>
  );
}
