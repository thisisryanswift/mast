import { useCallback, useEffect, useMemo, useState } from "react";
import { Plus, Save, Undo2 } from "lucide-react";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Button } from "@/components/ui/button";
import { Input, Field } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import {
  EFFECTS,
  NO_FILTER,
  addCustomRow,
  buildRuleRows,
  decidingGlob,
  denyRemaining,
  effectCounts,
  infoOf,
  isBulkEditable,
  isUncovered,
  matchesFilter,
  needsReview,
  printable,
  removeRow,
  rowsSignature,
  rowsToRuleInputs,
  setConstraints,
  setEffects,
  toggleEffect,
  toolInfo,
  type RuleFilter,
  type RuleRow,
} from "@/lib/policy";
import type {
  GrantDto,
  PolicyEffect,
  PolicyRuleInput,
  ServiceDto,
  ServicePresetsResponse,
  UnknownToolAction,
} from "@/lib/types";
import { PresetBar } from "./PresetBar";
import { RuleRowItem } from "./RuleRowItem";

export type GrantSettings = {
  unknown_tool_action: UnknownToolAction;
  max_pending_approvals: number;
  deny_cooldown_seconds: number;
};

/** Everything to save, relative to the Grant the editor was opened on. */
export type PolicyDraft = {
  /** All settings for a new Grant, only the edited ones for an existing Grant. */
  settings: Partial<GrantSettings>;
  rules: PolicyRuleInput[];
  /** Rule IDs the draft started from. */
  expected_rule_ids: string[];
};

function initialSettings(grant: GrantDto | null): GrantSettings {
  return {
    unknown_tool_action: grant?.unknown_tool_action ?? "deny",
    max_pending_approvals: grant?.max_pending_approvals ?? 3,
    deny_cooldown_seconds: grant?.deny_cooldown_seconds ?? 300,
  };
}

const PILLS: { key: RuleFilter["show"]; label: string }[] = [
  { key: "all", label: "All" },
  { key: "uncovered", label: "Uncovered" },
  { key: "destructive", label: "Destructive" },
  { key: "flagged", label: "Flagged" },
];

/**
 * 3-state Policy Rule editor for one Grant (or a new Grant when `grant` is null).
 * Rows without an explicit effect inherit `unknown_tool_action` (fail-closed default).
 *
 * The draft starts from the props at mount and ignores later ones, so a background refresh
 * cannot discard it. Change `key` to start over.
 */
export function PolicyEditor({
  service,
  grant,
  presets,
  presetsError,
  onSave,
  onDirtyChange,
  saving,
}: {
  service: ServiceDto;
  grant: GrantDto | null;
  /** Classification and saved coverage of the Service's tools. Absent while loading. */
  presets?: ServicePresetsResponse;
  presetsError?: string | null;
  onSave: (draft: PolicyDraft) => Promise<void> | void;
  onDirtyChange?: (dirty: boolean) => void;
  saving?: boolean;
}) {
  const [base] = useState(grant);
  const [savedRows] = useState<RuleRow[]>(() => buildRuleRows(service.discovered_tools, grant?.rules ?? []));
  const [rows, setRows] = useState(savedRows);
  const [settings, setSettings] = useState<GrantSettings>(() => initialSettings(grant));
  const [custom, setCustom] = useState("");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState<RuleFilter>(NO_FILTER);
  // Decided when the filter changes, not on every edit, so a row never vanishes mid-review.
  const [shownKeys, setShownKeys] = useState<ReadonlySet<string> | null>(null);
  const [staged, setStaged] = useState<string | null>(null);
  const [undo, setUndo] = useState<{ rows: RuleRow[]; settings: GrantSettings } | null>(null);
  const [confirmAllow, setConfirmAllow] = useState<RuleRow[] | null>(null);

  const info = useMemo(() => toolInfo(presets), [presets]);
  const isHttp = service.service_kind === "http_upstream";
  const counts = effectCounts(rows);
  const asksOverHttp = isHttp && (counts.ask > 0 || settings.unknown_tool_action === "ask");

  const signature = useMemo(() => rowsSignature(rows), [rows]);
  const savedSignature = useMemo(() => rowsSignature(savedRows), [savedRows]);
  const dirty =
    signature !== savedSignature || JSON.stringify(settings) !== JSON.stringify(initialSettings(base));
  useEffect(() => onDirtyChange?.(dirty), [dirty, onDirtyChange]);

  const keysMatching = (from: RuleRow[], f: RuleFilter) =>
    f.show === "all" && f.effect === "any" && !f.text.trim()
      ? null
      : new Set(from.filter((r) => matchesFilter(r, infoOf(info, r), f)).map((r) => r.key));
  const changeFilter = (change: Partial<RuleFilter>) => {
    const next = { ...filter, ...change };
    setFilter(next);
    setShownKeys(keysMatching(rows, next));
  };

  const shown = shownKeys ? rows.filter((r) => shownKeys.has(r.key)) : rows;
  const bulk = shown.filter((r) => isBulkEditable(r) && infoOf(info, r)?.supported !== false);
  // Unknown until the server has matched the saved globs against the tools.
  const uncovered = presets ? rows.filter((r) => isUncovered(r, infoOf(info, r))) : [];
  const denied = denyRemaining(rows, info);
  const deniable = denied.some((r, i) => r !== rows[i]);
  const pillCounts: Record<RuleFilter["show"], number> = {
    all: rows.length,
    uncovered: uncovered.length,
    destructive: rows.filter((r) => infoOf(info, r)?.category === "destructive").length,
    flagged: rows.filter((r) => infoOf(info, r)?.flags.length).length,
  };
  const customRules = useMemo(
    () => new Set(rows.filter((r) => r.kind === "custom").map((r) => `${r.effect} ${r.pattern}`)),
    [rows],
  );
  const riskyAllows = rows.filter((r) => r.effect === "allow" && needsReview(infoOf(info, r))).length;
  const hiddenChanges = useMemo(() => {
    if (!shownKeys) return 0;
    const before = new Map(savedRows.map((r) => [r.key, rowsSignature([r])]));
    return rows.filter((r) => !shownKeys.has(r.key) && rowsSignature([r]) !== (before.get(r.key) ?? "[]")).length;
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
    // Without a classification, any tool may be destructive.
    const risky = effect === "allow" ? bulk.filter((r) => !infoOf(info, r) || needsReview(infoOf(info, r))) : [];
    if (risky.length) setConfirmAllow(risky);
    else setBulk(effect);
  };

  const onToggle = useCallback((key: string, e: PolicyEffect) => {
    setUndo(null);
    setRows((rs) => toggleEffect(rs, key, e));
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

  const save = async () => {
    setError(null);
    let rules: PolicyRuleInput[];
    try {
      rules = rowsToRuleInputs(rows);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Invalid rules");
      return;
    }
    // Sending only edited settings leaves a concurrent change to the others alone.
    const before = initialSettings(base);
    const edited = Object.fromEntries(
      Object.entries(settings).filter(([k, v]) => !base || v !== before[k as keyof GrantSettings]),
    ) as Partial<GrantSettings>;
    await onSave({ settings: edited, rules, expected_rule_ids: (base?.rules ?? []).map((r) => r.id) });
  };

  return (
    <div className="flex flex-col gap-4">
      <div className="grid gap-3 sm:grid-cols-3">
        <Field label="Unknown tool action" hint="Applied to tools with no explicit rule">
          {(id) => (
            <Select
              id={id}
              value={settings.unknown_tool_action}
              onChange={(e) => setSettings((s) => ({ ...s, unknown_tool_action: e.target.value as UnknownToolAction }))}
            >
              <option value="deny">deny (fail-closed)</option>
              <option value="ask">ask (JIT approval)</option>
            </Select>
          )}
        </Field>
        <Field label="Max pending approvals">
          {(id) => (
            <Input
              id={id}
              type="number"
              min={1}
              max={100}
              value={settings.max_pending_approvals}
              onChange={(e) => setSettings((s) => ({ ...s, max_pending_approvals: Number(e.target.value) }))}
            />
          )}
        </Field>
        <Field label="Deny cooldown (seconds)">
          {(id) => (
            <Input
              id={id}
              type="number"
              min={0}
              value={settings.deny_cooldown_seconds}
              onChange={(e) => setSettings((s) => ({ ...s, deny_cooldown_seconds: Number(e.target.value) }))}
            />
          )}
        </Field>
      </div>

      <PresetBar
        service={service}
        presets={presets}
        error={presetsError}
        info={info}
        rows={rows}
        savedRows={savedRows}
        unknownAsks={settings.unknown_tool_action === "ask"}
        onStage={(next, summary) => {
          change(next.rows, next.replaced ? { ...settings, unknown_tool_action: "deny" } : settings);
          setStaged(summary);
          // Replacing can merge several rows into one; filling keeps the rows on screen.
          if (next.replaced) setShownKeys(keysMatching(next.rows, filter));
        }}
      />
      {staged && <Alert tone="info">{staged}</Alert>}

      <div className="flex flex-wrap items-center gap-2">
        <Badge tone="allow">{counts.allow} allow</Badge>
        <Badge tone="ask">{counts.ask} ask</Badge>
        <Badge tone="deny">{counts.deny} deny</Badge>
        <Badge>{counts.inherit} inherit → {settings.unknown_tool_action}</Badge>
        {undo && (
          <Button
            size="sm"
            variant="ghost"
            className="ml-auto"
            onClick={() => {
              setRows(undo.rows);
              setSettings(undo.settings);
              setShownKeys(keysMatching(undo.rows, filter));
              setUndo(null);
              setStaged(null);
            }}
          >
            <Undo2 className="h-3.5 w-3.5" /> Undo bulk change
          </Button>
        )}
      </div>

      {service.service_kind === "mcp_remote" && uncovered.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <p className="mr-auto text-muted">
            {uncovered.length} {uncovered.length === 1 ? "tool has" : "tools have"} no rule, so{" "}
            {settings.unknown_tool_action === "ask" ? "each call requires approval" : "calls are denied"}.
          </p>
          <Button
            size="sm"
            disabled={!deniable}
            title={
              presets && !deniable
                ? "No rule can name these tools safely"
                : "Adds an explicit Deny for every tool without a rule"
            }
            onClick={() => {
              setStaged(null);
              change(denied);
            }}
          >
            Deny remaining
          </Button>
        </div>
      )}

      {asksOverHttp && (
        <Alert tone="warning" title="ask blocks calls on HTTP Services">
          HTTP Services do not support approvals yet, so MAST refuses every request that resolves to <b>ask</b> without
          notifying anyone. Use <b>allow</b> or <b>deny</b>.
        </Alert>
      )}

      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Input
            type="search"
            aria-label="Search rules"
            placeholder="Search tools and rules"
            className="h-8 w-full text-[13px] sm:w-56"
            value={filter.text}
            onChange={(e) => changeFilter({ text: e.target.value })}
          />
          <div role="group" aria-label="Show" className="flex flex-wrap gap-1">
            {PILLS.map((p) => (
              <Button
                key={p.key}
                size="sm"
                variant={filter.show === p.key ? "outline" : "ghost"}
                aria-pressed={filter.show === p.key}
                disabled={p.key !== "all" && !presets}
                onClick={() => changeFilter({ show: p.key })}
              >
                {p.label}{" "}
                {(p.key === "all" || presets) && (
                  <span className="font-mono text-xs tabular-nums">{pillCounts[p.key]}</span>
                )}
              </Button>
            ))}
          </div>
          <div className="w-36">
            <Select
              aria-label="Filter by effect"
              className="h-8 text-[13px]"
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
      </div>

      <div className="overflow-hidden rounded-sm border border-border">
        {rows.length === 0 ? (
          <p className="p-4 text-sm text-muted">No discovered tools. Sync tools on the Service or add a custom capability glob below.</p>
        ) : shown.length === 0 ? (
          <p className="p-4 text-sm text-muted">No rules match this filter.</p>
        ) : (
          <ul className="divide-y divide-border" aria-label="Policy rules">
            {shown.map((r) => {
              const tool = infoOf(info, r);
              const glob = decidingGlob(r, tool);
              return (
                <RuleRowItem
                  key={r.key}
                  row={r}
                  tool={tool}
                  globInDraft={!!glob && customRules.has(`${glob.effect} ${glob.capability}`)}
                  expanded={expanded === r.key}
                  onToggle={onToggle}
                  onExpand={onExpand}
                  onConstraints={onConstraints}
                  onRemove={onRemove}
                />
              );
            })}
          </ul>
        )}
      </div>

      <form
        className="flex gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          const next = addCustomRow(rows, custom);
          setUndo(null);
          setRows(next);
          const added = next.find((r) => !rows.includes(r));
          if (added) setShownKeys((keys) => keys && new Set([...keys, added.key]));
          setCustom("");
        }}
      >
        <Input aria-label="Custom capability glob" className="font-mono" placeholder="e.g. repo.* or delete_*" value={custom} onChange={(e) => setCustom(e.target.value)} />
        <Button type="submit" disabled={!custom.trim()}>
          <Plus className="h-4 w-4" /> Add glob
        </Button>
      </form>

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
      <div className="flex flex-wrap items-center justify-end gap-3">
        {grant && <p className="text-xs text-muted">Saving changes revokes active Leases on this Grant.</p>}
        <Button variant="primary" onClick={save} loading={saving}>
          <Save className="h-4 w-4" /> {grant ? "Save policy" : "Create Grant"}
        </Button>
      </div>

      <ConfirmDialog
        open={!!confirmAllow}
        title={presets ? "Allow destructive or flagged tools?" : "Allow unclassified tools?"}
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
    </div>
  );
}
