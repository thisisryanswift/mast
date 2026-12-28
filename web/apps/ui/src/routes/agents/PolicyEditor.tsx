import { useState } from "react";
import { Braces, Plus, Save, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input, Field, Textarea } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/cn";
import {
  EFFECTS,
  addCustomRow,
  buildRuleRows,
  effectCounts,
  removeRow,
  rowName,
  rowsToRuleInputs,
  setAllEffects,
  setConstraints,
  toggleEffect,
  type RuleRow,
} from "@/lib/policy";
import type { GrantDto, PolicyEffect, PolicyRuleInput, ServiceDto, UnknownToolAction } from "@/lib/types";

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

const effectStyles: Record<PolicyEffect, string> = {
  allow: "aria-pressed:bg-allow/20 aria-pressed:text-allow-ink aria-pressed:border-allow/50",
  ask: "aria-pressed:bg-ask/20 aria-pressed:text-ask-ink aria-pressed:border-ask/50",
  deny: "aria-pressed:bg-deny/20 aria-pressed:text-deny-ink aria-pressed:border-deny/50",
};

export function EffectToggle({
  capability,
  value,
  onToggle,
}: {
  capability: string;
  value: PolicyEffect | null;
  onToggle: (e: PolicyEffect) => void;
}) {
  return (
    <div role="group" aria-label={`Effect for ${capability}`} className="inline-flex overflow-hidden rounded-sm border border-border">
      {EFFECTS.map((e) => (
        <button
          key={e}
          type="button"
          aria-pressed={value === e}
          onClick={() => onToggle(e)}
          className={cn(
            "border-l border-transparent px-2.5 py-1 text-xs font-medium text-muted first:border-l-0 hover:text-fg",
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
  onSave,
  saving,
}: {
  service: ServiceDto;
  grant: GrantDto | null;
  onSave: (draft: PolicyDraft) => Promise<void> | void;
  saving?: boolean;
}) {
  const [rows, setRows] = useState<RuleRow[]>(() => buildRuleRows(service.discovered_tools, grant?.rules ?? []));
  const [base] = useState(grant);
  const [settings, setSettings] = useState<GrantSettings>(() => initialSettings(grant));
  const [custom, setCustom] = useState("");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const counts = effectCounts(rows);
  const asksOverHttp =
    service.service_kind === "http_upstream" && (counts.ask > 0 || settings.unknown_tool_action === "ask");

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

      <div className="flex flex-wrap items-center gap-2">
        <Badge tone="allow">{counts.allow} allow</Badge>
        <Badge tone="ask">{counts.ask} ask</Badge>
        <Badge tone="deny">{counts.deny} deny</Badge>
        <Badge>{counts.inherit} inherit → {settings.unknown_tool_action}</Badge>
        <div className="ml-auto flex gap-1">
          {EFFECTS.map((e) => (
            <Button
              key={e}
              size="sm"
              variant="ghost"
              title="Discovered tools only. Custom globs, constrained rules and tools with several rules are left alone."
              onClick={() => setRows((r) => setAllEffects(r, e))}
            >
              All {e}
            </Button>
          ))}
          <Button size="sm" variant="ghost" onClick={() => setRows((r) => setAllEffects(r, null))}>
            Reset
          </Button>
        </div>
      </div>

      {asksOverHttp && (
        <Alert tone="warning" title="ask blocks calls on HTTP Services">
          HTTP Services do not support approvals yet, so MAST refuses every request that resolves to <b>ask</b> without
          notifying anyone. Use <b>allow</b> or <b>deny</b>.
        </Alert>
      )}

      <div className="overflow-hidden rounded-sm border border-border">
        {rows.length === 0 ? (
          <p className="p-4 text-sm text-muted">No discovered tools. Sync tools on the Service or add a custom capability glob below.</p>
        ) : (
          <ul className="divide-y divide-border" aria-label="Policy rules">
            {rows.map((r) => (
              <li key={r.key} className="flex flex-col gap-2 px-3 py-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="min-w-0 flex-1">
                    <code className="whitespace-pre-wrap break-all font-mono text-xs">{r.label}</code>
                    {r.kind === "custom" && <Badge className="ml-2">custom</Badge>}
                    {r.part && <Badge className="ml-2">rule {r.part.index} of {r.part.count}</Badge>}
                    {r.description && <p className="truncate text-[11px] text-muted">{r.description}</p>}
                  </div>
                  <EffectToggle
                    capability={rowName(r)}
                    value={r.effect}
                    onToggle={(e) => setRows((rs) => toggleEffect(rs, r.key, e))}
                  />
                  <Button
                    size="icon"
                    variant="ghost"
                    className="h-7 w-7"
                    aria-label={`Constraints for ${rowName(r)}`}
                    aria-expanded={expanded === r.key}
                    onClick={() => setExpanded((x) => (x === r.key ? null : r.key))}
                  >
                    <Braces className={cn("h-3.5 w-3.5", r.constraintsText && "text-accent")} />
                  </Button>
                  {r.kind === "custom" && (
                    <Button size="icon" variant="ghost" className="h-7 w-7" aria-label={`Remove ${r.label}`} onClick={() => setRows((rs) => removeRow(rs, r.key))}>
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  )}
                </div>
                {expanded === r.key && (
                  <Textarea
                    aria-label={`Constraints JSON for ${rowName(r)}`}
                    placeholder='{ "arg_prefix": { "path": "/repos/acme/" } }'
                    value={r.constraintsText}
                    onChange={(e) => setRows((rs) => setConstraints(rs, r.key, e.target.value))}
                  />
                )}
              </li>
            ))}
          </ul>
        )}
      </div>

      <form
        className="flex gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          setRows((r) => addCustomRow(r, custom));
          setCustom("");
        }}
      >
        <Input aria-label="Custom capability glob" className="font-mono" placeholder="e.g. repo.* or delete_*" value={custom} onChange={(e) => setCustom(e.target.value)} />
        <Button type="submit" disabled={!custom.trim()}>
          <Plus className="h-4 w-4" /> Add glob
        </Button>
      </form>

      {error && <Alert tone="danger">{error}</Alert>}
      <div className="flex flex-wrap items-center justify-end gap-3">
        {grant && <p className="text-xs text-muted">Saving changes revokes active Leases on this Grant.</p>}
        <Button variant="primary" onClick={save} loading={saving}>
          <Save className="h-4 w-4" /> {grant ? "Save policy" : "Create Grant"}
        </Button>
      </div>
    </div>
  );
}
