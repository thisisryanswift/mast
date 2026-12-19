import { useEffect, useState } from "react";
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
  rowsToRuleInputs,
  setAllEffects,
  toggleEffect,
  type RuleRow,
} from "@/lib/policy";
import type { GrantDto, PolicyEffect, PolicyRuleInput, ServiceDto, UnknownToolAction } from "@/lib/types";

export type GrantSettings = {
  unknown_tool_action: UnknownToolAction;
  max_pending_approvals: number;
  deny_cooldown_seconds: number;
};

const effectStyles: Record<PolicyEffect, string> = {
  allow: "aria-pressed:bg-emerald-500/20 aria-pressed:text-emerald-300 aria-pressed:border-emerald-500/50",
  ask: "aria-pressed:bg-amber-500/20 aria-pressed:text-amber-300 aria-pressed:border-amber-500/50",
  deny: "aria-pressed:bg-rose-500/20 aria-pressed:text-rose-300 aria-pressed:border-rose-500/50",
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
    <div role="group" aria-label={`Effect for ${capability}`} className="inline-flex overflow-hidden rounded-md border border-border">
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
 */
export function PolicyEditor({
  service,
  grant,
  onSave,
  saving,
}: {
  service: ServiceDto;
  grant: GrantDto | null;
  onSave: (settings: GrantSettings, rules: PolicyRuleInput[]) => Promise<void> | void;
  saving?: boolean;
}) {
  const [rows, setRows] = useState<RuleRow[]>(() => buildRuleRows(service.discovered_tools, grant?.rules ?? []));
  const [settings, setSettings] = useState<GrantSettings>(() => ({
    unknown_tool_action: grant?.unknown_tool_action ?? "deny",
    max_pending_approvals: grant?.max_pending_approvals ?? 5,
    deny_cooldown_seconds: grant?.deny_cooldown_seconds ?? 300,
  }));
  const [custom, setCustom] = useState("");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setRows(buildRuleRows(service.discovered_tools, grant?.rules ?? []));
    setSettings({
      unknown_tool_action: grant?.unknown_tool_action ?? "deny",
      max_pending_approvals: grant?.max_pending_approvals ?? 5,
      deny_cooldown_seconds: grant?.deny_cooldown_seconds ?? 300,
    });
    setError(null);
  }, [service, grant]);

  const counts = effectCounts(rows);

  const save = async () => {
    setError(null);
    let rules: PolicyRuleInput[];
    try {
      rules = rowsToRuleInputs(rows);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Invalid rules");
      return;
    }
    await onSave(settings, rules);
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
              min={0}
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
            <Button key={e} size="sm" variant="ghost" onClick={() => setRows((r) => setAllEffects(r, e))}>
              All {e}
            </Button>
          ))}
          <Button size="sm" variant="ghost" onClick={() => setRows((r) => setAllEffects(r, null))}>
            Reset
          </Button>
        </div>
      </div>

      <div className="overflow-hidden rounded-lg border border-border">
        {rows.length === 0 ? (
          <p className="p-4 text-sm text-muted">No discovered tools. Sync tools on the Service or add a custom capability glob below.</p>
        ) : (
          <ul className="divide-y divide-border" aria-label="Policy rules">
            {rows.map((r) => (
              <li key={r.capability} className="flex flex-col gap-2 px-3 py-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="min-w-0 flex-1">
                    <code className="font-mono text-xs">{r.capability}</code>
                    {!r.discovered && <Badge className="ml-2">custom</Badge>}
                    {r.description && <p className="truncate text-[11px] text-muted">{r.description}</p>}
                  </div>
                  <EffectToggle
                    capability={r.capability}
                    value={r.effect}
                    onToggle={(e) => setRows((rs) => toggleEffect(rs, r.capability, e))}
                  />
                  <Button
                    size="icon"
                    variant="ghost"
                    className="h-7 w-7"
                    aria-label={`Constraints for ${r.capability}`}
                    aria-expanded={expanded === r.capability}
                    onClick={() => setExpanded((x) => (x === r.capability ? null : r.capability))}
                  >
                    <Braces className={cn("h-3.5 w-3.5", r.constraintsText && "text-accent")} />
                  </Button>
                  {!r.discovered && (
                    <Button size="icon" variant="ghost" className="h-7 w-7" aria-label={`Remove ${r.capability}`} onClick={() => setRows((rs) => removeRow(rs, r.capability))}>
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  )}
                </div>
                {expanded === r.capability && (
                  <Textarea
                    aria-label={`Constraints JSON for ${r.capability}`}
                    placeholder='{ "path": { "prefix": "/repos/acme/" } }'
                    value={r.constraintsText}
                    onChange={(e) =>
                      setRows((rs) => rs.map((x) => (x.capability === r.capability ? { ...x, constraintsText: e.target.value } : x)))
                    }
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
      <div className="flex justify-end">
        <Button variant="primary" onClick={save} loading={saving}>
          <Save className="h-4 w-4" /> {grant ? "Save policy" : "Create Grant"}
        </Button>
      </div>
    </div>
  );
}
