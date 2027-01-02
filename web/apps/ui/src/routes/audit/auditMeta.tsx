import { AlertTriangle } from "lucide-react";
import { Badge, type BadgeTone } from "@/components/ui/badge";
import { plainLabel } from "@/lib/argsInspect";
import { truncateHash } from "@/lib/format";
import type { AuditDecision, AuditEventDto } from "@/lib/types";

export const DEFAULT_PAGE_SIZE = 100;
export const PAGE_SIZES = [100, 250, 500] as const;
export type PageSize = (typeof PAGE_SIZES)[number];

export const PROXY_EVENTS = "http.proxy_call,http.proxy_passthrough";
export const DISCOVERY_EVENTS = "mcp.tools_list,mcp.resources_list,mcp.prompts_list,mcp.bundle_tools_list";
export const NOISE_EXCLUSION = `${PROXY_EVENTS},${DISCOVERY_EVENTS}`;

export type EventCategory = {
  label: string;
  options: { label: string; value: string }[];
};

export const EVENT_CATEGORIES: EventCategory[] = [
  {
    label: "Agent Traffic",
    options: [
      {
        label: "Tool & Credential calls",
        value:
          "mcp.tool_call,mcp.bundle_tool_call,mcp.prompts_get,mcp.resources_read,mcp.service_disabled,secret.break_glass_checkout,ssh.cert_signed",
      },
      { label: "HTTP proxy calls", value: PROXY_EVENTS },
      { label: "MCP discovery", value: DISCOVERY_EVENTS },
    ],
  },
  {
    label: "Access & Policy",
    options: [
      {
        label: "Approvals",
        value: [
          "approval.requested",
          "approval.decided",
          "approval.cooldown_blocked",
          "approval.rate_limited",
          "approval.args_too_large",
          "approval.quick_decide_denied",
        ].join(","),
      },
      {
        label: "Agents & Bundles",
        value: [
          "agent.created",
          "agent.updated",
          "agent.deleted",
          "agent.token_created",
          "agent.token_revoked",
          "bundle.created",
          "bundle.updated",
          "bundle.deleted",
        ].join(","),
      },
      { label: "Grants & Policies", value: "grant.created,grant.updated,grant.rules_replaced,grant.deleted" },
    ],
  },
  {
    label: "Vaults & Credentials",
    options: [
      {
        label: "Vaults & Services",
        value: [
          "vault.created",
          "vault.updated",
          "vault.deleted",
          "vault.locked",
          "vault.unlocked",
          "vault.unlock_failed",
          "vault.panic_lock",
          "vault.key_rotated",
          "vault.recovery_kit_exported",
          "vault.recovered",
          "vault.member_added",
          "vault.member_updated",
          "vault.member_removed",
          "service.created",
          "service.updated",
          "service.deleted",
          "service.oauth_connected",
          "service.tools_synced",
          "credential.rotated",
        ].join(","),
      },
    ],
  },
  {
    label: "Auth & System",
    options: [
      {
        label: "Auth, Users & MFA",
        value: [
          "auth.pq_key_created",
          "cli_login_approved",
          "cli_login_denied",
          "auth.setup",
          "auth.login",
          "auth.oidc_login",
          "auth.denied",
          "auth.step_up",
          "auth.step_up_failed",
          "auth.password_changed",
          "auth.password_change_failed",
          "auth.passkey_registered",
          "auth.passkey_deleted",
          "mfa.enrolled",
          "mfa.verified",
          "mfa.failed",
          "mfa.lockout",
          "mfa.disabled",
          "mfa.disabled_offline",
          "mfa.policy_updated",
          "mfa.recovery_code_used",
          "mfa.recovery_codes_regenerated",
          "mfa.reset_by_admin",
          "user.invite_created",
          "user.invite_deleted",
          "user.registered",
          "user.updated",
        ].join(","),
      },
      {
        label: "Inbound OAuth",
        value: "oauth.inbound_client_registered,oauth.inbound_authorized,oauth.inbound_token_issued",
      },
      {
        label: "Notifications",
        value:
          "notification.channel_created,notification.channel_updated,notification.channel_deleted,notification.delivery_failed",
      },
      { label: "Audit checkpoints & archives", value: "audit.archived,audit.checkpoint_signed" },
    ],
  },
];

export const KNOWN_EVENT_GROUP_VALUES = new Set(EVENT_CATEGORIES.flatMap((c) => c.options.map((o) => o.value)));

export const DECISIONS: AuditDecision[] = ["allow", "ask", "deny", "error", "info"];

export const DECISION_LABEL: Record<AuditDecision, string> = {
  allow: "Allow",
  ask: "Ask",
  deny: "Deny",
  error: "Error",
  info: "Info",
};

const DECISION_TONE: Record<AuditDecision, BadgeTone> = {
  allow: "allow",
  ask: "ask",
  deny: "deny",
  error: "deny",
  info: "info",
};

export function isAuditDecision(v: string | null): v is AuditDecision {
  return v !== null && (DECISIONS as string[]).includes(v);
}

export function parsePageSize(v: string | null): PageSize {
  const n = Number(v);
  return (PAGE_SIZES as readonly number[]).includes(n) ? (n as PageSize) : DEFAULT_PAGE_SIZE;
}

export function parsePositiveInt(v: string | null): number | undefined {
  if (!v || !/^\d+$/.test(v.trim())) return undefined;
  const n = Number(v.trim());
  return Number.isSafeInteger(n) && n > 0 ? n : undefined;
}

export function formatClock(ms: number): string {
  return new Date(ms).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

const DECISION_TEXT_CLASS: Record<AuditDecision, string> = {
  allow: "font-medium text-allow-ink",
  ask: "font-medium text-ask-ink",
  deny: "font-medium text-deny-ink",
  error: "font-semibold text-deny-ink",
  info: "font-medium text-muted",
};

/** Quiet tinted status text for the left index rail, matching Users, Services, Vaults, and Agents. */
export function DecisionText({ decision }: { decision: AuditDecision }) {
  if (decision === "error") {
    return (
      <span className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap text-xs font-semibold text-deny-ink">
        <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden />
        {DECISION_LABEL.error}
      </span>
    );
  }
  return (
    <span className={`shrink-0 whitespace-nowrap text-xs ${DECISION_TEXT_CLASS[decision]}`}>
      {DECISION_LABEL[decision]}
    </span>
  );
}

export function DecisionBadge({ decision }: { decision: AuditDecision }) {
  if (decision === "error") {
    return (
      <Badge tone="deny" className="border border-deny/50 bg-deny/18 font-semibold">
        <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden />
        {DECISION_LABEL.error}
      </Badge>
    );
  }
  if (decision === "info") {
    return (
      <Badge tone="info" className="border border-border/80 bg-bg/75">
        {DECISION_LABEL.info}
      </Badge>
    );
  }
  return <Badge tone={DECISION_TONE[decision]}>{DECISION_LABEL[decision]}</Badge>;
}

export type AuditTokenInfo = {
  label: string;
  prefix: string;
  agentId: string;
  agentSlug: string;
  revoked: boolean;
};

export type AuditNameMaps = {
  users: Map<string, string>;
  agents: Map<string, string>;
  vaults: Map<string, string>;
  services: Map<string, string>;
  tokens?: Map<string, AuditTokenInfo>;
};

export type ResolvedAgentToken = {
  id: string | null;
  label: string | null;
  prefix: string | null;
  display: string;
  title: string;
};

export function resolveAgentToken(
  e: Pick<AuditEventDto, "agent_token_id" | "agent_token_prefix" | "agent_token_label">,
  names: AuditNameMaps,
): ResolvedAgentToken | null {
  const id = e.agent_token_id?.trim() || null;
  const known = id ? names.tokens?.get(id) : undefined;
  const rawLabel = e.agent_token_label?.trim() || known?.label.trim() || "";
  const rawPrefix = e.agent_token_prefix?.trim() || known?.prefix.trim() || "";
  if (!id && !rawLabel && !rawPrefix) return null;
  const label = rawLabel ? plainLabel(rawLabel, 64) : null;
  const prefix = rawPrefix ? plainLabel(rawPrefix, 24) : null;
  const display = label ?? (prefix ? `${prefix}…` : truncateHash(id!, 6, 4));
  const parts = ["token"];
  if (label) parts.push(label);
  if (prefix) parts.push(`${prefix}…`);
  if (id) parts.push(`(${plainLabel(id, 64)})`);
  return { id, label, prefix, display, title: parts.join(" · ") };
}

export function resolveActor(
  e: Pick<AuditEventDto, "actor_kind" | "actor_id">,
  names: AuditNameMaps,
): { label: string; resolved: boolean; title: string } {
  if (!e.actor_id) {
    return { label: e.actor_kind, resolved: true, title: e.actor_kind };
  }
  const map = e.actor_kind === "user" ? names.users : e.actor_kind === "agent" ? names.agents : null;
  const found = map?.get(e.actor_id);
  if (found) {
    return { label: found, resolved: true, title: `${e.actor_kind} · ${found} (${e.actor_id})` };
  }
  return {
    label: truncateHash(e.actor_id, 6, 4),
    resolved: false,
    title: `${e.actor_kind} · ${e.actor_id}`,
  };
}

export function matchesQuickSearch(e: AuditEventDto, query: string, names: AuditNameMaps): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  const actor = resolveActor(e, names);
  const token = resolveAgentToken(e, names);
  const serviceName = e.service_id ? (names.services.get(e.service_id) ?? e.service_id) : "";
  const vaultName = e.vault_id ? (names.vaults.get(e.vault_id) ?? e.vault_id) : "";
  const seqNeedle = q.startsWith("#") ? q.slice(1) : q;
  return (
    String(e.seq).includes(seqNeedle) ||
    e.event_type.toLowerCase().includes(q) ||
    e.decision.toLowerCase().includes(q) ||
    e.reason.toLowerCase().includes(q) ||
    (e.capability?.toLowerCase().includes(q) ?? false) ||
    e.actor_kind.toLowerCase().includes(q) ||
    actor.label.toLowerCase().includes(q) ||
    (e.actor_id?.toLowerCase().includes(q) ?? false) ||
    (e.agent_token_id?.toLowerCase().includes(q) ?? false) ||
    (e.agent_token_prefix?.toLowerCase().includes(q) ?? false) ||
    (e.agent_token_label?.toLowerCase().includes(q) ?? false) ||
    (token?.display.toLowerCase().includes(q) ?? false) ||
    serviceName.toLowerCase().includes(q) ||
    vaultName.toLowerCase().includes(q) ||
    e.id.toLowerCase().includes(q)
  );
}
