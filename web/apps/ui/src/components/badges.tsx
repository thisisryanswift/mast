import { Lock, LockOpen, ShieldCheck, ShieldQuestion, ShieldX, Atom } from "lucide-react";
import { Badge } from "./ui/badge";
import type { LockPolicy, PolicyEffect, UnmatchedHostPolicy } from "@/lib/types";

export function LockBadge({ unlocked }: { unlocked: boolean }) {
  return unlocked ? (
    <Badge tone="allow" aria-label="Vault unlocked">
      <LockOpen className="h-3 w-3" aria-hidden /> Unlocked
    </Badge>
  ) : (
    <Badge tone="ask" aria-label="Vault locked">
      <Lock className="h-3 w-3" aria-hidden /> Locked
    </Badge>
  );
}

export function LockPolicyBadge({ policy }: { policy: LockPolicy }) {
  return <Badge tone="neutral">{policy === "auto_unlock" ? "Auto-Unlock" : "RAM-Locked"}</Badge>;
}

export function UnmatchedHostPolicyBadge({ policy }: { policy: UnmatchedHostPolicy }) {
  return policy === "passthrough" ? (
    <Badge tone="ask" title="Unmatched explicit proxy hosts pass through">
      Passthrough
    </Badge>
  ) : (
    <Badge tone="neutral" title="Unmatched explicit proxy hosts are denied (fail-closed)">
      Unmatched: Deny
    </Badge>
  );
}

const effectIcon = { allow: ShieldCheck, ask: ShieldQuestion, deny: ShieldX } as const;
const effectLabel: Record<PolicyEffect, string> = { allow: "Allow", ask: "Ask", deny: "Deny" };

export function EffectChip({ effect }: { effect: PolicyEffect }) {
  const Icon = effectIcon[effect];
  return (
    <Badge tone={effect}>
      <Icon className="h-3 w-3" aria-hidden />
      {effectLabel[effect]}
    </Badge>
  );
}

export function PqBadge({ children = "X25519MLKEM768" }: { children?: string }) {
  return (
    <Badge tone="pq" title="Post-quantum hybrid cryptography">
      <Atom className="h-3 w-3" aria-hidden />
      {children}
    </Badge>
  );
}
