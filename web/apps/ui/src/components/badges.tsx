import { Lock, LockOpen, ShieldCheck, ShieldQuestion, ShieldX, Atom } from "lucide-react";
import { Badge } from "./ui/badge";
import type { LockPolicy, PolicyEffect } from "@/lib/types";

export function LockBadge({ unlocked }: { unlocked: boolean }) {
  return unlocked ? (
    <Badge tone="allow" aria-label="Vault unlocked">
      <LockOpen className="h-3 w-3" aria-hidden /> Unlocked
    </Badge>
  ) : (
    <Badge tone="deny" aria-label="Vault locked">
      <Lock className="h-3 w-3" aria-hidden /> Locked
    </Badge>
  );
}

export function LockPolicyBadge({ policy }: { policy: LockPolicy }) {
  return policy === "auto_unlock" ? (
    <Badge tone="info">Auto-Unlock</Badge>
  ) : (
    <Badge tone="ask">RAM-Locked</Badge>
  );
}

const effectIcon = { allow: ShieldCheck, ask: ShieldQuestion, deny: ShieldX } as const;

export function EffectChip({ effect }: { effect: PolicyEffect }) {
  const Icon = effectIcon[effect];
  return (
    <Badge tone={effect}>
      <Icon className="h-3 w-3" aria-hidden />
      {effect}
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
