import { useEffect, useId, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ArrowRight, ChevronLeft, ChevronRight, FileKey2, Lock, LockOpen, Pencil, Plus, Trash2, Users } from "lucide-react";
import { ActionForm } from "@/components/ActionForm";
import { LoadError, LoadingSkeleton } from "@/components/Loaded";
import { NameSlugFields } from "@/components/NameSlugFields";
import { PageHeader, EmptyState } from "@/components/PageHeader";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Input, Field } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { useApi } from "@/app/ApiContext";
import { cn } from "@/lib/cn";
import { useAction } from "@/lib/hooks";
import { canEditServices, canManageVault, vaultRole } from "@/lib/roles";
import type { LockPolicy, PatchVaultRequest, UnmatchedHostPolicy, VaultDto } from "@/lib/types";
import { useDialogWrite } from "@/lib/useDialogWrite";
import { useVaults } from "@/lib/vaults";
import { LEDGER_ROW, LEDGER_ROW_TOP } from "../services/serviceMeta";
import { RecoveryKitDialog } from "./RecoveryKit";
import { VaultMembersDialog } from "./VaultMembersDialog";

/** The one active action about an existing Vault (`edit` renders inline in the detail pane). */
type VaultDialog = { kind: "unlock" | "recovery" | "members" | "edit" | "delete"; vault: VaultDto };

/**
 * The open action after a refresh, with the Vault as it is now. Edit, Delete and Unlock stay open
 * for a Vault that is gone: they show what the server said about it.
 */
function afterRefresh(open: VaultDialog, vaults: VaultDto[]): VaultDialog | null {
  const vault = vaults.find((v) => v.id === open.vault.id);
  switch (open.kind) {
    case "members":
      return vault ? { ...open, vault } : null;
    case "recovery":
      return vault && canManageVault(vault) ? { ...open, vault } : null;
    case "unlock":
      return vault?.unlocked ? null : open;
    default:
      if (!vault) return open;
      return canManageVault(vault) ? { ...open, vault } : null;
  }
}

const lockPolicyLabel = (policy: LockPolicy) => (policy === "ram_locked" ? "RAM-Locked" : "Auto-Unlock");

const fmtAutoLock = (seconds: number) => (seconds % 60 ? `${seconds}s` : `${seconds / 60}m`);

export function VaultsPage() {
  const api = useApi();
  const [params, setParams] = useSearchParams();
  const oauthConnected = params.get("oauth") === "connected" ? params.get("service") : null;
  const oauthError = params.get("oauth") === "error" ? (params.get("reason") ?? "unknown") : null;
  const dismissOAuth = () =>
    setParams(
      (prev) => {
        for (const key of ["oauth", "service", "reason"]) prev.delete(key);
        return prev;
      },
      { replace: true },
    );
  const { vaults, loading, error, refresh, setVaults } = useVaults();
  const [creating, setCreating] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [mobileDetailOpen, setMobileDetailOpen] = useState(false);
  const [dialog, setDialog] = useState<VaultDialog | null>(null);

  const about = (kind: VaultDialog["kind"]) => (dialog?.kind === kind ? dialog.vault : null);
  const editing = about("edit");
  const deleting = about("delete");
  const closeDialog = () => setDialog(null);

  const replace = (v: VaultDto) => setVaults((list) => list.map((x) => (x.id === v.id ? v : x)));

  useEffect(() => {
    if (vaults) setDialog((open) => open && afterRefresh(open, vaults));
  }, [vaults]);

  const items = vaults ?? [];
  const selected = items.find((v) => v.id === selectedId) ?? items[0] ?? null;
  const activeId = creating ? null : (editing?.id ?? selected?.id);
  const showMobileDetail = mobileDetailOpen && Boolean(creating || editing || selected);

  return (
    // Matches AppShell <main>'s desktop vertical padding (md:py-8 md:pb-12 = 5rem).
    <div className="lg:flex lg:h-[calc(100dvh-5rem)] lg:flex-col">
      <div className="shrink-0">
        <PageHeader
          plate="lock"
          title="Vaults"
          description="Encrypted lock boundaries for Services and Credentials."
          actions={
            <Button
              variant="primary"
              className="min-h-11 sm:min-h-0"
              onClick={() => {
                setCreating(true);
                setDialog((cur) => (cur?.kind === "edit" ? null : cur));
                setMobileDetailOpen(true);
              }}
            >
              <Plus className="h-4 w-4" aria-hidden /> Create Vault
            </Button>
          }
        />
        {oauthConnected && (
          <Alert tone="success" title="OAuth 2.1 connected" className="mb-4">
            Credential for <code className="font-mono">{oauthConnected}</code> stored encrypted.{" "}
            <button type="button" className="underline" onClick={dismissOAuth}>
              Dismiss
            </button>
          </Alert>
        )}
        {oauthError && (
          <Alert tone="danger" title="OAuth 2.1 enrollment failed" className="mb-4">
            Upstream authorization did not complete (<code className="font-mono">{oauthError}</code>).{" "}
            <button type="button" className="underline" onClick={dismissOAuth}>
              Dismiss
            </button>
          </Alert>
        )}
        {error && <LoadError error={error} onRetry={refresh} />}
      </div>

      {loading && !vaults ? (
        <LoadingSkeleton what="Vaults" rows={4} />
      ) : !vaults ? null : items.length === 0 && !editing && !creating ? (
        <EmptyState plate="lock" title="No Vaults yet">
          Create a Vault to start adding MCP Services and Credentials.
        </EmptyState>
      ) : (
        <div className="grid grid-cols-1 overflow-hidden rounded-sm border border-border bg-surface lg:min-h-0 lg:flex-1 lg:grid-cols-[276px_minmax(0,1fr)] lg:grid-rows-[minmax(0,1fr)] xl:grid-cols-[296px_minmax(0,1fr)]">
          {/* Left index pane */}
          <div
            className={cn(
              "flex min-h-0 min-w-0 flex-col border-border bg-bg/35 lg:border-r",
              showMobileDetail ? "hidden lg:flex" : "flex",
            )}
          >
            <div className="min-h-0 flex-1 lg:overflow-y-auto">
              {items.length === 0 ? (
                <p className="px-4 py-6 text-xs text-muted">No Vaults yet.</p>
              ) : (
                <ul aria-label="Vaults" className="divide-y divide-border/55">
                  {items.map((v) => {
                    const active = activeId === v.id;
                    return (
                      <li key={v.id}>
                        <button
                          type="button"
                          aria-current={active ? "true" : undefined}
                          onClick={() => {
                            setCreating(false);
                            setSelectedId(v.id);
                            setMobileDetailOpen(true);
                            if (dialog?.kind === "edit" && dialog.vault.id !== v.id) setDialog(null);
                          }}
                          className={cn(
                            "flex min-h-11 w-full items-center gap-2.5 px-3.5 py-2.5 text-left transition-colors sm:min-h-0",
                            active ? "bg-surface-2 text-fg" : "text-fg hover:bg-surface-2/55",
                          )}
                        >
                          <div className="min-w-0 flex-1">
                            <div className="truncate text-[13.5px] font-semibold leading-snug">{v.display_name}</div>
                            <div className="truncate text-xs tabular-nums text-muted">
                              {v.service_count} service{v.service_count === 1 ? "" : "s"}
                              {!v.unlocked && (
                                <>
                                  {" · "}
                                  <span className="font-medium text-ask-ink">Locked</span>
                                </>
                              )}
                            </div>
                          </div>
                          {active && <ChevronRight className="h-3.5 w-3.5 shrink-0 text-muted" aria-hidden />}
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </div>

          {/* Right editorial inspector / inline edit or create pane */}
          <div
            className={cn(
              "flex min-h-0 min-w-0 flex-col bg-surface lg:overflow-y-auto",
              showMobileDetail ? "flex" : "hidden lg:flex",
            )}
          >
            {creating ? (
              <CreateVaultPane
                onClose={() => {
                  setCreating(false);
                  if (items.length === 0) setMobileDetailOpen(false);
                }}
                onCreated={(v) => {
                  setVaults((l) => [...l, v]);
                  setSelectedId(v.id);
                  setMobileDetailOpen(true);
                }}
                onRefresh={refresh}
              />
            ) : editing ? (
              <EditVaultPane
                key={editing.id}
                vault={editing}
                onClose={closeDialog}
                onSaved={replace}
                onRefresh={refresh}
              />
            ) : selected ? (
              <VaultDetail
                key={selected.id}
                vault={selected}
                onChange={replace}
                onOpen={(kind) => setDialog({ kind, vault: selected })}
                onBack={() => setMobileDetailOpen(false)}
              />
            ) : null}
          </div>
        </div>
      )}

      <UnlockVaultDialog vault={about("unlock")} onClose={closeDialog} onUnlocked={replace} onRefresh={refresh} />
      <RecoveryKitDialog vault={about("recovery")} onClose={closeDialog} />
      <VaultMembersDialog
        vault={about("members")}
        onClose={closeDialog}
        onChanged={(v) => {
          if (v) replace(v);
          void refresh();
        }}
      />
      <ConfirmDialog
        open={!!deleting}
        title={`Delete ${deleting?.display_name ?? "Vault"}?`}
        confirmLabel="Delete Vault"
        confirmText={deleting?.slug}
        onClose={closeDialog}
        onConfirm={async (signal) => {
          if (!deleting) return;
          await api.deleteVault(deleting.id, signal);
          setVaults((l) => l.filter((x) => x.id !== deleting.id));
          setMobileDetailOpen(false);
        }}
        onAborted={refresh}
        onUnavailable={refresh}
      >
        <Alert tone="danger" title="This cannot be undone">
          The Vault Key and all {deleting?.service_count ?? 0} Service(s) with their encrypted Credentials and Grants are destroyed.
          Export a Recovery Kit first if you might need them.
        </Alert>
      </ConfirmDialog>
    </div>
  );
}

/** Editorial ledger detail inspector for the currently selected Vault (A1 grammar, matching Services). */
function VaultDetail({
  vault: v,
  onChange,
  onOpen,
  onBack,
}: {
  vault: VaultDto;
  onChange: (v: VaultDto) => void;
  onOpen: (kind: VaultDialog["kind"]) => void;
  onBack: () => void;
}) {
  const api = useApi();
  const toggle = useAction(async () => {
    const r = v.unlocked ? await api.lockVault(v.id) : await api.unlockVault(v.id);
    onChange(r.vault);
  });

  const servicesUrl = `/vaults/${encodeURIComponent(v.slug)}/services?vault_id=${encodeURIComponent(v.id)}`;
  const role = vaultRole(v);
  const canToggleLock = !v.unlocked || canEditServices(v);
  const passthrough = v.unmatched_host_policy === "passthrough";

  return (
    <div className="flex flex-col gap-5 p-5 sm:p-6" aria-label={`Vault ${v.display_name}`}>
      <button
        type="button"
        onClick={onBack}
        className="-my-2 inline-flex min-h-11 w-fit items-center gap-1 text-xs font-medium text-muted hover:text-fg sm:my-0 sm:min-h-0 lg:hidden"
      >
        <ChevronLeft className="h-3.5 w-3.5" aria-hidden /> All Vaults
      </button>

      {/* Editorial header: matches ServiceCard ([Edit] [Trash] only) */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0 flex-1">
          <h2 className="break-words [overflow-wrap:anywhere] font-display text-[30px] font-normal leading-tight text-fg">
            {v.display_name}
          </h2>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-[13px] text-muted">
            <code className="font-mono text-xs">{v.slug}</code>
            <span aria-hidden className="text-border-strong">·</span>
            <span>{lockPolicyLabel(v.lock_policy)}</span>
          </div>
        </div>

        {canManageVault(v) && (
          <div className="flex shrink-0 flex-wrap items-center gap-1">
            <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-0" aria-label={`Edit ${v.display_name}`} onClick={() => onOpen("edit")}>
              <Pencil className="h-3.5 w-3.5" aria-hidden /> Edit
            </Button>
            <Button
              size="icon"
              variant="ghost"
              className="h-11 w-11 text-muted hover:text-deny-ink sm:h-8 sm:w-8"
              aria-label={`Delete ${v.display_name}`}
              onClick={() => onOpen("delete")}
            >
              <Trash2 className="h-4 w-4" aria-hidden />
            </Button>
          </div>
        )}
      </div>

      {toggle.error && <Alert tone="danger">{toggle.error}</Alert>}

      {/* Zero-box hairline ledger table */}
      <dl className="divide-y divide-border/70 border-t border-border/70 text-sm">
        <div className={LEDGER_ROW}>
          <dt className="text-xs font-medium text-muted">Services</dt>
          <dd className="flex min-w-0 items-center justify-between gap-3">
            <span className="min-w-0 flex-1 text-[13.5px] tabular-nums text-fg">
              {v.service_count} service{v.service_count === 1 ? "" : "s"}
            </span>
            <Link
              to={servicesUrl}
              aria-label={`Open ${v.display_name} services`}
              className="inline-flex min-h-11 shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-sm px-3 text-[13px] font-medium text-muted transition-colors hover:bg-surface-2 hover:text-fg active:bg-surface-3 sm:h-8 sm:min-h-0"
            >
              View Services <ArrowRight className="h-3.5 w-3.5" aria-hidden />
            </Link>
          </dd>
        </div>

        <div className={LEDGER_ROW_TOP}>
          <dt className="text-xs font-medium text-muted sm:pt-0.5">Status</dt>
          <dd className="flex min-w-0 items-start justify-between gap-3">
            <div className="min-w-0 flex-1">
              <div
                aria-label={v.unlocked ? "Vault unlocked" : "Vault locked"}
                className={v.unlocked ? "font-medium text-allow-ink" : "font-medium text-ask-ink"}
              >
                {v.unlocked ? "Unlocked" : "Locked"}
              </div>
              <p className="mt-0.5 text-xs text-muted">
                {lockPolicyLabel(v.lock_policy)}
                {v.auto_lock_seconds ? ` · idle auto-lock ${fmtAutoLock(v.auto_lock_seconds)}` : ""}
              </p>
            </div>
            {canToggleLock && (
              <Button
                size="sm"
                variant={v.unlocked ? "ghost" : "success"}
                className="min-h-11 shrink-0 sm:min-h-0"
                onClick={!v.unlocked && v.lock_policy === "ram_locked" ? () => onOpen("unlock") : toggle.run}
                loading={toggle.pending}
              >
                {v.unlocked ? <Lock className="h-3.5 w-3.5" aria-hidden /> : <LockOpen className="h-3.5 w-3.5" aria-hidden />}
                {v.unlocked ? "Lock" : "Unlock"}
              </Button>
            )}
          </dd>
        </div>

        <div className={LEDGER_ROW_TOP}>
          <dt className="text-xs font-medium text-muted sm:pt-0.5">Members</dt>
          <dd className="flex min-w-0 items-start justify-between gap-3">
            <div className="min-w-0 flex-1">
              <div className="text-[13.5px] tabular-nums text-fg">
                {v.member_count !== undefined
                  ? `${v.member_count} member${v.member_count === 1 ? "" : "s"}`
                  : "Vault access"}
              </div>
              <p aria-label={`Role ${role}`} className="mt-0.5 text-xs text-muted">
                Your role: <span className="capitalize">{role}</span>
              </p>
            </div>
            <Button
              size="sm"
              variant="ghost"
              className="min-h-11 shrink-0 sm:min-h-0"
              onClick={() => onOpen("members")}
              aria-label={`Members of ${v.display_name}`}
            >
              <Users className="h-3.5 w-3.5" aria-hidden /> Manage
            </Button>
          </dd>
        </div>

        {canManageVault(v) && (
          <div className={LEDGER_ROW_TOP}>
            <dt className="text-xs font-medium text-muted sm:pt-0.5">Recovery Kit</dt>
            <dd className="flex min-w-0 items-start justify-between gap-3">
              <div className="min-w-0 flex-1">
                <div className="text-[13.5px] text-fg">Offline backup</div>
                <p className="mt-0.5 text-xs text-muted">
                  {v.unlocked
                    ? "Post-quantum encrypted Vault Key bundle"
                    : "Unlock this Vault to export a Recovery Kit"}
                </p>
              </div>
              <Button
                size="sm"
                variant="ghost"
                className="min-h-11 shrink-0 sm:min-h-0"
                disabled={!v.unlocked}
                aria-label="Recovery Kit"
                title={v.unlocked ? "Export Recovery Kit" : "Unlock the Vault first to export a Recovery Kit"}
                onClick={() => onOpen("recovery")}
              >
                <FileKey2 className="h-3.5 w-3.5" aria-hidden /> Export kit
              </Button>
            </dd>
          </div>
        )}

        <div className={LEDGER_ROW_TOP}>
          <dt className="text-xs font-medium text-muted sm:pt-0.5">Unknown hosts</dt>
          <dd className="min-w-0">
            <div>{passthrough ? <Badge tone="ask">Passthrough</Badge> : <span className="text-[13.5px] text-fg">Blocked</span>}</div>
            <p className="mt-0.5 text-xs text-muted">
              {passthrough
                ? "Unmatched proxy domains pass through without credentials."
                : "Unmatched proxy domains are denied by default."}
            </p>
          </dd>
        </div>
      </dl>
    </div>
  );
}

type VaultWriteProps = {
  onClose: () => void;
  /** A write was cancelled, or refused because the Vault is gone or locked. */
  onRefresh: () => void;
};

/** Inline Vault editor mirroring `VaultDetail` row-for-row inside the right pane. */
function EditVaultPane({
  vault,
  onClose,
  onSaved,
  onRefresh,
}: VaultWriteProps & { vault: VaultDto; onSaved: (v: VaultDto) => void }) {
  const api = useApi();
  const nameId = useId();
  const minutesId = useId();
  const policyId = useId();
  const sectionRef = useRef<HTMLElement>(null);
  // Only what the User edited. The rest is neither sent nor rounded to what an input can show.
  const [touched, setTouched] = useState<{ display_name?: string; minutes?: string; policy?: UnmatchedHostPolicy }>({});
  const seconds = vault.auto_lock_seconds;
  const save = useDialogWrite(
    async (signal) => {
      const patch: PatchVaultRequest = {
        ...(touched.display_name !== undefined ? { display_name: touched.display_name.trim() } : {}),
        ...(touched.minutes !== undefined ? { auto_lock_seconds: toSeconds(touched.minutes) } : {}),
        ...(touched.policy !== undefined ? { unmatched_host_policy: touched.policy } : {}),
      };
      return Object.keys(patch).length > 0 ? (await api.patchVault(vault.id, patch, signal)).vault : null;
    },
    {
      onDone: (saved) => {
        if (saved) onSaved(saved);
        onClose();
      },
      onAborted: onRefresh,
      onRefreshVaults: onRefresh,
    },
  );

  const close = () => {
    save.cancel();
    onClose();
  };
  const closeRef = useRef(close);
  closeRef.current = close;
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || document.querySelector('[role="dialog"]')) return;
      const target = e.target;
      if (
        target instanceof Node &&
        target !== document.body &&
        target !== document.documentElement &&
        !sectionRef.current?.contains(target)
      ) {
        return;
      }
      closeRef.current();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  return (
    <section ref={sectionRef} aria-label={`Edit ${vault.display_name}`} className="flex flex-col p-5 sm:p-6">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void save.run();
        }}
        className="flex flex-col gap-5"
      >
        {/* Mirrors VaultDetail header in place */}
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="min-w-0 flex-1">
            <label htmlFor={nameId} className="sr-only">
              Display name
            </label>
            <input
              id={nameId}
              autoFocus
              required
              value={touched.display_name ?? vault.display_name}
              onChange={(e) => setTouched((t) => ({ ...t, display_name: e.target.value }))}
              className="w-full rounded-sm border border-border-strong bg-bg px-2.5 py-0.5 font-display text-[30px] font-normal leading-tight text-fg focus:border-accent focus:outline-none"
            />
            <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[13px] text-muted">
              <code className="font-mono text-xs">{vault.slug}</code>
              <span aria-hidden className="text-border-strong">·</span>
              <span>{lockPolicyLabel(vault.lock_policy)}</span>
            </div>
          </div>
          <div className="flex shrink-0 items-center justify-end gap-1.5 sm:mt-1">
            <Button type="button" size="sm" variant="ghost" className="min-h-11 sm:min-h-0" onClick={close}>
              Cancel
            </Button>
            <Button type="submit" size="sm" variant="primary" className="min-h-11 sm:min-h-0" loading={save.pending}>
              Save changes
            </Button>
          </div>
        </div>

        {save.error && <Alert tone="danger">{save.error}</Alert>}

        {/* Mirrors VaultDetail hairline ledger */}
        <dl className="divide-y divide-border/70 border-t border-border/70 text-sm">
          <div className={LEDGER_ROW_TOP}>
            <dt className="text-xs font-medium text-muted sm:pt-0.5">Lock policy</dt>
            <dd className="min-w-0">
              <div className="text-[13.5px] text-fg">{lockPolicyLabel(vault.lock_policy)}</div>
              <p className="mt-0.5 text-xs text-muted">
                {vault.lock_policy === "auto_unlock"
                  ? "Set at Vault creation — unseals automatically on boot via the host sealed key."
                  : "Set at Vault creation — requires unlock after every restart."}
              </p>
            </dd>
          </div>

          <div className={LEDGER_ROW_TOP}>
            <dt className="sm:pt-1.5">
              <label htmlFor={minutesId} className="text-xs font-medium text-muted">
                Idle auto-lock (minutes)
              </label>
            </dt>
            <dd>
              <Input
                id={minutesId}
                type="number"
                // A shorter timer set elsewhere is fine as long as it is not edited here.
                min={touched.minutes === undefined ? undefined : 1}
                step="any"
                inputMode="decimal"
                placeholder="Off (leave blank)"
                className="h-8 text-[13px]"
                value={touched.minutes ?? (seconds ? String(Math.round((seconds / 60) * 100) / 100) : "")}
                onChange={(e) => setTouched((t) => ({ ...t, minutes: e.target.value }))}
              />
              <p className="mt-1 text-xs text-muted">
                {seconds && seconds % 60 ? `Currently ${seconds} seconds. ` : ""}
                Leave blank to disable idle auto-lock.
              </p>
            </dd>
          </div>

          <div className={LEDGER_ROW_TOP}>
            <dt className="sm:pt-1.5">
              <label htmlFor={policyId} className="text-xs font-medium text-muted">
                Unmatched host policy
              </label>
            </dt>
            <dd>
              <Select
                id={policyId}
                className="h-8 text-[13px]"
                value={touched.policy ?? vault.unmatched_host_policy ?? "deny"}
                onChange={(e) => setTouched((t) => ({ ...t, policy: e.target.value as UnmatchedHostPolicy }))}
              >
                <option value="deny">Block (default — fail-closed)</option>
                <option value="passthrough">Pass through (no credentials)</option>
              </Select>
              <p className="mt-1 text-xs text-muted">
                What the HTTP/CONNECT proxy does when an Agent calls a domain with no matching Service in this Vault.
              </p>
            </dd>
          </div>
        </dl>
      </form>
    </section>
  );
}

function UnlockVaultDialog({
  vault,
  ...props
}: VaultWriteProps & { vault: VaultDto | null; onUnlocked: (v: VaultDto) => void }) {
  // Unmounted when closed, so that a typed password never outlives the dialog.
  return vault && <UnlockVault key={vault.id} vault={vault} {...props} />;
}

function UnlockVault({
  vault,
  onClose,
  onUnlocked,
  onRefresh,
}: VaultWriteProps & { vault: VaultDto; onUnlocked: (v: VaultDto) => void }) {
  const api = useApi();
  const [password, setPassword] = useState("");
  const unlock = useDialogWrite((signal) => api.unlockVault(vault.id, password, signal), {
    onDone: (r) => {
      onUnlocked(r.vault);
      onClose();
    },
    onAborted: onRefresh,
    onRefreshVaults: onRefresh,
  });

  return (
    <Dialog
      open
      onClose={onClose}
      size="sm"
      title={`Unlock ${vault.display_name}`}
      description="This Vault is RAM-Locked. Enter your User password (PQ-wrapped Vault Key) or the Vault master password to unseal it into memory."
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void unlock.run();
        }}
        className="flex flex-col gap-4"
      >
        {unlock.error && <Alert tone="danger">{unlock.error}</Alert>}
        <Field label="User password (or Vault master password)">
          {(id) => (
            <Input id={id} type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
          )}
        </Field>
        <div className="flex flex-wrap justify-end gap-2">
          <Button type="button" variant="ghost" className="min-h-11 sm:min-h-0" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="success" className="min-h-11 sm:min-h-0" loading={unlock.pending} disabled={!password}>
            <LockOpen className="h-4 w-4" aria-hidden /> Unlock Vault
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/** Inline Vault creator inside the right detail pane (matching EditVaultPane and Grants). */
function CreateVaultPane({ onClose, onCreated, onRefresh }: VaultWriteProps & { onCreated: (v: VaultDto) => void }) {
  const api = useApi();
  const sectionRef = useRef<HTMLElement>(null);
  const [f, setF] = useState({
    display_name: "",
    slug: "",
    lock_policy: "auto_unlock" as LockPolicy,
    auto_lock_minutes: "",
    master_password: "",
    unmatched_host_policy: "deny" as UnmatchedHostPolicy,
  });
  const create = useDialogWrite(
    (signal) => {
      const trimmedMaster = f.master_password.trim();
      return api.createVault(
        {
          slug: f.slug,
          display_name: f.display_name.trim(),
          lock_policy: f.lock_policy,
          auto_lock_seconds: toSeconds(f.auto_lock_minutes),
          master_password: f.lock_policy === "ram_locked" && trimmedMaster ? trimmedMaster : undefined,
          unmatched_host_policy: f.unmatched_host_policy,
        },
        signal,
      );
    },
    {
      onDone: (r) => {
        onCreated(r.vault);
        onClose();
      },
      onAborted: onRefresh,
    },
  );

  const close = () => {
    create.cancel();
    onClose();
  };
  const closeRef = useRef(close);
  closeRef.current = close;
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || document.querySelector('[role="dialog"]')) return;
      const target = e.target;
      if (
        target instanceof Node &&
        target !== document.body &&
        target !== document.documentElement &&
        !sectionRef.current?.contains(target)
      ) {
        return;
      }
      e.stopPropagation();
      closeRef.current();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  return (
    <section ref={sectionRef} aria-label="Create Vault" className="flex flex-col gap-5 p-5 sm:p-6">
      <button
        type="button"
        onClick={close}
        className="-my-2 inline-flex min-h-11 w-fit items-center gap-1 text-xs font-medium text-muted hover:text-fg lg:hidden"
      >
        <ChevronLeft className="h-3.5 w-3.5" aria-hidden /> All Vaults
      </button>

      <div className="min-w-0">
        <h2 className="font-display text-[30px] font-normal leading-tight text-fg">Create Vault</h2>
        <p className="mt-1 text-[13px] text-muted">A new lock boundary with its own Vault Key.</p>
      </div>

      <div className="border-t border-border/70 pt-5">
        <ActionForm action={create} submit="Create Vault" onCancel={close}>
          <NameSlugFields
            value={f}
            onChange={(change) => setF((s) => ({ ...s, ...change }))}
            slugHint="Used in MCP endpoint URLs: /mcp/<vault>/<service>"
          />
          <Field label="Vault Lock Policy">
            {(id) => (
              <Select id={id} value={f.lock_policy} onChange={(e) => setF((s) => ({ ...s, lock_policy: e.target.value as LockPolicy }))}>
                <option value="auto_unlock">Auto-Unlock — unseals on boot via host sealed key</option>
                <option value="ram_locked">RAM-Locked — requires unlock with your User password (or Vault master password) after restart</option>
              </Select>
            )}
          </Field>
          {f.lock_policy === "ram_locked" && (
            <Field
              label="Vault master password (optional)"
              hint="Leave blank to unlock with your User password via ML-KEM-768 + X25519 key wrapping, or set a 12+ character fallback Vault master password."
            >
              {(id) => (
                <Input id={id} type="password" autoComplete="new-password" minLength={12} value={f.master_password} onChange={(e) => setF((s) => ({ ...s, master_password: e.target.value }))} />
              )}
            </Field>
          )}
          <UnmatchedHostPolicyField value={f.unmatched_host_policy} onChange={(p) => setF((s) => ({ ...s, unmatched_host_policy: p }))} />
          <Field label="Auto-lock after (minutes, optional)">
            {(id) => (
              <Input id={id} type="number" min={1} inputMode="numeric" value={f.auto_lock_minutes} onChange={(e) => setF((s) => ({ ...s, auto_lock_minutes: e.target.value }))} />
            )}
          </Field>
        </ActionForm>
      </div>
    </section>
  );
}

/** Minutes as typed. None, or none that make sense, are no timer. */
const toSeconds = (minutes: string) => (Number(minutes) > 0 ? Math.round(Number(minutes) * 60) : null);

function UnmatchedHostPolicyField({ value, onChange }: { value: UnmatchedHostPolicy; onChange: (p: UnmatchedHostPolicy) => void }) {
  return (
    <Field label="Unmatched host policy" hint="What the HTTP/CONNECT proxy does when an Agent calls a domain with no matching Service in this Vault.">
      {(id) => (
        <Select id={id} value={value} onChange={(e) => onChange(e.target.value as UnmatchedHostPolicy)}>
          <option value="deny">Block (default — fail-closed)</option>
          <option value="passthrough">Pass through (no credentials)</option>
        </Select>
      )}
    </Field>
  );
}
