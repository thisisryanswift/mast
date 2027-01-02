import { ArrowDownRight, ChevronRight, ShieldCheck, ShieldX, X } from "lucide-react";
import { CopyButton } from "@/components/CopyButton";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { formatTime, truncateHash } from "@/lib/format";
import type { AuditVerifyResponse } from "@/lib/types";
import { formatClock } from "./auditMeta";

const VERIFY_ARCHIVE_CMD = "mast audit verify-archive <archive.jsonl>";

export function AuditVerifyBanner({
  verify,
  verifiedAt,
  verifyError,
  verifying,
  isMember,
  onRetry,
  onDismissReceipt,
  onDismissError,
  onJumpToSeq,
}: {
  verify: AuditVerifyResponse | null;
  verifiedAt: number | null;
  verifyError: string | null;
  verifying: boolean;
  isMember: boolean;
  onRetry: () => void;
  onDismissReceipt: () => void;
  onDismissError: () => void;
  onJumpToSeq: (seq: number) => void;
}) {
  if (!verify && !verifyError) return null;

  return (
    <div className="mb-4 flex flex-col gap-2.5">
      {verifyError && (
        <Alert tone="danger" title="Chain verification failed">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>{verifyError}</span>
            <div className="flex flex-wrap items-center gap-1.5">
              <Button size="sm" variant="secondary" className="min-h-11 sm:min-h-0" loading={verifying} onClick={onRetry}>
                Retry
              </Button>
              <Button size="sm" variant="ghost" className="min-h-11 sm:min-h-0" onClick={onDismissError}>
                Dismiss
              </Button>
            </div>
          </div>
        </Alert>
      )}

      {verify && (
        <Alert
          tone={verify.valid ? "success" : "danger"}
          className="tabular-nums"
          title={
            <span className="flex flex-wrap items-center justify-between gap-2">
              <span>
                {verify.valid
                  ? "Audit chain valid"
                  : `Audit chain broken at #${verify.first_invalid_seq?.toLocaleString() ?? "?"}`}
              </span>
              <span className="flex items-center gap-2 font-normal text-xs text-muted">
                {verifiedAt != null && (
                  <time dateTime={new Date(verifiedAt).toISOString()} title={formatTime(verifiedAt)}>
                    Verified {formatClock(verifiedAt)}
                  </time>
                )}
                <button
                  type="button"
                  onClick={onDismissReceipt}
                  aria-label="Dismiss verification receipt"
                  className="-my-2 -mr-1 inline-flex size-11 items-center justify-center rounded-sm text-muted hover:bg-surface-2 hover:text-fg sm:my-0 sm:size-7"
                >
                  <X className="h-4 w-4" aria-hidden />
                </button>
              </span>
            </span>
          }
        >
          <div className="flex flex-col gap-2">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[13px]">
              <span className="inline-flex items-center gap-1">
                {verify.valid ? (
                  <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden />
                ) : (
                  <ShieldX className="h-3.5 w-3.5 shrink-0" aria-hidden />
                )}
                {verify.checked_count.toLocaleString()} {verify.checked_count === 1 ? "event" : "events"} checked
                {isMember && <span className="text-muted">(instance-wide)</span>}
              </span>

              {verify.checkpoint_seq != null && (
                <span className="inline-flex flex-wrap items-center gap-1.5">
                  <span>since archive checkpoint #{verify.checkpoint_seq.toLocaleString()}</span>
                  {verify.checkpoint_hash_hex && (
                    <>
                      <code className="font-mono text-xs" title={verify.checkpoint_hash_hex}>
                        {truncateHash(verify.checkpoint_hash_hex, 12, 8)}
                      </code>
                      <CopyButton
                        value={verify.checkpoint_hash_hex}
                        label="Copy checkpoint"
                        className="min-h-11 px-2 text-xs sm:h-7 sm:min-h-0"
                      />
                    </>
                  )}
                </span>
              )}

              {verify.head_hash_hex && (
                <span className="inline-flex flex-wrap items-center gap-1.5">
                  <span className="font-mono text-xs" title={verify.head_hash_hex}>
                    head {truncateHash(verify.head_hash_hex, 16, 8)}
                  </span>
                  <CopyButton
                    value={verify.head_hash_hex}
                    label="Copy head"
                    className="min-h-11 px-2 text-xs sm:h-7 sm:min-h-0"
                  />
                </span>
              )}
            </div>

            {!verify.valid && (
              <div className="flex flex-wrap items-center gap-2 border-t border-deny/25 pt-2 text-[13px]">
                {verify.first_invalid_seq != null && (
                  <Button
                    size="sm"
                    variant="danger"
                    className="min-h-11 sm:min-h-0"
                    onClick={() => onJumpToSeq(verify.first_invalid_seq!)}
                  >
                    <ArrowDownRight className="h-3.5 w-3.5" aria-hidden />
                    Jump to #{verify.first_invalid_seq.toLocaleString()}
                  </Button>
                )}
                <span className="text-fg">
                  {verify.signature_valid === false
                    ? "Checkpoint hybrid signature verification failed. "
                    : ""}
                  Preserve a copy of the database before restarting, use Panic Lock to seal Vaults if tampering is
                  suspected, and check any archived files offline.
                </span>
              </div>
            )}

            {verify.signed_checkpoint && (
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1 border-t border-border/50 pt-1.5 text-xs">
                <span className="font-medium text-muted">
                  Signed {verify.signed_checkpoint.kind} checkpoint #{verify.signed_checkpoint.seq.toLocaleString()}
                </span>
                <code className="font-mono text-fg">{verify.signed_checkpoint.suite_id}</code>
                <span className="text-muted">key</span>
                <code className="font-mono" title={verify.signed_checkpoint.key_id}>
                  {truncateHash(verify.signed_checkpoint.key_id, 12, 8)}
                </code>
                <CopyButton
                  value={verify.signed_checkpoint.key_id}
                  label="Copy key ID"
                  className="min-h-11 px-2 text-xs sm:h-7 sm:min-h-0"
                />
              </div>
            )}

            {verify.archive_sha256_hex && (
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1 border-t border-border/50 pt-1.5 text-xs">
                <span className="font-medium text-muted">Archive SHA-256</span>
                <code className="select-all break-all font-mono">{verify.archive_sha256_hex}</code>
                <CopyButton
                  value={verify.archive_sha256_hex}
                  label="Copy SHA-256"
                  className="min-h-11 px-2 text-xs sm:h-7 sm:min-h-0"
                />
                {verify.archived_at != null && (
                  <span className="text-muted">
                    Archived{" "}
                    <time dateTime={new Date(verify.archived_at).toISOString()}>{formatTime(verify.archived_at)}</time>
                  </span>
                )}
              </div>
            )}

            {(verify.archive_sha256_hex || verify.checkpoint_seq != null) && (
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
                <span>
                  Offline check: <code className="font-mono text-fg">{VERIFY_ARCHIVE_CMD}</code>
                </span>
                <CopyButton
                  value={VERIFY_ARCHIVE_CMD}
                  label="Copy command"
                  className="min-h-11 px-2 text-xs sm:h-7 sm:min-h-0"
                />
              </div>
            )}

            {(verify.head_hash_hex || verify.checkpoint_hash_hex) && (
              <details className="group text-xs">
                <summary className="inline-flex min-h-11 list-none cursor-pointer items-center gap-1 font-medium text-muted hover:text-fg sm:min-h-6 [&::-webkit-details-marker]:hidden">
                  <ChevronRight
                    className="h-3.5 w-3.5 shrink-0 transition-transform group-open:rotate-90"
                    aria-hidden
                  />
                  Full receipt hashes
                </summary>
                <div className="mt-1.5 flex flex-col gap-1.5 rounded-sm border border-border/60 bg-bg/60 p-2.5 font-mono text-[11px] leading-relaxed">
                  {verify.head_hash_hex && (
                    <div className="break-all">
                      <span className="mr-2 font-sans font-medium text-muted">Head SHA-512:</span>
                      <code className="select-all text-fg">{verify.head_hash_hex}</code>
                    </div>
                  )}
                  {verify.checkpoint_hash_hex && (
                    <div className="break-all">
                      <span className="mr-2 font-sans font-medium text-muted">Checkpoint SHA-512:</span>
                      <code className="select-all text-fg">{verify.checkpoint_hash_hex}</code>
                    </div>
                  )}
                  {verify.signed_checkpoint && (
                    <div className="break-all">
                      <span className="mr-2 font-sans font-medium text-muted">Signing key ID:</span>
                      <code className="select-all text-fg">{verify.signed_checkpoint.key_id}</code>
                    </div>
                  )}
                </div>
              </details>
            )}
          </div>
        </Alert>
      )}
    </div>
  );
}
