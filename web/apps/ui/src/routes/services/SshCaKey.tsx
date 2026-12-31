import { CopyButton } from "@/components/CopyButton";
import { LoadError, LoadingSkeleton } from "@/components/Loaded";
import { useApi } from "@/app/ApiContext";
import { useResource } from "@/lib/hooks";

/** Displays the Service's OpenSSH CA public key with `TrustedUserCAKeys` setup steps. */
export function SshCaKeyPanel({ serviceId, initialKey }: { serviceId: string; initialKey?: string }) {
  const api = useApi();
  const key = useResource(
    () => (initialKey ? Promise.resolve(initialKey) : api.getSshCaPublicKey(serviceId).then((r) => r.ca_public_key)),
    [serviceId, initialKey],
  );
  const caFile = "/etc/ssh/mast_user_ca.pub";

  if (key.error) {
    return (
      <LoadError
        title="Could not load CA public key"
        error={key.error}
        onRetry={key.reload}
        reloading={key.reloading}
      />
    );
  }
  if (!key.data) return <LoadingSkeleton what="CA public key" rows={1} />;

  return (
    <div className="flex flex-col gap-3 text-sm">
      <div className="flex items-start gap-2 rounded-sm border border-border bg-bg p-3">
        <code aria-label="SSH CA public key" className="min-w-0 flex-1 break-all font-mono text-xs">
          {key.data}
        </code>
        <CopyButton value={key.data} label="Copy CA key" />
      </div>
      <ol className="list-decimal space-y-1 pl-5 text-xs text-muted">
        <li>
          Save the key on each target host as <code className="font-mono text-fg">{caFile}</code>.
        </li>
        <li>
          Add <code className="font-mono text-fg">TrustedUserCAKeys {caFile}</code> to{" "}
          <code className="font-mono">sshd_config</code> and reload sshd.
        </li>
        <li>
          Grant an Agent <code className="font-mono text-fg">ssh:sign</code> with explicit principals; certificates live 5–15
          minutes.
        </li>
      </ol>
    </div>
  );
}
