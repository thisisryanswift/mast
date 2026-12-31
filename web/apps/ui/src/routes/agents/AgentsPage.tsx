import { useState } from "react";
import { Navigate, useSearchParams } from "react-router-dom";
import { Download, Plus } from "lucide-react";
import { PageHeader } from "@/components/PageHeader";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { useApi } from "@/app/ApiContext";
import { ApiError, errorMessage } from "@/lib/api";
import { AgentsTab } from "./AgentsTab";

export { GrantsPage } from "./GrantsPage";

export function AgentsPage() {
  const api = useApi();
  const [params] = useSearchParams();
  const [creatingAgent, setCreatingAgent] = useState(false);
  const [caBusy, setCaBusy] = useState(false);
  const [caError, setCaError] = useState<string | null>(null);

  // Preserve legacy deep links (`/agents?tab=policies&...` or `/agents?tab=grants&...`).
  const paramTab = params.get("tab");
  if (paramTab === "policies" || paramTab === "grants") {
    const next = new URLSearchParams(params);
    next.delete("tab");
    const qs = next.toString();
    return <Navigate to={qs ? `/grants?${qs}` : "/grants"} replace />;
  }

  const downloadCaCert = async () => {
    setCaBusy(true);
    setCaError(null);
    try {
      const pem = await api.downloadCaCert();
      if (typeof URL.createObjectURL === "function") {
        const href = URL.createObjectURL(new Blob([pem], { type: "application/x-pem-file" }));
        const a = Object.assign(document.createElement("a"), { href, download: "mast-proxy-ca.pem" });
        a.click();
        URL.revokeObjectURL(href);
      }
    } catch (e) {
      setCaError(
        e instanceof ApiError && e.status === 404
          ? "The HTTPS CONNECT MITM proxy is disabled (start the server with --proxy-bind)."
          : errorMessage(e),
      );
    } finally {
      setCaBusy(false);
    }
  };

  return (
    <div className="lg:flex lg:h-[calc(100dvh-5rem)] lg:flex-col">
      <div className="shrink-0">
        <PageHeader
          plate="compass"
          title="Agents"
          description="Agent identities and revocable Bearer tokens."
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="secondary"
                title="Root CA PEM for agent hosts routing HTTPS through MAST's CONNECT proxy"
                onClick={downloadCaCert}
                loading={caBusy}
              >
                <Download className="h-3.5 w-3.5 shrink-0" aria-hidden /> Download MITM CA Cert
              </Button>
              <Button variant="primary" onClick={() => setCreatingAgent(true)}>
                <Plus className="h-4 w-4 shrink-0" aria-hidden /> New Agent
              </Button>
            </div>
          }
        />
        {caError && (
          <Alert tone="warning" className="mb-4">
            {caError}
          </Alert>
        )}
      </div>
      <div className="flex min-h-0 flex-1 flex-col">
        <AgentsTab creating={creatingAgent} onCreating={setCreatingAgent} />
      </div>
    </div>
  );
}
