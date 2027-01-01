import type { AgentDto, DirectoryAgentDto, GrantDto, ServiceDto } from "@/lib/types";
import { proxyPath } from "../../services/serviceMeta";

/** Shown with the Grant it is about, even if another one is selected by then. */
export type GrantNotice = { target: string; label: string } & (
  | { kind: "saved" | "conflict" }
  | { kind: "error"; message: string }
);

/** What Grants refer to by ID. */
export type GrantLookup = {
  ownById: ReadonlyMap<string, AgentDto>;
  /** Agents of other Users. */
  crossById: ReadonlyMap<string, DirectoryAgentDto>;
  serviceById: ReadonlyMap<string, ServiceDto>;
};

/** Agent-plane endpoint path for a Grant, respecting Service kind and cross-User prefixes. */
export function grantEndpointPath(grant: GrantDto | null, service: ServiceDto | null): string | null {
  if (grant?.mcp_endpoint_path !== undefined) {
    if (grant.mcp_endpoint_path === "") return null;
    if (grant.mcp_endpoint_path.startsWith("/proxy/")) {
      return grant.mcp_endpoint_path.endsWith("/") ? grant.mcp_endpoint_path : `${grant.mcp_endpoint_path}/`;
    }
    return grant.mcp_endpoint_path;
  }
  if (!service) return null;
  if (service.service_kind === "http_upstream") return proxyPath(service);
  if (service.service_kind === "mcp_remote") return service.mcp_endpoint_path;
  return null;
}

/** Agent-plane endpoints for an inbound cross-User Grant (`/mcp/u/<owner>/…`, `/proxy/u/<owner>/…`). */
export function inboundEndpoints(g: GrantDto): { mcp?: string; proxy?: string } {
  if (g.mcp_endpoint_path === "") return {};
  if (g.mcp_endpoint_path?.startsWith("/proxy/")) {
    return { proxy: g.mcp_endpoint_path.endsWith("/") ? g.mcp_endpoint_path : `${g.mcp_endpoint_path}/` };
  }
  if (g.mcp_endpoint_path?.startsWith("/mcp/")) {
    return { mcp: g.mcp_endpoint_path };
  }
  const owner = encodeURIComponent(g.owner_username ?? "");
  const tail = `${encodeURIComponent(g.vault_slug)}/${encodeURIComponent(g.service_slug)}`;
  return {
    mcp: `/mcp/u/${owner}/${tail}`,
    proxy: `/proxy/u/${owner}/${tail}/`,
  };
}

export function grantMatchesQuery(
  g: GrantDto,
  query: string,
  { ownById, crossById, serviceById }: GrantLookup,
): boolean {
  if (!query) return true;
  const q = query.toLowerCase();
  const own = ownById.get(g.agent_id);
  const cross = crossById.get(g.agent_id);
  const svc = serviceById.get(g.service_id);
  return [
    g.agent_slug,
    own?.display_name ?? "",
    cross?.owner_username ?? "",
    g.owner_username ?? "",
    g.vault_slug,
    g.service_slug,
    `${g.vault_slug}/${g.service_slug}`,
    svc?.display_name ?? "",
    g.status,
  ].some((s) => s.toLowerCase().includes(q));
}

/** An Agent's display name, or `@owner / slug` for another User's. */
export function agentDisplay(agentId: string, fallbackSlug: string, { ownById, crossById }: GrantLookup): string {
  const cross = crossById.get(agentId);
  if (cross) return `@${cross.owner_username} / ${cross.slug}`;
  return ownById.get(agentId)?.display_name ?? fallbackSlug;
}
