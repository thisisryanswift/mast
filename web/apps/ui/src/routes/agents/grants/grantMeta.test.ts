import { describe, expect, it } from "vitest";
import { grantDto, service } from "@/test/utils";
import { grantEndpointPath, inboundEndpoints } from "./grantMeta";

describe("grantEndpointPath", () => {
  it("prefers the Grant's own path, and shows none if the server says there is none", () => {
    expect(grantEndpointPath(grantDto({ mcp_endpoint_path: "/mcp/u/bob/work/github" }), service())).toBe(
      "/mcp/u/bob/work/github",
    );
    expect(grantEndpointPath(grantDto({ mcp_endpoint_path: "/proxy/work/api" }), null)).toBe("/proxy/work/api/");
    expect(grantEndpointPath(grantDto({ mcp_endpoint_path: "" }), service())).toBeNull();
  });

  it("falls back to the Service's path, and to none without a Service", () => {
    const mcp = service({ service_kind: "mcp_remote", mcp_endpoint_path: "/mcp/personal/github" });
    expect(grantEndpointPath(null, mcp)).toBe("/mcp/personal/github");
    expect(grantEndpointPath(null, null)).toBeNull();
  });
});

describe("inboundEndpoints", () => {
  const inbound = { owner_username: "a b", vault_slug: "work", service_slug: "github" };

  it("offers only the endpoint the server names", () => {
    expect(inboundEndpoints(grantDto({ ...inbound, mcp_endpoint_path: "/mcp/u/a/work/github" }))).toEqual({
      mcp: "/mcp/u/a/work/github",
    });
    expect(inboundEndpoints(grantDto({ ...inbound, mcp_endpoint_path: "/proxy/u/a/work/github" }))).toEqual({
      proxy: "/proxy/u/a/work/github/",
    });
    expect(inboundEndpoints(grantDto({ ...inbound, mcp_endpoint_path: "" }))).toEqual({});
  });

  it("builds escaped owner-prefixed paths if the server names none", () => {
    expect(inboundEndpoints(grantDto({ ...inbound, mcp_endpoint_path: undefined }))).toEqual({
      mcp: "/mcp/u/a%20b/work/github",
      proxy: "/proxy/u/a%20b/work/github/",
    });
  });
});
