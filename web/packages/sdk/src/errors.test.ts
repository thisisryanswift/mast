import { describe, expect, it } from "vitest";
import { MastSdkError } from "./index.js";

const refused = (status: number, body: unknown) =>
  MastSdkError.fromResponse(new Response(JSON.stringify(body), { status, statusText: "Refused" }));

describe("MastSdkError.fromResponse", () => {
  it.each([
    ["a non-string message", { code: "conflict", message: {} }],
    ["no message", { code: "conflict" }],
    ["non-object details", { code: "conflict", message: "m", details: 3 }],
    ["array details", { code: "conflict", message: "m", details: ["x"] }],
    ["null details", { code: "conflict", message: "m", details: null }],
    ["a non-string code", { code: 7, message: "m", details: {} }],
    ["nothing valid", { code: "unexpected", message: {}, details: 3 }],
    ["no object", "conflict"],
  ])("ignores an envelope with %s", async (_, error) => {
    const err = await refused(403, { error });
    expect(err).toMatchObject({ status: 403, code: "forbidden", message: "Refused", details: {} });
    expect(err.responseCode).toBeUndefined();
  });

  it("keeps the code of a proxy refusal apart from the codes it knows", async () => {
    const err = await refused(403, { error: { code: "service_disabled", message: "Service is disabled" } });
    expect(err).toMatchObject({
      status: 403,
      code: "forbidden",
      responseCode: "service_disabled",
      message: "Service is disabled",
      details: {},
    });
  });

  it.each(["constructor", "toString", "mcp_error"])("does not take %s for a server code", async (code) => {
    expect(await refused(409, { error: { code, message: "m" } })).toMatchObject({ code: "conflict", responseCode: code });
  });

  it("reports an upstream authentication failure without extending MastErrorCode", async () => {
    const err = await refused(502, { error: { code: "upstream_auth_failed", message: "Credential refused", details: {} } });
    expect(err).toMatchObject({
      status: 502,
      code: "internal_error",
      responseCode: "upstream_auth_failed",
      message: "Credential refused",
    });
  });

  it("repeats a known code as it was sent", async () => {
    const err = await refused(423, { error: { code: "vault_locked", message: "Vault is locked", details: { vault_id: "v" } } });
    expect(err).toMatchObject({ code: "vault_locked", responseCode: "vault_locked", details: { vault_id: "v" } });
  });
});
