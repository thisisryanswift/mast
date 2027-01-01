import { describe, expect, it } from "vitest";
import { MastSdkError, readErrorResponse } from "./index.js";

const refused = (status: number, body: unknown) =>
  MastSdkError.fromResponse(new Response(JSON.stringify(body), { status, statusText: "Refused" }));

describe("MastSdkError.fromResponse", () => {
  it.each([
    ["a non-string message", { code: "conflict", message: {} }],
    ["no message", { code: "conflict" }],
    ["non-object details", { code: "conflict", message: "m", details: 3 }],
    ["array details", { code: "conflict", message: "m", details: ["x"] }],
    ["null details", { code: "conflict", message: "m", details: null }],
    ["an empty code", { code: "", message: "m" }],
    ["a non-string code", { code: 7, message: "m", details: {} }],
    ["nothing valid", { code: "unexpected", message: {}, details: 3 }],
    ["no object", "conflict"],
  ])("ignores an envelope with %s", async (_, error) => {
    const err = await refused(403, { error });
    expect(err).toMatchObject({ status: 403, code: "forbidden", message: "Refused", details: {} });
    expect(err.responseCode).toBeUndefined();
  });

  // As sent, even if `MastErrorCode` does not have it: callers look handlers up by `code`.
  it.each([
    [502, "upstream_auth_failed"],
    [403, "service_disabled"],
    [403, "step_up_required"],
    [410, "not_found"],
    [423, "vault_locked"],
    [409, "constructor"],
  ])("keeps the code of a valid %i envelope: %s", async (status, code) => {
    const err = await refused(status, { error: { code, message: "m", details: { a: 1 } } });
    expect(err).toMatchObject({ status, code, responseCode: code, message: "m", details: { a: 1 } });
    const handlers: Record<string, string> = { [code]: "handled" };
    expect(handlers[err.code]).toBe("handled");
  });

  it("accepts an envelope without details, as the proxy sends it", async () => {
    const err = await refused(403, { error: { code: "service_disabled", message: "Service is disabled" } });
    expect(err).toMatchObject({ code: "service_disabled", message: "Service is disabled", details: {} });
  });
});

describe("readErrorResponse", () => {
  it.each(["service_disabled", "egress_forbidden"])("recognizes %s as a first-class ErrorCode", async (code) => {
    const res = new Response(JSON.stringify({ error: { code, message: "m" } }), { status: 403 });
    expect(await readErrorResponse(res)).toMatchObject({ code, responseCode: code });
  });

  it.each(["unknown_custom_code", "constructor", "mcp_error"])("does not take %s for an ErrorCode", async (code) => {
    const res = new Response(JSON.stringify({ error: { code, message: "m" } }), { status: 409 });
    expect(await readErrorResponse(res)).toMatchObject({ code: "conflict", responseCode: code });
  });
});
