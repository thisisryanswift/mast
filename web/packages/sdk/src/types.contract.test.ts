/**
 * The types of `PATCH` bodies, next to the error the server answers with for what they exclude.
 * `expectTypeOf` and `@ts-expect-error` are checked by `tsc` (`pnpm typecheck`), the rest at run
 * time. `types.typetest.ts` has the types of the other requests.
 */
import { describe, expect, expectTypeOf, it } from "vitest";
import { MastAdminClient, MastSdkError } from "./index.js";
import type {
  ErrorCode,
  MastErrorCode,
  PatchAgentRequest,
  PatchBundleRequest,
  PatchChannelRequest,
  PatchServiceRequest,
  PatchUserRequest,
} from "./index.js";

/** Never called: its body only has to compile, or not to. */
const compileOnly = (_check: () => void): void => {};

describe("PATCH bodies", () => {
  it("of a User have at least one field, and null for the email only", () => {
    expectTypeOf<{ email: null }>().toExtend<PatchUserRequest>();
    expectTypeOf<{ role: "member"; disabled: true }>().toExtend<PatchUserRequest>();
    expectTypeOf<{ display_name: null }>().not.toExtend<PatchUserRequest>();
    expectTypeOf<{ role: "owner" }>().not.toExtend<PatchUserRequest>();
    compileOnly(() => {
      // @ts-expect-error at least one field
      void ({} satisfies PatchUserRequest);
      // @ts-expect-error no such field
      void ({ display_name: "Bob", username: "bob" } satisfies PatchUserRequest);
      // @ts-expect-error a field next to it does not make null mean anything
      void ({ display_name: "Bob", disabled: null } satisfies PatchUserRequest);
      // @ts-expect-error only an object names its fields
      void (["Bob"] satisfies PatchUserRequest);
    });
  });

  it("of an Agent have neither null nor the slug", () => {
    expectTypeOf<{ description: "" }>().toExtend<PatchAgentRequest>();
    expectTypeOf<PatchAgentRequest>().toHaveProperty("disabled").toEqualTypeOf<boolean | undefined>();
    expectTypeOf<{ display_name: null }>().not.toExtend<PatchAgentRequest>();
    expectTypeOf<{ description: null }>().not.toExtend<PatchAgentRequest>();
    expectTypeOf<{ disabled: "true" }>().not.toExtend<PatchAgentRequest>();
    compileOnly(() => {
      // @ts-expect-error the slug cannot be changed
      void ({ slug: "laptop" } satisfies PatchAgentRequest);
      // @ts-expect-error only an object names its fields
      void (["Laptop"] satisfies PatchAgentRequest);
    });
  });

  it("of a Service have neither null nor what is fixed when it is created", () => {
    expectTypeOf<{ enabled: false; expected_service_revision: "r" }>().toExtend<PatchServiceRequest>();
    expectTypeOf<{ upstream_url: null }>().not.toExtend<PatchServiceRequest>();
    expectTypeOf<{ proxy_config: null }>().not.toExtend<PatchServiceRequest>();
    expectTypeOf<{ oauth_client: null }>().not.toExtend<PatchServiceRequest>();
    expectTypeOf<{ audit_redaction_mode: "none" }>().not.toExtend<PatchServiceRequest>();
    compileOnly(() => {
      // @ts-expect-error the slug cannot be changed
      void ({ slug: "dns" } satisfies PatchServiceRequest);
      // @ts-expect-error nor how it authenticates
      void ({ auth_mode: "none" } satisfies PatchServiceRequest);
      // @ts-expect-error a secret has its own endpoint
      void ({ static_secret: { value: "v" } } satisfies PatchServiceRequest);
    });
  });

  it("of a Bundle have neither null nor the slug", () => {
    expectTypeOf<{ services: [{ service_id: "s"; tool_prefix: "dns" }] }>().toExtend<PatchBundleRequest>();
    expectTypeOf<{ display_name: null }>().not.toExtend<PatchBundleRequest>();
    expectTypeOf<{ services: null }>().not.toExtend<PatchBundleRequest>();
    expectTypeOf<{ services: [{ service_id: "s" }] }>().not.toExtend<PatchBundleRequest>();
    compileOnly(() => {
      // @ts-expect-error the slug cannot be changed
      void ({ slug: "tools" } satisfies PatchBundleRequest);
    });
  });

  it("of a Notification Channel have neither null nor the kind", () => {
    expectTypeOf<{ config: { clear_secret: true } }>().toExtend<PatchChannelRequest>();
    expectTypeOf<{ enabled: null }>().not.toExtend<PatchChannelRequest>();
    expectTypeOf<{ config: null }>().not.toExtend<PatchChannelRequest>();
    compileOnly(() => {
      // @ts-expect-error another kind is another channel
      void ({ kind: "ntfy" } satisfies PatchChannelRequest);
    });
  });

  it("are what the client takes", () => {
    expectTypeOf<MastAdminClient["patchUser"]>().parameter(1).toEqualTypeOf<PatchUserRequest>();
    expectTypeOf<MastAdminClient["patchAgent"]>().parameter(1).toEqualTypeOf<PatchAgentRequest>();
    expectTypeOf<MastAdminClient["patchService"]>().parameter(1).toEqualTypeOf<PatchServiceRequest>();
    expectTypeOf<MastAdminClient["patchBundle"]>().parameter(1).toEqualTypeOf<PatchBundleRequest>();
    expectTypeOf<MastAdminClient["patchChannel"]>().parameter(1).toEqualTypeOf<PatchChannelRequest>();
  });
});

describe("the error of a refused PATCH", () => {
  /** A client of a server that answers everything with this error. */
  function refusing(status: number, code: string): { client: MastAdminClient; bodies: unknown[] } {
    const bodies: unknown[] = [];
    const client = new MastAdminClient({
      baseUrl: "https://mast.example.com",
      fetch: async (_url, init) => {
        bodies.push(JSON.parse(String(init?.body)));
        return Response.json({ error: { code, message: "Refused", details: {} } }, { status });
      },
    });
    return { client, bodies };
  }

  // Untyped callers can send what the types exclude. The SDK passes it on, and the server decides.
  const malformed = {} as PatchUserRequest;
  const refused = [
    [422, "validation_error"],
    [403, "forbidden"],
    [403, "step_up_required"],
    [404, "not_found"],
    [409, "conflict"],
    [423, "vault_locked"],
  ] as const satisfies readonly (readonly [number, ErrorCode & MastErrorCode])[];

  it.each(refused)("%i %s keeps its status and code", async (status, code) => {
    const { client, bodies } = refusing(status, code);
    const patches = [
      client.patchUser("u", malformed),
      client.patchAgent("a", {}),
      client.patchService("s", {}),
      client.patchBundle("b", {}),
      client.patchChannel("c", {}),
    ];
    for (const patch of await Promise.allSettled(patches)) {
      const error: unknown = patch.status === "rejected" ? patch.reason : null;
      expect(error).toBeInstanceOf(MastSdkError);
      expect(error).toMatchObject({ status, code, responseCode: code });
    }
    expect(bodies).toEqual([{}, {}, {}, {}, {}]);
  });

  it("has a code that is typed, without those older code does not expect", () => {
    expectTypeOf<MastSdkError["code"]>().toEqualTypeOf<MastErrorCode>();
    expectTypeOf<Exclude<ErrorCode, MastErrorCode>>().toEqualTypeOf<
      "upstream_auth_failed" | "service_disabled" | "egress_forbidden"
    >();
    compileOnly(() => {
      // @ts-expect-error the server has no such code
      void ("bad_request" satisfies ErrorCode);
    });
  });
});
