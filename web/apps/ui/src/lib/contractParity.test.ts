/**
 * What the Web UI and the SDK repeat of the server's Rust sources has to match them. Each list is
 * read from the source itself, so adding to one side without the other fails here.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { EVENT_CATEGORIES } from "@/routes/audit/auditMeta";

// Vitest runs in `web/apps/ui`.
const ROOT = resolve(process.cwd(), "../../..");
const read = (path: string): string => readFileSync(resolve(ROOT, path), "utf8");

/** The first group of every match. */
const all = (source: string, pattern: RegExp): string[] => [...source.matchAll(pattern)].map((m) => m[1]!);
const unique = (values: string[]): string[] => [...new Set(values)].sort();
/** Without line comments, and without the test module and what follows. */
const rust = (path: string): string => read(path).split("#[cfg(test)]\nmod tests {")[0]!.replace(/^\s*\/\/.*$/gm, "");

describe("the minimum password length", () => {
  const minimum = Number(all(rust("crates/mast-core/src/lib.rs"), /pub const MIN_PASSWORD_CHARS: usize = (\d+);/g)[0]);

  it("is 12 characters in Rust", () => {
    expect(minimum).toBe(12);
  });

  it.each(["Setup.tsx", "Register.tsx", "account/PasswordRow.tsx"])("is the same in %s", (page) => {
    const source = read(`web/apps/ui/src/routes/${page}`);
    expect(all(source, /\bconst MIN_PASSWORD = (\d+);/g).map(Number)).toEqual([minimum]);
  });
});

describe("the event types of the Audit page's filter", () => {
  /** Event types no filter offers, each with the reason. */
  const INTERNAL: Record<string, string> = {};

  // Every event type is a literal: in a record, in a constant, or in `CallKind::event_type`.
  const source = rust("crates/mast-core/src/audit.rs");
  const recorded = unique([
    ...all(source, /"([a-z_]+\.[a-z_]+)"/g),
    ...all(source, /event_type: "([a-z_]+)"/g),
  ]);
  const offered = EVENT_CATEGORIES.flatMap((c) => c.options.flatMap((o) => o.value.split(",")));

  it("are read from the Rust source", () => {
    // One of each form, so that the tests below cannot pass for want of any.
    for (const type of ["auth.login", "auth.denied", "mcp.tool_call", "cli_login_approved"]) {
      expect(recorded).toContain(type);
    }
    // Every record names a type somehow. A new way to do so has to be added above.
    const ways = unique(all(source, /\bevent_type: ([^"\n]+?),?\n/g).filter((way) => !way.startsWith("match ")));
    expect(ways).toEqual(["&'static str", "AUTH_DENIED", "CHECKOUT", "HTTP_PROXY_CALL", "RECOVERY_KIT_EXPORTED"]
      .concat(["VAULT_UNLOCKED", "VAULT_UNLOCK_FAILED", "event_type.to_owned()", "kind.event_type()"])
      .sort());
  });

  it("include every one the server records", () => {
    const missing = recorded.filter((type) => !offered.includes(type) && !(type in INTERNAL));
    expect(missing).toEqual([]);
  });

  it("include none the server does not record, and none twice", () => {
    expect(offered.filter((type) => !recorded.includes(type))).toEqual([]);
    expect([...offered].sort()).toEqual(unique(offered));
    expect(Object.keys(INTERNAL).filter((type) => !recorded.includes(type) || offered.includes(type))).toEqual([]);
  });
});

describe("the error codes of the SDK", () => {
  /**
   * Codes the server sends that `MastErrorCode` leaves out. A `Record<MastErrorCode, string>` in
   * code written for the SDK before they existed would stop compiling; see `errors.ts`.
   */
  const NOT_IN_MAST_ERROR_CODE = ["egress_forbidden", "service_disabled", "upstream_auth_failed"];

  const server = rust("crates/mast-server/src/error.rs");
  const sent = unique([
    ...all(server, /StatusCode::[A-Z_]+,\s*"([a-z_]+)"/g),
    ...all(rust("crates/mast-core/src/error.rs"), /=>\s*\{?\s*"([a-z_]+)"/g),
  ]);
  const errors = read("web/packages/sdk/src/errors.ts");
  const union = (source: string, name: string): string =>
    all(source, new RegExp(`export type ${name} =([^;]+);`, "g"))[0] ?? "";

  it("are read from the Rust source", () => {
    expect(sent).toContain("unauthorized");
    expect(sent).toContain("upstream_auth_failed");
    // Every error is made with one of them.
    const made = all(server, /Self::new\(\s*(StatusCode::[A-Z_]+,\s*(?:"[a-z_]+")?)/g);
    expect(made.length).toBeGreaterThan(0);
    expect(made.filter((start) => !start.endsWith('"'))).toEqual([]);
  });

  it("list every code the server sends, and no other", () => {
    const types = read("web/packages/sdk/src/types.ts");
    expect(unique(all(union(types, "ErrorCode"), /"([a-z_]+)"/g))).toEqual(sent);
    const known = all(errors, /const SERVER_CODES: Record<ErrorCode, true> = \{([^}]+)\}/g)[0] ?? "";
    expect(unique(all(known, /([a-z_]+): true/g))).toEqual(sent);
  });

  it("are all in `MastErrorCode` but for the documented ones", () => {
    const code = union(errors, "MastErrorCode");
    const excluded = all(code, /Exclude<ErrorCode,([^>]+)>/g)[0] ?? "";
    expect(unique(all(excluded, /"([a-z_]+)"/g))).toEqual(NOT_IN_MAST_ERROR_CODE);
    // The reader of `MastErrorCode` is told about each.
    const documentation = errors.slice(0, errors.indexOf("export type MastErrorCode"));
    for (const name of NOT_IN_MAST_ERROR_CODE) expect(documentation).toContain(`\`${name}\``);
  });
});
