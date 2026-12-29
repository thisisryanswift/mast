/**
 * Compile-time checks, run by `tsc`: both clients of the HTTP API have to agree on it. A method
 * they share fails here as soon as one of them describes its endpoint's answer differently.
 */
import type { MastAdminClient } from "@mast/sdk";
import type { ApiClient } from "./api";
import type { OAuthStartRequest, OAuthStartResponse } from "./types";

type Answer<F> = F extends (...args: never[]) => Promise<infer R> ? R : never;
type Same<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;

type Shared = keyof ApiClient & keyof MastAdminClient;
type Disagreement = {
  [M in Shared]: Same<Answer<ApiClient[M]>, Answer<MastAdminClient[M]>> extends true ? never : M;
}[Shared];

const none = <T extends never>(): T[] => [];
export const disagreements = none<Disagreement>();
// Names both clients use, so that the check above cannot pass for want of any.
export const compared: Shared[] = ["me", "oauthStart", "listApprovals", "putGrantRules"];

export const unreachableMast: OAuthStartRequest = { callback_mode: "paste_redirect", prefer_dcr: true };
export const registration = (started: OAuthStartResponse): "static" | "cimd" | "dcr" => started.registration_method;
