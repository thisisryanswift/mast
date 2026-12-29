/**
 * Compile-time checks, run by `tsc`: both clients of the HTTP API have to agree on it. A method
 * they share fails here as soon as one of them describes its endpoint differently.
 */
import type { MastAdminClient } from "@mast/sdk";
import type { ApiClient } from "./api";
import type { OAuthStartRequest, OAuthStartResponse } from "./types";

type Answer<F> = F extends (...args: never[]) => Promise<infer R> ? R : never;
type Same<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;

type Shared = keyof ApiClient & keyof MastAdminClient;
type AnswerDiffers = {
  [M in Shared]: Same<Answer<ApiClient[M]>, Answer<MastAdminClient[M]>> extends true ? never : M;
}[Shared];
type RequestDiffers = {
  [M in Shared]: Same<Parameters<ApiClient[M]>, Parameters<MastAdminClient[M]>> extends true ? never : M;
}[Shared];
/** Signatures that differ on purpose: separate arguments, an optional body, an `AbortSignal`. */
type OwnSignature = "login" | "mintToken" | "createInvite" | "oauthMetadata";

const none = <T extends never>(): T[] => [];
// The SDK's `me` leaves `passkeys` optional for older code. Otherwise it is the same.
export const answers = none<Exclude<AnswerDiffers, "me">>();
export const me: Same<Required<Answer<MastAdminClient["me"]>>, Required<Answer<ApiClient["me"]>>> = true;
export const requests = none<Exclude<RequestDiffers, OwnSignature>>();
// Names both clients use, so that the checks above cannot pass for want of any.
export const compared: Shared[] = ["me", "oauthStart", "listApprovals", "putGrantRules"];

export const unreachableMast: OAuthStartRequest = { callback_mode: "paste_redirect", prefer_dcr: true };
export const registration = (started: OAuthStartResponse): "static" | "cimd" | "dcr" => started.registration_method;
