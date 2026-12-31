/**
 * Compile-time checks, run by `tsc`: both clients of the HTTP API have to agree on it. A method
 * they share fails here as soon as one of them describes its endpoint differently.
 */
import type { MastAdminClient } from "@mast/sdk";
import type { ApiClient } from "./api";
import type { OAuthStartRequest, OAuthStartResponse, PatchUserRequest, UserDto } from "./types";

type Answer<F> = F extends (...args: never[]) => Promise<infer R> ? R : never;
type Same<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;

type Shared = keyof ApiClient & keyof MastAdminClient;
type AnswerDiffers = {
  [M in Shared]: Same<Answer<ApiClient[M]>, Answer<MastAdminClient[M]>> extends true ? never : M;
}[Shared];
/** The arguments, without the trailing `AbortSignal` that only this client takes. */
type Request<F extends (...args: never[]) => unknown> =
  Parameters<F> extends [AbortSignal?]
    ? []
    : Parameters<F> extends [infer A, infer B, AbortSignal?]
      ? [A, B]
      : Parameters<F> extends [infer A, AbortSignal?]
        ? [A]
        : Parameters<F> extends [(infer A)?, AbortSignal?]
          ? [A?]
          : Parameters<F>;
type RequestDiffers = {
  [M in Shared]: Same<Request<ApiClient[M]>, Request<MastAdminClient[M]>> extends true ? never : M;
}[Shared];
/** Signatures that differ on purpose: separate arguments, an optional body, an `AbortSignal`. */
type OwnSignature = "login" | "mintToken" | "createInvite" | "oauthMetadata" | "resetUserMfa";

const none = <T extends never>(): T[] => [];
export const answers = none<Exclude<AnswerDiffers, "me">>();
// The SDK's `me` leaves `passkeys` optional for older code. That is all that may differ.
type SdkMe = Answer<MastAdminClient["me"]>;
type UiMe = Answer<ApiClient["me"]>;
export const me: Same<Omit<SdkMe, "passkeys">, Omit<UiMe, "passkeys">> = true;
export const mePasskeys: Same<SdkMe["passkeys"], UiMe["passkeys"] | undefined> = true;
export const requests = none<Exclude<RequestDiffers, OwnSignature>>();
// Names both clients use, so that the checks above cannot pass for want of any.
export const compared: Shared[] = ["me", "oauthStart", "listApprovals", "putGrantRules"];

export const userPatches: PatchUserRequest[] = [
  { display_name: "Alice" },
  { email: "alice@example.com" },
  { email: null },
  { role: "admin" },
  { disabled: false },
  { role: "member", disabled: true },
  // @ts-expect-error at least one field
  {},
  // @ts-expect-error `null` is no way to leave a field out
  { role: null, disabled: true },
  // @ts-expect-error display_name cannot be null
  { display_name: null },
];
export const disabledAt: Same<Pick<UserDto, "disabled_at">, { disabled_at: number | null }> = true;

export const unreachableMast: OAuthStartRequest = { callback_mode: "paste_redirect", prefer_dcr: true };
export const registration = (started: OAuthStartResponse): "static" | "cimd" | "dcr" => started.registration_method;
