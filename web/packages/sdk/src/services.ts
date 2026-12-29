import { MastSdkError } from "./errors.js";
import type {
  CredentialKind,
  PatchServiceRequest,
  ServiceEditPreviewRequest,
  ServiceEditPreviewResponse,
} from "./types.js";

/**
 * The body of `POST /services/:id/edit-preview` for an edit: what the endpoint knows, and without
 * `client_secret`. Leaves a body that is one already as it is.
 */
export function serviceEditPreviewRequest(
  edit: PatchServiceRequest | ServiceEditPreviewRequest,
): ServiceEditPreviewRequest {
  // Named one by one: a caller's object may hold more, such as the secrets of a new Service.
  const request: ServiceEditPreviewRequest = pick(edit, [
    "display_name",
    "upstream_url",
    "mcp_transport",
    "audit_redaction_mode",
    "proxy_config",
    "enabled",
    "expected_service_revision",
  ]);
  const client = edit.oauth_client;
  if (!client) return request;
  const withheld = Boolean(client.client_secret) || ("client_secret_withheld" in client && client.client_secret_withheld);
  request.oauth_client = {
    ...pick(client, [
      "client_id",
      "scopes",
      "authorize_url",
      "token_url",
      "issuer",
      "token_auth_method",
      "preserve_client_secret",
    ]),
    ...(withheld ? { client_secret_withheld: true } : {}),
    // Whether HTTP Basic has its secret is for the server to say.
  } as ServiceEditPreviewRequest["oauth_client"];
  return request;
}

/** Only the `keys` that `from` has a value for. */
function pick<T extends object, K extends keyof T>(from: T, keys: readonly K[]): Pick<T, K> {
  return Object.fromEntries(keys.filter((k) => from[k] !== undefined).map((k) => [k, from[k]])) as Pick<T, K>;
}

const CREDENTIAL_KINDS: Record<CredentialKind, true> = {
  generic_login: true,
  oauth21_client: true,
  oauth21_tokens: true,
  ssh_ca_key: true,
  static_secret: true,
};

const isKind = (v: unknown): v is CredentialKind => typeof v === "string" && Object.hasOwn(CREDENTIAL_KINDS, v);
const isCount = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;

/**
 * Checks a 2xx answer of `POST /services/:id/edit-preview`. Throws `invalid_response` if anything
 * is missing, mistyped or contradictory: what is not known must never pass for "costs nothing".
 */
export function parseServiceEditPreview(body: unknown): ServiceEditPreviewResponse {
  const invalid = (field: string) =>
    new MastSdkError(200, "invalid_response", `The server's preview of this edit is incomplete or invalid (${field})`);
  if (typeof body !== "object" || body === null) throw invalid("body");
  const from = body as Record<string, unknown>;
  const read = <T>(field: string, is: (v: unknown) => v is T): T => {
    const value = Object.hasOwn(from, field) ? from[field] : undefined;
    if (!is(value)) throw invalid(field);
    return value;
  };
  const flag = (field: string) => read(field, (v) => typeof v === "boolean");
  const preview: ServiceEditPreviewResponse = {
    service_revision: read("service_revision", (v): v is string => typeof v === "string" && v.trim() !== ""),
    hosts_widened: flag("hosts_widened"),
    credentials_invalidated: flag("credentials_invalidated"),
    invalidated_credential_kinds: read(
      "invalidated_credential_kinds",
      (v): v is CredentialKind[] => Array.isArray(v) && v.every(isKind) && new Set(v).size === v.length,
    ),
    oauth_client_cleared: flag("oauth_client_cleared"),
    oauth_client_secret_cleared: flag("oauth_client_secret_cleared"),
    oauth_flows_cleared: flag("oauth_flows_cleared"),
    discovered_tools_cleared: flag("discovered_tools_cleared"),
    active_leases_revoked: read("active_leases_revoked", isCount),
    pending_approvals_expired: read("pending_approvals_expired", isCount),
  };
  const kinds = preview.invalidated_credential_kinds;
  if (preview.credentials_invalidated !== kinds.length > 0) throw invalid("credentials_invalidated");
  if (preview.oauth_client_cleared !== kinds.includes("oauth21_client")) throw invalid("oauth_client_cleared");
  // A deleted client is not one that lost its secret.
  if (preview.oauth_client_cleared && preview.oauth_client_secret_cleared) throw invalid("oauth_client_secret_cleared");
  return preview;
}
