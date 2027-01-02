import {
  managementRequest,
  parseServiceEditPreview,
  queryString,
  readErrorResponse,
  serviceEditPreviewRequest,
  type HttpMethod,
} from "@mast/sdk";
import type * as T from "./types";

const API_BASE = "/api/v1";

/** Typed error carrying the server's error envelope. Messages never contain secrets. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: T.ErrorCode;
  readonly details: Record<string, unknown>;
  /** True when the User explicitly cancelled the inline step-up prompt. */
  stepUpCancelled = false;

  constructor(status: number, code: T.ErrorCode, message: string, details: Record<string, unknown> = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }

  /** Only a `403` asks for step-up. A `401` is an expired session, whatever its body says. */
  get isStepUpRequired(): boolean {
    return this.status === 403 && this.code === "step_up_required";
  }
}

/**
 * Invoked when the server answers `403 step_up_required`. Resolve `true` once the
 * User has completed step-up (Passkey or password) so the request is retried once;
 * resolve `false` to surface the original error. Aborting `signal` takes the request back, so
 * nobody has to be asked for it anymore.
 */
export type StepUpHandler = (signal?: AbortSignal) => Promise<boolean>;

/** Invoked when a non-`/auth/*` request answers `401` (session expired mid-use). */
export type UnauthorizedHandler = (err: ApiError) => void;

export type ApiClientOptions = {
  fetch?: typeof fetch;
  baseUrl?: string;
  onStepUpRequired?: StepUpHandler;
  onUnauthorized?: UnauthorizedHandler;
};

async function toApiError(res: Response): Promise<ApiError> {
  const e = await readErrorResponse(res);
  return new ApiError(e.status, e.code, e.message, e.details);
}

const enc = encodeURIComponent;

export function createApiClient(opts: ApiClientOptions = {}) {
  const doFetch = opts.fetch ?? ((...args: Parameters<typeof fetch>) => globalThis.fetch(...args));
  const base = opts.baseUrl ?? API_BASE;
  let stepUpHandler: StepUpHandler | undefined = opts.onStepUpRequired;
  let unauthorizedHandler: UnauthorizedHandler | undefined = opts.onUnauthorized;

  /** Unauthenticated login/setup/register/MFA/step-up attempts treat 401 as a form error; every other 401 means an expired session. */
  const fail = (path: string, err: ApiError): never => {
    const isUnauthAuthAttempt =
      path === "/auth/status" ||
      path === "/auth/setup" ||
      path === "/auth/login" ||
      path === "/auth/register" ||
      path === "/auth/logout" ||
      path === "/auth/mfa/verify" ||
      path === "/auth/mfa/passkey/start" ||
      path === "/auth/mfa/passkey/finish" ||
      path.startsWith("/auth/passkeys/login/") ||
      path.startsWith("/auth/step-up/") ||
      path.startsWith("/auth/oidc/") ||
      path.endsWith("/passkey-approve/finish");
    if (err.status === 401 && !isUnauthAuthAttempt && unauthorizedHandler) unauthorizedHandler(err);
    throw err;
  };

  async function send(method: HttpMethod, path: string, body?: unknown, signal?: AbortSignal): Promise<Response> {
    return doFetch(`${base}${path}`, { ...managementRequest(method, body), ...(signal ? { signal } : {}) });
  }

  async function request<R>(method: HttpMethod, path: string, body?: unknown, signal?: AbortSignal): Promise<R> {
    let res = await send(method, path, body, signal);
    if (!res.ok) {
      const err = await toApiError(res);
      if (err.isStepUpRequired && stepUpHandler) {
        // The User can take the request back before or while proving who they are.
        signal?.throwIfAborted();
        const ok = await stepUpHandler(signal);
        signal?.throwIfAborted();
        if (!ok) {
          err.stepUpCancelled = true;
          throw err;
        }
        res = await send(method, path, body, signal);
        if (!res.ok) fail(path, await toApiError(res));
      } else {
        fail(path, err);
      }
    }
    if (res.status === 204) return undefined as R;
    const text = await res.text();
    return (text ? JSON.parse(text) : undefined) as R;
  }

  const get = <R>(p: string, signal?: AbortSignal) => request<R>("GET", p, undefined, signal);
  const post = <R>(p: string, b?: unknown, signal?: AbortSignal) => request<R>("POST", p, b ?? {}, signal);
  const patch = <R>(p: string, b: unknown, signal?: AbortSignal) => request<R>("PATCH", p, b, signal);
  const put = <R>(p: string, b: unknown, signal?: AbortSignal) => request<R>("PUT", p, b, signal);
  const del = (p: string, signal?: AbortSignal) => request<void>("DELETE", p, undefined, signal);

  return {
    setStepUpHandler(h: StepUpHandler | undefined) {
      stepUpHandler = h;
    },
    setUnauthorizedHandler(h: UnauthorizedHandler | undefined) {
      unauthorizedHandler = h;
    },

    // §1 Health & Auth
    health: () => get<T.HealthDto>("/health"),
    authStatus: () => get<T.AuthStatusDto>("/auth/status"),
    setup: (b: T.SetupRequest) => post<T.SetupResponse>("/auth/setup", b),
    login: (b: T.LoginRequest) => post<T.LoginResponse>("/auth/login", b),
    verifyMfaLogin: (b: T.MfaVerifyRequest) => post<T.LoginSuccessResponse>("/auth/mfa/verify", b),
    mfaPasskeyStart: (challenge_id: string) =>
      post<T.MfaPasskeyStartResponse>("/auth/mfa/passkey/start", { challenge_id }),
    mfaPasskeyFinish: (b: T.MfaPasskeyFinishRequest) =>
      post<T.LoginSuccessResponse>("/auth/mfa/passkey/finish", b),
    totpSetup: (signal?: AbortSignal) => post<T.TotpSetupResponse>("/auth/mfa/totp/setup", undefined, signal),
    totpConfirm: (code: string, signal?: AbortSignal) =>
      post<T.TotpConfirmResponse>("/auth/mfa/totp/confirm", { code }, signal),
    totpDisable: (code: string, signal?: AbortSignal) =>
      post<T.TotpDisableResponse>("/auth/mfa/totp/disable", { code }, signal),
    regenerateRecoveryCodes: (code: string, signal?: AbortSignal) =>
      post<T.RecoveryCodesResponse>("/auth/mfa/recovery-codes/regenerate", { code }, signal),
    updateMfaPolicy: (require_strong_auth: boolean, signal?: AbortSignal) =>
      post<T.MfaPolicyResponse>("/auth/mfa/policy", { require_strong_auth }, signal),
    logout: () => post<void>("/auth/logout"),
    inspectCliLogin: (b: T.CliLoginRef, signal?: AbortSignal) => post<T.CliLoginDto>("/auth/cli/inspect", b, signal),
    approveCliLogin: (b: T.CliLoginDecision, signal?: AbortSignal) =>
      post<{ status: "approved" }>("/auth/cli/approve", b, signal),
    denyCliLogin: (b: T.CliLoginDecision, signal?: AbortSignal) =>
      post<{ status: "denied" }>("/auth/cli/deny", b, signal),
    me: (signal?: AbortSignal) => get<T.MeResponse>("/auth/me", signal),
    stepUpPassword: (password: string, signal?: AbortSignal) =>
      post<T.StepUpResponse>("/auth/step-up/password", { password }, signal),
    stepUpTotp: (code: string, signal?: AbortSignal) =>
      post<T.StepUpResponse>("/auth/step-up/totp", { code }, signal),
    changePassword: (b: T.ChangePasswordRequest, signal?: AbortSignal) =>
      post<T.ChangePasswordResponse>("/auth/change-password", b, signal),
    passkeyRegisterStart: (
      label: string,
      authenticator_type?: T.PasskeyAuthenticatorType,
      signal?: AbortSignal,
    ) =>
      post<T.PasskeyRegisterStart>(
        "/auth/passkeys/register/start",
        authenticator_type ? { label, authenticator_type } : { label },
        signal,
      ),
    passkeyRegisterFinish: (
      b: { challenge_id: string; label: string; credential: object },
      signal?: AbortSignal,
    ) => post<{ passkey: T.PasskeyDto }>("/auth/passkeys/register/finish", b, signal),
    deletePasskey: (id: string, signal?: AbortSignal) => del(`/auth/passkeys/${enc(id)}`, signal),
    passkeyLoginStart: (username: string) =>
      post<T.PasskeyAssertionStart>("/auth/passkeys/login/start", { username }),
    passkeyLoginFinish: (b: { challenge_id: string; credential: object }) =>
      post<T.LoginResponse>("/auth/passkeys/login/finish", b),
    stepUpPasskeyStart: (signal?: AbortSignal) =>
      post<T.PasskeyAssertionStart>("/auth/step-up/passkey/start", undefined, signal),
    stepUpPasskeyFinish: (b: { challenge_id: string; credential: object }, signal?: AbortSignal) =>
      post<T.StepUpResponse>("/auth/step-up/passkey/finish", b, signal),
    register: (b: T.RegisterRequest) => post<T.RegisterResponse>("/auth/register", b),
    oidcProviders: () => get<{ providers: T.OidcProviderDto[] }>("/auth/oidc/providers"),
    /** Full-page navigation target (302 to the IdP); not fetched. */
    oidcLoginUrl: (providerId: string) => `${base}/auth/oidc/login${queryString({ provider: providerId })}`,

    // Aborting the `signal` of a write also prevents repeating it after a step-up.

    // §2 Vaults
    listVaults: () => get<T.VaultListResponse>("/vaults"),
    createVault: (b: T.CreateVaultRequest, signal?: AbortSignal) => post<T.VaultResponse>("/vaults", b, signal),
    patchVault: (id: string, b: T.PatchVaultRequest, signal?: AbortSignal) =>
      patch<T.VaultResponse>(`/vaults/${enc(id)}`, b, signal),
    deleteVault: (id: string, signal?: AbortSignal) => del(`/vaults/${enc(id)}`, signal),
    lockVault: (id: string) => post<T.VaultResponse>(`/vaults/${enc(id)}/lock`),
    unlockVault: (id: string, master_password?: string, signal?: AbortSignal) =>
      post<T.VaultResponse>(`/vaults/${enc(id)}/unlock`, master_password ? { master_password } : {}, signal),
    panicLock: () => post<{ locked_vault_ids: string[] }>("/vaults/panic-lock"),
    exportRecoveryKit: (id: string, recipient_public_key?: string) =>
      post<T.RecoveryKitResponse>(
        `/vaults/${enc(id)}/recovery-kit`,
        recipient_public_key ? { recipient_public_key } : {},
      ),
    listVaultMembers: (id: string) => get<T.VaultMemberListResponse>(`/vaults/${enc(id)}/members`),
    addVaultMember: (id: string, b: T.AddVaultMemberRequest) =>
      post<T.VaultMemberResponse>(`/vaults/${enc(id)}/members`, b),
    updateVaultMember: (id: string, userId: string, b: T.PatchVaultMemberRequest) =>
      patch<T.VaultMemberResponse>(`/vaults/${enc(id)}/members/${enc(userId)}`, b),
    removeVaultMember: (id: string, userId: string) => del(`/vaults/${enc(id)}/members/${enc(userId)}`),
    rotateVaultKey: (id: string) => post<T.RotateVaultKeyResponse>(`/vaults/${enc(id)}/rotate-key`),

    // §3 Services
    listServices: (vaultId: string) => get<T.ServiceListResponse>(`/vaults/${enc(vaultId)}/services`),
    createService: (vaultId: string, b: T.CreateServiceRequest, signal?: AbortSignal) =>
      post<T.CreateServiceResponse>(`/vaults/${enc(vaultId)}/services`, b, signal),
    getService: (id: string) => get<T.ServiceResponse>(`/services/${enc(id)}`),
    patchService: (id: string, b: T.PatchServiceRequest, signal?: AbortSignal) =>
      patch<T.ServiceResponse>(`/services/${enc(id)}`, b, signal),
    /** What `patchService` would cost with the same edit. Saves nothing and leaves out the client secret. */
    previewServiceEdit: async (
      id: string,
      edit: T.PatchServiceRequest | T.ServiceEditPreviewRequest,
    ): Promise<T.ServiceEditPreviewResponse> =>
      parseServiceEditPreview(await post<unknown>(`/services/${enc(id)}/edit-preview`, serviceEditPreviewRequest(edit))),
    deleteService: (id: string, signal?: AbortSignal) => del(`/services/${enc(id)}`, signal),
    /** Contacts the provider, so pass a `signal` to give up on it. */
    oauthMetadata: (id: string, signal?: AbortSignal) =>
      get<T.OAuthMetadataResponse>(`/services/${enc(id)}/oauth/metadata`, signal),
    oauthStart: (id: string, b: T.OAuthStartRequest, signal?: AbortSignal) =>
      post<T.OAuthStartResponse>(`/services/${enc(id)}/oauth/start`, b, signal),
    oauthPasteRedirect: (id: string, b: { state: string; pasted_redirect_url: string }, signal?: AbortSignal) =>
      post<T.OAuthPasteRedirectResponse>(`/services/${enc(id)}/oauth/paste-redirect`, b, signal),
    /** With `grant_id`, also reports which saved rule decides each tool. */
    getServicePresets: (id: string, q: T.ServicePresetsQuery = {}) =>
      get<T.ServicePresetsResponse>(`/services/${enc(id)}/presets${queryString(q)}`),
    /** Evaluates a whole draft with the server's policy engine. Saves nothing. */
    previewPolicy: (id: string, b: T.PolicyPreviewRequest) =>
      post<T.PolicyPreviewResponse>(`/services/${enc(id)}/policy-preview`, b),
    syncTools: (id: string) => post<T.ToolSyncResponse>(`/services/${enc(id)}/tools/sync`),

    // §8 Credential rotation, SSH CA & MITM CA
    rotateCredential: (id: string, b: T.RotateCredentialRequest, signal?: AbortSignal) =>
      put<T.RotateCredentialResponse>(`/services/${enc(id)}/credential`, b, signal),
    getSshCaPublicKey: (id: string) => get<T.SshCaPublicKeyResponse>(`/services/${enc(id)}/ssh/ca-pubkey`),
    /** MITM proxy root CA PEM; `404 not_found` when the CONNECT proxy is disabled. */
    downloadCaCert: async (): Promise<string> => {
      const res = await doFetch(`${base}/ca/cert`, {
        method: "GET",
        headers: { Accept: "application/x-pem-file" },
        credentials: "include",
      });
      if (!res.ok) fail("/ca/cert", await toApiError(res));
      return res.text();
    },

    // §4 Agents, Tokens & Grants
    listAgents: () => get<T.AgentListResponse>("/agents"),
    createAgent: (b: T.CreateAgentRequest) => post<T.AgentResponse>("/agents", b),
    patchAgent: (id: string, b: T.PatchAgentRequest, signal?: AbortSignal) =>
      patch<T.AgentResponse>(`/agents/${enc(id)}`, b, signal),
    deleteAgent: (id: string, signal?: AbortSignal) => del(`/agents/${enc(id)}`, signal),
    mintToken: (agentId: string, b: T.MintTokenRequest) =>
      post<T.MintTokenResponse>(`/agents/${enc(agentId)}/tokens`, b),
    revokeToken: (agentId: string, tokenId: string, signal?: AbortSignal) =>
      del(`/agents/${enc(agentId)}/tokens/${enc(tokenId)}`, signal),
    listGrants: (q: T.GrantListQuery = {}) =>
      get<T.GrantListResponse>(`/grants${queryString(q)}`),
    createGrant: (b: T.CreateGrantRequest) => post<T.GrantResponse>("/grants", b),
    patchGrant: (id: string, b: T.PatchGrantRequest, signal?: AbortSignal) =>
      patch<T.GrantResponse>(`/grants/${enc(id)}`, b, signal),
    putGrantRules: (id: string, b: T.PutGrantRulesRequest) =>
      put<T.GrantResponse>(`/grants/${enc(id)}/rules`, b),
    deleteGrant: (id: string, signal?: AbortSignal) => del(`/grants/${enc(id)}`, signal),

    // §5 Approvals & Notifications
    listApprovals: (status?: T.ApprovalStatus, page: T.ApprovalListOptions = {}) =>
      get<T.ApprovalListResponse>(`/approvals${queryString({ status, ...page })}`),
    getApproval: (id: string, signal?: AbortSignal) =>
      get<{ approval: T.ApprovalRequestDto }>(`/approvals/${enc(id)}`, signal),
    decideApproval: (id: string, b: T.DecideRequest) => post<T.DecideResponse>(`/approvals/${enc(id)}/decide`, b),
    passkeyApproveStart: (id: string, signal?: AbortSignal) =>
      post<T.PasskeyApproveStartResponse>(`/approvals/${enc(id)}/passkey-approve/start`, undefined, signal),
    passkeyApproveFinish: (id: string, b: T.PasskeyApproveFinishRequest, signal?: AbortSignal) =>
      post<T.DecideResponse>(`/approvals/${enc(id)}/passkey-approve/finish`, b, signal),
    /** SSE stream URL for `pending_changed` events (consumed via `EventSource`). */
    approvalsStreamUrl: () => `${base}/approvals/stream`,
    listChannels: () => get<{ channels: T.NotificationChannelDto[] }>("/notifications/channels"),
    createChannel: (b: T.CreateChannelRequest, signal?: AbortSignal) =>
      post<{ channel: T.NotificationChannelDto }>("/notifications/channels", b, signal),
    patchChannel: (id: string, b: T.PatchChannelRequest, signal?: AbortSignal) =>
      patch<{ channel: T.NotificationChannelDto }>(`/notifications/channels/${enc(id)}`, b, signal),
    deleteChannel: (id: string, signal?: AbortSignal) => del(`/notifications/channels/${enc(id)}`, signal),
    testChannel: (id: string) => post<T.ChannelTestResponse>(`/notifications/channels/${enc(id)}/test`),

    // §10 Users, Invites & Bundles
    listUsers: () => get<T.UserListResponse>("/users"),
    patchUser: (id: string, b: T.PatchUserRequest, signal?: AbortSignal) =>
      patch<T.UserResponse>(`/users/${enc(id)}`, b, signal),
    resetUserMfa: (id: string, signal?: AbortSignal) =>
      post<T.ResetUserMfaResponse>(`/users/${enc(id)}/reset-mfa`, undefined, signal),
    directory: () => get<T.DirectoryResponse>("/users/directory"),
    listInvites: () => get<T.InviteListResponse>("/users/invites"),
    createInvite: (b: T.CreateInviteRequest, signal?: AbortSignal) =>
      post<T.CreateInviteResponse>("/users/invites", b, signal),
    deleteInvite: (id: string, signal?: AbortSignal) => del(`/users/invites/${enc(id)}`, signal),
    listBundles: () => get<T.BundleListResponse>("/bundles"),
    createBundle: (b: T.CreateBundleRequest, signal?: AbortSignal) => post<T.BundleResponse>("/bundles", b, signal),
    patchBundle: (id: string, b: T.PatchBundleRequest, signal?: AbortSignal) =>
      patch<T.BundleResponse>(`/bundles/${enc(id)}`, b, signal),
    deleteBundle: (id: string, signal?: AbortSignal) => del(`/bundles/${enc(id)}`, signal),

    // §6 Audit
    listAudit: (q: T.AuditQuery = {}, signal?: AbortSignal) => get<T.AuditListResponse>(`/audit${queryString(q)}`, signal),
    verifyAudit: (signal?: AbortSignal) => post<T.AuditVerifyResponse>("/audit/verify", undefined, signal),
    auditVerifyingKey: (signal?: AbortSignal) => get<T.AuditVerifyingKeyResponse>("/audit/verifying-key", signal),
    createAuditCheckpoint: (signal?: AbortSignal) => post<T.AuditCheckpointResponse>("/audit/checkpoint", undefined, signal),
  };
}

export type ApiClient = ReturnType<typeof createApiClient>;

/** App-wide client. The StepUpProvider installs the step-up handler at mount. */
export const api: ApiClient = createApiClient();

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message;
  return "Unexpected error";
}
